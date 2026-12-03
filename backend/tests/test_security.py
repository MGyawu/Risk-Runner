import json
import time

import jwt
import pytest
from conftest import load
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from risk_runner import auth, db
from risk_runner import lambda_handlers as lh
from risk_runner.app import app
from risk_runner.config import Settings, settings
from risk_runner.schemas import safe_run_url
from test_lambda import AUTH, api, s3  # noqa: F401  (fixture)

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
TRIVY = json.dumps(load("trivy.json")).encode()
EMPTY = json.dumps({**load("trivy.json"), "Results": []}).encode()
RUN = "https://github.com/acme/shop/actions/runs/7"


@pytest.fixture(autouse=True)
def github(monkeypatch):
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
    monkeypatch.setattr(auth, "_keys", {"k1": jwt.PyJWK({**jwk, "kid": "k1", "alg": "RS256"})})
    monkeypatch.setattr(auth, "_keys_fetched_at", time.monotonic())
    monkeypatch.setattr(settings, "github_repositories", "acme")


def token(key=KEY, kid="k1", **claims):
    now = int(time.time())
    body = {
        "iss": settings.github_oidc_issuer, "aud": "risk-runner", "iat": now, "exp": now + 300,
        "repository": "acme/shop", "ref": "refs/heads/main", "sha": "abc", "run_id": "7", "event_name": "push", **claims,
    }  # fmt: skip
    return {"Authorization": "Bearer " + jwt.encode(body, key, "RS256", headers={"kid": kid})}


def up(client, report=TRIVY, headers=AUTH, **data):
    return client.post("/api/v1/ingest", headers=headers, files={"report": report}, data={"repository": "acme/shop", **data})


def open_findings(client):
    return len(client.get("/api/v1/findings").json())


def test_oidc_upload_uses_signed_metadata(client):
    r = up(client, headers=token(), branch="lie", commit_sha="lie", workflow_run_url="https://evil.example")
    assert r.status_code == 200, r.text
    scan = r.json()["scan"]
    assert (scan["branch"], scan["commit_sha"], scan["workflow_run_url"]) == ("main", "abc", RUN)


def test_oidc_cannot_upload_for_another_repository(client):
    assert up(client, headers=token(), repository="acme/other").status_code == 403


@pytest.mark.parametrize(
    "claims",
    [
        {"ref": "refs/heads/feature"},
        {"ref": "refs/tags/main"},
        {"ref": "refs/pull/1/merge"},
        {"event_name": "pull_request_target"},
    ],
)
def test_only_the_signed_default_branch_closes_findings(client, claims):
    up(client, headers=token())
    assert open_findings(client) == 2
    r = up(client, EMPTY, headers=token(**claims), branch="main", default_branch=claims.get("ref", "x").removeprefix("refs/heads/"))
    assert r.status_code == 200 and r.json()["scan"]["fixed_count"] == 0
    assert open_findings(client) == 2
    assert up(client, EMPTY, headers=token()).json()["scan"]["fixed_count"] == 2


def test_default_branch_is_fixed_after_the_first_upload(client):
    up(client, branch="main", default_branch="main")
    up(client, EMPTY, branch="feature", default_branch="feature")
    assert open_findings(client) == 2
    assert client.get("/api/v1/repos").json()[0]["default_branch"] == "main"


@pytest.mark.parametrize(
    "headers",
    [
        lambda: token(key=OTHER_KEY),
        lambda: token(kid="unknown"),
        lambda: token(aud="sts.amazonaws.com"),
        lambda: token(iss="https://evil.example"),
        lambda: token(exp=int(time.time()) - 600),
        lambda: token(repository="mallory/shop"),
        lambda: token(repository="acme-evil/shop"),
        lambda: {"Authorization": "Bearer a.b.c"},
        lambda: {"Authorization": "Bearer " + jwt.encode({"repository": "acme/shop"}, None, "none")},
        lambda: {b"Authorization": "Bearer é".encode()},
        dict,
    ],
)
def test_bad_upload_credentials(client, headers):
    assert up(client, headers=headers()).status_code == 401


def test_allowlist_of_single_repository(client, monkeypatch):
    monkeypatch.setattr(settings, "github_repositories", " Acme/Shop , ")
    assert up(client, headers=token()).status_code == 200
    assert up(client, headers=token(repository="acme/x"), repository="acme/x").status_code == 401


def test_unknown_keys_do_not_flood_github(monkeypatch):
    calls = []
    monkeypatch.setattr(auth, "_keys_fetched_at", None)
    monkeypatch.setattr(auth.httpx, "get", lambda *a, **k: calls.append(1) or (_ for _ in ()).throw(auth.httpx.ConnectError("x")))
    for _ in range(5):
        with pytest.raises(auth.AuthError):
            auth.authenticate_uploader(token(kid="nope")["Authorization"])
    assert len(calls) == 1


def test_upload_body_is_not_read_without_credentials(client):
    import asyncio

    async def receive():
        raise AssertionError("body was read")

    sent = []

    async def send(m):
        sent.append(m)

    scope = {"type": "http", "method": "POST", "path": "/api/v1/ingest", "headers": []}
    asyncio.run(auth.UploadAuthMiddleware(app)(scope, receive, send))
    assert sent[0]["status"] == 401


@pytest.mark.parametrize(
    "report",
    [b"[]", b"\xff\xfe\xfa", b"[" * 200_000 + b"]" * 200_000, b'{"version":"2","runs":[{"results":[3]}]}', b'{"version":"2","runs":3}'],
)
def test_malformed_reports_are_rejected(client, report):
    assert up(client, report).status_code == 422
    assert up(client).status_code == 200  # the server still works


def test_unsafe_links_are_dropped(client):
    for url in ("javascript:alert(1)", "https://evil.example/a/b/actions/runs/1", RUN + "\n", RUN + "/../../x"):
        assert safe_run_url(url) is None
    assert safe_run_url(RUN) == RUN
    assert up(client, workflow_run_url="javascript:alert(1)").json()["scan"]["workflow_run_url"] is None


def test_server_refuses_to_start_without_credentials(monkeypatch):
    good = "x" * 32
    for kw in ({}, {"ingest_token": good}, {"api_token": good}, {"ingest_token": "change-me-long-random-string", "api_token": good}):
        with pytest.raises(RuntimeError):
            Settings(_env_file=None, dev=False, **{"ingest_token": "", "github_repositories": "", **kw}).check_credentials()
    Settings(_env_file=None, dev=False, ingest_token="", github_repositories="acme", api_token=good).check_credentials()
    monkeypatch.setattr(settings, "dev", False)
    with pytest.raises(RuntimeError), TestClient(app):
        pass


def test_empty_api_token_is_closed_outside_dev(client, monkeypatch):
    assert client.get("/api/v1/repos").status_code == 200
    monkeypatch.setattr(settings, "dev", False)
    assert client.get("/api/v1/repos").status_code == 401
    monkeypatch.setattr(settings, "api_token", "y" * 32)
    assert client.get("/api/v1/repos", headers={b"Authorization": "Bearer é".encode()}).status_code == 401
    r = client.get("/api/v1/repos", headers={"Authorization": "Bearer " + "y" * 32})
    assert r.status_code == 200 and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_query_limits(client):
    assert client.get("/api/v1/findings?limit=-1").status_code == 422
    assert client.get("/api/v1/findings?offset=-1").status_code == 422


def test_database_ca_is_used_only_when_verifying():
    assert db.connect_args("postgresql://h/d?sslmode=verify-full", "/ca") == {"sslrootcert": "/ca"}
    assert db.connect_args("postgresql://h/d?sslmode=require", "/ca") == {}
    assert db.connect_args("postgresql://h/d?sslmode=verify-full&sslrootcert=/x", "/ca") == {}


def test_lambda_oidc(s3):  # noqa: F811
    assert api("POST", "/uploads", {"repository": "acme/other"}, headers=token())[0] == 403
    status, body = api("POST", "/uploads", {"repository": "acme/shop", "branch": "lie"}, headers=token(ref="refs/heads/x"))
    assert status == 201
    uid = body["upload_id"]
    assert lh._get_json(f"meta/{uid}.json")["branch"] == "x"
    assert api("GET", "", headers=token(), path_id=uid)[0] == 200
    other = token(repository="acme/other")
    assert api("GET", "", headers=other, path_id=uid)[0] == 404


def test_lambda_without_credentials_configured_is_closed(s3, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "ingest_token", "")
    monkeypatch.setattr(settings, "github_repositories", "")
    assert api("POST", "/uploads", {"repository": "acme/shop"}, headers={})[0] == 401
    assert api("POST", "/uploads", {"repository": "acme/shop"}, headers=token())[0] == 401
