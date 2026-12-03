"""Who is calling, and which repository they may upload results for.

Uploads can sign in two ways:
  - GitHub Actions OIDC (recommended): GitHub signs a short-lived token that states the repository,
    branch and commit of the workflow run. Nothing secret is stored in the scanned repository, and
    a repository can only upload results for itself.
  - The ingest token: an operator credential that can upload for ANY repository. Use it for uploads
    by hand, and don't store it in scanned repositories.
"""

import hmac
import logging
import threading
import time
from dataclasses import dataclass

import httpx
import jwt
from fastapi import Header, HTTPException, Request, status
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from .config import settings

log = logging.getLogger(__name__)
MIN_KEY_REFRESH = 60.0  # seconds; unknown key IDs can't make us call GitHub more often than this
MAX_UPLOAD_BODY = 60 * 1024 * 1024  # a 50 MB report plus the form around it


class AuthError(Exception):
    """The credential is missing or not accepted."""


@dataclass(frozen=True)
class Uploader:
    """`repository` is None for the operator's ingest token (any repository)."""

    repository: str | None = None
    branch: str | None = None
    commit_sha: str | None = None
    workflow_run_url: str | None = None

    def trusted_metadata(self, claimed: dict) -> dict:
        """What to record for an upload. Signed values replace what the request says."""
        if self.repository is None:
            return claimed
        if claimed["repository"].lower() != self.repository.lower():
            raise PermissionError(f"This token is for {self.repository} and can't upload results for another repository")
        return {
            **claimed,
            "repository": self.repository,
            "branch": self.branch,
            "commit_sha": self.commit_sha,
            "workflow_run_url": self.workflow_run_url,
        }


# ---------------------------------------------------------------- tokens


def same_secret(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8", "surrogateescape"), expected.encode())


def bearer(authorization: str | None) -> str:
    return (authorization or "").removeprefix("Bearer ").strip()


_keys: dict[str, jwt.PyJWK] = {}
_keys_fetched_at: float | None = None
_keys_lock = threading.Lock()


def _signing_key(kid: str) -> jwt.PyJWK:
    """GitHub's public key with this ID. Fetched again when GitHub rotates its keys."""
    global _keys, _keys_fetched_at
    with _keys_lock:
        now = time.monotonic()
        if kid not in _keys and (_keys_fetched_at is None or now - _keys_fetched_at > MIN_KEY_REFRESH):
            _keys_fetched_at = now
            r = httpx.get(f"{settings.github_oidc_issuer}/.well-known/jwks", timeout=5.0)
            r.raise_for_status()
            _keys = {k.key_id: k for k in jwt.PyJWKSet.from_dict(r.json()).keys if k.key_id}
        if kid not in _keys:
            raise AuthError("unknown signing key")
        return _keys[kid]


def _repository_allowed(repository: str) -> bool:
    owner = repository.split("/", 1)[0].lower()
    return any(entry in (owner, repository.lower()) for entry in settings.allowed_github_repositories)


def _github_uploader(token: str) -> Uploader:
    try:
        key = _signing_key(str(jwt.get_unverified_header(token).get("kid")))
        claims = jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            audience=settings.github_oidc_audience,
            issuer=settings.github_oidc_issuer,
            leeway=30,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
        repository, ref = claims["repository"], claims["ref"]
        if not isinstance(repository, str) or not isinstance(ref, str) or not ref:
            raise AuthError("unexpected claims")
    except (jwt.PyJWTError, KeyError, ValueError, httpx.HTTPError) as e:
        raise AuthError(f"GitHub token not accepted: {e}") from e
    if not _repository_allowed(repository):
        raise AuthError(f"{repository} isn't listed in RISK_RUNNER_GITHUB_REPOSITORIES")
    # Only real branches get a plain name: a tag or pull request called "main" must not count as the
    # main branch. pull_request_target runs carry the base branch but may run a stranger's code.
    branch = ref.removeprefix("refs/heads/")
    if claims.get("event_name") == "pull_request_target":
        branch = f"pull_request_target:{branch}"
    return Uploader(
        repository=repository,
        branch=branch,
        commit_sha=claims.get("sha"),
        workflow_run_url=f"{settings.github_server_url}/{repository}/actions/runs/{claims.get('run_id')}",
    )


def authenticate_uploader(authorization: str | None) -> Uploader:
    """Raises AuthError. Never allows anonymous uploads."""
    token = bearer(authorization)
    if not token:
        raise AuthError("missing token")
    if settings.ingest_token and same_secret(token, settings.ingest_token):
        return Uploader()
    if settings.allowed_github_repositories and token.count(".") == 2:
        return _github_uploader(token)
    raise AuthError("unknown token")


# ---------------------------------------------------------------- web server


class UploadAuthMiddleware:
    """Checks upload credentials before the (up to 50 MB) body is read."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] != "/api/v1/ingest":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        open_for_dev = settings.dev and not settings.ingest_token and not settings.allowed_github_repositories
        try:
            uploader = Uploader() if open_for_dev else await run_in_threadpool(authenticate_uploader, headers.get("authorization"))
        except AuthError as e:
            log.warning("Upload refused: %s", e)
            return await JSONResponse({"detail": "Invalid or missing bearer token"}, 401)(scope, receive, send)
        length = headers.get("content-length", "")
        if length.isdigit() and int(length) > MAX_UPLOAD_BODY:
            return await JSONResponse({"detail": "Report exceeds 50 MB"}, 413)(scope, receive, send)
        scope.setdefault("state", {})["uploader"] = uploader
        await self.app(scope, receive, send)


def require_uploader(request: Request) -> Uploader:
    uploader = getattr(request.state, "uploader", None)
    if uploader is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing bearer token")
    return uploader


def require_api_token(authorization: str | None = Header(default=None)) -> None:
    if not settings.api_token:
        if settings.dev:
            return
    elif same_secret(bearer(authorization), settings.api_token):
        return
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing bearer token")
