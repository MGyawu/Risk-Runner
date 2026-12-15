from datetime import timedelta

import pytest

from risk_runner import intel
from risk_runner.models import CveIntel, utcnow

CVE = "CVE-2026-0001"


@pytest.fixture
def nvd(monkeypatch):
    """Stub the feeds; `nvd.scores` is what NVD returns per CVE, `nvd.calls` what was asked."""

    class Nvd:
        scores: dict[str, tuple[float | None, str | None]] = {}
        calls: list[str] = []

    def fake_nvd(cve, _client):
        Nvd.calls.append(cve)
        return Nvd.scores.get(cve, (None, None))

    monkeypatch.setattr(intel, "fetch_epss", lambda cves, _c: {})
    monkeypatch.setattr(intel, "fetch_kev", lambda _c: {})
    monkeypatch.setattr(intel, "fetch_nvd_cvss", fake_nvd)
    monkeypatch.setattr(intel.time, "sleep", lambda _s: None)
    Nvd.scores, Nvd.calls = {}, []
    return Nvd


def _age(session, cve, hours):
    row = session.get(CveIntel, cve)
    row.nvd_fetched_at = utcnow() - timedelta(hours=hours)
    session.commit()


def test_unscored_cve_is_retried_after_a_day(session, nvd):
    intel.refresh_intel(session, [CVE])
    assert nvd.calls == [CVE]
    assert session.get(CveIntel, CVE).cvss_score is None

    # Within the retry window: NVD isn't asked again.
    intel.refresh_intel(session, [CVE])
    assert nvd.calls == [CVE]

    # A day later NVD has scored it.
    _age(session, CVE, 25)
    nvd.scores[CVE] = (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    intel.refresh_intel(session, [CVE])
    assert nvd.calls == [CVE, CVE]
    assert session.get(CveIntel, CVE).cvss_score == 9.8


def test_scored_cve_is_not_refetched(session, nvd):
    nvd.scores[CVE] = (7.5, "CVSS:3.1/AV:N")
    intel.refresh_intel(session, [CVE])
    _age(session, CVE, 100)
    intel.refresh_intel(session, [CVE])
    assert nvd.calls == [CVE]


def test_never_fetched_cves_go_before_retries(session, nvd, monkeypatch):
    monkeypatch.setattr(intel, "NVD_MAX_PER_RUN", 1)
    old, new = "CVE-2026-0002", "CVE-2026-0003"
    intel.refresh_intel(session, [old])
    _age(session, old, 48)
    nvd.calls.clear()

    intel.refresh_intel(session, [old, new])
    assert nvd.calls == [new]
