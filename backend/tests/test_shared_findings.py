"""Findings are kept per tool, even when several tools report the same problem."""

import pytest
from conftest import load
from sqlalchemy import select

from risk_runner.ingest import ingest_report
from risk_runner.models import Finding, FindingStatus

TRIVY = load("trivy.json")
CLEAN = {**TRIVY, "Results": []}


def ingest(session, document=TRIVY, **kw):
    return ingest_report(session, repository="acme/shop", document=document, **kw)[0]


def statuses(session, tool):
    return [f.status for f in session.scalars(select(Finding).where(Finding.tool == tool))]


def sarif(*tools):
    def result(rule):
        return {"ruleId": rule, "message": {"text": "bad"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}}}]}

    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": t}}, "results": [result("r1")]} for t in tools]}


def test_two_tools_can_report_the_same_findings(session):
    for tool in ("a", "b", "c"):
        assert ingest(session, tool=tool).new_count == 2
    for tool in ("a", "b", "c"):  # later scans match what's stored
        scan = ingest(session, tool=tool)
        assert (scan.new_count, scan.fixed_count) == (0, 0)
    assert session.query(Finding).count() == 6


@pytest.mark.parametrize(("clean", "other"), [("a", "b"), ("b", "a")])
def test_one_tool_does_not_close_or_reopen_the_others_findings(session, clean, other):
    ingest(session, tool="a")
    ingest(session, tool="b")
    assert ingest(session, CLEAN, tool=clean).fixed_count == 2
    assert statuses(session, clean) == [FindingStatus.FIXED] * 2
    assert statuses(session, other) == [FindingStatus.OPEN] * 2
    ingest(session, tool=other)
    assert statuses(session, clean) == [FindingStatus.FIXED] * 2
    ingest(session, tool=clean)  # regression
    assert statuses(session, clean) == [FindingStatus.OPEN] * 2
    assert session.query(Finding).count() == 4


@pytest.mark.parametrize("triaged", ["a", "b"])
def test_triage_is_kept(session, triaged):
    ingest(session, tool="a")
    ingest(session, tool="b")
    for f in session.scalars(select(Finding).where(Finding.tool == triaged)):
        f.status = FindingStatus.ACCEPTED
    session.commit()
    for _ in range(2):
        ingest(session, tool="a")
        ingest(session, tool="b")
    assert statuses(session, triaged) == [FindingStatus.ACCEPTED] * 2
    assert session.query(Finding).count() == 4


def test_trivy_and_grype_shared_cve(session):
    ingest(session)
    v = TRIVY["Results"][0]["Vulnerabilities"][0]
    grype = {
        "descriptor": {"name": "grype"},
        "matches": [
            {
                "vulnerability": {"id": v["VulnerabilityID"], "severity": "High"},
                "artifact": {"name": v["PkgName"], "version": v["InstalledVersion"]},
            }
        ],
    }
    assert ingest(session, grype).new_count == 1
    assert ingest(session, grype).new_count == 0


def test_branch_scan_counts_only_this_tools_findings_as_known(session):
    ingest(session, tool="a")
    scan = ingest(session, tool="b", branch="feature")
    assert scan.new_count == 2 and session.query(Finding).count() == 2


def test_one_sarif_with_two_tools(session):
    assert ingest(session, sarif("x", "y")).new_count == 2
    scan = ingest(session, sarif("x", "y"))
    assert (scan.new_count, scan.fixed_count) == (0, 0)
    assert ingest(session, sarif("y")).fixed_count == 0  # x wasn't in this report
    assert statuses(session, "x") == [FindingStatus.OPEN]


def test_scan_type_that_does_not_fit_the_format(session):
    for _ in range(2):
        scan = ingest(session, scan_type="sast")  # Trivy findings are always sca
    assert scan.scan_type == "sca" and scan.new_count == 0


def test_new_findings_keep_the_plain_fingerprint(session):
    """Findings stored before this fix have it, and so do most new ones, so old data keeps matching."""
    from risk_runner.parsers import parse_report

    ingest(session)
    assert {f.fingerprint for f in session.scalars(select(Finding))} == {p.fingerprint() for p in parse_report(TRIVY)[2]}


def test_duplicates_inside_one_report_are_still_merged(session):
    doc = {**TRIVY, "Results": TRIVY["Results"] * 2}
    for tool in ("a", "b"):
        for _ in range(2):
            assert ingest(session, doc, tool=tool).finding_count == 2
    assert session.query(Finding).count() == 4
