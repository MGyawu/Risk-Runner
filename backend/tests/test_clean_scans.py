"""A scan that finds nothing marks that tool's findings as fixed. A scan that didn't run must not."""

import pytest
from sqlalchemy import select

from risk_runner.ingest import ingest_report
from risk_runner.models import Finding


def run(tool, *rules, **extra):
    return {
        "tool": {"driver": {"name": tool}},
        "results": [{"ruleId": r, "message": {"text": "bad"}, "locations": []} for r in rules],
        **extra,
    }


def ingest(session, *runs, **kw):
    return ingest_report(session, repository="acme/shop", document={"version": "2.1.0", "runs": list(runs)}, **kw)[0]


def open_tools(session):
    return sorted(session.scalars(select(Finding.tool).where(Finding.status == "open")))


def test_clean_scan_closes_findings_and_can_reopen_them(session):
    ingest(session, run("x", "r1", "r2"))
    scan = ingest(session, run("x"))
    assert (scan.tool, scan.finding_count, scan.fixed_count) == ("x", 0, 2)
    assert open_tools(session) == []
    ingest(session, run("x", "r1"))
    assert open_tools(session) == ["x"]


def test_clean_run_beside_a_run_with_findings(session):
    ingest(session, run("x", "r1"), run("y", "r1"))
    scan = ingest(session, run("x"), run("y", "r1"))
    assert (scan.tool, scan.fixed_count) == ("x, y", 1)
    assert open_tools(session) == ["y"]


def test_tools_not_in_the_report_are_untouched(session):
    ingest(session, run("x", "r1"))
    assert ingest(session, run("y")).fixed_count == 0
    assert open_tools(session) == ["x"]


def test_two_runs_of_one_tool_count_together(session):
    ingest(session, run("x", "r1"))
    assert ingest(session, run("x"), run("x", "r1")).fixed_count == 0


def test_clean_scan_with_tool_override(session):
    ingest(session, run("x", "r1"), tool="mine")
    ingest(session, run("x", "r1"))
    scan = ingest(session, run("x"), tool="mine")
    assert (scan.tool, scan.fixed_count) == ("mine", 1)
    assert open_tools(session) == ["x"]


def test_clean_branch_scan_closes_nothing(session):
    ingest(session, run("x", "r1"), branch="main")
    assert ingest(session, run("x"), branch="feature").fixed_count == 0
    assert open_tools(session) == ["x"]


def test_other_scan_types_are_untouched(session):
    ingest(session, run("x", "r1"), scan_type="dast")
    assert ingest(session, run("x"), scan_type="sast").fixed_count == 0


@pytest.mark.parametrize("override", [None, "mine"])
@pytest.mark.parametrize(
    "bad",
    [
        run("x", results=None),
        {"tool": {"driver": {"name": "x"}}},
        run("x", invocations=[{"executionSuccessful": False}]),
    ],
)
def test_a_scan_that_did_not_finish_closes_nothing(session, bad, override):
    ingest(session, run("x", "r1"), tool=override)
    scan = ingest(session, bad, tool=override)
    assert (scan.tool, scan.fixed_count) == (override or "x", 0)
    assert ingest(session, run("x"), bad, tool=override).fixed_count == 0  # one good run isn't enough
    assert open_tools(session) == [override or "x"]


def test_report_without_runs_closes_nothing(session):
    ingest(session, run("x", "r1"))
    ingest(session, run("sarif", "r1"))
    assert ingest(session).fixed_count == 0
    ingest(session, run("x", "r1"), tool="mine")
    assert ingest(session, tool="mine").fixed_count == 0


def test_failed_scan_still_records_what_it_found(session):
    scan = ingest(session, run("x", "r1", invocations=[{"executionSuccessful": False}]))
    assert scan.new_count == 1 and open_tools(session) == ["x"]
