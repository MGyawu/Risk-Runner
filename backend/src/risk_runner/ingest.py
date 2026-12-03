"""Ingest a scanner report: parse, dedupe, track lifecycle, score."""

import hashlib
import json

from sqlalchemy import select, text
from sqlalchemy.exc import DataError
from sqlalchemy.orm import Session

from .models import Finding, FindingStatus, Repository, Scan, utcnow
from .parsers import UnsupportedFormat, parse_report, report_tools
from .schemas import safe_run_url
from .scoring import rescore_repo

# What a malformed report can raise while it's read. Anything else (e.g. a lost database connection)
# is a server problem and must not be blamed on the report.
BAD_REPORT_ERRORS = (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError, DataError)


def load_report(raw: bytes) -> dict:
    """Raises UnsupportedFormat when the file isn't a JSON object."""
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError) as e:  # ValueError covers bad JSON and bad UTF-8
        raise UnsupportedFormat(f"report is not valid JSON: {e}") from e
    if not isinstance(document, dict):
        raise UnsupportedFormat("report must be a JSON object")
    return document


def lock_repository(session: Session, full_name: str) -> None:
    """Make ingests of one repository take turns until this transaction commits or rolls back.

    Ingest reads the repository's findings, decides what's new or fixed, then writes. Two uploads
    for the same repository at once (web server and Lambda, or two Lambdas) could otherwise both
    create the repository or the same finding, or close findings the other just saw. Uploads for
    different repositories don't wait for each other. SQLite (tests, local dev) has no advisory
    locks and serializes writes itself, so this is skipped there.
    """
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:name))"), {"name": full_name})


def tool_fingerprint(tool: str, fingerprint: str) -> str:
    """Stored instead of the plain fingerprint when another tool's finding already uses that one."""
    return hashlib.sha256(f"{tool}|{fingerprint}".encode()).hexdigest()


def get_or_create_repo(session: Session, full_name: str) -> Repository:
    repo = session.scalar(select(Repository).where(Repository.full_name == full_name))
    if repo is None:
        repo = Repository(full_name=full_name, compliance=[])
        session.add(repo)
        session.flush()
    return repo


def ingest_report(
    session: Session,
    *,
    repository: str,
    document: dict,
    fmt: str | None = None,
    scan_type: str | None = None,
    tool: str | None = None,
    branch: str | None = None,
    commit_sha: str | None = None,
    workflow_run_url: str | None = None,
    default_branch: str | None = None,
) -> tuple[Scan, list[str]]:
    """Returns the scan record and the CVEs it referenced (for enrichment)."""
    fmt, scan_type, parsed = parse_report(document, fmt, scan_type)
    tools = report_tools(document, fmt)
    if tool:
        tools = {tool: bool(tools) and all(tools.values())}
        for p in parsed:
            p.tool = tool
    tool_name = ", ".join(tools)[:128] or fmt  # for the scan history

    lock_repository(session, repository)  # waits here while another upload is writing this repository
    created = session.scalar(select(Repository.id).where(Repository.full_name == repository)) is None
    repo = get_or_create_repo(session, repository)
    if created and default_branch:
        # Only for a new repository. Later uploads can't change it, or a scan of any branch could
        # call itself the default and close findings. It's edited on the repository page.
        repo.default_branch = default_branch
    now = utcnow()
    # Posture reflects the default branch. Other branches (PRs, feature work) are recorded as scans
    # with their counts but don't create or close findings.
    affects_posture = branch is None or branch == repo.default_branch
    # Findings belong to one tool: a tool's scan never changes another tool's findings. One SARIF file
    # can hold several tools.
    existing = {
        (f.tool, f.fingerprint): f
        for f in session.scalars(
            select(Finding).where(Finding.repository_id == repo.id, Finding.scan_type == scan_type, Finding.tool.in_(tools))
        )
    }
    # A fingerprint can be stored once per repository, whichever tool reported it first.
    taken = set(session.scalars(select(Finding.fingerprint).where(Finding.repository_id == repo.id)))

    seen: set[tuple[str, str]] = set()
    new_count = 0
    for p in parsed:
        fp = p.fingerprint()
        if (p.tool, fp) not in existing:
            own = tool_fingerprint(p.tool, fp)
            if fp in taken or (p.tool, own) in existing:
                fp = own
        key = (p.tool, fp)
        if key in seen:
            continue  # duplicate inside the same report
        seen.add(key)
        f = existing.get(key)
        if not affects_posture:
            new_count += f is None
            continue
        if f is None:
            f = Finding(repository_id=repo.id, fingerprint=fp, first_seen=now, status=FindingStatus.OPEN)
            session.add(f)
            existing[key] = f
            taken.add(fp)
            new_count += 1
        elif f.status == FindingStatus.FIXED:
            f.status, f.fixed_at = FindingStatus.OPEN, None  # regression
        f.scan_type, f.tool, f.rule_id, f.title = p.scan_type, p.tool, p.rule_id, p.title
        f.description, f.severity, f.cwe, f.cve = p.description, p.severity, p.cwe, p.cve
        f.file_path, f.line, f.url = p.file_path, p.line, p.url
        f.package, f.installed_version, f.fixed_version = p.package, p.installed_version, p.fixed_version
        if p.cvss_score is not None:
            f.cvss_score = p.cvss_score
        f.last_seen = now

    fixed_count = 0
    if affects_posture:
        for key, f in existing.items():
            # Only a scan that finished shows that a finding is gone.
            if tools[f.tool] and key not in seen and f.status == FindingStatus.OPEN:
                f.status, f.fixed_at = FindingStatus.FIXED, now
                fixed_count += 1

    scan = Scan(
        repository_id=repo.id,
        scan_type=scan_type,
        tool=tool_name,
        format=fmt,
        branch=branch,
        commit_sha=commit_sha,
        workflow_run_url=safe_run_url(workflow_run_url),
        finding_count=len(seen),
        new_count=new_count,
        fixed_count=fixed_count,
    )
    session.add(scan)
    session.commit()  # releases the lock
    rescore_repo(session, repo)
    return scan, sorted({p.cve for p in parsed if p.cve})
