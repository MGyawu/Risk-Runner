"""Combine several Trivy or ZAP JSON reports into one.

Usage: merge_reports.py Results|site output.json report.json [report.json ...]

Risk Runner marks findings missing from a tool's newest report as fixed, so a tool's reports must
arrive together. A missing or empty report stops the merge: uploading the rest would wrongly mark
the missing part as fixed.
"""

import json
import sys


def merge(key: str, paths: list[str]) -> dict:
    reports = []
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            reports.append(json.load(fh))
    for path, report in zip(paths, reports, strict=True):
        # Trivy leaves "Results" out when nothing was found; ZAP's "site" is empty when it reached nothing.
        usable = report.get("site") if key == "site" else "SchemaVersion" in report
        if not usable:
            sys.exit(f"::error::{path} is not a usable report")
    return {**reports[0], key: [item for r in reports for item in r.get(key) or []]}


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[1] not in ("Results", "site"):
        sys.exit(__doc__)
    merged = merge(sys.argv[1], sys.argv[3:])
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        json.dump(merged, out)
