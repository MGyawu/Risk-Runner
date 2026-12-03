"""Fail when a ZAP JSON report has High alerts, or when ZAP didn't scan anything.

Usage: zap_gate.py report.json [report.json ...]
"""

import json
import sys

HIGH = 3


def check(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            sites = json.load(fh)["site"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        return [f"{path}: no usable ZAP report ({type(e).__name__})"]
    if not sites:
        return [f"{path}: ZAP didn't reach the app"]
    problems = []
    for site in sites:
        for alert in site.get("alerts", []):
            if int(alert["riskcode"]) >= HIGH:
                urls = sorted({i.get("uri", "") for i in alert.get("instances", [])})
                problems.append(f"{path}: HIGH: {alert['name']} at {', '.join(urls[:5])}")
    return problems


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: zap_gate.py report.json [report.json ...]")
    found = [p for path in sys.argv[1:] for p in check(path)]
    for p in found:
        print(f"::error::{p}")
    sys.exit(1 if found else 0)
