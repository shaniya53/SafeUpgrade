#!/usr/bin/env python3
"""
SafeUpgrade - Stage 1: Dependency & Vulnerability Scanning
=============================================================

Parses a requirements.txt file, queries the OSV.dev API for known
vulnerabilities per package/version, and outputs a clean report of:
    package, version, CVE/GHSA ID, severity, summary

USAGE:
    python stage1_scan.py requirements.txt
    python stage1_scan.py requirements.txt --output report.csv

API DOCS REFERENCE (for your report/README):
    OSV API:            https://google.github.io/osv.dev/api/
    Batch query:        POST https://api.osv.dev/v1/querybatch
    Vuln details:       GET  https://api.osv.dev/v1/vulns/{id}

ASSUMPTIONS (documented, see accompanying explanation):
    1. Only pinned versions (package==X.Y.Z) are queried exactly.
       Unpinned/ranged requirements are recorded but flagged as
       "version not pinned - cannot query exact match".
    2. Batch endpoint only returns vuln IDs; full details (severity,
       summary) require a second call per unique ID - this is how
       OSV's API is designed, not an inefficiency on our part.
    3. Severity is taken from OSV's 'severity' field (CVSS vector) if
       present, otherwise from 'database_specific.severity' (GHSA
       qualitative rating: LOW/MODERATE/HIGH/CRITICAL). If neither
       exists, we report "not reported" rather than inventing a score.
"""

import argparse
import csv
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Optional

import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
ECOSYSTEM = "PyPI"

# Matches: package==1.2.3   (allows extras like package[extra]==1.2.3)
PINNED_RE = re.compile(
    r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+-]+)\s*(?:;.*)?$"
)
# Matches other constraint styles we can detect but not exact-query: >=, ~=, <=, etc.
OTHER_CONSTRAINT_RE = re.compile(
    r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(>=|<=|~=|!=|>|<)\s*([A-Za-z0-9._+-]+)"
)


@dataclass
class Dependency:
    name: str
    version: Optional[str]
    pinned: bool
    raw_line: str


@dataclass
class VulnResult:
    package: str
    version: str
    vuln_id: str
    severity: str
    summary: str


def parse_requirements(path: str) -> list[Dependency]:
    """Parse requirements.txt into a list of Dependency objects.

    Skips comments, blank lines, and options like -r/-e/--hash.
    """
    deps = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith(("-r ", "-e ", "--", "-i ", "-f ")):
                continue  # editable installs / includes / index options - out of scope for Stage 1

            pinned_match = PINNED_RE.match(stripped)
            if pinned_match:
                name, version = pinned_match.groups()
                deps.append(
                    Dependency(
                        name=name, version=version, pinned=True, raw_line=stripped
                    )
                )
                continue

            other_match = OTHER_CONSTRAINT_RE.match(stripped)
            if other_match:
                name = other_match.group(1)
                deps.append(
                    Dependency(name=name, version=None, pinned=False, raw_line=stripped)
                )
                continue

            # Bare package name, no version constraint at all
            bare_match = re.match(r"^\s*([A-Za-z0-9._-]+)\s*$", stripped)
            if bare_match:
                deps.append(
                    Dependency(
                        name=bare_match.group(1),
                        version=None,
                        pinned=False,
                        raw_line=stripped,
                    )
                )

    return deps


def query_osv_batch(deps: list[Dependency]) -> dict[str, list[str]]:
    """Query OSV's batch endpoint for pinned dependencies.

    Returns: { "package==version": [vuln_id, vuln_id, ...] }
    """
    pinned_deps = [d for d in deps if d.pinned and d.version]
    if not pinned_deps:
        return {}

    queries = [
        {"package": {"name": d.name, "ecosystem": ECOSYSTEM}, "version": d.version}
        for d in pinned_deps
    ]

    resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=30)
    resp.raise_for_status()
    results = resp.json().get("results", [])

    output = {}
    for dep, result in zip(pinned_deps, results):
        key = f"{dep.name}=={dep.version}"
        vulns = result.get("vulns", [])
        output[key] = [v["id"] for v in vulns]

    return output


def fetch_vuln_details(vuln_id: str, cache: dict) -> dict:
    """Fetch full vuln record for a single ID (cached to avoid repeat calls)."""
    if vuln_id in cache:
        return cache[vuln_id]

    resp = requests.get(OSV_VULN_URL.format(vuln_id), timeout=30)
    resp.raise_for_status()
    data = resp.json()
    cache[vuln_id] = data
    time.sleep(0.05)  # light self-throttling to be a polite API citizen
    return data


def extract_severity(vuln_data: dict) -> str:
    """Extract a human-readable severity string from an OSV vuln record."""
    severity_list = vuln_data.get("severity", [])
    for sev in severity_list:
        if sev.get("type") == "CVSS_V3":
            return f"CVSS_V3: {sev.get('score')}"
        if sev.get("type") == "CVSS_V2":
            return f"CVSS_V2: {sev.get('score')}"

    db_specific = vuln_data.get("database_specific", {})
    qualitative = db_specific.get("severity")
    if qualitative:
        return f"GHSA: {qualitative}"

    return "not reported"


def run_scan(requirements_path: str) -> list[VulnResult]:
    deps = parse_requirements(requirements_path)

    unpinned = [d for d in deps if not d.pinned]
    if unpinned:
        print(
            f"[!] {len(unpinned)} dependencies are not exactly pinned and will be "
            f"skipped for OSV querying (version-range matching is a Stage-1 limitation):"
        )
        for d in unpinned:
            print(f"    - {d.raw_line}")
        print()

    print(
        f"[*] Querying OSV.dev for {len([d for d in deps if d.pinned])} pinned packages..."
    )
    batch_results = query_osv_batch(deps)

    vuln_cache: dict = {}
    results: list[VulnResult] = []

    for pkg_version, vuln_ids in batch_results.items():
        name, version = pkg_version.split("==")
        if not vuln_ids:
            continue
        print(f"[*] {pkg_version}: {len(vuln_ids)} known vuln(s) - fetching details...")
        for vid in vuln_ids:
            data = fetch_vuln_details(vid, vuln_cache)
            severity = extract_severity(data)
            summary = data.get("summary", "").strip() or "(no summary provided)"
            results.append(
                VulnResult(
                    package=name,
                    version=version,
                    vuln_id=vid,
                    severity=severity,
                    summary=summary,
                )
            )

    return results


def _short_severity(severity: str, width: int = 18) -> str:
    """Shorten CVSS vector strings (which can be 40+ chars) to fit the table.

    e.g. 'CVSS_V3: CVSS:3.1/AV:N/AC:H/...' -> 'CVSS v3.1'
    A full vector is still available in the CSV export - this only
    affects the console table, which is a quick-glance view.
    """
    if severity.startswith("CVSS_V3: CVSS:"):
        version_part = severity.split("CVSS:")[1].split("/")[0]
        return f"CVSS v{version_part}"
    if severity.startswith("CVSS_V2: CVSS:"):
        version_part = severity.split("CVSS:")[1].split("/")[0]
        return f"CVSS v{version_part}"
    return severity[:width]


def print_report(results: list[VulnResult]) -> None:
    if not results:
        print("\nNo known vulnerabilities found for pinned dependencies. ✅")
        return

    print(f"\n{'PACKAGE':<20}{'VERSION':<15}{'VULN ID':<20}{'SEVERITY':<20}SUMMARY")
    print("-" * 110)
    for r in results:
        summary_short = (r.summary[:45] + "...") if len(r.summary) > 45 else r.summary
        severity_short = _short_severity(r.severity)
        print(
            f"{r.package:<20}{r.version:<15}{r.vuln_id:<20}{severity_short:<20}{summary_short}"
        )


def write_csv(results: list[VulnResult], out_path: str) -> None:
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["package", "version", "vuln_id", "severity", "summary"])
        for r in results:
            writer.writerow([r.package, r.version, r.vuln_id, r.severity, r.summary])
    print(f"\n[*] CSV report written to: {out_path}")


def main():
    parser = argparse.ArgumentParser(
        description="SafeUpgrade Stage 1: OSV.dev vulnerability scan"
    )
    parser.add_argument("requirements", help="Path to requirements.txt")
    parser.add_argument(
        "--output", "-o", default="stage1_report.csv", help="Path for CSV report output"
    )
    args = parser.parse_args()

    try:
        results = run_scan(args.requirements)
    except requests.exceptions.RequestException as e:
        print(f"[ERROR] Failed to reach OSV.dev API: {e}", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError:
        print(f"[ERROR] File not found: {args.requirements}", file=sys.stderr)
        sys.exit(1)

    print_report(results)
    write_csv(results, args.output)


if __name__ == "__main__":
    main()
