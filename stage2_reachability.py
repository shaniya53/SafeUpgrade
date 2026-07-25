#!/usr/bin/env python3
"""
SafeUpgrade - Stage 2: Reachability Analysis
=============================================================

Takes Stage 1's vulnerability report (CSV) and the user's own source
directory, then determines - per vulnerable package - whether that
package is actually IMPORTED AND CALLED in the user's code, or just
sitting in requirements.txt unused.

USAGE:
    python stage2_reachability.py --stage1-csv stage1_report.csv --source-dir sample_project

OUTPUT:
    stage2_report.csv - one row per (package, vuln_id) from Stage 1, now
    with a "reachable" column (True/False) and a "reason" explaining why.

HOW IT WORKS (for your report):
    1. Walk every .py file under --source-dir using Python's `ast` module.
    2. First pass per file: record every import statement and the LOCAL
       NAME it introduces - handles `import requests`, `import requests as req`,
       and `from requests import get` (three different ways the same
       package can appear in code).
    3. Second pass per file: walk every function-call site (ast.Call nodes)
       and check whether the thing being called traces back to one of the
       vulnerable packages' local names.
    4. A package is REACHABLE if at least one call site anywhere in the
       source tree resolves back to it. Otherwise NOT REACHABLE - it may
       be imported, but if it's never actually called, the vulnerable
       code path can't be triggered from this codebase.

HONEST LIMITATIONS (documented, not hidden):
    - Only handles STATIC, LEXICALLY VISIBLE calls. Anything using
      importlib.import_module(), getattr(module, name_from_variable)(),
      or monkey-patching will NOT be detected. This is a known, inherent
      limit of static Python analysis (the language is too dynamic for
      100% accuracy) - documented as future work, not a project failure.
    - This first version checks "is the package used at all", not yet
      "is the SPECIFIC vulnerable function used" (e.g. distinguishing
      requests.get() from a vulnerable urllib3 sub-call). That refinement
      is a natural Stage 2.5 extension once the basic reachability
      pipeline is proven correct.
    - Only scans first-level source files the user points us at. True
      transitive analysis (checking if package A's vulnerable function
      is called by package B, which the user's code calls) is out of
      scope for this stage and documented as a known limitation.
"""

import argparse
import ast
import csv
import sys
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ImportBinding:
    """Maps a local name used in code back to the real package it came from."""

    local_name: str  # what the code actually calls, e.g. "req" or "get"
    package_name: str  # the real top-level package, e.g. "requests"
    file: str
    line: int


@dataclass
class ReachabilityResult:
    package: str
    reachable: bool
    reason: str
    call_sites: list = field(default_factory=list)  # list of "file:line" strings


class ImportCollector(ast.NodeVisitor):
    """First pass: find every import and what local name it introduces."""

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.bindings: list[ImportBinding] = []

    def visit_Import(self, node: ast.Import):
        # Handles: import requests / import requests as req / import os, requests
        for alias in node.names:
            top_level_package = alias.name.split(".")[0]
            local_name = alias.asname or alias.name.split(".")[0]
            self.bindings.append(
                ImportBinding(
                    local_name=local_name,
                    package_name=top_level_package,
                    file=self.filepath,
                    line=node.lineno,
                )
            )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        # Handles: from requests import get / from requests import get as g
        if node.module is None:
            return  # relative import like "from . import x" - not a third-party package
        top_level_package = node.module.split(".")[0]
        for alias in node.names:
            local_name = alias.asname or alias.name
            self.bindings.append(
                ImportBinding(
                    local_name=local_name,
                    package_name=top_level_package,
                    file=self.filepath,
                    line=node.lineno,
                )
            )
        self.generic_visit(node)


class CallSiteFinder(ast.NodeVisitor):
    """Second pass: find every call site and resolve it back to a local name."""

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.call_sites: list[tuple[str, int]] = []  # (local_name_used, line)

    def visit_Call(self, node: ast.Call):
        root_name = self._resolve_root_name(node.func)
        if root_name:
            self.call_sites.append((root_name, node.lineno))
        self.generic_visit(node)

    def _resolve_root_name(self, func_node) -> str | None:
        """Walk down an Attribute chain (e.g. req.get -> 'req') to find the root Name."""
        current = func_node
        while isinstance(current, ast.Attribute):
            current = current.value
        if isinstance(current, ast.Name):
            return current.id
        return None


def collect_bindings_and_calls(
    source_dir: str,
) -> tuple[list[ImportBinding], list[tuple[str, int, str]]]:
    """Walk all .py files under source_dir, return (all import bindings, all call sites)."""
    all_bindings: list[ImportBinding] = []
    all_calls: list[tuple[str, int, str]] = []  # (local_name, line, filepath)

    py_files = list(Path(source_dir).rglob("*.py"))
    if not py_files:
        print(f"[!] No .py files found under {source_dir}", file=sys.stderr)

    for filepath in py_files:
        try:
            source = filepath.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(filepath))
        except (SyntaxError, UnicodeDecodeError) as e:
            print(f"[!] Skipping {filepath} - could not parse: {e}", file=sys.stderr)
            continue

        import_collector = ImportCollector(str(filepath))
        import_collector.visit(tree)
        all_bindings.extend(import_collector.bindings)

        call_finder = CallSiteFinder(str(filepath))
        call_finder.visit(tree)
        for local_name, line in call_finder.call_sites:
            all_calls.append((local_name, line, str(filepath)))

    return all_bindings, all_calls


def check_reachability(
    package: str, bindings: list[ImportBinding], calls: list[tuple[str, int, str]]
) -> ReachabilityResult:
    """Determine if `package` is imported AND actually called somewhere."""
    relevant_bindings = [b for b in bindings if b.package_name == package]

    if not relevant_bindings:
        return ReachabilityResult(
            package=package,
            reachable=False,
            reason="Package is not imported anywhere in the scanned source directory.",
        )

    local_names_for_package = {b.local_name for b in relevant_bindings}

    matching_calls = [
        (name, line, f) for name, line, f in calls if name in local_names_for_package
    ]

    if matching_calls:
        call_sites = [f"{f}:{line}" for name, line, f in matching_calls]
        return ReachabilityResult(
            package=package,
            reachable=True,
            reason=f"Package is imported and called at {len(matching_calls)} call site(s).",
            call_sites=call_sites,
        )
    else:
        import_locations = [f"{b.file}:{b.line}" for b in relevant_bindings]
        return ReachabilityResult(
            package=package,
            reachable=False,
            reason=f"Package is imported (at {', '.join(import_locations)}) but never called - "
            f"the vulnerable code path cannot be triggered from this codebase.",
        )


def load_stage1_packages(stage1_csv: str) -> list[dict]:
    """Read Stage 1's CSV and return the unique rows (package, version, vuln_id, severity)."""
    rows = []
    with open(stage1_csv, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(
        description="SafeUpgrade Stage 2: Reachability analysis"
    )
    parser.add_argument(
        "--stage1-csv", required=True, help="Path to Stage 1's output CSV"
    )
    parser.add_argument(
        "--source-dir",
        required=True,
        help="Path to the user's own source code directory",
    )
    parser.add_argument(
        "--output", "-o", default="stage2_report.csv", help="Path for output CSV"
    )
    args = parser.parse_args()

    stage1_rows = load_stage1_packages(args.stage1_csv)
    if not stage1_rows:
        print("[!] Stage 1 CSV is empty - nothing to check reachability for.")
        return

    print(f"[*] Scanning source directory: {args.source_dir}")
    bindings, calls = collect_bindings_and_calls(args.source_dir)
    print(
        f"[*] Found {len(bindings)} import statement(s) and {len(calls)} call site(s) total.\n"
    )

    reachability_cache: dict[str, ReachabilityResult] = {}
    output_rows = []

    for row in stage1_rows:
        pkg = row["package"]
        if pkg not in reachability_cache:
            reachability_cache[pkg] = check_reachability(pkg, bindings, calls)
        result = reachability_cache[pkg]

        output_rows.append(
            {
                **row,
                "reachable": result.reachable,
                "reachability_reason": result.reason,
                "call_sites": "; ".join(result.call_sites) if result.call_sites else "",
            }
        )

    print(f"{'PACKAGE':<15}{'VULN ID':<20}{'REACHABLE':<12}REASON")
    print("-" * 110)
    for row in output_rows:
        reason_short = (
            (row["reachability_reason"][:60] + "...")
            if len(row["reachability_reason"]) > 60
            else row["reachability_reason"]
        )
        print(
            f"{row['package']:<15}{row['vuln_id']:<20}{str(row['reachable']):<12}{reason_short}"
        )

    fieldnames = list(output_rows[0].keys())
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(output_rows)

    reachable_count = sum(
        1 for r in output_rows if r["reachable"] == True or r["reachable"] == "True"
    )
    print(
        f"\n[*] {reachable_count}/{len(output_rows)} vulnerabilities are REACHABLE - "
        f"the rest can be deprioritized (imported but never triggered)."
    )
    print(f"[*] CSV report written to: {args.output}")


if __name__ == "__main__":
    main()
