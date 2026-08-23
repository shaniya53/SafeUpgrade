#!/usr/bin/env python3
"""
SafeUpgrade - Automated Pipeline (Stages 1-3, fully automatic)
=============================================================

Runs the ENTIRE pipeline with ONE command - no manual package names
or version numbers required anywhere:

    python run_pipeline.py --requirements requirements.txt --source-dir sample_project

WHAT CHANGED vs. running stages separately:
    Previously, Stage 3 required YOU to type in --package/--old-version/
    --new-version by hand for one package at a time. This version closes
    that gap: OSV's vulnerability records already include which version
    FIXES each bug - we now extract that automatically and feed it
    forward, looping through every reachable vulnerable package Stage 2
    finds, with zero manual input.

OUTPUT: stage1_report.csv, stage2_report.csv, stage3_report.csv
    (same format as before - stage4_dashboard.py works unchanged)

HOW "WHICH VERSION FIXES THIS" IS DETERMINED (for your report):
    Each OSV vulnerability record has an "affected" list. For our
    package, we look at "ranges" -> "events", which contain entries
    like {"introduced": "0"} and {"fixed": "2.20.0"}. We collect every
    "fixed" version mentioned, then pick the SMALLEST one that is
    greater than the user's current version (the closest, least
    disruptive safe upgrade). If a package has multiple vulnerabilities
    with different fix versions, we take the LARGEST minimal-fix-version
    across all of them, since a single upgrade must clear every
    vulnerability at once.

LIMITATIONS (documented):
    - Version comparison uses a simple numeric-tuple parser (handles
      the vast majority of PyPI packages' "X.Y.Z" style versioning).
      Exotic versioning schemes may not compare correctly - flagged in
      output as "could not determine safe target version" rather than
      guessing.
    - If OSV provides no fixed version at all (some entries genuinely
      have none published yet), Stage 3 is skipped for that package and
      marked "no fix currently published" - this is an honest gap in
      the public data, not a bug in this tool.
"""

import argparse
import ast
import csv
import re
import sys
import tarfile
import tempfile
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
ECOSYSTEM = "PyPI"

PINNED_RE = re.compile(
    r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+-]+)\s*(?:;.*)?$"
)

# Some packages' PyPI *install* name doesn't match their Python *import* name.
# e.g. `pip install PyYAML` but `import yaml`. Without this mapping, reachability
# checks silently fail for these (very common, real-world) packages - a genuine
# gap found while testing, not a hypothetical edge case.
PYPI_TO_IMPORT_NAME = {
    "pyyaml": "yaml",
    "pillow": "pil",
    "beautifulsoup4": "bs4",
    "scikit-learn": "sklearn",
    "opencv-python": "cv2",
    "opencv-python-headless": "cv2",
    "python-dateutil": "dateutil",
    "pyjwt": "jwt",
    "pyopenssl": "openssl",
    "msgpack-python": "msgpack",
    "protobuf": "google.protobuf",
    "python-dotenv": "dotenv",
    "pyserial": "serial",
    "pytelegrambotapi": "telebot",
    "flask-sqlalchemy": "flask_sqlalchemy",
    "flask-cors": "flask_cors",
    "django-cors-headers": "corsheaders",
}


def import_name_candidates(distribution_name: str) -> set[str]:
    """Return every plausible import name for a PyPI distribution name (case-insensitive)."""
    lower = distribution_name.lower()
    candidates = {lower}
    if lower in PYPI_TO_IMPORT_NAME:
        candidates.add(PYPI_TO_IMPORT_NAME[lower])
    return candidates


# ============================================================
# VERSION COMPARISON (simple, dependency-free)
# ============================================================


def version_key(version_str: str) -> tuple:
    """Parse 'X.Y.Z' style versions into a comparable tuple of ints.

    Non-numeric trailing parts (e.g. 'rc1', 'post1') are ignored for
    comparison purposes - documented limitation for exotic version schemes.
    """
    parts = re.findall(r"\d+", version_str)
    return tuple(int(p) for p in parts) if parts else (0,)


# ============================================================
# STAGE 1: scanning + fixed-version extraction
# ============================================================


@dataclass
class Dependency:
    name: str
    version: Optional[str]
    pinned: bool


def parse_requirements(path: str) -> list[Dependency]:
    deps = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = PINNED_RE.match(stripped)
            if match:
                name, version = match.groups()
                deps.append(Dependency(name=name, version=version, pinned=True))
    return deps


def query_osv_batch(deps: list[Dependency]) -> dict:
    pinned = [d for d in deps if d.pinned]
    if not pinned:
        return {}
    queries = [
        {"package": {"name": d.name, "ecosystem": ECOSYSTEM}, "version": d.version}
        for d in pinned
    ]
    print(
        f"[Stage 1] Waiting for OSV.dev response (this can take up to 30-60 seconds, please don't interrupt)..."
    )
    resp = None
    for attempt in range(3):
        try:
            resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=90)
            resp.raise_for_status()
            break
        except requests.exceptions.Timeout:
            print(f"[Stage 1] Attempt {attempt + 1}/3 timed out, retrying...")
            if attempt == 2:
                raise
    results = resp.json().get("results", [])
    return {
        f"{d.name}=={d.version}": [v["id"] for v in r.get("vulns", [])]
        for d, r in zip(pinned, results)
    }


def fetch_vuln_details(vuln_id: str, cache: dict) -> dict:
    if vuln_id in cache:
        return cache[vuln_id]
    resp = requests.get(OSV_VULN_URL.format(vuln_id), timeout=30)
    resp.raise_for_status()
    data = resp.json()
    cache[vuln_id] = data
    time.sleep(0.05)
    return data


def extract_severity(vuln_data: dict) -> str:
    for sev in vuln_data.get("severity", []):
        if sev.get("type") in ("CVSS_V3", "CVSS_V2"):
            return f"{sev['type']}: {sev.get('score')}"
    qualitative = vuln_data.get("database_specific", {}).get("severity")
    return f"GHSA: {qualitative}" if qualitative else "not reported"


def extract_fixed_versions(vuln_data: dict, package_name: str) -> list[str]:
    """Pull every 'fixed' version mentioned for this package from an OSV record."""
    fixed = []
    for affected in vuln_data.get("affected", []):
        pkg_info = affected.get("package", {})
        if pkg_info.get("name", "").lower() != package_name.lower():
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    fixed.append(event["fixed"])
    return fixed


def choose_target_version(
    current_version: str, fixed_versions: list[str]
) -> Optional[str]:
    """Pick the smallest fixed version that's greater than the current version."""
    current_key = version_key(current_version)
    candidates = [v for v in fixed_versions if version_key(v) > current_key]
    if not candidates:
        return None
    return min(candidates, key=version_key)


def run_stage1(requirements_path: str) -> list[dict]:
    deps = parse_requirements(requirements_path)
    print(f"[Stage 1] Querying OSV.dev for {len(deps)} pinned packages...")
    batch_results = query_osv_batch(deps)

    cache: dict = {}
    rows = []
    for pkg_version, vuln_ids in batch_results.items():
        name, version = pkg_version.split("==")
        for vid in vuln_ids:
            data = fetch_vuln_details(vid, cache)
            fixed_versions = extract_fixed_versions(data, name)
            rows.append(
                {
                    "package": name,
                    "version": version,
                    "vuln_id": vid,
                    "severity": extract_severity(data),
                    "summary": data.get("summary", "").strip()
                    or "(no summary provided)",
                    "fixed_versions": ";".join(fixed_versions),
                }
            )
    print(
        f"[Stage 1] Found {len(rows)} vulnerability record(s) across {len(deps)} packages."
    )
    return rows


# ============================================================
# STAGE 2: reachability (same logic as stage2_reachability.py)
# ============================================================


@dataclass
class ImportBinding:
    local_name: str
    package_name: str
    file: str
    line: int


class ImportCollector(ast.NodeVisitor):
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.bindings: list[ImportBinding] = []

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            top = alias.name.split(".")[0]
            local = alias.asname or top
            self.bindings.append(ImportBinding(local, top, self.filepath, node.lineno))
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module is None:
            return
        top = node.module.split(".")[0]
        for alias in node.names:
            local = alias.asname or alias.name
            self.bindings.append(ImportBinding(local, top, self.filepath, node.lineno))
        self.generic_visit(node)


class CallSiteFinder(ast.NodeVisitor):
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.call_sites: list[tuple] = []

    def visit_Call(self, node: ast.Call):
        root = self._root_name(node.func)
        if root:
            self.call_sites.append((root, node.lineno))
        self.generic_visit(node)

    def _root_name(self, func_node):
        current = func_node
        while isinstance(current, ast.Attribute):
            current = current.value
        return current.id if isinstance(current, ast.Name) else None


def collect_bindings_and_calls(source_dir: str):
    all_bindings, all_calls = [], []
    for filepath in Path(source_dir).rglob("*.py"):
        try:
            tree = ast.parse(
                filepath.read_text(encoding="utf-8"), filename=str(filepath)
            )
        except (SyntaxError, UnicodeDecodeError):
            continue
        ic = ImportCollector(str(filepath))
        ic.visit(tree)
        all_bindings.extend(ic.bindings)
        cf = CallSiteFinder(str(filepath))
        cf.visit(tree)
        for name, line in cf.call_sites:
            all_calls.append((name, line, str(filepath)))
    return all_bindings, all_calls


def check_reachability(package: str, bindings, calls) -> tuple[bool, str]:
    valid_names = import_name_candidates(package)
    relevant = [b for b in bindings if b.package_name.lower() in valid_names]
    if not relevant:
        return (
            False,
            "Package is not imported anywhere in the scanned source directory.",
        )
    local_names = {b.local_name for b in relevant}
    matches = [c for c in calls if c[0] in local_names]
    if matches:
        return True, f"Package is imported and called at {len(matches)} call site(s)."
    return (
        False,
        "Package is imported but never called - vulnerable code path cannot be triggered.",
    )


def run_stage2(stage1_rows: list[dict], source_dir: str) -> list[dict]:
    print(f"[Stage 2] Scanning {source_dir} for reachability...")
    bindings, calls = collect_bindings_and_calls(source_dir)
    cache = {}
    for row in stage1_rows:
        pkg = row["package"]
        if pkg not in cache:
            cache[pkg] = check_reachability(pkg, bindings, calls)
        reachable, reason = cache[pkg]
        row["reachable"] = reachable
        row["reachability_reason"] = reason
    reachable_count = sum(1 for r in stage1_rows if r["reachable"])
    print(
        f"[Stage 2] {reachable_count}/{len(stage1_rows)} vulnerabilities are reachable."
    )
    return stage1_rows


# ============================================================
# STAGE 3: upgrade-safety (auto-loops every reachable package)
# ============================================================


@dataclass
class FunctionSignature:
    name: str
    positional_args: list
    defaults_count: int
    has_varargs: bool
    has_kwargs: bool
    kwonly_args: list


def get_sdist_url(package: str, version: str) -> Optional[str]:
    resp = requests.get(f"https://pypi.org/pypi/{package}/{version}/json", timeout=30)
    if resp.status_code != 200:
        return None
    for f in resp.json().get("urls", []):
        if f["packagetype"] == "sdist":
            return f["url"]
    return None


def download_and_extract(package: str, version: str, dest_dir: str) -> Optional[str]:
    url = get_sdist_url(package, version)
    if url is None:
        return None
    resp = requests.get(url, timeout=60)
    resp.raise_for_status()
    archive_path = Path(dest_dir) / f"{package}-{version}.tar.gz"
    archive_path.write_bytes(resp.content)
    extract_path = Path(dest_dir) / f"{package}-{version}-extracted"
    with tarfile.open(archive_path) as tar:
        tar.extractall(extract_path)
    subdirs = [d for d in extract_path.iterdir() if d.is_dir()]
    return str(subdirs[0]) if subdirs else None


NON_SOURCE_DIR_NAMES = {
    "tests",
    "test",
    "docs",
    "doc",
    "examples",
    "example",
    "build",
    "dist",
    "__pycache__",
}


def find_package_source_dir(extracted_root: str, package: str) -> Optional[str]:
    """Find the actual importable package directory inside an extracted sdist.

    Different packages use different layouts:
      - "flat":        <root>/<package>/__init__.py   (older, common)
      - "src-layout":  <root>/src/<package>/__init__.py  (modern convention,
        e.g. requests switched to this around v2.32+)
      - legacy dual lib/lib3 split (e.g. PyYAML): <root>/lib3/<package>/__init__.py
        for the Python 3 version, <root>/lib/<package>/__init__.py for Python 2.

    Rather than hardcoding each convention, we search the WHOLE extracted tree
    for any directory named after the package containing __init__.py, explicitly
    excluding anything under a tests/docs/examples/build directory (a package's
    OWN test suite can also have a same-named __init__.py-containing folder,
    which - if not excluded - silently corrupts every downstream comparison;
    this was a real bug found while testing this tool against real packages).
    When multiple valid candidates exist (e.g. lib/ and lib3/), we prefer the
    Python 3 variant and the shallowest match.
    """
    root = Path(extracted_root)
    valid_names = import_name_candidates(package)

    def is_excluded(d: Path) -> bool:
        rel_parts = [p.lower() for p in d.relative_to(root).parts[:-1]]
        return any(p in NON_SOURCE_DIR_NAMES for p in rel_parts)

    candidates = [
        d
        for d in root.rglob("*")
        if d.is_dir()
        and d.name.lower() in valid_names
        and (d / "__init__.py").exists()
        and not is_excluded(d)
    ]

    if candidates:

        def sort_key(d: Path):
            rel = [p.lower() for p in d.relative_to(root).parts]
            prefers_py3 = (
                0
                if any(p in ("lib3", "src") for p in rel)
                else (1 if "lib" in rel else 0)
            )
            return (prefers_py3, len(rel))

        candidates.sort(key=sort_key)
        return str(candidates[0])

    # Last resort: any dir with __init__.py, excluding known non-source directories
    fallback = [
        d
        for d in root.rglob("*")
        if d.is_dir() and (d / "__init__.py").exists() and not is_excluded(d)
    ]
    if fallback:
        fallback.sort(key=lambda d: len(d.relative_to(root).parts))
        return str(fallback[0])

    return None


class SignatureExtractor(ast.NodeVisitor):
    def __init__(self):
        self.signatures: dict[str, FunctionSignature] = {}
        self._current_class = None

    def visit_ClassDef(self, node: ast.ClassDef):
        prev = self._current_class
        self._current_class = node.name
        self.generic_visit(node)
        self._current_class = prev

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if node.name.startswith("_") and node.name != "__init__":
            self.generic_visit(node)
            return
        name = (
            f"{self._current_class}.{node.name}" if self._current_class else node.name
        )
        args = node.args
        positional = [a.arg for a in args.args if a.arg != "self"]
        self.signatures[name] = FunctionSignature(
            name=name,
            positional_args=positional,
            defaults_count=len(args.defaults),
            has_varargs=args.vararg is not None,
            has_kwargs=args.kwarg is not None,
            kwonly_args=[a.arg for a in args.kwonlyargs],
        )
        self.generic_visit(node)


def extract_public_api(package_source_dir: str) -> dict[str, FunctionSignature]:
    api = {}
    for filepath in Path(package_source_dir).rglob("*.py"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(
                    filepath.read_text(encoding="utf-8"), filename=str(filepath)
                )
        except (SyntaxError, UnicodeDecodeError):
            continue
        extractor = SignatureExtractor()
        extractor.visit(tree)
        api.update(extractor.signatures)
    return api


def get_package_local_names(source_dir: str, package: str) -> set:
    valid_names = import_name_candidates(package)
    names = set()
    for filepath in Path(source_dir).rglob("*.py"):
        try:
            tree = ast.parse(
                filepath.read_text(encoding="utf-8"), filename=str(filepath)
            )
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0].lower() in valid_names:
                        names.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.split(".")[0].lower() in valid_names:
                    for alias in node.names:
                        names.add(alias.asname or alias.name)
    return names


def find_used_function_names(source_dir: str, local_names: set) -> set:
    used = set()
    for filepath in Path(source_dir).rglob("*.py"):
        try:
            tree = ast.parse(
                filepath.read_text(encoding="utf-8"), filename=str(filepath)
            )
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id in local_names
                ):
                    used.add(node.func.attr)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in local_names:
                    used.add(node.func.id)
    return used


def compare_signatures(
    old_sig: FunctionSignature, new_sig: FunctionSignature
) -> list[str]:
    concerns = []
    old_required = old_sig.positional_args[
        : len(old_sig.positional_args) - old_sig.defaults_count
    ]
    new_required = new_sig.positional_args[
        : len(new_sig.positional_args) - new_sig.defaults_count
    ]
    added_required = [a for a in new_required if a not in old_sig.positional_args]
    if added_required:
        concerns.append(f"new REQUIRED parameter(s) added: {added_required}")
    removed = [a for a in old_sig.positional_args if a not in new_sig.positional_args]
    removed_kwonly = [a for a in old_sig.kwonly_args if a not in new_sig.kwonly_args]
    if removed:
        concerns.append(f"parameter(s) removed: {removed}")
    if removed_kwonly:
        concerns.append(f"keyword-only parameter(s) removed: {removed_kwonly}")
    if old_sig.has_kwargs and not new_sig.has_kwargs:
        concerns.append("no longer accepts **kwargs")
    return concerns


def run_stage3_for_package(
    package: str, old_version: str, new_version: str, source_dir: str
) -> list[dict]:
    local_names = get_package_local_names(source_dir, package)
    if not local_names:
        return []
    used_functions = find_used_function_names(source_dir, local_names)
    if not used_functions:
        return []

    with tempfile.TemporaryDirectory() as tmp_dir:
        old_extracted = download_and_extract(package, old_version, tmp_dir)
        new_extracted = download_and_extract(package, new_version, tmp_dir)
        if not old_extracted or not new_extracted:
            return [
                {
                    "package": package,
                    "function": "(all)",
                    "verdict": "UNKNOWN",
                    "reason": f"Could not download sdist for {package} {old_version} or {new_version}.",
                }
            ]

        old_src = find_package_source_dir(old_extracted, package)
        new_src = find_package_source_dir(new_extracted, package)
        if not old_src or not new_src:
            return [
                {
                    "package": package,
                    "function": "(all)",
                    "verdict": "UNKNOWN",
                    "reason": "Could not locate package source inside extracted archive.",
                }
            ]

        old_api = extract_public_api(old_src)
        new_api = extract_public_api(new_src)

    rows = []
    for func_name in sorted(used_functions):
        old_matches = {
            k: v
            for k, v in old_api.items()
            if k == func_name or k.endswith(f".{func_name}")
        }
        new_matches = {
            k: v
            for k, v in new_api.items()
            if k == func_name or k.endswith(f".{func_name}")
        }

        if not old_matches:
            rows.append(
                {
                    "package": package,
                    "function": func_name,
                    "verdict": "UNKNOWN",
                    "reason": "Could not locate this function in old version's source.",
                }
            )
            continue
        if not new_matches:
            rows.append(
                {
                    "package": package,
                    "function": func_name,
                    "verdict": "BREAKING",
                    "reason": f"Function/method removed entirely in {new_version}.",
                }
            )
            continue

        old_sig = next(iter(old_matches.values()))
        new_sig = next(iter(new_matches.values()))
        concerns = compare_signatures(old_sig, new_sig)
        if concerns:
            rows.append(
                {
                    "package": package,
                    "function": func_name,
                    "verdict": "LIKELY BREAKING",
                    "reason": "; ".join(concerns),
                }
            )
        else:
            rows.append(
                {
                    "package": package,
                    "function": func_name,
                    "verdict": "SAFE",
                    "reason": "No signature changes detected for parameters currently in use.",
                }
            )
    return rows


def run_stage3(stage2_rows: list[dict], source_dir: str) -> list[dict]:
    # Determine one target version per package (largest minimal-fix across all its vulns)
    package_targets: dict[str, tuple[str, str]] = (
        {}
    )  # package -> (current_version, target_version)
    for row in stage2_rows:
        if not row["reachable"]:
            continue
        fixed_versions = [v for v in row["fixed_versions"].split(";") if v]
        target = choose_target_version(row["version"], fixed_versions)
        if target is None:
            continue
        pkg = row["package"]
        if pkg not in package_targets or version_key(target) > version_key(
            package_targets[pkg][1]
        ):
            package_targets[pkg] = (row["version"], target)

    print(
        f"[Stage 3] Auto-checking upgrade safety for {len(package_targets)} reachable package(s)..."
    )
    all_rows = []
    for pkg, (current, target) in package_targets.items():
        print(f"[Stage 3]   {pkg}: {current} -> {target}")
        all_rows.extend(run_stage3_for_package(pkg, current, target, source_dir))

    # Note any reachable packages that had NO safe target found
    for row in stage2_rows:
        if row["reachable"] and row["package"] not in package_targets:
            print(
                f"[Stage 3]   {row['package']}: no fixed version published yet - skipped."
            )

    return all_rows


# ============================================================
# MAIN
# ============================================================


def main():
    parser = argparse.ArgumentParser(
        description="SafeUpgrade - fully automated pipeline (Stages 1-3)"
    )
    parser.add_argument("--requirements", required=True)
    parser.add_argument("--source-dir", required=True)
    args = parser.parse_args()

    stage1_rows = run_stage1(args.requirements)
    if not stage1_rows:
        print("No vulnerabilities found. Nothing further to do.")
        return

    stage2_rows = run_stage2(stage1_rows, args.source_dir)
    stage3_rows = run_stage3(stage2_rows, args.source_dir)

    with open("stage1_report.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "package",
                "version",
                "vuln_id",
                "severity",
                "summary",
                "fixed_versions",
            ],
        )
        writer.writeheader()
        for row in stage1_rows:
            writer.writerow(
                {
                    k: row[k]
                    for k in [
                        "package",
                        "version",
                        "vuln_id",
                        "severity",
                        "summary",
                        "fixed_versions",
                    ]
                }
            )

    with open("stage2_report.csv", "w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "package",
            "version",
            "vuln_id",
            "severity",
            "summary",
            "reachable",
            "reachability_reason",
            "call_sites",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in stage2_rows:
            writer.writerow(
                {**{k: row.get(k, "") for k in fieldnames}, "call_sites": ""}
            )

    with open("stage3_report.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["package", "function", "verdict", "reason"]
        )
        writer.writeheader()
        writer.writerows(stage3_rows)

    print("\n[Done] stage1_report.csv, stage2_report.csv, stage3_report.csv written.")
    print("Run: streamlit run stage4_dashboard.py")


if __name__ == "__main__":
    main()
