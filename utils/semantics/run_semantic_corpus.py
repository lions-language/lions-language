#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the pinned Go 1.24.6 semantic corpora through go/types and Lions."""

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
PROVENANCE_PATH = ROOT / "config/provenance/reference-sources.json"
ORACLE_PATH = ROOT / "utils/semantics/go_semantic_corpus_oracle.go"
COMPILE_ORACLE_PATH = ROOT / "utils/semantics/go_compile_semantic_oracle.go"
EXPECTED_GO_VERSION = "go1.24.6"
EXPECTED_GO_REVISION = "7f36edc26d4e3becb6d9c9008ff00f260bb19055"
EXPECTED_TYPES_UNITS = 338
EXPECTED_TYPES_FILES = 342
EXPECTED_COMPILE_UNITS = 488
EXPECTED_COMPILE_ACCEPTED = 0
EXPECTED_COMPILE_REJECTED = 488
EXPECTED_COMPILE_SKIPPED = 2762


class CorpusError(RuntimeError):
    pass


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CorpusError("cannot read {}: {}".format(path, error))


def command_output(command, environment=None, timeout=None):
    try:
        completed = subprocess.run(
            [str(value) for value in command], cwd=str(ROOT), env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CorpusError("cannot execute {}: {}".format(command[0], error))
    if completed.returncode != 0:
        raise CorpusError(
            "command failed ({}): {}".format(
                " ".join(str(value) for value in command),
                completed.stderr.strip() or completed.stdout.strip(),
            )
        )
    return completed.stdout


def source_record():
    provenance = load_json(PROVENANCE_PATH)
    records = [record for record in provenance.get("sources", [])
               if record.get("id") == "go-1.24.6"]
    if len(records) != 1:
        raise CorpusError("provenance must contain one go-1.24.6 source record")
    return records[0]


def resolve_go_root(argument, record):
    configured = argument or Path(os.environ.get(
        record["environment"], record["default_path"]
    ))
    configured = configured.expanduser()
    return configured.resolve() if configured.is_absolute() else (ROOT / configured).resolve()


def validate_go_root(go_root, record):
    if not go_root.is_dir():
        raise CorpusError("Go source root does not exist: {}".format(go_root))
    revision = command_output(["git", "-C", go_root, "rev-parse", "HEAD"]).strip()
    if revision != EXPECTED_GO_REVISION or revision != record["revision"]:
        raise CorpusError("Go source revision mismatch: " + revision)
    dirty = command_output(["git", "-C", go_root, "status", "--porcelain"]).strip()
    if dirty:
        raise CorpusError("Go source tree must be clean")
    version = (go_root / record["version_file"]).read_text(
        encoding="utf-8"
    ).splitlines()[0]
    if version != EXPECTED_GO_VERSION or version != record["version_first_line"]:
        raise CorpusError("Go source version mismatch: " + version)
    go = go_root / "bin/go"
    types_root = go_root / "src/internal/types/testdata"
    if not go.is_file() or not types_root.is_dir():
        raise CorpusError("pinned Go binary or types corpus is missing")
    return go, types_root, revision, version


def inventory(go_root):
    result = {}
    for name, directory in {
            "types": go_root / "src/internal/types/testdata",
            "compile": go_root / "test",
    }.items():
        files = sorted(directory.rglob("*.go"))
        digest = hashlib.sha256()
        for path in files:
            relative = path.relative_to(go_root).as_posix()
            digest.update(relative.encode("utf-8"))
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
        result[name] = {"files": len(files), "sha256": digest.hexdigest()}
    if result["types"]["files"] != 342 or result["compile"]["files"] != 3250:
        raise CorpusError("pinned corpus inventory changed: {}".format(result))
    return result


def go_environment(go_root, cache):
    environment = os.environ.copy()
    environment.update({
        "GO111MODULE": "off", "GOTOOLCHAIN": "local",
        "GOROOT": str(go_root), "GOCACHE": str(cache),
    })
    return environment


def run_go_oracle(go, go_root, types_root, cache):
    environment = go_environment(go_root, cache)
    command_output(
        [go, "test", "go/types", "-run",
         "^(TestCheck|TestSpec|TestExamples|TestFixedbugs)$", "-count=1"],
        environment=environment, timeout=120,
    )
    output = command_output(
        [go, "run", ORACLE_PATH, "--root", types_root],
        environment=environment, timeout=120,
    )
    try:
        records = json.loads(output)
    except ValueError as error:
        raise CorpusError("Go corpus oracle returned invalid JSON: {}".format(error))
    if (not isinstance(records, list) or len(records) != EXPECTED_TYPES_UNITS or
            sum(len(record.get("files", [])) for record in records) !=
            EXPECTED_TYPES_FILES):
        raise CorpusError("Go corpus oracle did not return the pinned 338/342 units/files")
    identifiers = [record.get("id") for record in records]
    if any(not isinstance(identifier, str) or not identifier for identifier in identifiers):
        raise CorpusError("Go corpus oracle returned an invalid unit ID")
    if len(identifiers) != len(set(identifiers)):
        raise CorpusError("Go corpus oracle returned duplicate unit IDs")
    return records


def run_compile_oracle(go, go_root, cache):
    environment = go_environment(go_root, cache)
    command_output(
        [go, "test", "go/types", "-run", "^(TestStdTest|TestStdFixed)$", "-count=1"],
        environment=environment, timeout=180,
    )
    output = command_output(
        [go, "run", COMPILE_ORACLE_PATH, "--root", go_root],
        environment=environment, timeout=180,
    )
    try:
        report = json.loads(output)
    except ValueError as error:
        raise CorpusError("Go compile semantic oracle returned invalid JSON: {}".format(error))
    records = report.get("results", [])
    skipped = report.get("skipped", [])
    accepted = sum(record.get("accepted") is True for record in records)
    rejected = sum(record.get("accepted") is False for record in records)
    if (report.get("schema_version") != 1 or
            report.get("selection_method") !=
            "go/types.TestStdTest+TestStdFixed rejecting errorcheck@go1.24.6" or
            len(records) != EXPECTED_COMPILE_UNITS or
            accepted != EXPECTED_COMPILE_ACCEPTED or
            rejected != EXPECTED_COMPILE_REJECTED or
            len(skipped) != EXPECTED_COMPILE_SKIPPED):
        raise CorpusError(
            "Go compile semantic selection changed: {}/{}/{}/{} selected/accepted/"
            "rejected/skipped".format(len(records), accepted, rejected, len(skipped))
        )
    identifiers = [record.get("id") for record in records]
    if (any(not isinstance(identifier, str) or not identifier
            for identifier in identifiers) or len(identifiers) != len(set(identifiers))):
        raise CorpusError("Go compile semantic oracle returned invalid unit IDs")
    if any(record.get("expected_accepted") != record.get("accepted")
           for record in records):
        raise CorpusError("Go compile directives and go/types acceptance disagree")
    normalized = []
    for record in records:
        normalized.append({
            "id": record["id"], "files": [record["file"]],
            "go_version": record["go_version"], "accepted": record["accepted"],
            "diagnostics": record.get("diagnostics", []),
            "directive": record.get("directive", ""),
        })
    return normalized, skipped, report["selection_method"]


def check_lions(lions, corpus_root, record, timeout):
    command = [str(lions), "--semantic-only", "--go-types-test-environment"] + [
        str(corpus_root / relative) for relative in record["files"]
    ]
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command, cwd=str(ROOT), stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout,
        )
        exit_code = completed.returncode
        stderr = completed.stderr
        timed_out = False
    except subprocess.TimeoutExpired as error:
        exit_code = 124
        stderr = (error.stderr or "") if isinstance(error.stderr, str) else ""
        timed_out = True
    except OSError as error:
        exit_code, stderr, timed_out = 127, str(error), False
    diagnostics = [line for line in stderr.splitlines() if "error[L" in line]
    sanitizer_failure = any(marker in stderr for marker in (
        "AddressSanitizer", "UndefinedBehaviorSanitizer", "runtime error:"
    ))
    return {
        "id": record["id"], "accepted": exit_code == 0,
        "exit_code": exit_code, "timed_out": timed_out,
        "sanitizer_failure": sanitizer_failure,
        "duration_seconds": round(time.monotonic() - started, 6),
        "diagnostic_count": len(diagnostics),
        "first_diagnostic": diagnostics[0] if diagnostics else "",
    }


def compare(oracle, lions_results):
    lions_by_id = {record["id"]: record for record in lions_results}
    records = []
    differences = []
    crashes = []
    for expected in oracle:
        observed = lions_by_id.get(expected["id"])
        if observed is None:
            differences.append({"id": expected["id"], "kind": "missing-result"})
            continue
        abnormal = (
            observed["timed_out"] or observed["exit_code"] not in (0, 1) or
            observed["sanitizer_failure"] or
            (observed["exit_code"] == 1 and observed["diagnostic_count"] == 0)
        )
        if abnormal:
            crashes.append({
                "id": expected["id"], "exit_code": observed["exit_code"],
                "timed_out": observed["timed_out"],
                "sanitizer_failure": observed["sanitizer_failure"],
                "diagnostic_count": observed["diagnostic_count"],
            })
        matches = not abnormal and expected["accepted"] == observed["accepted"]
        if not matches:
            differences.append({
                "id": expected["id"],
                "kind": "abnormal-exit" if abnormal else (
                    "false-reject" if expected["accepted"] else "false-accept"
                ),
                "go_types_accepted": expected["accepted"],
                "lions_accepted": observed["accepted"],
                "lions_exit_code": observed["exit_code"],
                "go_first_diagnostic": (
                    expected["diagnostics"][0] if expected["diagnostics"] else None
                ),
                "lions_first_diagnostic": observed["first_diagnostic"],
            })
        record = {
            "id": expected["id"], "files": expected["files"],
            "go_version": expected["go_version"],
            "go_types_accepted": expected["accepted"],
            "lions": observed, "matches": matches,
        }
        if "directive" in expected:
            record["directive"] = expected["directive"]
        records.append(record)
    return records, differences, crashes


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n",
                         encoding="utf-8")
    temporary.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lions", type=Path, required=True)
    parser.add_argument("--go-source", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--timeout", type=float, default=10.0)
    arguments = parser.parse_args()
    try:
        if arguments.jobs < 1 or arguments.timeout <= 0:
            raise CorpusError("--jobs and --timeout must be positive")
        record = source_record()
        go_root = resolve_go_root(arguments.go_source, record)
        go, types_root, revision, version = validate_go_root(go_root, record)
        corpus_inventory = inventory(go_root)
        lions = arguments.lions.resolve()
        if not lions.is_file():
            raise CorpusError("Lions executable is missing: {}".format(lions))
        with tempfile.TemporaryDirectory(prefix="lions-book03-go-cache-") as cache:
            oracle = run_go_oracle(go, go_root, types_root, Path(cache))
            compile_oracle, compile_skips, compile_selection = run_compile_oracle(
                go, go_root, Path(cache)
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=arguments.jobs) as pool:
            lions_results = list(pool.map(
                lambda item: check_lions(lions, types_root, item, arguments.timeout), oracle
            ))
        records, differences, crashes = compare(oracle, lions_results)
        with concurrent.futures.ThreadPoolExecutor(max_workers=arguments.jobs) as pool:
            compile_lions_results = list(pool.map(
                lambda item: check_lions(lions, go_root, item, arguments.timeout),
                compile_oracle,
            ))
        compile_records, compile_differences, compile_crashes = compare(
            compile_oracle, compile_lions_results
        )
        report = {
            "schema_version": 2,
            "id": "book-03-full-semantic-corpus-report-v2",
            "baseline": {"go_version": version, "go_revision": revision},
            "inventory": corpus_inventory,
            "types_corpus": {
                "units": len(records), "files": 342,
                "go_types_accepted": sum(item["accepted"] for item in oracle),
                "go_types_rejected": sum(not item["accepted"] for item in oracle),
                "matching_units": sum(item["matches"] for item in records),
                "differences": differences, "crashes_or_timeouts": crashes,
                "results": records,
            },
            "compile_corpus": {
                "inventory_files": corpus_inventory["compile"]["files"],
                "selection_method": compile_selection,
                "selected_units": len(compile_records),
                "go_types_accepted": sum(item["accepted"] for item in compile_oracle),
                "go_types_rejected": sum(not item["accepted"] for item in compile_oracle),
                "matching_units": sum(item["matches"] for item in compile_records),
                "skipped_units": len(compile_skips),
                "skipped": compile_skips,
                "differences": compile_differences,
                "crashes_or_timeouts": compile_crashes,
                "results": compile_records,
            },
        }
        report_path = arguments.report
        if not report_path.is_absolute():
            report_path = (ROOT / report_path).resolve()
        atomic_json(report_path, report)
        if differences or crashes or compile_differences or compile_crashes:
            raise CorpusError(
                "{} types and {} compile-semantic differences ({} total abnormal exits); "
                "inspect {}".format(
                    len(differences), len(compile_differences),
                    len(crashes) + len(compile_crashes), report_path
                )
            )
        print(
            "PASS Go semantic corpora: 338 types units/342 files and 488 selected "
            "compile units, 0 differences, 0 crashes"
        )
        return 0
    except (CorpusError, OSError, KeyError, ValueError) as error:
        print("FAIL Go semantic corpora: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
