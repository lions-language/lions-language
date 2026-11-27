#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Fail-closed Book 10 stage, history-registration and report-contract checks."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from check_book10 import MANIFEST, SCHEMA, load, validate as validate_manifest
from run_book10 import self_test as final_report_self_test
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
SCOPE = ROOT / "config/quality/book-10-capability-scope.json"
SCOPE_SCHEMA = ROOT / "config/quality/schemas/book-10-capability-scope-v1.schema.json"
FINAL_SCHEMA = ROOT / "config/quality/schemas/book-10-final-report-v2.schema.json"
CAPSULE_SOURCE = ROOT / "tests/Stdlib/Inputs/book10_core_capsules.go"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_scope(stage):
    manifest = load(MANIFEST)
    validate_manifest(manifest, load(SCHEMA), True)
    scope = load(SCOPE)
    validate_instance(scope, load(SCOPE_SCHEMA))
    require(scope["status"] == "final-ready" and
            scope["summary"]["closed_capabilities"] == 23 and
            scope["summary"]["frozen_workloads"] == 4,
            "Book 10 authority is not 23/23 closed and 4/4 frozen")
    evidence = {item["test"] for item in scope["test_evidence"]}
    final = set(manifest["final_tests"])
    require(final == {item["test"] for item in scope["test_evidence"]
                      if item["classification"] == "required-book10"},
            "manifest final tests differ from required capability evidence")
    stages = {"S1": {"S1"}, "S2": {"S1", "S2"}, "S3": {"S1", "S2", "S3"},
              "S4": {"S1", "S2", "S3", "S4"},
              "S5": {"S1", "S2", "S3", "S4", "S5"},
              "S6": {"S1", "S2", "S3", "S4", "S5"},
              "S7": {"S1", "S2", "S3", "S4", "S5"}}
    selected = [item for item in scope["required_capabilities"]
                if item["milestone"] in stages[stage]]
    require(selected and all(item["status"] == "closed" and item["evidence_tests"] and
                             set(item["evidence_tests"]).issubset(evidence) and
                             set(item["evidence_tests"]).issubset(final)
                             for item in selected),
            stage + " capability evidence is incomplete")
    if stage in {"S6", "S7"}:
        source_digest = sha256(CAPSULE_SOURCE)
        require(all(item["status"] == "frozen" and
                    item["source"] == "tests/Stdlib/Inputs/book10_core_capsules.go" and
                    item["source_sha256"] == source_digest and
                    item["evidence_test"] == "book10.slice-06-capsule"
                    for item in scope["workloads"]),
                "frozen workload source/input/evidence identity changed")
    if stage == "S7":
        require(manifest["active_tests"] == manifest["planned_tests"] and
                manifest["policy"]["final_tag"] == "book-10-final" and
                manifest["policy"]["performance_conclusion"] is False,
                "Book 10 final activation or correctness-only policy changed")
    print("PASS Book 10 {} closure: {} capabilities, {} workloads, exact evidence".format(
        stage, len(selected), 4 if stage in {"S6", "S7"} else 0))


def registered_history(build_directory):
    completed = subprocess.run(
        ["ctest", "--test-dir", str(build_directory), "--show-only=json-v1"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    require(completed.returncode == 0,
            "cannot inspect CTest history registration: " + completed.stderr)
    tests = [item["name"] for item in json.loads(completed.stdout)["tests"]]
    prefixes = tuple("book{:02d}.".format(index) for index in range(1, 10))
    history = [name for name in tests if name.startswith(prefixes)]
    require(len(history) == 234 and len(set(history)) == 234,
            "Book 01-09 history registration is not the frozen 234-test set")
    print("PASS Book 10 regression contract: 234 Book 01-09 tests registered")


def report_contract():
    schema = load(FINAL_SCHEMA)
    rejected = final_report_self_test(schema)
    require(rejected == 28, "Book 10 final/core report schema accepted an invalid mutation")
    print("PASS Book 10 final/core report contract: 28 invalid mutations rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--stage", choices=("S1", "S2", "S3", "S4", "S5", "S6", "S7"))
    group.add_argument("--history-build-directory", type=Path)
    group.add_argument("--report-contract", action="store_true")
    arguments = parser.parse_args()
    try:
        if arguments.stage:
            check_scope(arguments.stage)
        elif arguments.history_build_directory:
            registered_history(arguments.history_build_directory.resolve())
        else:
            report_contract()
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as error:
        print("FAIL Book 10 closure: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
