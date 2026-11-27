#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse
import copy
import json
import sys
from pathlib import Path

from schema_subset import validate_instance

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config/quality/book-09-corpus-v2.json"
SCHEMA = ROOT / "config/quality/schemas/book-09-quality-v2.schema.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def expected_tests():
    tests = [
        "book09.slice-00-contract", "book09.slice-01-source-selection",
        "book09.slice-02-package-graph", "book09.slice-03-package-pipeline",
        "book09.slice-04-export-generics", "book09.slice-05-archive-link",
        "book09.slice-06-cache-parallel", "book09.slice-07-module-manifest",
        "book09.slice-08-module-resolution", "book09.slice-09a-build-cli",
        "book09.slice-09b-test-generate", "book09.slice-10-final-differential",
    ]
    tests.extend("book09.chapter-{:02d}".format(index) for index in range(16))
    tests.extend([
        "book09.conformance", "book09.module-differential", "book09.reproducibility",
        "book09.security", "book09.stage-smoke", "book09.manifest",
        "book09.manifest-selftest", "book09.slice-11-local-production",
        "book09.local-build-differential", "book09.local-build-invalidation",
        "book09.consumer-v2-selftest",
    ])
    return tests


def active_tests():
    return expected_tests()


def resolve_file(relative):
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError("path must be repository-relative")
    path = (ROOT / relative).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError:
        raise ValueError("path escapes repository: " + relative)
    if not path.is_file():
        raise ValueError("missing file: " + relative)
    return path


def resolve_directory(relative):
    path = resolve_file(str(Path(relative) / "corpus.json")).parent
    if path != (ROOT / relative).resolve():
        raise ValueError("corpus root mismatch: " + relative)
    return path


def validate(manifest, schema, check_files=True):
    validate_instance(manifest, schema)
    fields = {"schema_version", "id", "book", "primary_target", "profiles",
              "go_baseline", "report_schemas", "planned_tests", "active_tests", "policy",
              "locked_corpora", "chapter_cases"}
    if set(manifest) != fields:
        raise ValueError("manifest fields are not exact")
    if manifest["planned_tests"] != expected_tests():
        raise ValueError("planned tests are not exact")
    if manifest["active_tests"] != active_tests():
        raise ValueError("active tests include missing or unimplemented cases")
    if len(set(manifest["planned_tests"])) != 39:
        raise ValueError("planned tests contain duplicates")
    if not set(manifest["active_tests"]).issubset(manifest["planned_tests"]):
        raise ValueError("active tests are not a subset of planned tests")
    policy = {
        "planned_tests": 39, "active_tests": 39, "stage_smoke_seconds": 1,
        "stage_stability_seconds": 300, "final_requires_all_planned_active": True,
        "allowed_correctness_mismatches": 0, "allowed_unclassified_differences": 0,
        "allowed_nondeterministic_artifacts": 0, "allowed_unexpected_invalidations": 0,
        "allowed_cache_false_hits": 0, "allowed_accepted_corruptions": 0,
        "allowed_credential_leaks": 0, "allowed_nonfixture_network_connections": 0,
        "allowed_sanitizer_errors": 0, "allowed_crashes_or_timeouts": 0,
        "allowed_missing_workloads": 0,
    }
    if manifest["policy"] != policy:
        raise ValueError("Book 9 zero-failure/stability policy changed")
    if manifest["report_schemas"] != {
            "source_selection": "config/quality/schemas/book-09-source-selection-v1.schema.json",
            "package_graph": "config/quality/schemas/book-09-package-graph-v1.schema.json",
            "package_pipeline": "config/quality/schemas/book-09-package-pipeline-v1.schema.json",
            "export_metadata": "config/quality/schemas/book-09-export-metadata-v1.schema.json",
            "archive_link": "config/quality/schemas/book-09-archive-link-v1.schema.json",
            "cache_incremental": "config/quality/schemas/book-09-cache-incremental-v1.schema.json",
            "module_manifest": "config/quality/schemas/book-09-module-manifest-v1.schema.json",
            "module_resolution": "config/quality/schemas/book-09-module-resolution-v1.schema.json",
            "build_cli": "config/quality/schemas/book-09-build-cli-v1.schema.json",
            "test_generate": "config/quality/schemas/book-09-test-generate-v1.schema.json",
            "final_differential": "config/quality/schemas/book-09-final-differential-v1.schema.json",
            "conformance": "config/quality/schemas/book-09-conformance-v1.schema.json",
            "module_differential_final": "config/quality/schemas/book-09-module-differential-final-v1.schema.json",
            "reproducibility": "config/quality/schemas/book-09-reproducibility-v1.schema.json",
            "security": "config/quality/schemas/book-09-security-v1.schema.json",
            "stage_stability": "config/quality/schemas/book-09-stage-stability-v1.schema.json",
            "local_production": "config/quality/schemas/book-09-local-production-build-v1.schema.json",
            "local_differential": "config/quality/schemas/book-09-local-build-differential-v1.schema.json",
            "local_invalidation": "config/quality/schemas/book-09-local-build-invalidation-v1.schema.json",
            "consumer_selftest": "config/quality/schemas/book-09-consumer-v2-selftest-v1.schema.json",
            "book10_consumer": "config/quality/schemas/book-09-book-10-consumer-v2.schema.json",
            "final_report": "config/quality/schemas/book-09-final-report-v2.schema.json"}:
        raise ValueError("Book 9 report schema inventory changed")
    if check_files:
        for path in manifest["report_schemas"].values():
            resolve_file(path)
    expected_corpora = [
        ("book09-source-selection-input-v1", "tests/Build/Inputs/book09-source-selection", "S1"),
        ("book09-package-graph-input-v1", "tests/Build/Inputs/book09-package-graphs", "S2"),
        ("book09-module-graph-input-v1", "tests/Build/Inputs/book09-module-graphs", "S7"),
        ("book09-local-production-input-v1", "tests/Build/Inputs/book09-local-production", "S11"),
    ]
    if len(manifest["locked_corpora"]) != 4:
        raise ValueError("locked corpus roots are incomplete")
    for item, expected in zip(manifest["locked_corpora"], expected_corpora):
        if set(item) != {"id", "root", "contract", "activation_slice"}:
            raise ValueError("locked corpus fields are not exact")
        if (item["id"], item["root"], item["activation_slice"]) != expected:
            raise ValueError("locked corpus identity changed")
        if item["contract"] != item["root"] + "/corpus.json":
            raise ValueError("locked corpus contract is outside its root")
        if check_files:
            resolve_directory(item["root"])
            contract = load(resolve_file(item["contract"]))
            if contract.get("id") != item["id"] or contract.get("status") != "locked-input-contract":
                raise ValueError("invalid locked corpus contract: " + item["id"])
    cases = manifest["chapter_cases"]
    if len(cases) != 16:
        raise ValueError("planned chapter cases are incomplete")
    for index, case in enumerate(cases):
        chapter = "{:02d}".format(index)
        if set(case) != {"chapter", "test", "status", "slice"}:
            raise ValueError("chapter case fields are not exact")
        if case["chapter"] != chapter or case["test"] != "book09.chapter-" + chapter:
            raise ValueError("planned chapter case mapping is not exact")
        if case["status"] != "active":
            raise ValueError("unimplemented chapter entered active coverage")


def self_test(manifest, schema):
    mutations = []
    value = copy.deepcopy(manifest); value["id"] = "wrong"; mutations.append(value)
    value = copy.deepcopy(manifest); value["planned_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["planned_tests"].append("book09.extra"); mutations.append(value)
    value = copy.deepcopy(manifest); value["active_tests"].append("book09.chapter-07"); mutations.append(value)
    value = copy.deepcopy(manifest); value["active_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["allowed_cache_false_hits"] = 1; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["stage_stability_seconds"] = 1; mutations.append(value)
    value = copy.deepcopy(manifest); value["locked_corpora"][0]["root"] = "../escape"; mutations.append(value)
    value = copy.deepcopy(manifest); value["chapter_cases"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["chapter_cases"][1]["test"] = "book09.chapter-02"; mutations.append(value)
    value = copy.deepcopy(manifest); value["locked_corpora"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["report_schemas"]["final_report"] = "missing.json"; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation, schema, True)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("invalid quality manifest mutation accepted")
    return rejected


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--self-test", action="store_true")
    arguments = parser.parse_args()
    try:
        manifest = load(MANIFEST)
        schema = load(SCHEMA)
        if arguments.self_test:
            count = self_test(manifest, schema)
            print("PASS Book 9 manifest self-test: {} invalid mutations rejected".format(count))
        else:
            validate(manifest, schema, True)
            print("PASS Book 9 manifest: 39 planned tests, 39 active S0-S11 tests, 4 locked corpora")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 9 manifest: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
