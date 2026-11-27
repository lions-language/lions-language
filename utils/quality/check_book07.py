#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the exact Book 7 GC/stack acceptance manifest."""

import argparse
import copy
import json
from pathlib import Path
import sys

from book_citations import is_external_book_citation
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config/quality/book-07-corpus.json"
SCHEMA = ROOT / "config/quality/schemas/book-07-quality-v1.schema.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def resolve_file(relative, field):
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError(field + " must be a repository-relative path")
    resolved = (ROOT / relative).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise ValueError(field + " escapes the repository")
    if not resolved.is_file():
        raise ValueError(field + " references a missing file: " + relative)


def expected_tests():
    tests = [
        "book07.slice-01-abi",
        "book07.slice-02a-virtual-arena",
        "book07.slice-02b-object-allocation",
        "book07.slice-02c-precise-stw",
        "book07.slice-02d-runtime-integration",
        "book07.slice-03a-stackmap-parser",
        "book07.slice-03b-stackmap-walker",
        "book07.slice-03c1-gc-metadata",
        "book07.slice-03c2-llvm-stackmap",
        "book07.slice-03c3-semantic-section",
        "book07.slice-03d-object-e2e",
        "book07.slice-04a-incremental-mark",
        "book07.slice-04b-write-barriers",
        "book07.slice-04c-concurrent-lifecycle",
        "book07.slice-04d-concurrent-stress",
        "book07.slice-05a-stack-ranges",
        "book07.slice-05b-stack-strategies",
        "book07.slice-05c-stack-adjustment",
        "book07.slice-05d1-safepoint-coordinator",
        "book07.slice-05d2-stack-integration",
    ]
    tests.extend("book07.chapter-{:02d}".format(value) for value in range(19))
    tests.extend([
        "book07.conformance", "book07.torture", "book07.performance",
        "book07.soak-smoke", "book07.manifest", "book07.manifest-selftest",
    ])
    return tests


def validate(manifest, schema, check_files=True):
    validate_instance(manifest, schema)
    fields = {
        "schema_version", "id", "book", "primary_target", "profiles",
        "go_baseline", "regression_manifests", "contracts", "report_schemas",
        "required_tests", "policy", "cases", "coverage",
    }
    if set(manifest) != fields:
        raise ValueError("Book 7 manifest fields do not match version 1")
    if (manifest["schema_version"], manifest["id"], manifest["book"],
            manifest["primary_target"]) != (
                1, "book-07-corpus-v1", 7, "x86_64-unknown-linux-gnu"):
        raise ValueError("Book 7 manifest identity is invalid")
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-07-quality-v1.schema.json"):
        raise ValueError("Book 7 quality schema identity is invalid")
    if manifest["profiles"] != ["debug", "release", "sanitize"]:
        raise ValueError("Book 7 profiles must be debug, release, sanitize in order")
    if manifest["go_baseline"] != "go1.24.6":
        raise ValueError("Book 7 Go baseline is not fixed to go1.24.6")
    regressions = {
        "book{:02d}".format(book): "config/quality/book-{:02d}-corpus.json".format(book)
        for book in range(1, 7)
    }
    if manifest["regression_manifests"] != regressions:
        raise ValueError("Book 7 regression manifest set is invalid")
    if manifest["contracts"] != {
            "gc_stack_candidate": "docs/abi/gc-stack-candidate-v0.md",
            "stackmap_adr": "docs/adr/0024-llvm-stackmap-with-lions-semantic-side-table.md",
            "object_abi": "docs/abi/object-abi-v0.md",
            "runtime_declarations": "docs/runtime-contract/runtime-declarations-v0.md"}:
        raise ValueError("Book 7 contract set is invalid")
    schemas = {
        "conformance": "config/quality/schemas/book-07-conformance-v1.schema.json",
        "torture": "config/quality/schemas/book-07-torture-v1.schema.json",
        "performance": "config/quality/schemas/book-07-performance-v1.schema.json",
        "soak": "config/quality/schemas/book-07-soak-v1.schema.json",
        "gate": "config/quality/schemas/book-07-gate-report-v1.schema.json",
    }
    if manifest["report_schemas"] != schemas:
        raise ValueError("Book 7 report schema set is invalid")
    if manifest["required_tests"] != expected_tests():
        raise ValueError("Book 7 required CTest set is not exact")
    if manifest["policy"] != {
            "chapter_cases": 19,
            "slice_tests": 20,
            "required_tests": 45,
            "stackmap_sites": 2,
            "roots_per_site": 13,
            "invalid_abi_mutations": 13,
            "invalid_metadata_mutations": 12,
            "stress_allocations": 8192,
            "forced_gc_cycles": 32,
            "stress_host_threads": 4,
            "deep_recursion_frames": 80,
            "performance_kernels": 3,
            "valid_samples_per_implementation": 8,
            "development_smoke_seconds": 1,
            "prerelease_soak_seconds": 7200,
            "prerelease_soak_required_for_book_gate": False,
            "allowed_root_differences": 0,
            "allowed_checksum_differences": 0,
            "allowed_correctness_failures": 0,
            "allowed_sanitizer_errors": 0,
            "allowed_crashes_or_timeouts": 0,
            "allowed_unclassified_differences": 0,
            "allowed_missing_tests": 0}:
        raise ValueError("Book 7 zero-failure/soak policy is invalid")
    cases = manifest["cases"]
    if not isinstance(cases, list) or len(cases) != 19:
        raise ValueError("Book 7 requires exactly 19 chapter cases")
    if len({case.get("id") for case in cases}) != 19:
        raise ValueError("Book 7 case IDs must be unique")
    for chapter, case in enumerate(cases):
        expected_chapter = "{:02d}".format(chapter)
        if set(case) != {"id", "chapter", "test", "features", "sources"}:
            raise ValueError("Book 7 case fields are invalid")
        if (case["chapter"] != expected_chapter or
                case["test"] != "book07.chapter-" + expected_chapter):
            raise ValueError("Book 7 chapter/test mapping is not ordered and exact")
        for collection in ("features", "sources"):
            values = case[collection]
            if (not isinstance(values, list) or len(values) < 2 or
                    len(values) != len(set(values))):
                raise ValueError("Book 7 case {} coverage is invalid".format(collection))
        if check_files:
            for source in case["sources"]:
                if not is_external_book_citation(ROOT, source):
                    resolve_file(source, case["id"] + ".sources")
    coverage = manifest["coverage"]
    if set(coverage) != {"positive", "negative", "recovery", "regression"}:
        raise ValueError("Book 7 coverage classes are incomplete")
    for name, values in coverage.items():
        if not isinstance(values, list) or not values or len(values) != len(set(values)):
            raise ValueError("Book 7 {} coverage is invalid".format(name))
    if check_files:
        for path in manifest["regression_manifests"].values():
            resolve_file(path, "regression_manifests")
        for path in manifest["contracts"].values():
            resolve_file(path, "contracts")
        expected_id = {
            name: "https://lions-lang.invalid/schemas/book-07-{}-v1.schema.json".format(
                "gate-report" if name == "gate" else name)
            for name in schemas
        }
        for name, path in manifest["report_schemas"].items():
            resolve_file(path, "report_schemas")
            if load(ROOT / path).get("$id") != expected_id[name]:
                raise ValueError("Book 7 {} schema identity is invalid".format(name))


def self_test(manifest, schema):
    mutations = []
    value = copy.deepcopy(manifest); value["id"] = "wrong"; mutations.append(value)
    value = copy.deepcopy(manifest); value["profiles"].reverse(); mutations.append(value)
    value = copy.deepcopy(manifest); value["required_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["required_tests"][0] = "book07.extra"; mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][7]["chapter"] = "06"; mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][0]["sources"][0] = "../escape"; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["stress_allocations"] = 8191; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["prerelease_soak_seconds"] = 7199; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["allowed_root_differences"] = 1; mutations.append(value)
    value = copy.deepcopy(manifest); value["go_baseline"] = "go-current"; mutations.append(value)
    value = copy.deepcopy(manifest); value["contracts"]["gc_stack_candidate"] = "missing"; mutations.append(value)
    value = copy.deepcopy(manifest); value["report_schemas"]["soak"] = "missing"; mutations.append(value)
    value = copy.deepcopy(manifest); value["regression_manifests"].pop("book06"); mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation, schema, check_files=True)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("Book 7 manifest self-test accepted an invalid mutation")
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
            rejected = self_test(manifest, schema)
            print("PASS Book 7 manifest self-test: {} invalid mutations rejected".format(
                rejected))
        else:
            validate(manifest, schema, check_files=True)
            print("PASS Book 7 manifest: 19 chapters, 45 tests, 20 slices, prerelease soak deferred")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 7 manifest: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
