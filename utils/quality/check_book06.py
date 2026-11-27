#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the exact Book 6 object-model/runtime acceptance manifest."""

import argparse
import copy
import json
from pathlib import Path
import sys

from book_citations import is_external_book_citation
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config/quality/book-06-corpus.json"
SCHEMA = ROOT / "config/quality/schemas/book-06-quality-v1.schema.json"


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


def validate(manifest, schema, check_files=True):
    validate_instance(manifest, schema)
    fields = {
        "schema_version", "id", "book", "primary_target", "profiles",
        "go_baseline", "regression_manifests", "contracts",
        "conformance_schema", "performance_schema", "required_tests", "policy",
        "cases", "coverage",
    }
    if set(manifest) != fields:
        raise ValueError("Book 6 manifest fields do not match version 1")
    if (manifest["schema_version"], manifest["id"], manifest["book"],
            manifest["primary_target"]) != (
                1, "book-06-corpus-v1", 6, "x86_64-unknown-linux-gnu"):
        raise ValueError("Book 6 manifest identity is invalid")
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-06-quality-v1.schema.json"):
        raise ValueError("Book 6 quality schema identity is invalid")
    if manifest["profiles"] != ["debug", "release", "sanitize"]:
        raise ValueError("Book 6 profiles must be debug, release, sanitize in order")
    if manifest["go_baseline"] != "go1.24.6":
        raise ValueError("Book 6 Go baseline is not fixed to go1.24.6")
    if manifest["regression_manifests"] != {
            "book01": "config/quality/book-01-corpus.json",
            "book02": "config/quality/book-02-corpus.json",
            "book03": "config/quality/book-03-corpus.json",
            "book04": "config/quality/book-04-corpus.json",
            "book05": "config/quality/book-05-corpus.json"}:
        raise ValueError("Book 6 regression manifest set is invalid")
    if manifest["contracts"] != {
            "object_abi": "docs/abi/object-abi-v0.md",
            "helper_abi": "docs/runtime-contract/helper-abi-v0.md",
            "panic_defer": "docs/runtime-contract/panic-defer-v0.md",
            "unsafe": "docs/spec/unsafe.md"}:
        raise ValueError("Book 6 contract set is invalid")
    if manifest["conformance_schema"] != (
            "config/quality/schemas/book-06-conformance-v1.schema.json"):
        raise ValueError("Book 6 conformance schema is not version 1")
    if manifest["performance_schema"] != (
            "config/quality/schemas/book-06-performance-v1.schema.json"):
        raise ValueError("Book 6 performance schema is not version 1")
    expected_tests = ["book06.chapter-{:02d}".format(value) for value in range(18)]
    expected_tests.extend([
        "book06.conformance", "book06.performance", "book06.manifest",
        "book06.manifest-selftest",
    ])
    if manifest["required_tests"] != expected_tests:
        raise ValueError("Book 6 required CTest set is not exact")
    if manifest["policy"] != {
            "chapter_cases": 18,
            "runtime_symbols": 27,
            "abi_measurements": 230,
            "invalid_frame_rejections": 5,
            "object_performance_kernels": 6,
            "valid_samples_per_implementation": 8,
            "allowed_layout_differences": 0,
            "allowed_checksum_differences": 0,
            "allowed_unclassified_differences": 0,
            "allowed_crashes_or_timeouts": 0,
            "allowed_missing_tests": 0}:
        raise ValueError("Book 6 zero-failure policy is invalid")
    cases = manifest["cases"]
    if not isinstance(cases, list) or len(cases) != 18:
        raise ValueError("Book 6 requires exactly 18 chapter cases")
    if len({case.get("id") for case in cases}) != 18:
        raise ValueError("Book 6 case IDs must be unique")
    for chapter, case in enumerate(cases):
        expected_chapter = "{:02d}".format(chapter)
        if set(case) != {"id", "chapter", "test", "features", "sources"}:
            raise ValueError("Book 6 case fields are invalid")
        if (case["chapter"] != expected_chapter or
                case["test"] != "book06.chapter-" + expected_chapter):
            raise ValueError("Book 6 chapter/test mapping is not ordered and exact")
        for collection in ("features", "sources"):
            values = case[collection]
            if (not isinstance(values, list) or len(values) < 2 or
                    len(values) != len(set(values))):
                raise ValueError("Book 6 case {} coverage is invalid".format(collection))
        if check_files:
            for source in case["sources"]:
                if not is_external_book_citation(ROOT, source):
                    resolve_file(source, case["id"] + ".sources")
    coverage = manifest["coverage"]
    if set(coverage) != {"positive", "negative", "recovery", "regression"}:
        raise ValueError("Book 6 coverage classes are incomplete")
    for name, values in coverage.items():
        if not isinstance(values, list) or not values or len(values) != len(set(values)):
            raise ValueError("Book 6 {} coverage is invalid".format(name))
    if check_files:
        for path in manifest["regression_manifests"].values():
            resolve_file(path, "regression_manifests")
        for path in manifest["contracts"].values():
            resolve_file(path, "contracts")
        resolve_file(manifest["conformance_schema"], "conformance_schema")
        resolve_file(manifest["performance_schema"], "performance_schema")
        conformance = load(ROOT / manifest["conformance_schema"])
        performance = load(ROOT / manifest["performance_schema"])
        if conformance.get("$id") != (
                "https://lions-lang.invalid/schemas/book-06-conformance-v1.schema.json"):
            raise ValueError("Book 6 conformance schema identity is invalid")
        if performance.get("$id") != (
                "https://lions-lang.invalid/schemas/book-06-performance-v1.schema.json"):
            raise ValueError("Book 6 performance schema identity is invalid")


def self_test(manifest, schema):
    mutations = []
    value = copy.deepcopy(manifest); value["id"] = "wrong"; mutations.append(value)
    value = copy.deepcopy(manifest); value["profiles"].reverse(); mutations.append(value)
    value = copy.deepcopy(manifest); value["required_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][4]["chapter"] = "03"; mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][0]["sources"][0] = "../escape"; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["runtime_symbols"] = 26; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["abi_measurements"] = 229; mutations.append(value)
    value = copy.deepcopy(manifest); value["go_baseline"] = "go-current"; mutations.append(value)
    value = copy.deepcopy(manifest); value["contracts"]["object_abi"] = "missing"; mutations.append(value)
    value = copy.deepcopy(manifest); value["performance_schema"] = "missing"; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation, schema, check_files=True)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("Book 6 manifest self-test accepted an invalid mutation")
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
            print("PASS Book 6 manifest self-test: {} invalid mutations rejected".format(
                rejected))
        else:
            validate(manifest, schema, check_files=True)
            print("PASS Book 6 manifest: 18 chapters, 22 tests, 27 runtime symbols, 6 object kernels")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 6 manifest: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
