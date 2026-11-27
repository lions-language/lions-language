#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the exact Book 4 HIR/MIR corpus and acceptance manifest."""

import argparse
import copy
import json
from pathlib import Path
import sys

from book_citations import is_external_book_citation


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config/quality/book-04-corpus.json"
SCHEMA = ROOT / "config/quality/schemas/book-04-quality-v1.schema.json"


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
    fields = {
        "schema_version", "id", "book", "target", "profiles", "go_baseline",
        "regression_manifests", "runtime_contract", "generic_baseline_schema",
        "required_tests", "pass_pipeline",
        "policy", "cases", "coverage",
    }
    if set(manifest) != fields:
        raise ValueError("Book 4 manifest fields do not match version 1")
    if (manifest["schema_version"], manifest["id"], manifest["book"], manifest["target"]) != (
            1, "book-04-corpus-v1", 4, "x86_64-unknown-linux-gnu"):
        raise ValueError("Book 4 manifest identity is invalid")
    if schema.get("$id") != "https://lions-lang.invalid/schemas/book-04-quality-v1.schema.json":
        raise ValueError("Book 4 quality schema identity is invalid")
    if manifest["profiles"] != ["debug", "release", "sanitize"]:
        raise ValueError("Book 4 profiles must be debug, release, sanitize in order")
    if manifest["go_baseline"] != {
            "version": "go1.24.6",
            "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
            "language_version": "go1.24",
            "default_source": "../go-compiler-research/workspace/go"}:
        raise ValueError("Book 4 Go baseline is invalid")
    if manifest["regression_manifests"] != {
            "book01": "config/quality/book-01-corpus.json",
            "book02": "config/quality/book-02-corpus.json",
            "book03": "config/quality/book-03-corpus.json"}:
        raise ValueError("Book 4 regression manifest set is invalid")
    if manifest["runtime_contract"] != "docs/runtime-contract/mir-operations-v1.md":
        raise ValueError("Book 4 runtime contract is not v1")
    if manifest["generic_baseline_schema"] != (
            "config/quality/schemas/book-04-generic-baseline-v1.schema.json"):
        raise ValueError("Book 4 generic baseline schema is not version 1")
    expected_tests = ["book04.chapter-{:02d}".format(value) for value in range(19)]
    expected_tests.extend([
        "book04.mir-differential", "book04.manifest", "book04.manifest-selftest",
    ])
    if manifest["required_tests"] != expected_tests:
        raise ValueError("Book 4 required CTest set is not exact")
    if manifest["pass_pipeline"] != [
            "constant-propagation", "copy-propagation", "dead-store-elimination",
            "simplify-cfg", "eliminate-bounds-checks"]:
        raise ValueError("Book 4 pass pipeline order is invalid")
    if manifest["policy"] != {
            "chapter_cases": 19,
            "go_differential_cases": 5,
            "pass_count": 5,
            "interpreter_step_limit": 100000,
            "allowed_verifier_failures": 0,
            "allowed_unclassified_differences": 0,
            "allowed_crashes_or_timeouts": 0,
            "allowed_missing_tests": 0}:
        raise ValueError("Book 4 zero-failure policy is invalid")
    cases = manifest["cases"]
    if not isinstance(cases, list) or len(cases) != 19:
        raise ValueError("Book 4 requires exactly 19 chapter cases")
    if len({case.get("id") for case in cases}) != 19:
        raise ValueError("Book 4 case IDs must be unique")
    for chapter, case in enumerate(cases):
        expected_chapter = "{:02d}".format(chapter)
        if set(case) != {"id", "chapter", "test", "features", "sources"}:
            raise ValueError("Book 4 case fields are invalid")
        if case["chapter"] != expected_chapter or case["test"] != "book04.chapter-" + expected_chapter:
            raise ValueError("Book 4 chapter/test mapping is not ordered and exact")
        if (not isinstance(case["features"], list) or len(case["features"]) < 2 or
                len(case["features"]) != len(set(case["features"]))):
            raise ValueError("Book 4 case feature coverage is invalid")
        if (not isinstance(case["sources"], list) or len(case["sources"]) < 2 or
                len(case["sources"]) != len(set(case["sources"]))):
            raise ValueError("Book 4 case source evidence is invalid")
        if check_files:
            for source in case["sources"]:
                if not is_external_book_citation(ROOT, source):
                    resolve_file(source, case["id"] + ".sources")
    coverage = manifest["coverage"]
    if set(coverage) != {"positive", "negative", "recovery", "regression"}:
        raise ValueError("Book 4 coverage classes are incomplete")
    for name, values in coverage.items():
        if not isinstance(values, list) or not values or len(values) != len(set(values)):
            raise ValueError("Book 4 {} coverage is invalid".format(name))
    if check_files:
        resolve_file(manifest["runtime_contract"], "runtime_contract")
        resolve_file(manifest["generic_baseline_schema"], "generic_baseline_schema")
        for path in manifest["regression_manifests"].values():
            resolve_file(path, "regression_manifests")


def self_test(manifest, schema):
    mutations = []
    value = copy.deepcopy(manifest); value["id"] = "wrong"; mutations.append(value)
    value = copy.deepcopy(manifest); value["profiles"].reverse(); mutations.append(value)
    value = copy.deepcopy(manifest); value["required_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][4]["chapter"] = "03"; mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][0]["sources"][0] = "../escape"; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["allowed_verifier_failures"] = 1; mutations.append(value)
    value = copy.deepcopy(manifest); value["go_baseline"]["version"] = "go-current"; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation, schema, check_files=True)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("Book 4 manifest self-test accepted an invalid mutation")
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
            print("PASS Book 4 manifest self-test: {} invalid mutations rejected".format(rejected))
        else:
            validate(manifest, schema, check_files=True)
            print("PASS Book 4 manifest: 19 chapters, 22 tests, 5 passes, 5 Go differential cases")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 4 manifest: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
