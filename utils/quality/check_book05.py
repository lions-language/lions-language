#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the exact Book 5 LLVM/backend corpus and acceptance manifest."""

import argparse
import copy
import json
from pathlib import Path
import sys

from book_citations import is_external_book_citation


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config/quality/book-05-corpus.json"
SCHEMA = ROOT / "config/quality/schemas/book-05-quality-v1.schema.json"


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
        "schema_version", "id", "book", "primary_target", "cross_targets",
        "profiles", "llvm_baseline", "regression_manifests", "contracts",
        "conformance_schema", "allocation_free_performance_schema",
        "required_tests", "policy", "cases", "coverage",
    }
    if set(manifest) != fields:
        raise ValueError("Book 5 manifest fields do not match version 1")
    if (manifest["schema_version"], manifest["id"], manifest["book"],
            manifest["primary_target"]) != (
                1, "book-05-corpus-v1", 5, "x86_64-unknown-linux-gnu"):
        raise ValueError("Book 5 manifest identity is invalid")
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-05-quality-v1.schema.json"):
        raise ValueError("Book 5 quality schema identity is invalid")
    if manifest["cross_targets"] != ["aarch64-unknown-linux-gnu"]:
        raise ValueError("Book 5 cross-target matrix is not exact")
    if manifest["profiles"] != ["debug", "release", "sanitize"]:
        raise ValueError("Book 5 profiles must be debug, release, sanitize in order")
    if manifest["llvm_baseline"] != {
            "version": "23.0.0git",
            "targets_built": ["X86", "AArch64"],
            "default_toolchain": "out/toolchains/llvm23"}:
        raise ValueError("Book 5 LLVM baseline is invalid")
    if manifest["regression_manifests"] != {
            "book01": "config/quality/book-01-corpus.json",
            "book02": "config/quality/book-02-corpus.json",
            "book03": "config/quality/book-03-corpus.json",
            "book04": "config/quality/book-04-corpus.json"}:
        raise ValueError("Book 5 regression manifest set is invalid")
    if manifest["contracts"] != {
            "call_abi": "docs/abi/call-abi-v0.md",
            "llvm_lowering": "docs/abi/llvm-lowering-v0.md",
            "runtime_declarations": "docs/runtime-contract/runtime-declarations-v0.md",
            "mir_runtime": "docs/runtime-contract/mir-operations-v1.md"}:
        raise ValueError("Book 5 contract set is invalid")
    if manifest["conformance_schema"] != (
            "config/quality/schemas/book-05-conformance-v1.schema.json"):
        raise ValueError("Book 5 conformance schema is not version 1")
    if manifest["allocation_free_performance_schema"] != (
            "config/quality/schemas/book-05-allocation-free-performance-v1.schema.json"):
        raise ValueError("Book 5 allocation-free performance schema is not version 1")
    expected_tests = ["book05.chapter-{:02d}".format(value) for value in range(20)]
    expected_tests.extend([
        "book05.conformance", "book05.manifest", "book05.manifest-selftest",
    ])
    if manifest["required_tests"] != expected_tests:
        raise ValueError("Book 5 required CTest set is not exact")
    if manifest["policy"] != {
            "chapter_cases": 20,
            "x86_64_optimization_executions": 2,
            "lions_codegen_performance_profiles": 3,
            "go_trend_baselines": 1,
            "allocation_free_kernels": 3,
            "allocation_free_variants": 2,
            "allocation_free_valid_samples_per_variant": 30,
            "allowed_allocation_free_heap_or_runtime_paths": 0,
            "aarch64_object_executions": 1,
            "runtime_declarations": 21,
            "allowed_unproved_flags": 0,
            "allowed_verifier_failures": 0,
            "allowed_unclassified_differences": 0,
            "allowed_crashes_or_timeouts": 0,
            "allowed_missing_tests": 0}:
        raise ValueError("Book 5 zero-failure policy is invalid")
    cases = manifest["cases"]
    if not isinstance(cases, list) or len(cases) != 20:
        raise ValueError("Book 5 requires exactly 20 chapter cases")
    if len({case.get("id") for case in cases}) != 20:
        raise ValueError("Book 5 case IDs must be unique")
    for chapter, case in enumerate(cases):
        expected_chapter = "{:02d}".format(chapter)
        if set(case) != {"id", "chapter", "test", "features", "sources"}:
            raise ValueError("Book 5 case fields are invalid")
        if (case["chapter"] != expected_chapter or
                case["test"] != "book05.chapter-" + expected_chapter):
            raise ValueError("Book 5 chapter/test mapping is not ordered and exact")
        for collection in ("features", "sources"):
            values = case[collection]
            if (not isinstance(values, list) or len(values) < 2 or
                    len(values) != len(set(values))):
                raise ValueError("Book 5 case {} coverage is invalid".format(collection))
        if check_files:
            for source in case["sources"]:
                if not is_external_book_citation(ROOT, source):
                    resolve_file(source, case["id"] + ".sources")
    coverage = manifest["coverage"]
    if set(coverage) != {"positive", "negative", "recovery", "regression"}:
        raise ValueError("Book 5 coverage classes are incomplete")
    for name, values in coverage.items():
        if not isinstance(values, list) or not values or len(values) != len(set(values)):
            raise ValueError("Book 5 {} coverage is invalid".format(name))
    if check_files:
        for path in manifest["regression_manifests"].values():
            resolve_file(path, "regression_manifests")
        for path in manifest["contracts"].values():
            resolve_file(path, "contracts")
        resolve_file(manifest["conformance_schema"], "conformance_schema")
        resolve_file(manifest["allocation_free_performance_schema"],
                     "allocation_free_performance_schema")
        allocation_schema = load(ROOT / manifest["allocation_free_performance_schema"])
        if allocation_schema.get("$id") != (
                "https://lions-lang.invalid/schemas/"
                "book-05-allocation-free-performance-v1.schema.json"):
            raise ValueError("Book 5 allocation-free performance schema identity is invalid")


def self_test(manifest, schema):
    mutations = []
    value = copy.deepcopy(manifest); value["id"] = "wrong"; mutations.append(value)
    value = copy.deepcopy(manifest); value["cross_targets"] = []; mutations.append(value)
    value = copy.deepcopy(manifest); value["profiles"].reverse(); mutations.append(value)
    value = copy.deepcopy(manifest); value["required_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][4]["chapter"] = "03"; mutations.append(value)
    value = copy.deepcopy(manifest); value["cases"][0]["sources"][0] = "../escape"; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["allowed_unproved_flags"] = 1; mutations.append(value)
    value = copy.deepcopy(manifest); value["llvm_baseline"]["targets_built"] = ["X86"]; mutations.append(value)
    value = copy.deepcopy(manifest); value["contracts"]["call_abi"] = "missing"; mutations.append(value)
    value = copy.deepcopy(manifest); value["allocation_free_performance_schema"] = "missing"; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation, schema, check_files=True)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("Book 5 manifest self-test accepted an invalid mutation")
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
            print("PASS Book 5 manifest self-test: {} invalid mutations rejected".format(rejected))
        else:
            validate(manifest, schema, check_files=True)
            print("PASS Book 5 manifest: 20 chapters, 23 tests, x86 O0/O2, AArch64 object, 3 allocation-free kernels, 21 runtime declarations")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 5 manifest: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
