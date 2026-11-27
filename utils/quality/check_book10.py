#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the ADR-0039 Book 10 capability/workload corpus."""

import argparse
import copy
import json
import re
import sys
from pathlib import Path

from book_citations import has_book_documents
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config/quality/book-10-corpus.json"
SCHEMA = ROOT / "config/quality/schemas/book-10-quality-v2.schema.json"
CAPABILITY_SCOPE = ROOT / "config/quality/book-10-capability-scope.json"
CHAPTER_DIRECTORY = ROOT / "docs/books/10-builtins-core-runtime"
CHAPTER_README = CHAPTER_DIRECTORY / "README.md"
CHAPTER_DOCUMENTS = (
    "00-inventory-contract.md",
    "01-production-builtin-contract.md",
    "02-array-slice-string.md",
    "03-map-hash-iterator.md",
    "04-interface-descriptor-typed-copy.md",
    "05-allocation-gc-stack.md",
    "06-scheduler-channel-select.md",
    "07-core-benchmark-capsule.md",
    "08-core-runtime-acceptance.md",
)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def expected_tests():
    tests = ["book10.slice-{:02d}-{}".format(index, name) for index, name in enumerate((
        "scope", "zero-builtin", "slice-string", "map", "gc-stack", "scheduler",
        "capsule", "final",
    ))]
    tests.extend("book10.chapter-{:02d}".format(index) for index in range(9))
    tests.extend([
        "book10.scope", "book10.scope-selftest", "book10.inventory",
        "book10.inventory-selftest", "book10.consumer-v2-selftest",
        "book10.regression-book01-09", "book10.report", "book10.manifest",
        "book10.manifest-selftest",
    ])
    return tests


def active_tests():
    return expected_tests()


def final_tests():
    scope = load(CAPABILITY_SCOPE)
    return [item["test"] for item in scope["test_evidence"]
            if item["classification"] == "required-book10"]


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


def validate_chapter_documents():
    observed = tuple(sorted(path.name for path in CHAPTER_DIRECTORY.glob("[0-9][0-9]-*.md")))
    if observed != CHAPTER_DOCUMENTS:
        raise ValueError("Book 10 numbered chapter documents are not exact 00-08")
    for index, name in enumerate(CHAPTER_DOCUMENTS):
        text = (CHAPTER_DIRECTORY / name).read_text(encoding="utf-8")
        headings = [line for line in text.splitlines() if line.startswith("# ")]
        if not headings or not headings[0].startswith("# {:02d}. ".format(index)):
            raise ValueError("Book 10 chapter heading does not match document: " + name)
    readme = CHAPTER_README.read_text(encoding="utf-8")
    linked = tuple(re.findall(
        r"^### \[[0-9]{2}[.] [^]]+\]\(([^)]+[.]md)\)$", readme, re.MULTILINE))
    if linked != CHAPTER_DOCUMENTS:
        raise ValueError("Book 10 README chapter links are not exact 00-08")


def validate(manifest, schema, check_files=True):
    validate_instance(manifest, schema)
    fields = {
        "schema_version", "id", "book", "primary_target", "profiles", "go_baseline",
        "report_schemas", "planned_tests", "active_tests", "policy", "locked_inputs",
        "final_tests", "chapter_cases",
    }
    if set(manifest) != fields:
        raise ValueError("Book 10 v2 manifest fields are not exact")
    if manifest["planned_tests"] != expected_tests():
        raise ValueError("Book 10 v2 planned tests are not exact")
    if manifest["active_tests"] != active_tests():
        raise ValueError("Book 10 v2 active tests are not the exact final planned set")
    if manifest["final_tests"] != final_tests() or len(set(manifest["final_tests"])) != 72:
        raise ValueError("Book 10 v2 final evidence test set is not exact")
    if len(set(manifest["planned_tests"])) != 26:
        raise ValueError("Book 10 v2 planned tests contain duplicates")
    if not set(manifest["active_tests"]).issubset(manifest["planned_tests"]):
        raise ValueError("Book 10 v2 active tests are not planned")
    if check_files and has_book_documents(ROOT):
        validate_chapter_documents()

    expected_schemas = {
        "inventory": "config/quality/schemas/book-10-inventory-v1.schema.json",
        "capability_scope": "config/quality/schemas/book-10-capability-scope-v1.schema.json",
        "consumer": "config/quality/schemas/book-10-consumer-v1.schema.json",
        "bootstrap": "config/quality/schemas/book-10-bootstrap-v1.schema.json",
        "core_capsules": "config/quality/schemas/book-10-core-capsules-v2.schema.json",
        "final_report": "config/quality/schemas/book-10-final-report-v2.schema.json",
    }
    if manifest["report_schemas"] != expected_schemas:
        raise ValueError("Book 10 v2 active report schemas changed")
    if check_files:
        for relative in manifest["report_schemas"].values():
            resolve_file(relative)

    expected_policy = {
        "planned_tests": 26,
        "active_tests": 26,
        "final_tests": 72,
        "stage_smoke_seconds": 1,
        "stage_stability_seconds": 300,
        "required_capabilities": 23,
        "required_workloads": 4,
        "inventory_stdlib_packages": 345,
        "inventory_api_records": 18911,
        "allowed_correctness_mismatches": 0,
        "allowed_unclassified_capabilities": 0,
        "allowed_unclassified_packages": 0,
        "allowed_unclassified_providers": 0,
        "allowed_nondeterministic_artifacts": 0,
        "allowed_sanitizer_errors": 0,
        "allowed_crashes_or_timeouts": 0,
        "allowed_missing_workloads": 0,
        "performance_conclusion": False,
        "legacy_priority_scope_authority": False,
        "final_requires_all_planned_active": True,
        "final_tag": "book-10-final",
    }
    if manifest["policy"] != expected_policy:
        raise ValueError("Book 10 v2 capability/zero-failure policy changed")

    expected_inputs = [
        ("go1.24.6-linux-amd64-v1", "docs/compatibility/inventory/go1.24.6-linux-amd64.json",
         "frozen-source-inventory"),
        ("book-09-book-10-consumer-v2", "config/quality/book-09-book-10-consumer-v2.json",
         "production-prerequisite"),
        ("book-10-go1.24.6-linux-amd64-inventory-v1", "config/quality/book-10-inventory.json",
         "shared-package-api-provider-ledger"),
        ("book-10-go1.24.6-bootstrap-v1", "config/quality/book-10-bootstrap.json",
         "shared-bootstrap-evidence"),
        ("book-10-priority-scope-v1", "config/quality/book-10-priority-scope.json",
         "legacy-non-gating-input"),
        ("book-10-capability-scope-v1", "config/quality/book-10-capability-scope.json",
         "book-10-completion-authority"),
    ]
    if len(manifest["locked_inputs"]) != 6:
        raise ValueError("Book 10 v2 locked input inventory is incomplete")
    for item, expected in zip(manifest["locked_inputs"], expected_inputs):
        if (item.get("id"), item.get("path"), item.get("kind")) != expected:
            raise ValueError("Book 10 v2 locked input identity changed")
        if not check_files:
            continue
        value = load(resolve_file(item["path"]))
        if item["id"] == "go1.24.6-linux-amd64-v1":
            if value.get("inventory_sha256") != item.get("sha256"):
                raise ValueError("frozen Go inventory digest lock mismatch")
        elif item["id"] == "book-09-book-10-consumer-v2":
            if value.get("gate_status") != item.get("status") or item.get("status") != "ready/book-10":
                raise ValueError("Book 09 consumer prerequisite is not ready")
        elif item["id"] == "book-10-go1.24.6-linux-amd64-inventory-v1":
            if (value.get("packages_digest") != item.get("sha256") or
                    value.get("provider_summary", {}).get("unclassified") != 0):
                raise ValueError("Book 10 shared inventory lock mismatch")
        elif item["id"] == "book-10-go1.24.6-bootstrap-v1":
            if value.get("bootstrap_digest") != item.get("sha256"):
                raise ValueError("Book 10 shared bootstrap lock mismatch")
        elif item["id"] == "book-10-priority-scope-v1":
            if (value.get("scope_digest") != item.get("sha256") or
                    value.get("status") != item.get("status") or
                    value.get("policy", {}).get("book_10_final_authority") is not False):
                raise ValueError("legacy priority scope regained Book 10 authority")
        else:
            summary = value.get("summary", {})
            if (value.get("scope_digest") != item.get("sha256") or
                    value.get("status") != item.get("status") or
                    value.get("completion_quantifier") != "capability-workload-closure" or
                    value.get("performance_conclusion") is not False or
                    summary.get("required_capabilities") != 23 or
                    summary.get("closed_capabilities") != 23 or
                    summary.get("required_workloads") != 4 or
                    summary.get("frozen_workloads") != 4 or
                    summary.get("inventory_packages") != 345 or
                    summary.get("unclassified_packages") != 0 or
                    summary.get("unclassified_providers") != 0):
                raise ValueError("Book 10 capability scope authority is inconsistent")
            if item.get("status") != "final-ready" or value.get("status") != "final-ready":
                raise ValueError("Book 10 capability scope is not final-ready")

    cases = manifest["chapter_cases"]
    if len(cases) != 9:
        raise ValueError("Book 10 v2 chapter case inventory is incomplete")
    milestones = ("S0", "S1", "S2", "S3", "S2", "S4", "S5", "S6", "S7")
    for index, (case, milestone) in enumerate(zip(cases, milestones)):
        chapter = "{:02d}".format(index)
        if set(case) != {"chapter", "test", "status", "milestone"}:
            raise ValueError("Book 10 v2 chapter case fields are not exact")
        if (case["chapter"] != chapter or case["test"] != "book10.chapter-" + chapter or
                case["milestone"] != milestone):
            raise ValueError("Book 10 v2 chapter mapping is not exact")
        if case["status"] != "active":
            raise ValueError("final Book 10 chapter is not active")


def self_test(manifest, schema):
    mutations = []
    value = copy.deepcopy(manifest); value["schema_version"] = 1; mutations.append(value)
    value = copy.deepcopy(manifest); value["id"] = "book-10-corpus-v1"; mutations.append(value)
    value = copy.deepcopy(manifest); value["planned_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["planned_tests"].append("book10.extra"); mutations.append(value)
    value = copy.deepcopy(manifest); value["active_tests"].append("book10.extra"); mutations.append(value)
    value = copy.deepcopy(manifest); value["active_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["final_tests"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["required_capabilities"] = 22; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["inventory_stdlib_packages"] = 92; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["performance_conclusion"] = True; mutations.append(value)
    value = copy.deepcopy(manifest); value["policy"]["legacy_priority_scope_authority"] = True; mutations.append(value)
    value = copy.deepcopy(manifest); value["locked_inputs"][0]["path"] = "../escape"; mutations.append(value)
    value = copy.deepcopy(manifest); value["locked_inputs"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["locked_inputs"][4]["status"] = "accepted"; mutations.append(value)
    value = copy.deepcopy(manifest); value["chapter_cases"][1]["status"] = "planned"; mutations.append(value)
    value = copy.deepcopy(manifest); value["chapter_cases"].pop(); mutations.append(value)
    value = copy.deepcopy(manifest); value["report_schemas"]["capability_scope"] = "missing.json"; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation, schema, True)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("invalid Book 10 v2 quality mutation accepted")
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--self-test", action="store_true")
    arguments = parser.parse_args()
    try:
        manifest = load(MANIFEST)
        schema = load(SCHEMA)
        if arguments.self_test:
            count = self_test(manifest, schema)
            print("PASS Book 10 final manifest self-test: {} invalid mutations rejected".format(count))
        else:
            validate(manifest, schema, True)
            print("PASS Book 10 final manifest: 26/26 active, 72 evidence tests, "
                  "23/23 capabilities, 4/4 workloads, 9/9 chapter documents")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 v2 manifest: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
