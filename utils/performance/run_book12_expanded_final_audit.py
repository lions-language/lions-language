#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Sign the Book 12 expanded matrix completion envelope."""

import argparse
import copy
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, object_sha256, write_json
import run_book12_expanded_matrix as expanded

sys.path.insert(0, str(REPO_ROOT / "utils/quality"))
from schema_subset import validate_instance


MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"
AGGREGATE = (
    REPO_ROOT / "out/book-12-optimization/matrix-expansion-20260909/MX08/report.json"
)
PLATFORM_REPLAY = (
    REPO_ROOT /
    "out/book-12-optimization/matrix-expansion-20260909/MX08/final-v1/platform-replay.json"
)
SCHEMA = (
    REPO_ROOT /
    "config/quality/schemas/book-12-expanded-final-audit-v1.schema.json"
)
DEFAULT_VERIFICATION_ROOT = (
    REPO_ROOT / "out/book-12-optimization/matrix-expansion-20260909/MX09/verification"
)
DEFAULT_OUTPUT = (
    REPO_ROOT / "out/book-12-optimization/matrix-expansion-20260909/MX09/final-audit/report.json"
)
LEDGERS = (
    "out/book-12-optimization/matrix-expansion-20260909/MX01/final-v2/scaling/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX01/final-v2/channel-topology/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX01/final-v2/channel-blocked/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX01/final-v2/channel-close-race/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX01/final-v2/select-width/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX01/final-v2/timer-lifecycle/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX02/final-v2/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX03/final-v2/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX04/final-v1/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX05/final-v2/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX06/final-v1/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX07/final-v1/results.json",
    "out/book-12-optimization/matrix-expansion-20260909/MX08/final-v1/results.json",
)
TEST_NAMES = (
    "book07.slice-03a-stackmap-parser",
    "book07.slice-05a-stack-ranges",
    "book07.slice-05b-stack-strategies",
    "book07.slice-05c-stack-adjustment",
    "book07.slice-05d1-safepoint-coordinator",
    "book07.slice-05d2-stack-integration",
    "book08.slice-01a-scheduler-abi",
    "book08.slice-01b-scheduler-registry",
    "book08.slice-01c-run-queues",
    "book08.slice-03-park-sync",
    "book08.slice-04-channel-select",
    "book09.slice-05-archive-link",
    "book09.slice-11-local-production",
    "book09.local-build-differential",
    "book09.local-build-invalidation",
    "book10.slice-06-capsule",
    "book11.core-benchmark-protocol",
    "book12.m02-interface-pointer-production",
    "book12.m02-small-map-production",
    "book12.m04-slice-growth-production",
    "book12.warm-cache-invalidation",
    "book11.checkpoint-report-contract",
    "book12.final-report-contract",
    "book10.slice-01-zero-builtin",
    "book10.slice-02-slice-string",
    "book10.slice-03-map",
    "book10.slice-04-gc-stack",
    "book10.slice-05-scheduler",
    "book10.slice-07-final",
    "book12.mx02-pointer-map-active-gc-smoke",
    "book12.mx02-pointer-slice-active-gc-smoke",
    "book12.mx03-automatic-gc-smoke",
    "book12.mx03-concurrent-gc-mutation-smoke",
    "book12.mx03-gc-assist-pressure-smoke",
    "book12.mx04-map-cardinality-smoke",
    "book12.mx04-map-float-smoke",
    "book12.mx04-map-collision-smoke",
    "book12.mx05-slice-size-class-smoke",
    "book12.mx05-slice-copy-overlap-smoke",
    "book12.mx05-slice-clear-smoke",
    "book12.expanded-matrix-contract",
)
EXPECTED_SUMMARY = {
    "work_packages": 8, "families": 30, "cases": 586,
    "planned": 0, "pass": 22, "measured_fail": 172,
    "diagnostic": 293, "deferred": 99, "invalid": 0,
    "missing_runners": 0, "seed_evidence_missing": 0,
}


def require(condition, message):
    if not condition:
        raise HarnessError(message)


def repository_path(value, label):
    path = Path(value)
    if not path.is_absolute():
        path = REPO_ROOT / path
    resolved = path.resolve()
    try:
        resolved.relative_to(REPO_ROOT.resolve())
    except ValueError:
        raise HarnessError("{} escaped the repository: {}".format(label, resolved))
    return resolved


def parse_junit(path, profile):
    path = repository_path(path, profile + " JUnit")
    require(path.is_file(), profile + " JUnit is missing")
    root = ET.parse(str(path)).getroot()
    require(root.tag == "testsuite", profile + " JUnit root changed")
    names = [node.attrib.get("name", "") for node in root.findall("testcase")]
    failures = len(root.findall(".//failure"))
    errors = len(root.findall(".//error"))
    skipped = len(root.findall(".//skipped"))
    tests = len(names)
    require(tests == 41 and sorted(names) == sorted(TEST_NAMES) and
            len(set(names)) == 41,
            profile + " did not execute the exact 41-test inventory")
    require(failures == errors == skipped == 0,
            profile + " verification was not clean")
    return {
        "profile": profile,
        "junit_path": str(path.relative_to(REPO_ROOT)),
        "junit_sha256": file_sha256(path),
        "tests": tests, "failures": failures, "errors": errors,
        "skipped": skipped, "test_names": names,
        "sanitizer_policy": (
            "asan-ubsan-lsan-disabled-shared-host-policy"
            if profile == "sanitize" else "not-applicable"
        ),
    }


def validate_report(report):
    validate_instance(report, load_json(SCHEMA))
    digest_input = copy.deepcopy(report)
    stored_digest = digest_input.pop("summary_sha256")
    require(stored_digest == object_sha256(digest_input),
            "final audit summary digest changed")
    require(report["aggregate"]["summary"] == EXPECTED_SUMMARY,
            "final audit aggregate summary changed")
    require([item["path"] for item in report["ledgers"]] == list(LEDGERS),
            "final audit ledger order/inventory changed")
    require(sum(item["results"] for item in report["ledgers"]) == 586,
            "final audit ledger result total changed")
    require(len({item["family"] for item in report["runners"]}) == 30,
            "final audit runner families are duplicated")
    require([item["profile"] for item in report["verification"]["profiles"]] ==
            ["debug", "release", "sanitize"],
            "final audit profile order changed")
    for profile in report["verification"]["profiles"]:
        require(sorted(profile["test_names"]) == sorted(TEST_NAMES),
                profile["profile"] + " test inventory changed")
    require(report["performance_conclusion"] is False,
            "shared-host audit cannot make a performance conclusion")


def mutation_self_test(report):
    mutations = (
        ("schema id", lambda value: value.update({"schema_id": "wrong"})),
        ("status", lambda value: value.update({"status": "in-progress"})),
        ("manifest mutable", lambda value: value["execution_manifest"].update(
            {"immutable": False})),
        ("aggregate replay", lambda value: value["aggregate"].update(
            {"reconstructed_equal": False})),
        ("planned row", lambda value: value["aggregate"]["summary"].update(
            {"planned": 1})),
        ("drop ledger", lambda value: value["ledgers"].pop()),
        ("runner missing", lambda value: value["runners"][0].update(
            {"describe_supported": False})),
        ("verification failure", lambda value: value["verification"].update(
            {"total_failures": 1})),
        ("result digest count", lambda value: value["replay"].update(
            {"result_digests_verified": 585})),
        ("performance conclusion", lambda value: value.update(
            {"performance_conclusion": True})),
    )
    rejected = 0
    for label, mutation in mutations:
        candidate = copy.deepcopy(report)
        mutation(candidate)
        candidate.pop("summary_sha256", None)
        candidate["summary_sha256"] = object_sha256(candidate)
        try:
            validate_report(candidate)
        except (HarnessError, ValueError):
            rejected += 1
        else:
            raise HarnessError("final audit mutation was accepted: " + label)
    require(rejected == len(mutations), "final audit mutation count changed")
    return rejected


def build_report(verification_root):
    manifest = load_json(MANIFEST)
    expanded.validate_manifest(manifest)
    manifest_sha256 = file_sha256(MANIFEST)
    require(manifest["status"] == "in-progress",
            "execution manifest status changed; all result bindings need review")
    aggregate = load_json(AGGREGATE)
    expanded.validate_report(aggregate, manifest)
    reconstructed = expanded.build_report(
        MANIFEST, [REPO_ROOT / path for path in LEDGERS])
    require(reconstructed == aggregate,
            "aggregate replay differs from the signed MX08 report")
    require(aggregate["summary"] == EXPECTED_SUMMARY and
            aggregate["coverage_complete"] is True,
            "aggregate coverage is not complete")

    ledgers = []
    for raw_path in LEDGERS:
        path = REPO_ROOT / raw_path
        payload = load_json(path)
        require(payload.get("manifest_sha256") == manifest_sha256,
                raw_path + " manifest binding changed")
        results = payload.get("results")
        require(isinstance(results, list) and results,
                raw_path + " contains no results")
        ledgers.append({
            "path": raw_path, "sha256": file_sha256(path),
            "results": len(results), "manifest_sha256": manifest_sha256,
        })

    seeds = [{key: evidence[key] for key in
              ("id", "path", "sha256", "schema_id", "role")}
             for evidence in aggregate["seed_evidence"]]
    runners = []
    for family in manifest["families"]:
        path = REPO_ROOT / family["runner"]
        supported = family["id"] in expanded.runner_families(path)
        require(supported, "runner does not describe family " + family["id"])
        runners.append({
            "family": family["id"], "path": family["runner"],
            "sha256": file_sha256(path), "describe_supported": True,
        })

    profiles = [
        parse_junit(verification_root / (profile + ".xml"), profile)
        for profile in ("debug", "release", "sanitize")
    ]
    result_digests = sum(bool(case["result_sha256"])
                         for case in aggregate["cases"])
    require(result_digests == 586,
            "one or more completed rows lacks a result digest")
    report = {
        "schema_id": "lions.performance.book-12-expanded-final-audit.v1",
        "schema_version": 1,
        "report_id": "book-12-expanded-matrix-v1-completion",
        "status": "completed",
        "execution_manifest": {
            "path": "config/performance/book-12-expanded-matrix-v1.json",
            "sha256": manifest_sha256,
            "recorded_status": manifest["status"],
            "immutable": True,
            "completion_status_owner": "book-12-expanded-matrix-v1-completion",
        },
        "aggregate": {
            "path": str(AGGREGATE.relative_to(REPO_ROOT)),
            "sha256": file_sha256(AGGREGATE),
            "summary_sha256": aggregate["summary_sha256"],
            "reconstructed_equal": True,
            "coverage_complete": aggregate["coverage_complete"],
            "summary": aggregate["summary"],
        },
        "ledgers": ledgers,
        "seed_evidence": seeds,
        "runners": runners,
        "verification": {
            "selected_test_count": 41,
            "profiles": profiles,
            "total_tests": sum(item["tests"] for item in profiles),
            "total_failures": sum(item["failures"] for item in profiles),
            "total_errors": sum(item["errors"] for item in profiles),
            "total_skipped": sum(item["skipped"] for item in profiles),
            "passed": True,
        },
        "replay": {
            "aggregate_reconstructed": True,
            "result_digests_verified": result_digests,
            "runner_descriptions_verified": len(runners),
            "seed_digests_verified": len(seeds),
            "platform_replay_path": str(PLATFORM_REPLAY.relative_to(REPO_ROOT)),
            "platform_replay_sha256": file_sha256(PLATFORM_REPLAY),
        },
        "authority": {
            "classification": "shared-host-trend",
            "book24_authoritative_replay_required": True,
            "performance_failures_preserved":
                aggregate["summary"]["measured_fail"],
            "deferred_rows_preserved": aggregate["summary"]["deferred"],
        },
        "performance_conclusion": False,
    }
    report["summary_sha256"] = object_sha256(report)
    validate_report(report)
    return report


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verification-root", type=Path,
                        default=DEFAULT_VERIFICATION_ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true")
    return parser.parse_args()


def main():
    arguments = parse_args()
    try:
        verification_root = repository_path(
            arguments.verification_root, "verification root")
        report = build_report(verification_root)
        rejected = mutation_self_test(report)
        output = repository_path(arguments.output, "output")
        if arguments.check:
            require(output.is_file(), "final audit report is missing")
            require(load_json(output) == report, "final audit report is stale")
        else:
            write_json(output, report)
        print("PASS Book 12 expanded final audit: cases=586 tests=123 "
              "mutations-rejected={} performance-conclusion=false".format(
                  rejected))
        return 0
    except (HarnessError, OSError, ValueError, json.JSONDecodeError,
            ET.ParseError) as error:
        print("FAIL Book 12 expanded final audit: " + str(error),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
