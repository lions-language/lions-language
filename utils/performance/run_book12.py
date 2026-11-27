#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Recompute and aggregate the Book 12 core-runtime optimization closure."""

import argparse
import copy
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from analyze import analyze
from common import REPO_ROOT, HarnessError, file_sha256, load_json, object_sha256, write_json

sys.path.insert(0, str(REPO_ROOT / "utils/quality"))
from schema_subset import validate_instance


BOOK11_REPORT = REPO_ROOT / "artifacts/performance/book-11-core-runtime/report.json"
HANDOFF = REPO_ROOT / "config/performance/book-11-core-input.json"
REPORT_SCHEMA = REPO_ROOT / "config/quality/schemas/book-12-final-report-v1.schema.json"
FROZEN_SOURCE = REPO_ROOT / "tests/Stdlib/Inputs/book10_core_capsules.go"
FROZEN_SOURCE_SHA256 = "6f7dd50d4b8220c2fec04c309e68274285d5c7d0125959a8a6e6fe6ab65efd65"
STRONG_LOWER_BOUND = 1.0 / 1.30

SERIES = (
    ("scheduler", "scheduler", "scheduler", "primary",
     "book-12-optimization-scheduler-m01-v1", 90, 6),
    ("map", "map", "map", "primary",
     "book-12-optimization-map-m02-v1", 90, 6),
    ("slice", "slice", "slice", "primary",
     "book-12-optimization-slice-m04-v1", 90, 6),
    ("warm-build", "warm-build", "compiler-artifact", "primary",
     "book-12-optimization-warm-build-m03-v1", 60, 6),
    ("startup", "startup", "compiler-artifact", "primary",
     "book-12-optimization-startup-v1", 40, 4),
    ("gc-guard", "gc-guard", "gc", "guard",
     "book-11-core-gc-trend-v1", 60, 4),
    ("clean-build-guard", "clean-build-guard", "compiler-artifact", "guard",
     "book-11-compiler-clean-trend-v1", 40, 0),
)

PRIMARY_GATES = (
    ("scheduler-latency", "scheduler", "after-over-go-ns-op", "maximum", STRONG_LOWER_BOUND),
    ("scheduler-throughput", "scheduler", "after-over-go-throughput", "minimum", 1.30),
    ("map-latency", "map", "after-over-go-ns-op", "maximum", STRONG_LOWER_BOUND),
    ("slice-latency", "slice", "after-over-go-ns-op", "maximum", STRONG_LOWER_BOUND),
    ("warm-build-wall", "warm-build", "after-over-go-warm-wall", "maximum", STRONG_LOWER_BOUND),
    ("warm-build-cpu", "warm-build", "after-over-go-warm-cpu", "maximum", STRONG_LOWER_BOUND),
    ("warm-build-rss", "warm-build", "after-over-go-warm-rss", "maximum", STRONG_LOWER_BOUND),
    ("startup-wall", "startup", "lions-over-go-startup-wall", "maximum", STRONG_LOWER_BOUND),
)

GUARDS = (
    ("gc-latency", "gc-guard", "lions-over-go-ns-op", "gc", "lions-over-go-ns-op"),
    ("gc-forced-wall", "gc-guard", "lions-over-go-forced-gc-wall", "gc",
     "lions-over-go-forced-gc-wall"),
    ("gc-heap-live", "gc-guard", "lions-over-go-heap-live-peak", "gc",
     "lions-over-go-heap-live-peak"),
    ("gc-max-rss", "gc-guard", "lions-over-go-max-rss", "gc", "lions-over-go-max-rss"),
    ("clean-build-wall", "clean-build-guard", "lions-over-go-clean-wall", "compiler-clean",
     "lions-over-go-clean-wall"),
    ("clean-build-cpu", "clean-build-guard", "lions-over-go-clean-cpu", "compiler-clean",
     "lions-over-go-clean-cpu"),
    ("clean-build-rss", "clean-build-guard", "lions-over-go-clean-rss", "compiler-clean",
     "lions-over-go-clean-rss"),
    ("binary-size", "clean-build-guard", "lions-over-go-binary-size", "compiler-clean",
     "lions-over-go-binary-size"),
)

EXPECTED_TESTS = (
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
    "book10.slice-01-zero-builtin",
    "book10.slice-02-slice-string",
    "book10.slice-03-map",
    "book10.slice-04-gc-stack",
    "book10.slice-05-scheduler",
    "book10.slice-06-capsule",
    "book10.slice-07-final",
    "book11.core-benchmark-protocol",
    "book11.checkpoint-report-contract",
    "book12.m02-interface-pointer-production",
    "book12.m02-small-map-production",
    "book12.m04-slice-growth-production",
    "book12.warm-cache-invalidation",
    "book12.final-report-contract",
)


def require(condition, message):
    if not condition:
        raise HarnessError(message)


def repository_path(path, label):
    resolved = Path(path).resolve()
    try:
        resolved.relative_to(REPO_ROOT.resolve())
    except ValueError:
        raise HarnessError("{} escaped the repository: {}".format(label, resolved))
    return resolved


def comparison_records(analysis):
    records = []
    for comparison_id, comparison in sorted(analysis["summary"]["comparisons"].items()):
        statistics = comparison["statistics"]
        records.append({
            "id": comparison_id,
            "metric": comparison["metric"],
            "numerator_variant": comparison["numerator_variant"],
            "denominator_variant": comparison["denominator_variant"],
            "median": statistics["median"],
            "p95": statistics["p95"],
            "median_confidence_interval": statistics["median_confidence_interval"],
        })
    return records


def verify_book11():
    report = load_json(BOOK11_REPORT)
    require(report.get("schema_id") == "lions.performance.book-11-checkpoint-report.v1" and
            report.get("report_id") == "book-11-final-report-v1" and
            report.get("book_tag") == "book-11-final" and
            report.get("gating_passed") is True and
            report.get("trend_checkpoint_passed") is True and
            report.get("performance_conclusion") is False,
            "Book 11 trend checkpoint is not the frozen prerequisite")
    digest_input = copy.deepcopy(report)
    stored_digest = digest_input.pop("summary_sha256")
    require(stored_digest == object_sha256(digest_input),
            "Book 11 prerequisite summary digest changed")
    return report, {
        "path": str(BOOK11_REPORT.relative_to(REPO_ROOT)),
        "sha256": file_sha256(BOOK11_REPORT),
        "report_id": report["report_id"],
        "book_tag": report["book_tag"],
        "gating_passed": True,
        "trend_checkpoint_passed": True,
    }


def verify_handoff():
    handoff = load_json(HANDOFF)
    require(handoff.get("id") == "book-11-core-input-v1" and
            handoff.get("status") == "frozen-input" and
            handoff.get("performance_conclusion") is False and
            handoff.get("source", {}).get("sha256") == FROZEN_SOURCE_SHA256 and
            file_sha256(FROZEN_SOURCE) == FROZEN_SOURCE_SHA256,
            "Book 11 frozen source/input identity changed")
    return {
        "path": str(HANDOFF.relative_to(REPO_ROOT)),
        "sha256": file_sha256(HANDOFF),
        "id": handoff["id"],
        "source_path": handoff["source"]["path"],
        "source_sha256": handoff["source"]["sha256"],
        "operation_contract": handoff["operation_contract"],
        "checksums": [item["checksum"] for item in handoff["workloads"]],
    }


def comparison_index(records):
    result = {}
    for series in records:
        for comparison in series["comparisons"]:
            result[(series["id"], comparison["id"])] = comparison
    return result


def book11_comparison(report, series_id, comparison_id):
    series = [item for item in report["series"] if item["id"] == series_id]
    require(len(series) == 1, "Book 11 guard series is missing: " + series_id)
    comparisons = [item for item in series[0]["comparisons"] if item["id"] == comparison_id]
    require(len(comparisons) == 1,
            "Book 11 guard comparison is missing: " + comparison_id)
    return comparisons[0]


def build_primary_gates(index):
    gates = []
    for gate_id, series_id, comparison_id, direction, threshold in PRIMARY_GATES:
        comparison = index.get((series_id, comparison_id))
        require(comparison is not None, "primary comparison is missing: " + gate_id)
        interval = comparison["median_confidence_interval"]
        boundary = interval["upper"] if direction == "maximum" else interval["lower"]
        passed = boundary <= threshold if direction == "maximum" else boundary >= threshold
        gates.append({
            "id": gate_id,
            "series": series_id,
            "comparison": comparison_id,
            "direction": direction,
            "threshold": threshold,
            "median": comparison["median"],
            "confidence_interval_lower": interval["lower"],
            "confidence_interval_upper": interval["upper"],
            "tested_boundary": boundary,
            "passed": passed,
        })
    require(all(item["passed"] for item in gates),
            "one or more Book 12 primary strong-target gates failed")
    return gates


def build_guard_assessments(index, book11):
    assessments = []
    for guard_id, series_id, comparison_id, old_series, old_comparison in GUARDS:
        current = index.get((series_id, comparison_id))
        require(current is not None, "guard comparison is missing: " + guard_id)
        before = book11_comparison(book11, old_series, old_comparison)
        change = current["median"] / before["median"]
        threshold_passed = change <= 1.10
        disposition = "within-ten-percent-guard"
        if not threshold_passed:
            require(guard_id == "binary-size",
                    "unaddressed Book 11 guard regression: " + guard_id)
            disposition = "accepted-embedded-stackmap-tradeoff"
        assessments.append({
            "id": guard_id,
            "series": series_id,
            "comparison": comparison_id,
            "book11_ratio_to_go": before["median"],
            "book12_ratio_to_go": current["median"],
            "book12_over_book11": change,
            "regression_threshold": 1.10,
            "threshold_passed": threshold_passed,
            "disposition": disposition,
        })
    return assessments


def load_verification(verification_root):
    root = repository_path(verification_root, "Book 12 verification root")
    records = []
    expected = sorted(EXPECTED_TESTS)
    for profile in ("debug", "release", "sanitize"):
        path = root / (profile + ".xml")
        require(path.is_file(), "Book 12 verification JUnit is missing: " + str(path))
        try:
            document = ET.parse(str(path))
        except (ET.ParseError, OSError) as error:
            raise HarnessError("Book 12 verification JUnit is unreadable: {}".format(error))
        cases = document.getroot().findall(".//testcase")
        names = sorted(case.get("name", "") for case in cases)
        failures = sum(1 for case in cases if case.find("failure") is not None)
        errors = sum(1 for case in cases if case.find("error") is not None)
        skipped = sum(1 for case in cases if case.find("skipped") is not None)
        require(names == expected and failures == 0 and errors == 0 and skipped == 0,
                "Book 12 {} verification is incomplete".format(profile))
        records.append({
            "profile": profile,
            "junit_path": str(path.relative_to(REPO_ROOT)),
            "junit_sha256": file_sha256(path),
            "tests": len(cases),
            "failures": failures,
            "errors": errors,
            "skipped": skipped,
            "sanitizer_policy": ("asan-ubsan-lsan-disabled-ptrace" if profile == "sanitize"
                                 else "not-applicable"),
        })
    return {
        "selected_test_count": len(EXPECTED_TESTS),
        "profiles": records,
        "total_tests": sum(item["tests"] for item in records),
        "total_failures": 0,
        "total_errors": 0,
        "total_skipped": 0,
        "passed": True,
    }


def milestones():
    return [
        {"id": "M00", "status": "contract-and-strong-target-calibration-closed"},
        {"id": "M01", "status": "algorithmic-blockers-closed-frozen-target-met"},
        {"id": "M02", "status": "subsystem-mechanism-complete-trend-only"},
        {"id": "M03", "status": "incremental-local-edit-target-met-full-invalidation-diagnostic"},
        {"id": "M04", "status": "managed-fallback-mechanism-closed-trend-only"},
        {"id": "M05", "status": "embedded-metadata-closed-wall-cpu-target-met-rss-diagnostic"},
        {"id": "M06", "status": "final-trend-gate-passed-book24-authoritative-replay-required"},
    ]


def diagnostics():
    return [
        {"id": "D12-001", "status": "accepted-diagnostic",
         "evidence": "docs/books/12-core-runtime-performance-optimization/TEST-MATRIX-AUDIT-2026-09-07.md",
         "summary": "fresh-process spawn/yield/channel/timer cases retain constant-factor gaps; timer topology is not equivalent"},
        {"id": "D12-002", "status": "accepted-diagnostic",
         "evidence": "docs/books/12-core-runtime-performance-optimization/IMPLEMENTATION-PLAN.md",
         "summary": "zero/one/eight-entry maps are fixed-cost measurement-floor cases with zero managed allocation"},
        {"id": "D12-003", "status": "accepted-diagnostic",
         "evidence": "out/book-12-optimization/m03-incremental-20260909/paired-matrix-final",
         "summary": "ABI-breaking full invalidation CI exceeds the local incremental-edit target"},
        {"id": "D12-004", "status": "accepted-diagnostic",
         "evidence": "docs/books/12-core-runtime-performance-optimization/IMPLEMENTATION-PLAN.md",
         "summary": "greater-than-4-KiB managed slice diagnostics retain page-fault cost under automatic-GC-disabled Runtime"},
        {"id": "D12-005", "status": "accepted-diagnostic",
         "evidence": "artifacts/performance/book-12-core-runtime-optimization/series/startup",
         "summary": "startup RSS is parity with Go and is not a preselected strong-target primary"},
        {"id": "D12-006", "status": "accepted-diagnostic",
         "evidence": "artifacts/performance/book-12-core-runtime-optimization/series/clean-build-guard",
         "summary": "embedded stackmaps increase Lions binary size versus Book 11 while remaining substantially smaller than Go"},
        {"id": "D12-007", "status": "deferred-book24",
         "evidence": "docs/adr/0041-twenty-four-volume-core-performance-optimization-roadmap.md",
         "summary": "authoritative production performance signing requires the Book 24 exclusive reference runner"},
    ]


def validate_report(report):
    validate_instance(report, load_json(REPORT_SCHEMA))
    required = {
        "schema_id", "schema_version", "report_id", "generated_from_completed_at_utc",
        "target", "go_baseline", "book11_prerequisite", "input", "result_classification",
        "authority", "series", "sample_summary", "primary_gates", "primary_gate_summary",
        "guard_assessments", "guard_summary", "milestones", "diagnostics", "verification",
        "correctness_mismatches", "invalid_samples", "excluded_samples",
        "performance_conclusion", "book_tag", "gating_passed", "trend_closure_passed",
        "summary_sha256",
    }
    require(set(report) == required, "Book 12 report top-level field set is not exact")
    require(report["schema_id"] == "lions.performance.book-12-final-report.v1" and
            report["schema_version"] == 1 and
            report["report_id"] == "book-12-final-report-v1",
            "Book 12 report identity changed")
    require([item["id"] for item in report["series"]] == [item[0] for item in SERIES],
            "Book 12 series exact set/order changed")
    require(report["sample_summary"] == {
        "series": 7, "valid_measurements": 470, "warmups": 32,
        "invalid_samples": 0, "excluded_samples": 0,
    }, "Book 12 sample closure changed")
    require([item["id"] for item in report["primary_gates"]] ==
            [item[0] for item in PRIMARY_GATES] and
            report["primary_gate_summary"] == {"required": 8, "passed": 8, "failed": 0},
            "Book 12 primary gate closure changed")
    require(all(item["passed"] for item in report["primary_gates"]),
            "Book 12 report contains a failed primary gate")
    require(len(report["guard_assessments"]) == 8 and
            report["guard_summary"] == {
                "assessed": 8, "within_guard": 7, "accepted_dispositions": 1,
                "unaddressed_regressions": 0, "passed": True,
            }, "Book 12 guard closure changed")
    require([item["id"] for item in report["milestones"]] ==
            ["M00", "M01", "M02", "M03", "M04", "M05", "M06"],
            "Book 12 milestone closure changed")
    require([item["id"] for item in report["diagnostics"]] ==
            ["D12-001", "D12-002", "D12-003", "D12-004", "D12-005", "D12-006", "D12-007"],
            "Book 12 diagnostic ledger changed")
    require(report["verification"]["selected_test_count"] == 29 and
            report["verification"]["total_tests"] == 87 and
            report["verification"]["passed"] is True,
            "Book 12 three-profile verification changed")
    require(report["correctness_mismatches"] == 0 and report["invalid_samples"] == 0 and
            report["excluded_samples"] == 0 and report["performance_conclusion"] is False and
            report["book_tag"] == "book-12-final" and report["gating_passed"] is True and
            report["trend_closure_passed"] is True,
            "Book 12 final/non-authoritative claim boundary changed")
    digest_input = copy.deepcopy(report)
    stored_digest = digest_input.pop("summary_sha256")
    require(stored_digest == object_sha256(digest_input),
            "Book 12 final report summary digest mismatch")
    return report


def synthetic_report():
    digest = "0" * 64
    interval = {
        "level": 0.95, "lower": 0.5, "upper": 0.6,
        "method": "percentile-bootstrap-of-median", "resamples": 10000,
        "prng": "xorshift64star-v1", "seed": 1,
    }
    series_records = []
    for series_id, directory, family, role, plan_id, valid, warmups in SERIES:
        series_records.append({
            "id": series_id, "family": family, "role": role,
            "path": "artifacts/performance/book-12-core-runtime-optimization/series/" + directory,
            "plan_id": plan_id, "result_classification": "trend-only",
            "performance_conclusion_allowed": False, "valid_measurements": valid,
            "warmups": warmups, "invalid_samples": 0, "excluded_samples": 0,
            "analysis_sha256": digest, "summary_sha256": digest,
            "raw_sample_set_sha256": digest,
            "comparisons": [{
                "id": "synthetic-" + series_id, "metric": "ns/op",
                "numerator_variant": "lions", "denominator_variant": "go",
                "median": 0.5, "p95": 0.6,
                "median_confidence_interval": copy.deepcopy(interval),
            }],
        })
    primary = []
    for gate_id, series_id, comparison_id, direction, threshold in PRIMARY_GATES:
        lower = 1.4 if direction == "minimum" else 0.5
        upper = 1.5 if direction == "minimum" else 0.6
        primary.append({
            "id": gate_id, "series": series_id, "comparison": comparison_id,
            "direction": direction, "threshold": threshold, "median": (lower + upper) / 2,
            "confidence_interval_lower": lower, "confidence_interval_upper": upper,
            "tested_boundary": lower if direction == "minimum" else upper, "passed": True,
        })
    guards = []
    for index, values in enumerate(GUARDS):
        guard_id, series_id, comparison_id, _, _ = values
        guards.append({
            "id": guard_id, "series": series_id, "comparison": comparison_id,
            "book11_ratio_to_go": 0.5, "book12_ratio_to_go": 0.5,
            "book12_over_book11": 1.0, "regression_threshold": 1.10,
            "threshold_passed": index != 7,
            "disposition": ("accepted-embedded-stackmap-tradeoff" if index == 7
                            else "within-ten-percent-guard"),
        })
    profiles = [{
        "profile": profile,
        "junit_path": "artifacts/performance/book-12-core-runtime-optimization/verification/" + profile + ".xml",
        "junit_sha256": digest, "tests": 29, "failures": 0, "errors": 0, "skipped": 0,
        "sanitizer_policy": ("asan-ubsan-lsan-disabled-ptrace" if profile == "sanitize"
                             else "not-applicable"),
    } for profile in ("debug", "release", "sanitize")]
    report = {
        "schema_id": "lions.performance.book-12-final-report.v1",
        "schema_version": 1,
        "report_id": "book-12-final-report-v1",
        "generated_from_completed_at_utc": "2026-09-09T00:00:00Z",
        "target": "x86_64-unknown-linux-gnu",
        "go_baseline": {"version": "go1.24.6", "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055"},
        "book11_prerequisite": {
            "path": "artifacts/performance/book-11-core-runtime/report.json", "sha256": digest,
            "report_id": "book-11-final-report-v1", "book_tag": "book-11-final",
            "gating_passed": True, "trend_checkpoint_passed": True,
        },
        "input": {
            "path": "config/performance/book-11-core-input.json", "sha256": digest,
            "id": "book-11-core-input-v1",
            "source_path": "tests/Stdlib/Inputs/book10_core_capsules.go",
            "source_sha256": FROZEN_SOURCE_SHA256,
            "operation_contract": "book10-core-operations-v2",
            "checksums": [257923704, 294155693, 599423733, 446496],
        },
        "result_classification": "trend-only",
        "authority": {
            "authoritative_release_replay_required": True,
            "reference_machine_registered": False,
            "qualification_reasons": ["synthetic shared-host fixture"],
            "deferred_to_book": 24,
        },
        "series": series_records,
        "sample_summary": {"series": 7, "valid_measurements": 470, "warmups": 32,
                           "invalid_samples": 0, "excluded_samples": 0},
        "primary_gates": primary,
        "primary_gate_summary": {"required": 8, "passed": 8, "failed": 0},
        "guard_assessments": guards,
        "guard_summary": {"assessed": 8, "within_guard": 7, "accepted_dispositions": 1,
                          "unaddressed_regressions": 0, "passed": True},
        "milestones": milestones(), "diagnostics": diagnostics(),
        "verification": {"selected_test_count": 29, "profiles": profiles, "total_tests": 87,
                         "total_failures": 0, "total_errors": 0, "total_skipped": 0,
                         "passed": True},
        "correctness_mismatches": 0, "invalid_samples": 0, "excluded_samples": 0,
        "performance_conclusion": False, "book_tag": "book-12-final",
        "gating_passed": True, "trend_closure_passed": True,
    }
    report["summary_sha256"] = object_sha256(report)
    return report


def schema_self_test():
    fixture = validate_report(synthetic_report())
    mutations = (
        ("schema id", lambda value: value.__setitem__("schema_id", "wrong")),
        ("extra field", lambda value: value.__setitem__("unexpected", True)),
        ("series count", lambda value: value["series"].pop()),
        ("sample total", lambda value: value["sample_summary"].__setitem__("valid_measurements", 469)),
        ("primary count", lambda value: value["primary_gates"].pop()),
        ("primary failure", lambda value: value["primary_gates"][0].__setitem__("passed", False)),
        ("guard count", lambda value: value["guard_assessments"].pop()),
        ("guard open", lambda value: value["guard_summary"].__setitem__("unaddressed_regressions", 1)),
        ("milestone count", lambda value: value["milestones"].pop()),
        ("diagnostic count", lambda value: value["diagnostics"].pop()),
        ("verification count", lambda value: value["verification"].__setitem__("total_tests", 86)),
        ("verification failure", lambda value: value["verification"].__setitem__("passed", False)),
        ("invalid sample", lambda value: value.__setitem__("invalid_samples", 1)),
        ("performance conclusion", lambda value: value.__setitem__("performance_conclusion", True)),
        ("book tag", lambda value: value.__setitem__("book_tag", None)),
        ("gating", lambda value: value.__setitem__("gating_passed", False)),
        ("trend closure", lambda value: value.__setitem__("trend_closure_passed", False)),
        ("summary digest", lambda value: value.__setitem__("summary_sha256", "1" * 64)),
    )
    rejected = 0
    for label, mutate in mutations:
        candidate = copy.deepcopy(fixture)
        mutate(candidate)
        try:
            validate_report(candidate)
        except (HarnessError, ValueError):
            rejected += 1
        else:
            raise HarnessError("Book 12 report mutation was accepted: " + label)
    require(rejected == 18, "Book 12 report mutation rejection count changed")
    print("PASS Book 12 final report contract: 18 invalid mutations rejected")


def build_report(series_root, verification_root):
    root = repository_path(series_root, "Book 12 series root")
    book11, prerequisite = verify_book11()
    handoff = verify_handoff()
    records = []
    qualification_reasons = set()
    completed = []
    total_valid = 0
    total_warmups = 0
    for series_id, directory, family, role, plan_id, expected_valid, expected_warmups in SERIES:
        path = root / directory
        analysis = analyze(path, check=True)
        plan = load_json(path / "plan.json")
        series = load_json(path / "series.json")
        environment = load_json(path / "environment.json")
        sampling = analysis["summary"]["sampling"]
        require(plan["plan_id"] == plan_id and series["plan_id"] == plan_id,
                series_id + " plan identity changed")
        require(sampling["valid_count"] == expected_valid and
                sampling["warmup_count"] == expected_warmups and
                sampling["invalid_count"] == 0 and sampling["excluded_count"] == 0,
                series_id + " sample accounting is incomplete")
        require(analysis["result_classification"] == "trend-only" and
                analysis["performance_conclusion_allowed"] is False,
                series_id + " is not a shared-host non-claim series")
        records.append({
            "id": series_id, "family": family, "role": role,
            "path": str(path.relative_to(REPO_ROOT)), "plan_id": plan_id,
            "result_classification": analysis["result_classification"],
            "performance_conclusion_allowed": analysis["performance_conclusion_allowed"],
            "valid_measurements": sampling["valid_count"], "warmups": sampling["warmup_count"],
            "invalid_samples": sampling["invalid_count"],
            "excluded_samples": sampling["excluded_count"],
            "analysis_sha256": file_sha256(path / "analysis.json"),
            "summary_sha256": analysis["summary_sha256"],
            "raw_sample_set_sha256": analysis["raw_sample_set_sha256"],
            "comparisons": comparison_records(analysis),
        })
        total_valid += sampling["valid_count"]
        total_warmups += sampling["warmup_count"]
        qualification_reasons.update(environment["authority"]["qualification_reasons"])
        completed.append(series["completed_at_utc"])

    index = comparison_index(records)
    primary = build_primary_gates(index)
    guards = build_guard_assessments(index, book11)
    accepted_guards = sum(1 for item in guards if not item["threshold_passed"])
    report = {
        "schema_id": "lions.performance.book-12-final-report.v1",
        "schema_version": 1, "report_id": "book-12-final-report-v1",
        "generated_from_completed_at_utc": max(completed),
        "target": "x86_64-unknown-linux-gnu",
        "go_baseline": {"version": "go1.24.6", "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055"},
        "book11_prerequisite": prerequisite, "input": handoff,
        "result_classification": "trend-only",
        "authority": {
            "authoritative_release_replay_required": True,
            "reference_machine_registered": False,
            "qualification_reasons": sorted(qualification_reasons),
            "deferred_to_book": 24,
        },
        "series": records,
        "sample_summary": {"series": len(records), "valid_measurements": total_valid,
                           "warmups": total_warmups, "invalid_samples": 0,
                           "excluded_samples": 0},
        "primary_gates": primary,
        "primary_gate_summary": {"required": len(primary),
                                 "passed": sum(1 for item in primary if item["passed"]),
                                 "failed": sum(1 for item in primary if not item["passed"])},
        "guard_assessments": guards,
        "guard_summary": {"assessed": len(guards),
                          "within_guard": len(guards) - accepted_guards,
                          "accepted_dispositions": accepted_guards,
                          "unaddressed_regressions": 0, "passed": True},
        "milestones": milestones(), "diagnostics": diagnostics(),
        "verification": load_verification(verification_root),
        "correctness_mismatches": 0, "invalid_samples": 0, "excluded_samples": 0,
        "performance_conclusion": False, "book_tag": "book-12-final",
        "gating_passed": True, "trend_closure_passed": True,
    }
    report["summary_sha256"] = object_sha256(report)
    return validate_report(report)


def render_report(report):
    lines = [
        "# Book 12 core-runtime optimization closure", "",
        "- classification: `trend-only`", "- book tag: `book-12-final`",
        "- valid measurements: `{}`".format(report["sample_summary"]["valid_measurements"]),
        "- functional matrix: `{}/{} passed`".format(
            report["verification"]["total_tests"], report["verification"]["total_tests"]),
        "- authoritative release replay: `Book 24`", "", "## Primary strong-target gates", "",
        "| Gate | Median | 95% CI | Boundary | Threshold |", "| --- | ---: | ---: | ---: | ---: |",
    ]
    for gate in report["primary_gates"]:
        operator = "<=" if gate["direction"] == "maximum" else ">="
        lines.append("| `{}` | {:.6f} | [{:.6f}, {:.6f}] | {:.6f} | {} {:.6f} |".format(
            gate["id"], gate["median"], gate["confidence_interval_lower"],
            gate["confidence_interval_upper"], gate["tested_boundary"], operator,
            gate["threshold"]))
    lines.extend(["", "## Guard disposition", "",
                  "Seven Book 11 guards remain within the 10% historical bound. Binary size is the one accepted exception: embedded stack maps increase the Lions/Go ratio while the binary remains substantially smaller than Go.", "",
                  "## Claim boundary", "",
                  "All Book 12 preselected primary gates pass on the shared-host trend runner. `performance_conclusion=false`; Book 24 must replay the frozen plans on the registered exclusive machine.", "",
                  "Summary SHA-256: `{}`".format(report["summary_sha256"]), ""])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--series-root", type=Path)
    parser.add_argument("--verification-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--schema-self-test", action="store_true")
    arguments = parser.parse_args()
    try:
        if arguments.schema_self_test:
            require(arguments.series_root is None and arguments.verification_root is None and
                    arguments.output is None and not arguments.check,
                    "schema self-test does not accept report inputs")
            schema_self_test()
            return 0
        require(arguments.series_root is not None and arguments.verification_root is not None and
                arguments.output is not None,
                "--series-root, --verification-root and --output are required")
        report = build_report(arguments.series_root, arguments.verification_root)
        output = repository_path(arguments.output, "Book 12 final report")
        markdown = output.with_suffix(".md")
        if arguments.check:
            require(output.is_file() and markdown.is_file(), "Book 12 final report is missing")
            stored = validate_report(load_json(output))
            require(stored == report, "stored Book 12 report differs from raw recomputation")
            require(markdown.read_text(encoding="utf-8") == render_report(report),
                    "stored Book 12 Markdown report differs from recomputation")
        else:
            write_json(output, report)
            markdown.write_text(render_report(report), encoding="utf-8")
        print("PASS Book 12 final trend closure: 8/8 primary gates, 470/470 measurements, "
              "87/87 functional tests, 0 invalid/excluded, book-12-final, "
              "performance_conclusion=false")
        print("SUMMARY " + report["summary_sha256"])
        return 0
    except (HarnessError, OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("FAIL Book 12 final trend closure: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
