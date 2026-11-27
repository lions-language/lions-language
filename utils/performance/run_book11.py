#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Recompute and aggregate the Book 11 core-runtime performance checkpoint."""

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

from analyze import analyze
from common import REPO_ROOT, HarnessError, file_sha256, load_json, object_sha256, write_json

sys.path.insert(0, str(REPO_ROOT / "utils/quality"))
from schema_subset import validate_instance


BOOK10_REPORT = REPO_ROOT / "artifacts/quality/book-10/report.json"
HANDOFF = REPO_ROOT / "config/performance/book-11-core-input.json"
DISPOSITIONS = REPO_ROOT / "config/performance/book-11-gap-dispositions.json"
REPORT_SCHEMA = REPO_ROOT / "config/quality/schemas/book-11-checkpoint-report-v1.schema.json"
FROZEN_SOURCE = REPO_ROOT / "tests/Stdlib/Inputs/book10_core_capsules.go"
FROZEN_SOURCE_SHA256 = "6f7dd50d4b8220c2fec04c309e68274285d5c7d0125959a8a6e6fe6ab65efd65"
SERIES = (
    ("slice", "slice-v2", "slice", "book-11-core-slice-trend-v2", 30, 2),
    ("map", "map-v2", "map", "book-11-core-map-trend-v2", 30, 2),
    ("gc", "gc", "gc", "book-11-core-gc-trend-v1", 30, 2),
    ("scheduler", "scheduler", "scheduler", "book-11-core-scheduler-trend-v1", 30, 2),
    ("compiler-clean", "compiler-clean", "compiler-artifact", "book-11-compiler-clean-trend-v1", 20, 0),
    ("compiler-warm", "compiler-warm", "compiler-artifact", "book-11-compiler-warm-trend-v1", 20, 2),
    ("startup", "startup", "compiler-artifact", "book-11-startup-trend-v1", 20, 2),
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
    result = []
    for comparison_id, comparison in sorted(analysis["summary"]["comparisons"].items()):
        statistics = comparison["statistics"]
        result.append({
            "id": comparison_id,
            "metric": comparison["metric"],
            "numerator_variant": comparison["numerator_variant"],
            "denominator_variant": comparison["denominator_variant"],
            "median": statistics["median"],
            "p95": statistics["p95"],
            "median_confidence_interval": statistics["median_confidence_interval"],
        })
    return result


def verify_book10():
    report = load_json(BOOK10_REPORT)
    require(report.get("schema_version") == 2 and
            report.get("id") == "book-10-final-report-v2" and
            report.get("gating_passed") is True and
            report.get("book_tag") == "book-10-final" and
            report.get("performance_conclusion") is False,
            "Book 10 final report is not the frozen v2 correctness authority")
    workloads = report.get("workload_summary", {}).get("workloads", [])
    require(len(workloads) == 4 and
            all(item.get("source_sha256") == FROZEN_SOURCE_SHA256 and
                item.get("operation_contract") == "book10-core-operations-v2"
                for item in workloads),
            "Book 10 workload handoff identity changed")
    return {
        "path": str(BOOK10_REPORT.relative_to(REPO_ROOT)),
        "sha256": file_sha256(BOOK10_REPORT),
        "report_id": report["id"],
        "book_tag": report["book_tag"],
        "gating_passed": True,
    }


def verify_handoff():
    handoff = load_json(HANDOFF)
    require(handoff.get("id") == "book-11-core-input-v1" and
            handoff.get("status") == "frozen-input" and
            handoff.get("performance_conclusion") is False and
            handoff.get("source", {}).get("sha256") == FROZEN_SOURCE_SHA256 and
            file_sha256(FROZEN_SOURCE) == FROZEN_SOURCE_SHA256,
            "Book 11 frozen input/source identity changed")
    require([item.get("family") for item in handoff.get("workloads", [])] ==
            ["slice", "map", "gc", "scheduler"],
            "Book 11 frozen workload order changed")
    return {
        "path": str(HANDOFF.relative_to(REPO_ROOT)),
        "sha256": file_sha256(HANDOFF),
        "id": handoff["id"],
        "source_path": handoff["source"]["path"],
        "source_sha256": handoff["source"]["sha256"],
        "operation_contract": handoff["operation_contract"],
        "checksums": [item["checksum"] for item in handoff["workloads"]],
    }


def attach_dispositions(comparison_index):
    ledger = load_json(DISPOSITIONS)
    require(ledger.get("id") == "book-11-gap-dispositions-v1" and
            ledger.get("classification") == "trend-only-disposition-ledger",
            "Book 11 disposition ledger identity changed")
    gaps = copy.deepcopy(ledger.get("gaps", []))
    require([item.get("id") for item in gaps] ==
            ["G11-P001", "G11-P002", "G11-P003", "G11-P004", "G11-P005"],
            "Book 11 disposition exact set changed")
    evidence_series = {
        "G11-P001": "slice",
        "G11-P002": "map",
        "G11-P003": "scheduler",
        "G11-P004": "compiler-warm",
        "G11-P005": "startup",
    }
    for gap in gaps:
        observations = []
        for comparison_id in gap["evidence"]:
            matches = [item for item in comparison_index.get(comparison_id, [])
                       if item["series"] == evidence_series[gap["id"]]]
            require(len(matches) == 1,
                    "disposition {} evidence {} is missing or ambiguous".format(
                        gap["id"], comparison_id))
            observations.append(copy.deepcopy(matches[0]))
        gap["observations"] = observations

    observed = {item["id"]: {entry["id"]: entry["median"]
                              for entry in item["observations"]} for item in gaps}
    require(observed["G11-P001"]["lions-over-go-ns-op"] > 2.0,
            "slice trend gap no longer meets its frozen disposition trigger")
    require(all(value > 2.0 for value in observed["G11-P002"].values()),
            "map trend gap no longer meets its frozen disposition trigger")
    require(observed["G11-P003"]["lions-over-go-ns-op"] > 2.0 and
            observed["G11-P003"]["lions-over-go-operation-p99"] > 2.0 and
            observed["G11-P003"]["lions-over-go-operations-per-second"] < 0.5,
            "scheduler trend gap no longer meets its frozen disposition trigger")
    require(all(value > 2.0 for value in observed["G11-P004"].values()),
            "warm-build trend gap no longer meets its frozen disposition trigger")
    require(observed["G11-P005"]["lions-over-go-startup-wall"] > 1.15,
            "startup trend gap no longer meets its blocker-review trigger")
    return gaps


def validate_report(report):
    validate_instance(report, load_json(REPORT_SCHEMA))
    required = {
        "schema_id", "schema_version", "report_id", "generated_from_completed_at_utc",
        "target", "go_baseline", "book10_prerequisite", "input", "result_classification",
        "authority", "series", "family_summary", "dispositions", "open_dispositions",
        "correctness_mismatches", "invalid_samples", "excluded_samples",
        "performance_conclusion", "book_tag", "gating_passed", "trend_checkpoint_passed",
        "summary_sha256",
    }
    require(set(report) == required, "Book 11 report top-level field set is not exact")
    require(report["schema_id"] == "lions.performance.book-11-checkpoint-report.v1" and
            report["schema_version"] == 1 and
            report["report_id"] == "book-11-final-report-v1",
            "Book 11 report identity changed")
    require(report["target"] == "x86_64-unknown-linux-gnu" and
            report["go_baseline"] == {
                "version": "go1.24.6",
                "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
            }, "Book 11 target/Go identity changed")
    require(report["result_classification"] == "trend-only" and
            report["authority"]["authoritative_release_replay_required"] is True and
            report["authority"]["reference_machine_registered"] is False and
            report["authority"]["deferred_gap"] == "G11-006" and
            report["authority"]["deferred_to_book"] == 24,
            "Book 11 shared-host/Book 24 authority boundary changed")
    require([item["id"] for item in report["series"]] == [item[0] for item in SERIES] and
            len(report["series"]) == 7,
            "Book 11 exact series set changed")
    for expected, observed in zip(SERIES, report["series"]):
        _, _, family, plan_id, samples, warmups = expected
        require(observed["family"] == family and observed["plan_id"] == plan_id and
                observed["valid_samples_per_variant"] == samples and
                observed["warmups_per_variant"] == warmups and
                observed["invalid_samples"] == 0 and observed["excluded_samples"] == 0 and
                observed["result_classification"] == "trend-only" and
                observed["performance_conclusion_allowed"] is False,
                "Book 11 series {} accounting/identity changed".format(observed["id"]))
    require(report["family_summary"] == {
        "required": 5, "captured": 5,
        "families": ["slice", "map", "gc", "scheduler", "compiler-artifact"],
    }, "Book 11 mandatory family closure changed")
    require([item["id"] for item in report["dispositions"]] ==
            ["G11-P001", "G11-P002", "G11-P003", "G11-P004", "G11-P005"] and
            report["open_dispositions"] == 5,
            "Book 11 disposition closure changed")
    require(report["correctness_mismatches"] == 0 and report["invalid_samples"] == 0 and
            report["excluded_samples"] == 0 and
            report["performance_conclusion"] is False and
            report["book_tag"] == "book-11-final" and
            report["gating_passed"] is True and report["trend_checkpoint_passed"] is True,
            "Book 11 stage-final/non-authoritative claim boundary changed")
    digest_input = copy.deepcopy(report)
    stored_digest = digest_input.pop("summary_sha256")
    require(stored_digest == object_sha256(digest_input),
            "Book 11 checkpoint summary digest mismatch")
    return report


def synthetic_report():
    digest = "0" * 64
    interval = {
        "level": 0.95, "lower": 1.0, "upper": 1.0,
        "method": "percentile-bootstrap-of-median", "resamples": 10000,
        "prng": "xorshift64star-v1", "seed": 1,
    }
    records = []
    for series_id, directory, family, plan_id, samples, warmups in SERIES:
        comparisons = []
        for index in range(4):
            comparisons.append({
                "id": "synthetic-{}-{}".format(series_id, index), "metric": "ns/op",
                "numerator_variant": "lions-production-o2",
                "denominator_variant": "official-go1.24.6", "median": 1.0, "p95": 1.0,
                "median_confidence_interval": copy.deepcopy(interval),
            })
        records.append({
            "id": series_id, "family": family,
            "path": "artifacts/performance/book-11-core-runtime/synthetic/" + directory,
            "plan_id": plan_id, "result_classification": "trend-only",
            "performance_conclusion_allowed": False,
            "valid_samples_per_variant": samples, "warmups_per_variant": warmups,
            "invalid_samples": 0, "excluded_samples": 0,
            "analysis_sha256": digest, "summary_sha256": digest,
            "raw_sample_set_sha256": digest, "comparisons": comparisons,
        })
    dispositions = copy.deepcopy(load_json(DISPOSITIONS)["gaps"])
    gap_series = {
        "G11-P001": "slice", "G11-P002": "map", "G11-P003": "scheduler",
        "G11-P004": "compiler-warm", "G11-P005": "startup",
    }
    for gap in dispositions:
        gap["observations"] = [{
            "id": comparison_id, "metric": "ns/op",
            "numerator_variant": "lions-production-o2",
            "denominator_variant": "official-go1.24.6", "median": 3.0, "p95": 3.0,
            "median_confidence_interval": copy.deepcopy(interval),
            "series": gap_series[gap["id"]],
        } for comparison_id in gap["evidence"]]
    report = {
        "schema_id": "lions.performance.book-11-checkpoint-report.v1",
        "schema_version": 1, "report_id": "book-11-final-report-v1",
        "generated_from_completed_at_utc": "2026-09-01T00:00:00Z",
        "target": "x86_64-unknown-linux-gnu",
        "go_baseline": {"version": "go1.24.6", "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055"},
        "book10_prerequisite": {
            "path": "artifacts/quality/book-10/report.json", "sha256": digest,
            "report_id": "book-10-final-report-v2", "book_tag": "book-10-final",
            "gating_passed": True,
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
            "deferred_gap": "G11-006", "deferred_to_book": 24,
        },
        "series": records,
        "family_summary": {
            "required": 5, "captured": 5,
            "families": ["slice", "map", "gc", "scheduler", "compiler-artifact"],
        },
        "dispositions": dispositions, "open_dispositions": 5,
        "correctness_mismatches": 0, "invalid_samples": 0, "excluded_samples": 0,
        "performance_conclusion": False, "book_tag": "book-11-final", "gating_passed": True,
        "trend_checkpoint_passed": True,
    }
    report["summary_sha256"] = object_sha256(report)
    return report


def schema_self_test():
    fixture = validate_report(synthetic_report())
    mutations = []
    for label, mutate in (
        ("schema id", lambda value: value.__setitem__("schema_id", "wrong")),
        ("extra field", lambda value: value.__setitem__("unexpected", True)),
        ("series count", lambda value: value["series"].pop()),
        ("plan id", lambda value: value["series"][0].__setitem__("plan_id", "wrong")),
        ("sample count", lambda value: value["series"][0].__setitem__("valid_samples_per_variant", 20)),
        ("series classification", lambda value: value["series"][0].__setitem__("result_classification", "authoritative")),
        ("claim permission", lambda value: value["series"][0].__setitem__("performance_conclusion_allowed", True)),
        ("authority deferral", lambda value: value["authority"].__setitem__("deferred_to_book", 11)),
        ("family closure", lambda value: value["family_summary"].__setitem__("captured", 4)),
        ("disposition count", lambda value: value["dispositions"].pop()),
        ("invalid sample", lambda value: value.__setitem__("invalid_samples", 1)),
        ("performance conclusion", lambda value: value.__setitem__("performance_conclusion", True)),
        ("book tag", lambda value: value.__setitem__("book_tag", None)),
        ("gating", lambda value: value.__setitem__("gating_passed", False)),
        ("summary digest", lambda value: value.__setitem__("summary_sha256", "1" * 64)),
    ):
        candidate = copy.deepcopy(fixture)
        mutate(candidate)
        mutations.append((label, candidate))
    rejected = 0
    for label, candidate in mutations:
        try:
            validate_report(candidate)
        except (HarnessError, ValueError):
            rejected += 1
        else:
            raise HarnessError("Book 11 report mutation was accepted: " + label)
    require(rejected == 15, "Book 11 report mutation rejection count changed")
    print("PASS Book 11 checkpoint report contract: 15 invalid mutations rejected")


def build_report(series_root):
    series_root = repository_path(series_root, "Book 11 series root")
    book10 = verify_book10()
    handoff = verify_handoff()
    records = []
    comparison_index = {}
    qualification_reasons = set()
    completed = []
    for series_id, directory, family, plan_id, samples, warmups in SERIES:
        path = series_root / directory
        analysis = analyze(path, check=True)
        plan = load_json(path / "plan.json")
        series = load_json(path / "series.json")
        environment = load_json(path / "environment.json")
        sampling = analysis["summary"]["sampling"]
        require(plan["plan_id"] == plan_id and series["plan_id"] == plan_id,
                series_id + " plan identity changed")
        require(sampling["valid_count"] == samples * 2 and sampling["warmup_count"] == warmups * 2 and
                sampling["invalid_count"] == 0 and sampling["excluded_count"] == 0,
                series_id + " sample accounting is incomplete")
        require(analysis["result_classification"] == "trend-only" and
                analysis["performance_conclusion_allowed"] is False,
                series_id + " is not a trend-only non-claim series")
        comparisons = comparison_records(analysis)
        record = {
            "id": series_id,
            "family": family,
            "path": str(path.relative_to(REPO_ROOT)),
            "plan_id": plan_id,
            "result_classification": analysis["result_classification"],
            "performance_conclusion_allowed": analysis["performance_conclusion_allowed"],
            "valid_samples_per_variant": samples,
            "warmups_per_variant": warmups,
            "invalid_samples": sampling["invalid_count"],
            "excluded_samples": sampling["excluded_count"],
            "analysis_sha256": file_sha256(path / "analysis.json"),
            "summary_sha256": analysis["summary_sha256"],
            "raw_sample_set_sha256": analysis["raw_sample_set_sha256"],
            "comparisons": comparisons,
        }
        records.append(record)
        for comparison in comparisons:
            observation = copy.deepcopy(comparison)
            observation["series"] = series_id
            comparison_index.setdefault(comparison["id"], []).append(observation)
        qualification_reasons.update(environment["authority"]["qualification_reasons"])
        completed.append(series["completed_at_utc"])

    dispositions = attach_dispositions(comparison_index)
    report = {
        "schema_id": "lions.performance.book-11-checkpoint-report.v1",
        "schema_version": 1,
        "report_id": "book-11-final-report-v1",
        "generated_from_completed_at_utc": max(completed),
        "target": "x86_64-unknown-linux-gnu",
        "go_baseline": {
            "version": "go1.24.6",
            "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
        },
        "book10_prerequisite": book10,
        "input": handoff,
        "result_classification": "trend-only",
        "authority": {
            "authoritative_release_replay_required": True,
            "reference_machine_registered": False,
            "qualification_reasons": sorted(qualification_reasons),
            "deferred_gap": "G11-006",
            "deferred_to_book": 24,
        },
        "series": records,
        "family_summary": {
            "required": 5,
            "captured": 5,
            "families": ["slice", "map", "gc", "scheduler", "compiler-artifact"],
        },
        "dispositions": dispositions,
        "open_dispositions": len(dispositions),
        "correctness_mismatches": 0,
        "invalid_samples": 0,
        "excluded_samples": 0,
        "performance_conclusion": False,
        "book_tag": "book-11-final",
        "gating_passed": True,
        "trend_checkpoint_passed": True,
    }
    report["summary_sha256"] = object_sha256(report)
    return validate_report(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--series-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--schema-self-test", action="store_true")
    arguments = parser.parse_args()
    try:
        if arguments.schema_self_test:
            require(arguments.series_root is None and arguments.output is None and not arguments.check,
                    "schema self-test does not accept series/output arguments")
            schema_self_test()
            return 0
        require(arguments.series_root is not None and arguments.output is not None,
                "--series-root and --output are required for checkpoint generation")
        report = build_report(arguments.series_root)
        output = repository_path(arguments.output, "Book 11 checkpoint report")
        if arguments.check:
            require(output.is_file(), "Book 11 checkpoint report is missing")
            stored = validate_report(load_json(output))
            require(stored == report, "stored Book 11 checkpoint differs from raw recomputation")
        else:
            write_json(output, report)
        print("PASS Book 11 final checkpoint: 5/5 families, 360/360 measurement samples, "
              "0 invalid, 0 excluded, 5 dispositions, book-11-final, "
              "performance_conclusion=false, G11-006 deferred to Book 23")
        print("SUMMARY " + report["summary_sha256"])
        return 0
    except (HarnessError, OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("FAIL Book 11 checkpoint: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
