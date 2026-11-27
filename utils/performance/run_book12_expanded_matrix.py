#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Inventory and aggregate the Book 12 expanded benchmark matrix.

This is deliberately an inventory/contract runner first.  Family-specific
benchmark runners append result records later; omitted rows remain ``planned``
and can never silently turn into a completed matrix.
"""

import argparse
import copy
import itertools
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, object_sha256, write_json

sys.path.insert(0, str(REPO_ROOT / "utils/quality"))
from schema_subset import validate_instance


DEFAULT_MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"
DEFAULT_OUTPUT = (
    REPO_ROOT
    / "out/book-12-optimization/matrix-expansion-20260909/MX00/report.json"
)
REPORT_SCHEMA = (
    REPO_ROOT
    / "config/quality/schemas/book-12-expanded-matrix-report-v1.schema.json"
)
EXPECTED_WORK_PACKAGES = tuple("MX{:02d}".format(index) for index in range(1, 9))
RESULT_STATUSES = (
    "planned", "pass", "measured-fail", "diagnostic", "deferred", "invalid"
)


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


def require_exact_keys(value, expected, label):
    require(isinstance(value, dict), label + " must be an object")
    actual = set(value)
    expected = set(expected)
    require(actual == expected, "{} keys mismatch: missing={} extra={}".format(
        label, sorted(expected - actual), sorted(actual - expected)))


def validate_manifest(manifest):
    require_exact_keys(manifest, (
        "schema_id", "schema_version", "plan_id", "status", "artifact_root",
        "go_baseline", "protocol", "allowed_result_statuses", "seed_evidence",
        "families",
    ), "manifest")
    require(manifest["schema_id"] ==
            "lions.performance.book-12-expanded-matrix-plan.v1",
            "unexpected manifest schema_id")
    require(manifest["schema_version"] == 1, "unexpected manifest schema_version")
    require(manifest["plan_id"] == "book-12-expanded-matrix-v1",
            "unexpected manifest plan_id")
    require(manifest["status"] in ("in-progress", "completed"),
            "invalid manifest status")
    artifact_root = repository_path(manifest["artifact_root"], "artifact_root")
    require(str(artifact_root.relative_to(REPO_ROOT)).startswith(
        "out/book-12-optimization/"), "artifact_root must be under out/book-12-optimization")

    baseline = manifest["go_baseline"]
    require_exact_keys(baseline, ("version", "revision"), "go_baseline")
    require(baseline["version"] == "go1.24.6", "Go baseline version changed")
    require(baseline["revision"] == "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
            "Go baseline revision changed")

    protocol = manifest["protocol"]
    require_exact_keys(protocol, (
        "classification", "micro_samples", "process_samples",
        "bootstrap_resamples", "confidence_level", "lower_is_better_ci_upper",
        "higher_is_better_ci_lower", "performance_conclusion",
    ), "protocol")
    require(protocol["classification"] == "shared-host-trend",
            "expanded matrix must remain shared-host-trend")
    require(protocol["micro_samples"] >= 15 and protocol["process_samples"] >= 20,
            "sample floors were weakened")
    require(protocol["bootstrap_resamples"] == 10000 and
            protocol["confidence_level"] == 0.95,
            "statistical protocol changed")
    require(abs(protocol["lower_is_better_ci_upper"] - (1.0 / 1.30)) < 1e-15 and
            protocol["higher_is_better_ci_lower"] == 1.30,
            "strong target changed")
    require(protocol["performance_conclusion"] is False,
            "shared-host matrix cannot make a performance conclusion")
    require(manifest["allowed_result_statuses"] == list(RESULT_STATUSES),
            "result statuses changed")

    evidence_ids = []
    for index, item in enumerate(manifest["seed_evidence"]):
        label = "seed_evidence[{}]".format(index)
        require_exact_keys(item, ("id", "path", "expected_schema_id", "role"), label)
        for key in ("id", "path", "expected_schema_id", "role"):
            require(isinstance(item[key], str) and item[key], label + "." + key)
        repository_path(item["path"], label + ".path")
        evidence_ids.append(item["id"])
    require(len(evidence_ids) == 5 and len(set(evidence_ids)) == 5,
            "exactly five unique seed evidence records are required")

    family_ids = []
    work_packages = set()
    for index, family in enumerate(manifest["families"]):
        label = "families[{}]".format(index)
        required = {
            "id", "work_package", "equivalence", "initial_status", "min_samples",
            "primary_metrics", "axes", "runner",
        }
        allowed = required | {"defer_reason"}
        require(isinstance(family, dict), label + " must be an object")
        require(required <= set(family) and not (set(family) - allowed),
                label + " has missing or unknown keys")
        require(family["work_package"] in EXPECTED_WORK_PACKAGES,
                label + " has an unknown work package")
        require(family["initial_status"] in ("planned", "deferred"),
                label + " initial status must be planned/deferred")
        if family["initial_status"] == "deferred":
            require(bool(family.get("defer_reason")), label + " needs defer_reason")
        else:
            require("defer_reason" not in family, label + " planned row has defer_reason")
        require(isinstance(family["min_samples"], int) and family["min_samples"] >= 1,
                label + " min_samples is invalid")
        require(isinstance(family["primary_metrics"], list) and
                family["primary_metrics"] and
                all(isinstance(item, str) and item for item in family["primary_metrics"]),
                label + " primary_metrics is invalid")
        require(isinstance(family["axes"], dict) and family["axes"],
                label + " axes must be non-empty")
        for axis, values in family["axes"].items():
            require(isinstance(axis, str) and axis and isinstance(values, list) and values,
                    label + " has an invalid axis")
            require(all(isinstance(value, str) and value for value in values),
                    label + " axis values must be non-empty strings")
            require(len(values) == len(set(values)), label + " has duplicate axis values")
        require(isinstance(family["runner"], str) and
                family["runner"].startswith("utils/performance/") and
                family["runner"].endswith(".py"), label + " runner is invalid")
        family_ids.append(family["id"])
        work_packages.add(family["work_package"])
    require(len(family_ids) == 30 and len(set(family_ids)) == 30,
            "exactly 30 unique matrix families are required")
    require(work_packages == set(EXPECTED_WORK_PACKAGES),
            "MX01-MX08 must all be represented")


def expand_family(family):
    axis_names = sorted(family["axes"])
    cases = []
    for values in itertools.product(*(family["axes"][name] for name in axis_names)):
        dimensions = dict(zip(axis_names, values))
        suffix = ",".join("{}={}".format(name, dimensions[name]) for name in axis_names)
        cases.append({
            "id": family["id"] + "/" + suffix,
            "family": family["id"],
            "work_package": family["work_package"],
            "dimensions": dimensions,
            "equivalence": family["equivalence"],
            "min_samples": family["min_samples"],
            "primary_metrics": family["primary_metrics"],
            "status": family["initial_status"],
            "reason": family.get("defer_reason", ""),
            "result_sha256": "",
        })
    return cases


def load_results(paths, manifest_sha256):
    if not paths:
        return {}
    result_index = {}
    for path_index, raw_path in enumerate(paths):
        path = repository_path(raw_path, "results")
        payload = load_json(path)
        label_prefix = "results_file[{}]".format(path_index)
        require_exact_keys(payload, (
            "schema_id", "schema_version", "manifest_sha256", "results"), label_prefix)
        require(payload["schema_id"] == "lions.performance.book-12-expanded-results.v1" and
                payload["schema_version"] == 1, "invalid results schema")
        require(payload["manifest_sha256"] == manifest_sha256,
                "results were produced from a different manifest")
        for index, result in enumerate(payload["results"]):
            label = "{}.results[{}]".format(label_prefix, index)
            require_exact_keys(result, ("case_id", "status", "reason", "result_path"), label)
            require(result["status"] in RESULT_STATUSES[1:],
                    label + " cannot retain planned status")
            require(result["case_id"] not in result_index,
                    label + " duplicates a case across result ledgers")
            result_path = repository_path(result["result_path"], label + ".result_path")
            require(result_path.is_file(), label + " result_path is missing")
            result_index[result["case_id"]] = {
                "status": result["status"],
                "reason": result["reason"],
                "result_sha256": file_sha256(result_path),
            }
    return result_index


def read_text_or(path, fallback):
    try:
        value = path.read_text(encoding="utf-8").strip()
        return value if value else fallback
    except (OSError, UnicodeError):
        return fallback


def detected_go_version():
    try:
        return subprocess.check_output(
            ["go", "version"], universal_newlines=True, stderr=subprocess.STDOUT
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def host_inventory():
    node_root = Path("/sys/devices/system/node")
    numa_nodes = len([
        path for path in node_root.glob("node*")
        if path.name[4:].isdigit()
    ]) if node_root.is_dir() else 0
    return {
        "machine": platform.machine() or "unknown",
        "system": platform.system() or "unknown",
        "release": platform.release() or "unknown",
        "logical_cpus": os.cpu_count() or 1,
        "numa_nodes": numa_nodes,
        "perf_path": shutil.which("perf") or "",
        "perf_event_paranoid": read_text_or(
            Path("/proc/sys/kernel/perf_event_paranoid"), "unavailable"),
    }


def runner_families(path):
    if not path.is_file():
        return set()
    try:
        completed = subprocess.run(
            [sys.executable, "-B", str(path), "--describe"],
            cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=10, check=False,
        )
        if completed.returncode != 0:
            return set()
        payload = json.loads(completed.stdout)
        if payload.get("plan_id") != "book-12-expanded-matrix-v1":
            return set()
        families = payload.get("families")
        if not isinstance(families, list) or not all(
                isinstance(item, str) and item for item in families):
            return set()
        return set(families)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return set()


def build_report(manifest_path, results_path=None):
    manifest_path = repository_path(manifest_path, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    manifest_digest = file_sha256(manifest_path)
    result_index = load_results(results_path, manifest_digest)

    seed_evidence = []
    for item in manifest["seed_evidence"]:
        path = repository_path(item["path"], "seed evidence")
        require(path.is_file(), "seed evidence is missing: " + item["path"])
        payload = load_json(path)
        require(payload.get("schema_id") == item["expected_schema_id"],
                "seed evidence schema changed: " + item["id"])
        seed_evidence.append({
            "id": item["id"],
            "path": item["path"],
            "sha256": file_sha256(path),
            "schema_id": payload["schema_id"],
            "role": item["role"],
            "present": True,
        })

    cases = []
    families = []
    runner_support = {}
    for family in manifest["families"]:
        expanded = expand_family(family)
        runner_path = repository_path(family["runner"], "runner")
        if family["runner"] not in runner_support:
            runner_support[family["runner"]] = runner_families(runner_path)
        supported = family["id"] in runner_support[family["runner"]]
        families.append({
            "id": family["id"],
            "work_package": family["work_package"],
            "equivalence": family["equivalence"],
            "initial_status": family["initial_status"],
            "min_samples": family["min_samples"],
            "case_count": len(expanded),
            "runner": family["runner"],
            "runner_present": supported,
            "primary_metrics": family["primary_metrics"],
        })
        for case in expanded:
            if case["id"] in result_index:
                case.update(result_index.pop(case["id"]))
            cases.append(case)
    require(not result_index, "results contain unknown cases: " +
            ", ".join(sorted(result_index)[:5]))
    case_ids = [case["id"] for case in cases]
    require(len(case_ids) == len(set(case_ids)), "expanded case ids are not unique")

    counts = {status: 0 for status in RESULT_STATUSES}
    for case in cases:
        counts[case["status"]] += 1
    missing_runners = sum(not family["runner_present"] for family in families)
    coverage_complete = counts["planned"] == 0 and counts["invalid"] == 0 and missing_runners == 0
    if manifest["status"] == "completed":
        require(coverage_complete, "completed manifest still has planned/invalid/missing runner rows")

    report = {
        "schema_id": "lions.performance.book-12-expanded-matrix-report.v1",
        "schema_version": 1,
        "report_id": "book-12-expanded-matrix-v1",
        "plan": {
            "id": manifest["plan_id"],
            "path": str(manifest_path.relative_to(REPO_ROOT)),
            "sha256": manifest_digest,
            "artifact_root": manifest["artifact_root"],
            "status": manifest["status"],
        },
        "target": "x86_64-unknown-linux-gnu",
        "go_baseline": {
            "version": manifest["go_baseline"]["version"],
            "revision": manifest["go_baseline"]["revision"],
            "detected_version": detected_go_version(),
        },
        "host": host_inventory(),
        "authority": {
            "classification": manifest["protocol"]["classification"],
            "book24_replay_required": True,
            "performance_conclusion_allowed": False,
        },
        "seed_evidence": seed_evidence,
        "families": families,
        "cases": cases,
        "summary": {
            "work_packages": len(set(family["work_package"] for family in families)),
            "families": len(families),
            "cases": len(cases),
            "planned": counts["planned"],
            "pass": counts["pass"],
            "measured_fail": counts["measured-fail"],
            "diagnostic": counts["diagnostic"],
            "deferred": counts["deferred"],
            "invalid": counts["invalid"],
            "missing_runners": missing_runners,
            "seed_evidence_missing": 0,
        },
        "coverage_complete": coverage_complete,
        "performance_conclusion": False,
    }
    report["summary_sha256"] = object_sha256(report)
    validate_report(report, manifest)
    return report


def validate_report(report, manifest):
    validate_instance(report, load_json(REPORT_SCHEMA))
    digest_input = copy.deepcopy(report)
    stored_digest = digest_input.pop("summary_sha256")
    require(stored_digest == object_sha256(digest_input), "report summary digest changed")

    expected_cases = []
    family_counts = {}
    for family in manifest["families"]:
        expanded = expand_family(family)
        expected_cases.extend(case["id"] for case in expanded)
        family_counts[family["id"]] = len(expanded)
    actual_cases = [case["id"] for case in report["cases"]]
    require(actual_cases == expected_cases, "report does not contain the exact expanded case inventory")
    require(len(actual_cases) == len(set(actual_cases)), "report case ids are duplicated")

    actual_family_ids = [family["id"] for family in report["families"]]
    require(actual_family_ids == [family["id"] for family in manifest["families"]],
            "report family order/inventory changed")
    for family in report["families"]:
        require(family["case_count"] == family_counts[family["id"]],
                "family case_count changed: " + family["id"])

    counts = {status: 0 for status in RESULT_STATUSES}
    for case in report["cases"]:
        counts[case["status"]] += 1
        if case["status"] in ("pass", "measured-fail", "diagnostic", "invalid"):
            require(bool(case["result_sha256"]),
                    "measured/invalid case lacks result digest: " + case["id"])
        if case["status"] == "deferred":
            require(bool(case["reason"]), "deferred case lacks a reason: " + case["id"])
    summary = report["summary"]
    require(summary["cases"] == len(report["cases"]), "case summary changed")
    require(summary["families"] == len(report["families"]), "family summary changed")
    require(summary["planned"] == counts["planned"] and
            summary["pass"] == counts["pass"] and
            summary["measured_fail"] == counts["measured-fail"] and
            summary["diagnostic"] == counts["diagnostic"] and
            summary["deferred"] == counts["deferred"] and
            summary["invalid"] == counts["invalid"], "status summary changed")
    expected_complete = counts["planned"] == 0 and counts["invalid"] == 0 and \
        summary["missing_runners"] == 0
    require(report["coverage_complete"] == expected_complete,
            "coverage_complete disagrees with row/runner status")
    require(report["performance_conclusion"] is False,
            "shared-host report cannot make a performance conclusion")


def schema_self_test():
    manifest = load_json(DEFAULT_MANIFEST)
    report = build_report(DEFAULT_MANIFEST)
    mutations = []

    def mutate(label, callback):
        value = copy.deepcopy(report)
        callback(value)
        mutations.append((label, value))

    mutate("schema-id", lambda value: value.update({"schema_id": "wrong"}))
    mutate("drop-case", lambda value: value["cases"].pop())
    mutate("duplicate-case", lambda value: value["cases"].__setitem__(
        1, copy.deepcopy(value["cases"][0])))
    mutate("case-status", lambda value: value["cases"][0].update({"status": "unknown"}))
    mutate("case-count", lambda value: value["summary"].update({"cases": 1}))
    mutate("family-count", lambda value: value["families"][0].update({"case_count": 1}))
    mutate("coverage-complete", lambda value: value.update({"coverage_complete": True}))
    mutate("performance-conclusion", lambda value: value.update({"performance_conclusion": True}))
    mutate("plan-digest", lambda value: value["plan"].update({"sha256": "0" * 64}))
    mutate("seed-digest", lambda value: value["seed_evidence"][0].update({"sha256": "0" * 64}))
    mutate("summary-digest", lambda value: value.update({"summary_sha256": "0" * 64}))
    mutate("work-packages", lambda value: value["summary"].update({"work_packages": 7}))

    rejected = 0
    for label, mutation in mutations:
        try:
            validate_report(mutation, manifest)
        except (HarnessError, ValueError):
            rejected += 1
        else:
            raise HarnessError("schema self-test accepted invalid mutation: " + label)
    print("PASS Book 12 expanded matrix report contract: {} invalid mutations rejected".format(
        rejected))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--results", type=Path, action="append")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--complete", action="store_true")
    parser.add_argument("--schema-self-test", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        if args.schema_self_test:
            schema_self_test()
            return 0
        report = build_report(args.manifest, args.results)
        if args.complete:
            require(report["coverage_complete"], "expanded matrix is not complete")
        output = repository_path(args.output, "output")
        if args.check:
            require(output.is_file(), "report does not exist: " + str(output))
            existing = load_json(output)
            validate_report(existing, load_json(repository_path(args.manifest, "manifest")))
            require(existing == report, "expanded matrix report is stale")
        else:
            write_json(output, report)
        print("PASS Book 12 expanded matrix inventory: families={} cases={} planned={} deferred={} missing_runners={} complete={}".format(
            report["summary"]["families"], report["summary"]["cases"],
            report["summary"]["planned"], report["summary"]["deferred"],
            report["summary"]["missing_runners"], str(report["coverage_complete"]).lower()))
        return 0
    except (HarnessError, ValueError, OSError, json.JSONDecodeError) as error:
        print("ERROR: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
