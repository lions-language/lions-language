#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run Book 12 MX02/MX03 GC shape and lifecycle matrices."""

import argparse
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, write_json
from run_book12_expanded_matrix import expand_family, validate_manifest


PLAN_ID = "book-12-expanded-matrix-v1"
MX02_FAMILY_IDS = ("pointer-map-active-gc", "pointer-slice-active-gc")
MX03_FAMILY_IDS = ("automatic-gc", "concurrent-gc-mutation", "gc-assist-pressure")
FAMILY_IDS = MX02_FAMILY_IDS + MX03_FAMILY_IDS
DEFAULT_MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"
EXPECTED_MX02_KEYS = {
    "checksum", "completed", "duration_ns", "allocations",
    "operation_collections", "live_objects_at_root_check",
    "live_bytes_after_cleanup", "finalizers", "phase_confirmed",
    "root_oracle", "finalizer_oracle", "alias_oracle",
}
EXPECTED_MX03_KEYS = {
    "checksum", "completed", "mutator_wall_ns", "allocations",
    "collection_count", "concurrent_cycles", "assist_count",
    "assist_time_ns", "pause_p99_ns", "live_objects_at_root_check",
    "live_bytes_after_cleanup", "root_oracle", "phase_confirmed",
    "assist_confirmed",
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


def execute(command, environment, timeout=180):
    started = time.perf_counter_ns()
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(REPO_ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False,
    )
    elapsed_ns = time.perf_counter_ns() - started
    if completed.returncode != 0:
        raise HarnessError("command failed ({}):\n{}{}".format(
            " ".join(str(item) for item in command), completed.stdout,
            completed.stderr))
    return completed, elapsed_ns


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(math.floor(position))
    high = int(math.ceil(position))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def descriptive(values):
    return {
        "median": statistics.median(values),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
        "max": max(values),
    }


def ratio_summary(case_id, values):
    seed = 0xB012B200 ^ sum((index + 1) * ord(character)
                            for index, character in enumerate(case_id))
    rng = random.Random(seed)
    bootstrap = [statistics.median(rng.choices(values, k=len(values)))
                 for _ in range(10000)]
    return {
        "median": statistics.median(values),
        "p95": percentile(values, 0.95),
        "ci95_low": percentile(bootstrap, 0.025),
        "ci95_high": percentile(bootstrap, 0.975),
        "bootstrap_resamples": 10000,
        "seed": seed,
    }


def parse_observation(completed, process_elapsed_ns, family, dimensions,
                      implementation):
    try:
        payload = json.loads(completed.stdout)
    except ValueError:
        raise HarnessError("{} emitted non-JSON output: {}".format(
            implementation, completed.stdout))
    expected_keys = (EXPECTED_MX02_KEYS if family in MX02_FAMILY_IDS
                     else EXPECTED_MX03_KEYS)
    require(isinstance(payload, dict) and set(payload) == expected_keys,
            implementation + " GC output keys changed")
    if family not in MX02_FAMILY_IDS:
        return parse_lifecycle_observation(
            payload, process_elapsed_ns, family, implementation)
    for name in ("checksum", "completed", "duration_ns", "allocations",
                 "operation_collections", "live_objects_at_root_check",
                 "live_bytes_after_cleanup", "finalizers"):
        require(isinstance(payload[name], int) and payload[name] >= 0,
                implementation + " emitted invalid " + name)
    require(payload["completed"] > 0 and payload["duration_ns"] > 0,
            implementation + " completed no measured work")
    require(payload["finalizers"] == 2 and payload["root_oracle"] is True and
            payload["finalizer_oracle"] is True and
            payload["alias_oracle"] is True,
            implementation + " failed a GC/root/finalizer/alias oracle")
    mark_active = dimensions["gc"] == "mark-active"
    if implementation == "lions":
        require(payload["phase_confirmed"] is True,
                "Lions did not confirm its explicit collector phase")
        require(payload["operation_collections"] == (1 if mark_active else 0),
                "Lions operation collection count changed")
        require(payload["live_bytes_after_cleanup"] == 0,
                "Lions retained managed bytes after cleanup")
    else:
        require(payload["phase_confirmed"] is (not mark_active),
                "Go public phase-control classification changed")
        require((not mark_active and payload["operation_collections"] == 0) or
                (mark_active and payload["operation_collections"] >= 1),
                "Go did not complete the requested GC-cycle overlap")
    payload["process_elapsed_ns"] = process_elapsed_ns
    payload["ns_per_operation"] = payload["duration_ns"] / payload["completed"]
    payload["allocations_per_operation"] = payload["allocations"] / payload["completed"]
    payload["family"] = family
    return payload


def parse_lifecycle_observation(payload, process_elapsed_ns, family,
                                implementation):
    for name in ("checksum", "completed", "mutator_wall_ns", "allocations",
                 "collection_count", "concurrent_cycles", "assist_count",
                 "assist_time_ns", "pause_p99_ns",
                 "live_objects_at_root_check", "live_bytes_after_cleanup"):
        require(isinstance(payload[name], int) and payload[name] >= 0,
                implementation + " emitted invalid " + name)
    require(payload["completed"] > 0 and payload["mutator_wall_ns"] > 0 and
            payload["pause_p99_ns"] > 0 and payload["root_oracle"] is True,
            implementation + " failed a lifecycle work/root oracle")
    require(payload["collection_count"] > 0,
            implementation + " completed no operation GC cycle")
    if implementation == "lions":
        require(payload["phase_confirmed"] is True and
                payload["assist_confirmed"] is True,
                "Lions lifecycle phase/assist counters are not authoritative")
        require(payload["live_bytes_after_cleanup"] == 0,
                "Lions retained managed bytes after lifecycle cleanup")
        if family == "automatic-gc":
            require(payload["concurrent_cycles"] == 0 and
                    payload["assist_count"] == 0 and
                    payload["assist_time_ns"] == 0,
                    "Lions automatic STW collector mode changed")
        elif family == "concurrent-gc-mutation":
            require(payload["collection_count"] == 1 and
                    payload["concurrent_cycles"] == 1 and
                    payload["assist_count"] > 0 and
                    payload["assist_time_ns"] == 0,
                    "Lions explicit concurrent mutation accounting changed")
        else:
            require(payload["concurrent_cycles"] > 0 and
                    payload["assist_count"] > 0 and
                    payload["assist_time_ns"] > 0,
                    "Lions automatic assist pressure did not exercise assists")
    else:
        require(payload["assist_confirmed"] is False,
                "Go unexpectedly claimed a public assist counter")
        require(payload["phase_confirmed"] is (family == "automatic-gc"),
                "Go lifecycle authority classification changed")
    payload["process_elapsed_ns"] = process_elapsed_ns
    payload["ns_per_operation"] = (
        payload["mutator_wall_ns"] / payload["completed"])
    payload["throughput_operations_per_second"] = (
        payload["completed"] * 1000000000.0 / payload["mutator_wall_ns"])
    payload["allocations_per_operation"] = (
        payload["allocations"] / payload["completed"])
    payload["family"] = family
    return payload


def command_for(binary, family, dimensions):
    if family == "pointer-map-active-gc":
        return [binary, family, dimensions["key"], dimensions["value"],
                dimensions["gc"]]
    if family == "pointer-slice-active-gc":
        return [binary, family, dimensions["operation"], dimensions["gc"]]
    if family == "automatic-gc":
        return [binary, family, dimensions["allocators"], dimensions["live_set"]]
    if family == "concurrent-gc-mutation":
        return [binary, family, dimensions["allocators"], dimensions["live_set"],
                dimensions["mutation"]]
    return [binary, family, dimensions["allocators"], dimensions["pressure"]]


def sample(binary, family, dimensions, environment, implementation):
    completed, process_elapsed_ns = execute(
        command_for(binary, family, dimensions), environment)
    return parse_observation(completed, process_elapsed_ns, family, dimensions,
                             implementation)


def case_slug(case_id):
    return case_id.replace("/", "__").replace(",", "__").replace("=", "-")


def main_run(arguments):
    manifest_path = repository_path(arguments.manifest, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    selected_family_ids = (MX02_FAMILY_IDS if arguments.work_package == "MX02"
                           else MX03_FAMILY_IDS)
    families = [family for family in manifest["families"]
                if family["id"] in selected_family_ids]
    require([family["id"] for family in families] == list(selected_family_ids),
            arguments.work_package + " GC families are missing or reordered")
    cases = []
    family_by_id = {}
    for family in families:
        family_by_id[family["id"]] = family
        cases.extend(expand_family(family))
    if arguments.case_id:
        selected = set(arguments.case_id)
        cases = [case for case in cases if case["id"] in selected]
        require(len(cases) == len(selected), "one or more selected case ids are unknown")
    for case in cases:
        require(arguments.samples >= family_by_id[case["family"]]["min_samples"],
                "sample count is below the matrix floor")

    artifact = repository_path(arguments.artifact_directory, "artifact directory")
    required_root = repository_path(manifest["artifact_root"], "artifact root")
    try:
        relative = artifact.relative_to(required_root)
    except ValueError:
        raise HarnessError("artifact directory escaped the expanded matrix root")
    require(relative.parts, "artifact directory cannot equal the expanded matrix root")
    artifact.mkdir(parents=True, exist_ok=True)
    report_path = repository_path(arguments.report, "report")
    ledger_path = repository_path(arguments.results_ledger, "results ledger")
    for label, path in (("report", report_path), ("results ledger", ledger_path)):
        try:
            path.relative_to(artifact)
        except ValueError:
            raise HarnessError(label + " must be inside artifact directory")

    lions = Path(arguments.lions).resolve()
    go = Path(arguments.go).resolve()
    go_source = repository_path(arguments.go_source, "Go source")
    require(lions.is_file() and go.is_file() and go_source.is_file(),
            "MX02 binary/source is missing")
    compiler_tmp = artifact / "compiler-tmp"
    go_cache = artifact / "go-build-cache"
    go_path = artifact / "go-path"
    for directory in (compiler_tmp, go_cache, go_path, artifact / "cases"):
        directory.mkdir(parents=True, exist_ok=True)
    base_environment = os.environ.copy()
    base_environment["TMPDIR"] = str(compiler_tmp)
    go_environment = base_environment.copy()
    go_environment.update({
        "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
        "GO111MODULE": "off", "CGO_ENABLED": "0", "GOCACHE": str(go_cache),
        "GOPATH": str(go_path),
    })
    go_binary = artifact / "book12-gc-shape-go"
    execute([go, "build", "-trimpath", "-o", go_binary, go_source], go_environment)
    version, _ = execute([go, "version"], go_environment)
    require("go1.24.6" in version.stdout,
            "unexpected Go baseline: " + version.stdout)

    implementations = (
        ("lions", lions, base_environment),
        ("go1.24.6", go_binary, go_environment),
    )
    randomizer = random.Random(0xB012B200)
    summaries = []
    ledger = []
    for case in cases:
        family = case["family"]
        dimensions = case["dimensions"]
        warm = {name: sample(binary, family, dimensions, environment, name)
                for name, binary, environment in implementations}
        require(warm["lions"]["checksum"] == warm["go1.24.6"]["checksum"] and
                warm["lions"]["completed"] == warm["go1.24.6"]["completed"],
                "warmup checksum/completion mismatch: " + case["id"])
        pairs = []
        for sample_index in range(arguments.samples):
            order = list(implementations)
            randomizer.shuffle(order)
            pair = {"sample": sample_index}
            for name, binary, environment in order:
                pair[name] = sample(binary, family, dimensions, environment, name)
            require(pair["lions"]["checksum"] == pair["go1.24.6"]["checksum"] and
                    pair["lions"]["completed"] == pair["go1.24.6"]["completed"],
                    "checksum/completion mismatch: " + case["id"])
            pairs.append(pair)

        ratios = [pair["lions"]["ns_per_operation"] /
                  pair["go1.24.6"]["ns_per_operation"] for pair in pairs]
        ratio = ratio_summary(case["id"], ratios)
        if family in MX02_FAMILY_IDS and dimensions["gc"] == "mark-active":
            status = "diagnostic"
            reason = ("Go 1.24.6 completed a GC cycle requested concurrently with the "
                      "workload, but its public runtime cannot prove exact active-mark "
                      "overlap")
        elif family in ("concurrent-gc-mutation", "gc-assist-pressure"):
            status = "diagnostic"
            reason = ("Go 1.24.6 public runtime exposes neither an exact active-mark "
                      "phase oracle nor mutator assist count/time counters")
        else:
            passed = ratio["ci95_high"] <= manifest["protocol"][
                "lower_is_better_ci_upper"]
            status = "pass" if passed else "measured-fail"
            reason = "" if passed else "paired internal ns/op CI did not pass"
        result = {
            "schema_id": ("lions.performance.book-12-gc-shape-case.v1"
                          if family in MX02_FAMILY_IDS else
                          "lions.performance.book-12-gc-lifecycle-case.v1"),
            "schema_version": 1,
            "case_id": case["id"],
            "family": family,
            "dimensions": dimensions,
            "classification": ("shared-host-diagnostic" if status == "diagnostic"
                               else "shared-host-trend"),
            "status": status,
            "reason": reason,
            "samples_per_implementation": arguments.samples,
            "warmups_per_implementation": 1,
            "checksum": pairs[0]["lions"]["checksum"],
            "checksum_mismatches": 0,
            "completed": pairs[0]["lions"]["completed"],
            "ns_per_operation": {
                "lions": descriptive([pair["lions"]["ns_per_operation"]
                                      for pair in pairs]),
                "go1.24.6": descriptive([pair["go1.24.6"]["ns_per_operation"]
                                         for pair in pairs]),
            },
            "allocations_per_operation": {
                "lions": descriptive([pair["lions"]["allocations_per_operation"]
                                      for pair in pairs]),
                "go1.24.6": descriptive([
                    pair["go1.24.6"]["allocations_per_operation"]
                    for pair in pairs]),
            },
            "process_elapsed_ns": {
                "lions": descriptive([pair["lions"]["process_elapsed_ns"]
                                      for pair in pairs]),
                "go1.24.6": descriptive([pair["go1.24.6"]["process_elapsed_ns"]
                                         for pair in pairs]),
            },
            "lions_over_go": ratio,
            "lions_phase_confirmed": True,
            "go_exact_phase_confirmed": (
                dimensions["gc"] == "idle" if family in MX02_FAMILY_IDS
                else family == "automatic-gc"),
            "root_oracle": True,
            "raw_pairs": pairs,
            "performance_conclusion": False,
        }
        if family in MX02_FAMILY_IDS:
            result.update({"finalizer_oracle": True, "alias_oracle": True})
        else:
            result.update({
                "throughput_operations_per_second": {
                    "lions": descriptive([
                        pair["lions"]["throughput_operations_per_second"]
                        for pair in pairs]),
                    "go1.24.6": descriptive([
                        pair["go1.24.6"]["throughput_operations_per_second"]
                        for pair in pairs]),
                },
                "pause_p99_ns": {
                    "lions": descriptive([pair["lions"]["pause_p99_ns"]
                                           for pair in pairs]),
                    "go1.24.6": descriptive([pair["go1.24.6"]["pause_p99_ns"]
                                              for pair in pairs]),
                },
                "collection_count": {
                    "lions": descriptive([pair["lions"]["collection_count"]
                                           for pair in pairs]),
                    "go1.24.6": descriptive([pair["go1.24.6"]["collection_count"]
                                              for pair in pairs]),
                },
                "assist_count": {
                    "lions": descriptive([pair["lions"]["assist_count"]
                                           for pair in pairs]),
                    "go1.24.6": None,
                },
                "assist_time_ns": {
                    "lions": descriptive([pair["lions"]["assist_time_ns"]
                                           for pair in pairs]),
                    "go1.24.6": None,
                },
                "lions_assist_confirmed": True,
                "go_assist_confirmed": False,
            })
        result_path = artifact / "cases" / (case_slug(case["id"]) + ".json")
        write_json(result_path, result)
        ledger.append({
            "case_id": case["id"], "status": status, "reason": reason,
            "result_path": str(result_path.relative_to(REPO_ROOT)),
        })
        summaries.append({
            "case_id": case["id"], "family": family, "status": status,
            "ratio_median": ratio["median"], "ratio_ci95_low": ratio["ci95_low"],
            "ratio_ci95_high": ratio["ci95_high"],
            "lions_allocations_per_operation_median": statistics.median([
                pair["lions"]["allocations_per_operation"] for pair in pairs]),
            "go_allocations_per_operation_median": statistics.median([
                pair["go1.24.6"]["allocations_per_operation"] for pair in pairs]),
        })
        if family not in MX02_FAMILY_IDS:
            summaries[-1].update({
                "lions_pause_p99_ns_median": statistics.median([
                    pair["lions"]["pause_p99_ns"] for pair in pairs]),
                "go_pause_p99_ns_median": statistics.median([
                    pair["go1.24.6"]["pause_p99_ns"] for pair in pairs]),
                "lions_collection_count_median": statistics.median([
                    pair["lions"]["collection_count"] for pair in pairs]),
                "go_collection_count_median": statistics.median([
                    pair["go1.24.6"]["collection_count"] for pair in pairs]),
                "lions_assist_count_median": statistics.median([
                    pair["lions"]["assist_count"] for pair in pairs]),
                "lions_assist_time_ns_median": statistics.median([
                    pair["lions"]["assist_time_ns"] for pair in pairs]),
            })

    aggregate = {
        "schema_id": ("lions.performance.book-12-gc-shape-matrix.v1"
                      if arguments.work_package == "MX02" else
                      "lions.performance.book-12-gc-lifecycle-matrix.v1"),
        "schema_version": 1,
        "plan_id": manifest["plan_id"],
        "manifest_sha256": file_sha256(manifest_path),
        "families": list(selected_family_ids),
        "classification": "shared-host-trend-with-gc-authority-diagnostics",
        "performance_conclusion": False,
        "samples_per_implementation": arguments.samples,
        "case_count": len(cases),
        "checksum_mismatches": 0,
        "summaries": summaries,
        "environment": {
            "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(), "go_version": version.stdout.strip(),
            "lions_binary_sha256": file_sha256(lions),
            "go_binary_sha256": file_sha256(go_binary),
            "go_source_sha256": file_sha256(go_source),
        },
    }
    write_json(report_path, aggregate)
    write_json(ledger_path, {
        "schema_id": "lions.performance.book-12-expanded-results.v1",
        "schema_version": 1,
        "manifest_sha256": file_sha256(manifest_path),
        "results": ledger,
    })
    counts = {status: sum(item["status"] == status for item in summaries)
              for status in ("pass", "measured-fail", "diagnostic")}
    print("PASS Book 12 {} GC matrix: cases={} pass={} measured-fail={} diagnostic={} checksum-mismatches=0".format(
        arguments.work_package, len(cases), counts["pass"],
        counts["measured-fail"], counts["diagnostic"]))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--describe", action="store_true")
    parser.add_argument("--work-package", choices=("MX02", "MX03"), default="MX02")
    parser.add_argument("--lions")
    parser.add_argument("--go")
    parser.add_argument("--go-source")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--artifact-directory")
    parser.add_argument("--report")
    parser.add_argument("--results-ledger")
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--case-id", action="append")
    return parser.parse_args()


def main():
    arguments = parse_args()
    if arguments.describe:
        print(json.dumps({"plan_id": PLAN_ID, "families": list(FAMILY_IDS)},
                         sort_keys=True))
        return 0
    try:
        for name in ("lions", "go", "go_source", "artifact_directory", "report",
                     "results_ledger"):
            require(getattr(arguments, name) is not None, "--{} is required".format(
                name.replace("_", "-")))
        main_run(arguments)
        return 0
    except (HarnessError, OSError, ValueError, subprocess.TimeoutExpired,
            json.JSONDecodeError) as error:
        print("FAIL Book 12 MX02 GC-shape matrix: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
