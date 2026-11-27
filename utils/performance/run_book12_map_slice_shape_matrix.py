#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run Book 12 MX04 map-shape or MX05 slice-shape matrix."""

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
MX04_FAMILY_IDS = (
    "map-int-cardinality", "map-grow-threshold", "map-string-shape",
    "map-float-semantics", "map-wide-key-value",
    "map-interface-polymorphism", "map-collision-corpus",
)
MX05_FAMILY_IDS = (
    "slice-size-class", "slice-copy-overlap", "slice-clear-shape",
)
DEFAULT_MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"
EXPECTED_KEYS = {
    "checksum", "completed", "duration_ns", "allocations", "grow_count",
    "probe_count", "maximum_probe_length", "hash_bytes", "bytes_copied",
    "live_bytes_after_cleanup", "lookup_oracle", "delete_oracle",
    "grow_confirmed", "probe_confirmed",
}
SLICE_EXPECTED_KEYS = {
    "checksum", "completed", "duration_ns", "allocations", "length",
    "capacity", "bytes_processed", "live_objects_at_root_check",
    "live_bytes_after_cleanup", "capacity_oracle", "alias_oracle",
    "root_oracle", "escape_confirmed",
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
    seed = 0xB012D400 ^ sum((index + 1) * ord(character)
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


def parse_observation(completed, process_elapsed_ns, implementation):
    try:
        payload = json.loads(completed.stdout)
    except ValueError:
        raise HarnessError("{} emitted non-JSON output: {}".format(
            implementation, completed.stdout))
    require(isinstance(payload, dict) and set(payload) == EXPECTED_KEYS,
            implementation + " map-shape output keys changed")
    for name in ("checksum", "completed", "duration_ns", "allocations",
                 "grow_count", "probe_count", "maximum_probe_length",
                 "hash_bytes", "bytes_copied", "live_bytes_after_cleanup"):
        require(isinstance(payload[name], int) and payload[name] >= 0,
                implementation + " emitted invalid " + name)
    require(payload["completed"] > 0 and payload["duration_ns"] > 0 and
            payload["lookup_oracle"] is True and
            payload["delete_oracle"] is True,
            implementation + " failed a map semantic oracle")
    if implementation == "lions":
        require(payload["grow_confirmed"] is True and
                payload["probe_confirmed"] is True and
                payload["live_bytes_after_cleanup"] == 0,
                "Lions map diagnostics/cleanup authority changed")
    else:
        require(payload["grow_confirmed"] is False and
                payload["probe_confirmed"] is False,
                "Go unexpectedly claimed public map grow/probe counters")
    payload["process_elapsed_ns"] = process_elapsed_ns
    payload["ns_per_operation"] = payload["duration_ns"] / payload["completed"]
    payload["allocations_per_operation"] = payload["allocations"] / payload["completed"]
    return payload


def command_for(binary, family, dimensions):
    if family == "map-grow-threshold":
        return [binary, family, dimensions["transition"]]
    if family == "map-int-cardinality":
        return [binary, family, dimensions["size"], dimensions["operation"]]
    if family == "map-string-shape":
        return [binary, family, dimensions["size"], dimensions["key"]]
    if family == "map-float-semantics":
        return [binary, family, dimensions["key"], dimensions["operation"]]
    if family == "map-wide-key-value":
        return [binary, family, dimensions["size"], dimensions["shape"]]
    if family == "map-interface-polymorphism":
        return [binary, family, dimensions["size"], dimensions["shape"]]
    return [binary, family, dimensions["size"], dimensions["collision"]]


def sample(binary, family, dimensions, environment, implementation):
    completed, process_elapsed_ns = execute(
        command_for(binary, family, dimensions), environment)
    return parse_observation(completed, process_elapsed_ns, implementation)


def parse_slice_observation(completed, process_elapsed_ns, implementation):
    try:
        payload = json.loads(completed.stdout)
    except ValueError:
        raise HarnessError("{} emitted non-JSON output: {}".format(
            implementation, completed.stdout))
    require(isinstance(payload, dict) and set(payload) == SLICE_EXPECTED_KEYS,
            implementation + " slice-shape output keys changed")
    for name in ("checksum", "completed", "duration_ns", "allocations",
                 "length", "capacity", "bytes_processed",
                 "live_objects_at_root_check", "live_bytes_after_cleanup"):
        require(isinstance(payload[name], int) and payload[name] >= 0,
                implementation + " emitted invalid " + name)
    require(payload["completed"] > 0 and payload["duration_ns"] > 0 and
            payload["length"] > 0 and
            payload["capacity"] >= payload["length"] and
            payload["bytes_processed"] > 0 and
            payload["live_objects_at_root_check"] > 0 and
            payload["capacity_oracle"] is True and
            payload["alias_oracle"] is True and
            payload["root_oracle"] is True,
            implementation + " failed a slice semantic oracle")
    require(payload["escape_confirmed"] is False,
            implementation + " unexpectedly claimed placement authority")
    if implementation == "lions":
        require(payload["live_bytes_after_cleanup"] == 0,
                "Lions slice cleanup authority changed")
    payload["process_elapsed_ns"] = process_elapsed_ns
    payload["ns_per_operation"] = payload["duration_ns"] / payload["completed"]
    payload["allocations_per_operation"] = (
        payload["allocations"] / payload["completed"])
    return payload


def slice_command_for(binary, family, dimensions):
    if family == "slice-size-class":
        return [binary, family, dimensions["operation"], dimensions["bytes"],
                dimensions["element"], dimensions["escape"]]
    if family == "slice-copy-overlap":
        return [binary, family, dimensions["overlap"], dimensions["bytes"],
                dimensions["element"]]
    return [binary, family, dimensions["bytes"], dimensions["element"],
            dimensions["escape"]]


def sample_slice(binary, family, dimensions, environment, implementation):
    completed, process_elapsed_ns = execute(
        slice_command_for(binary, family, dimensions), environment)
    return parse_slice_observation(completed, process_elapsed_ns,
                                   implementation)


def case_slug(case_id):
    return case_id.replace("/", "__").replace(",", "__").replace("=", "-")


def main_run_mx04(arguments):
    manifest_path = repository_path(arguments.manifest, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    families = [family for family in manifest["families"]
                if family["id"] in MX04_FAMILY_IDS]
    require([family["id"] for family in families] == list(MX04_FAMILY_IDS),
            "MX04 map-shape families are missing or reordered")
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
            "MX04 binary/source is missing")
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
    go_binary = artifact / "book12-map-shape-go"
    execute([go, "build", "-trimpath", "-o", go_binary, go_source], go_environment)
    version, _ = execute([go, "version"], go_environment)
    require("go1.24.6" in version.stdout,
            "unexpected Go baseline: " + version.stdout)

    implementations = (
        ("lions", lions, base_environment),
        ("go1.24.6", go_binary, go_environment),
    )
    randomizer = random.Random(0xB012D400)
    summaries = []
    ledger = []
    for case in cases:
        family = case["family"]
        dimensions = case["dimensions"]
        warm = {name: sample(binary, family, dimensions, environment, name)
                for name, binary, environment in implementations}
        for field in ("checksum", "completed", "hash_bytes", "bytes_copied"):
            require(warm["lions"][field] == warm["go1.24.6"][field],
                    "warmup {} mismatch: {}".format(field, case["id"]))
        pairs = []
        for sample_index in range(arguments.samples):
            order = list(implementations)
            randomizer.shuffle(order)
            pair = {"sample": sample_index}
            for name, binary, environment in order:
                pair[name] = sample(binary, family, dimensions, environment, name)
            for field in ("checksum", "completed", "hash_bytes", "bytes_copied"):
                require(pair["lions"][field] == pair["go1.24.6"][field],
                        "{} mismatch: {}".format(field, case["id"]))
            pairs.append(pair)

        ratios = [pair["lions"]["ns_per_operation"] /
                  pair["go1.24.6"]["ns_per_operation"] for pair in pairs]
        ratio = ratio_summary(case["id"], ratios)
        if family in ("map-int-cardinality", "map-grow-threshold"):
            status = "diagnostic"
            reason = ("Go 1.24.6 does not expose a public map grow counter required "
                      "by this family's primary metric")
        elif family == "map-collision-corpus":
            status = "diagnostic"
            reason = ("Go 1.24.6 exposes neither a custom hasher nor public probe "
                      "counts, so exact collision topology cannot be confirmed")
        else:
            passed = ratio["ci95_high"] <= manifest["protocol"][
                "lower_is_better_ci_upper"]
            status = "pass" if passed else "measured-fail"
            reason = "" if passed else "paired internal ns/op CI did not pass"
        result = {
            "schema_id": "lions.performance.book-12-map-shape-case.v1",
            "schema_version": 1,
            "case_id": case["id"], "family": family,
            "dimensions": dimensions,
            "classification": ("shared-host-diagnostic" if status == "diagnostic"
                               else "shared-host-trend"),
            "status": status, "reason": reason,
            "samples_per_implementation": arguments.samples,
            "warmups_per_implementation": 1,
            "checksum": pairs[0]["lions"]["checksum"],
            "checksum_mismatches": 0,
            "completed": pairs[0]["lions"]["completed"],
            "logical_hash_bytes": pairs[0]["lions"]["hash_bytes"],
            "logical_bytes_copied": pairs[0]["lions"]["bytes_copied"],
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
            "lions_map_diagnostics": {
                "grow_count": descriptive([pair["lions"]["grow_count"]
                                            for pair in pairs]),
                "occupied_probe_count": descriptive([
                    pair["lions"]["probe_count"] for pair in pairs]),
                "maximum_probe_length": descriptive([
                    pair["lions"]["maximum_probe_length"] for pair in pairs]),
            },
            "go_map_diagnostics": None,
            "lions_over_go": ratio,
            "lookup_oracle": True, "delete_oracle": True,
            "raw_pairs": pairs,
            "performance_conclusion": False,
        }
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
            "lions_grow_count_median": statistics.median([
                pair["lions"]["grow_count"] for pair in pairs]),
            "lions_probe_count_median": statistics.median([
                pair["lions"]["probe_count"] for pair in pairs]),
            "lions_maximum_probe_length_median": statistics.median([
                pair["lions"]["maximum_probe_length"] for pair in pairs]),
        })

    aggregate = {
        "schema_id": "lions.performance.book-12-map-shape-matrix.v1",
        "schema_version": 1,
        "plan_id": manifest["plan_id"],
        "manifest_sha256": file_sha256(manifest_path),
        "families": list(MX04_FAMILY_IDS),
        "classification": "shared-host-trend-with-map-diagnostic-authority",
        "performance_conclusion": False,
        "samples_per_implementation": arguments.samples,
        "case_count": len(cases), "checksum_mismatches": 0,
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
    print("PASS Book 12 MX04 map-shape matrix: cases={} pass={} measured-fail={} diagnostic={} checksum-mismatches=0".format(
        len(cases), counts["pass"], counts["measured-fail"], counts["diagnostic"]))


def main_run_mx05(arguments):
    manifest_path = repository_path(arguments.manifest, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    families = [family for family in manifest["families"]
                if family["id"] in MX05_FAMILY_IDS]
    require([family["id"] for family in families] == list(MX05_FAMILY_IDS),
            "MX05 slice-shape families are missing or reordered")
    cases = []
    family_by_id = {}
    for family in families:
        family_by_id[family["id"]] = family
        cases.extend(expand_family(family))
    if arguments.case_id:
        selected = set(arguments.case_id)
        cases = [case for case in cases if case["id"] in selected]
        require(len(cases) == len(selected),
                "one or more selected case ids are unknown")
    for case in cases:
        require(arguments.samples >= family_by_id[case["family"]]["min_samples"],
                "sample count is below the matrix floor")

    artifact = repository_path(arguments.artifact_directory,
                               "artifact directory")
    required_root = repository_path(manifest["artifact_root"], "artifact root")
    try:
        relative = artifact.relative_to(required_root)
    except ValueError:
        raise HarnessError("artifact directory escaped the expanded matrix root")
    require(relative.parts,
            "artifact directory cannot equal the expanded matrix root")
    artifact.mkdir(parents=True, exist_ok=True)
    report_path = repository_path(arguments.report, "report")
    ledger_path = repository_path(arguments.results_ledger, "results ledger")
    for label, path in (("report", report_path),
                        ("results ledger", ledger_path)):
        try:
            path.relative_to(artifact)
        except ValueError:
            raise HarnessError(label + " must be inside artifact directory")

    lions = Path(arguments.lions).resolve()
    go = Path(arguments.go).resolve()
    go_source = repository_path(arguments.go_source, "Go source")
    require(lions.is_file() and go.is_file() and go_source.is_file(),
            "MX05 binary/source is missing")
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
    go_binary = artifact / "book12-slice-shape-go"
    execute([go, "build", "-trimpath", "-o", go_binary, go_source],
            go_environment)
    version, _ = execute([go, "version"], go_environment)
    require("go1.24.6" in version.stdout,
            "unexpected Go baseline: " + version.stdout)

    implementations = (
        ("lions", lions, base_environment),
        ("go1.24.6", go_binary, go_environment),
    )
    randomizer = random.Random(0xB012D500)
    summaries = []
    ledger = []
    for case in cases:
        family = case["family"]
        dimensions = case["dimensions"]
        warm = {
            name: sample_slice(binary, family, dimensions, environment, name)
            for name, binary, environment in implementations
        }
        for field in ("checksum", "completed", "length", "bytes_processed"):
            require(warm["lions"][field] == warm["go1.24.6"][field],
                    "warmup {} mismatch: {}".format(field, case["id"]))
        pairs = []
        for sample_index in range(arguments.samples):
            order = list(implementations)
            randomizer.shuffle(order)
            pair = {"sample": sample_index}
            for name, binary, environment in order:
                pair[name] = sample_slice(binary, family, dimensions,
                                          environment, name)
            for field in ("checksum", "completed", "length", "bytes_processed"):
                require(pair["lions"][field] == pair["go1.24.6"][field],
                        "{} mismatch: {}".format(field, case["id"]))
            pairs.append(pair)

        ratios = [pair["lions"]["ns_per_operation"] /
                  pair["go1.24.6"]["ns_per_operation"] for pair in pairs]
        ratio = ratio_summary(case["id"], ratios)
        if family in ("slice-size-class", "slice-clear-shape"):
            status = "diagnostic"
            reason = (
                "provider-level execution cannot prove compiler escape placement; "
                "the escape axis therefore has no strict cross-compiler authority")
        else:
            passed = ratio["ci95_high"] <= manifest["protocol"][
                "lower_is_better_ci_upper"]
            status = "pass" if passed else "measured-fail"
            reason = "" if passed else "paired internal ns/op CI did not pass"
        result = {
            "schema_id": "lions.performance.book-12-slice-shape-case.v1",
            "schema_version": 1,
            "case_id": case["id"], "family": family,
            "dimensions": dimensions,
            "classification": ("shared-host-diagnostic"
                               if status == "diagnostic"
                               else "shared-host-trend"),
            "status": status, "reason": reason,
            "samples_per_implementation": arguments.samples,
            "warmups_per_implementation": 1,
            "checksum": pairs[0]["lions"]["checksum"],
            "checksum_mismatches": 0,
            "completed": pairs[0]["lions"]["completed"],
            "logical_bytes_processed": pairs[0]["lions"]["bytes_processed"],
            "ns_per_operation": {
                "lions": descriptive([pair["lions"]["ns_per_operation"]
                                      for pair in pairs]),
                "go1.24.6": descriptive([
                    pair["go1.24.6"]["ns_per_operation"] for pair in pairs]),
            },
            "allocations_per_operation": {
                "lions": descriptive([
                    pair["lions"]["allocations_per_operation"]
                    for pair in pairs]),
                "go1.24.6": descriptive([
                    pair["go1.24.6"]["allocations_per_operation"]
                    for pair in pairs]),
            },
            "capacity": {
                "lions": descriptive([pair["lions"]["capacity"]
                                      for pair in pairs]),
                "go1.24.6": descriptive([pair["go1.24.6"]["capacity"]
                                         for pair in pairs]),
            },
            "live_objects_at_root_check": {
                "lions": descriptive([
                    pair["lions"]["live_objects_at_root_check"]
                    for pair in pairs]),
                "go1.24.6": descriptive([
                    pair["go1.24.6"]["live_objects_at_root_check"]
                    for pair in pairs]),
            },
            "process_elapsed_ns": {
                "lions": descriptive([pair["lions"]["process_elapsed_ns"]
                                      for pair in pairs]),
                "go1.24.6": descriptive([
                    pair["go1.24.6"]["process_elapsed_ns"] for pair in pairs]),
            },
            "lions_over_go": ratio,
            "capacity_oracle": True, "alias_oracle": True,
            "root_oracle": True, "escape_placement_authority": False,
            "raw_pairs": pairs,
            "performance_conclusion": False,
        }
        result_path = artifact / "cases" / (case_slug(case["id"]) + ".json")
        write_json(result_path, result)
        ledger.append({
            "case_id": case["id"], "status": status, "reason": reason,
            "result_path": str(result_path.relative_to(REPO_ROOT)),
        })
        summaries.append({
            "case_id": case["id"], "family": family, "status": status,
            "ratio_median": ratio["median"],
            "ratio_ci95_low": ratio["ci95_low"],
            "ratio_ci95_high": ratio["ci95_high"],
            "logical_bytes_processed": pairs[0]["lions"]["bytes_processed"],
            "lions_capacity_median": statistics.median([
                pair["lions"]["capacity"] for pair in pairs]),
            "go_capacity_median": statistics.median([
                pair["go1.24.6"]["capacity"] for pair in pairs]),
            "lions_allocations_per_operation_median": statistics.median([
                pair["lions"]["allocations_per_operation"]
                for pair in pairs]),
            "go_allocations_per_operation_median": statistics.median([
                pair["go1.24.6"]["allocations_per_operation"]
                for pair in pairs]),
        })

    aggregate = {
        "schema_id": "lions.performance.book-12-slice-shape-matrix.v1",
        "schema_version": 1,
        "plan_id": manifest["plan_id"],
        "manifest_sha256": file_sha256(manifest_path),
        "families": list(MX05_FAMILY_IDS),
        "classification":
            "shared-host-trend-with-provider-and-placement-diagnostics",
        "performance_conclusion": False,
        "samples_per_implementation": arguments.samples,
        "case_count": len(cases), "checksum_mismatches": 0,
        "summaries": summaries,
        "environment": {
            "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(),
            "go_version": version.stdout.strip(),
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
    print("PASS Book 12 MX05 slice-shape matrix: cases={} pass={} measured-fail={} diagnostic={} checksum-mismatches=0".format(
        len(cases), counts["pass"], counts["measured-fail"],
        counts["diagnostic"]))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--describe", action="store_true")
    parser.add_argument("--lions")
    parser.add_argument("--go")
    parser.add_argument("--go-source")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--artifact-directory")
    parser.add_argument("--report")
    parser.add_argument("--results-ledger")
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--case-id", action="append")
    parser.add_argument("--work-package", choices=("MX04", "MX05"),
                        default="MX04")
    return parser.parse_args()


def main():
    arguments = parse_args()
    if arguments.describe:
        print(json.dumps({
            "plan_id": PLAN_ID,
            "families": list(MX04_FAMILY_IDS + MX05_FAMILY_IDS),
        }, sort_keys=True))
        return 0
    try:
        for name in ("lions", "go", "go_source", "artifact_directory", "report",
                     "results_ledger"):
            require(getattr(arguments, name) is not None, "--{} is required".format(
                name.replace("_", "-")))
        if arguments.work_package == "MX04":
            main_run_mx04(arguments)
        else:
            main_run_mx05(arguments)
        return 0
    except (HarnessError, OSError, ValueError, subprocess.TimeoutExpired,
            json.JSONDecodeError) as error:
        print("FAIL Book 12 {} map/slice-shape matrix: {}".format(
            arguments.work_package, error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
