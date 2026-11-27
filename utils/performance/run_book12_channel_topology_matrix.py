#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the Book 12 MX01 MPMC channel topology/payload paired matrix."""

import argparse
import json
import os
import platform
import random
import subprocess
import sys
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, write_json
from run_book12_expanded_matrix import expand_family, validate_manifest
from run_book12_scheduler_scaling_matrix import (
    descriptive,
    execute,
    parse_observation,
    ratio_summary,
    repository_path,
)


PLAN_ID = "book-12-expanded-matrix-v1"
FAMILY_ID = "channel-topology"
DEFAULT_MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"


def require(condition, message):
    if not condition:
        raise HarnessError(message)


def worker_count(topology):
    peers = {"1x1": 1, "4x4": 4, "8x8": 8}[topology]
    return min(8, peers * 2), peers * 2


def sample(binary, dimensions, environment):
    _, expected_completed = worker_count(dimensions["topology"])
    completed, elapsed = execute([
        binary, FAMILY_ID, dimensions["topology"], dimensions["capacity"],
        dimensions["payload"],
    ], environment)
    return parse_observation(completed, elapsed, expected_completed)


def case_slug(case_id):
    return case_id.replace("/", "__").replace(",", "__").replace("=", "-")


def run(arguments):
    manifest_path = repository_path(arguments.manifest, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    families = [family for family in manifest["families"] if family["id"] == FAMILY_ID]
    require(len(families) == 1, "channel-topology family is missing")
    cases = expand_family(families[0])
    if arguments.case_id:
        selected = set(arguments.case_id)
        cases = [case for case in cases if case["id"] in selected]
        require(len(cases) == len(selected), "one or more selected case ids are unknown")
    require(arguments.samples >= families[0]["min_samples"],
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
            "channel topology binary/source is missing")
    compiler_tmp = artifact / "compiler-tmp"
    go_cache = artifact / "go-build-cache"
    go_path = artifact / "go-path"
    for directory in (compiler_tmp, go_cache, go_path, artifact / "cases"):
        directory.mkdir(parents=True, exist_ok=True)
    lions_environment = os.environ.copy()
    lions_environment["TMPDIR"] = str(compiler_tmp)
    go_environment = lions_environment.copy()
    go_environment.update({
        "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
        "GO111MODULE": "off", "CGO_ENABLED": "0", "GOCACHE": str(go_cache),
        "GOPATH": str(go_path),
    })
    go_binary = artifact / "book12-channel-topology-go"
    execute([go, "build", "-trimpath", "-o", go_binary, go_source], go_environment)
    version, _ = execute([go, "version"], go_environment)
    require("go1.24.6" in version.stdout, "unexpected Go baseline: " + version.stdout)
    implementations = (
        ("lions", lions, lions_environment),
        ("go1.24.6", go_binary, go_environment),
    )

    randomizer = random.Random(0xB012A201)
    summaries = []
    ledger = []
    for case in cases:
        dimensions = case["dimensions"]
        warm = {name: sample(binary, dimensions, environment)
                for name, binary, environment in implementations}
        require(warm["lions"]["checksum"] == warm["go1.24.6"]["checksum"],
                "warmup checksum mismatch: " + case["id"])
        pairs = []
        for sample_index in range(arguments.samples):
            order = list(implementations)
            randomizer.shuffle(order)
            pair = {"sample": sample_index}
            for name, binary, environment in order:
                pair[name] = sample(binary, dimensions, environment)
            require(pair["lions"]["checksum"] == pair["go1.24.6"]["checksum"],
                    "checksum mismatch: " + case["id"])
            pairs.append(pair)
        ratios = [pair["lions"]["elapsed_ns"] / pair["go1.24.6"]["elapsed_ns"]
                  for pair in pairs]
        ratio = ratio_summary(case["id"], ratios)
        p_count, _ = worker_count(dimensions["topology"])
        activation_sets = [pair["lions"]["activations_by_worker"] for pair in pairs]
        require(all(len(item) == p_count for item in activation_sets),
                "Lions worker activation vector has the wrong width")
        fairness_samples = []
        for activations in activation_sets:
            maximum = max(activations)
            fairness_samples.append(min(activations) / maximum if maximum else 0.0)
        fairness = descriptive(fairness_samples)
        fairness_passed = fairness["median"] > 0.0
        passed = ratio["ci95_high"] <= manifest["protocol"][
            "lower_is_better_ci_upper"] and fairness_passed
        status = "pass" if passed else "measured-fail"
        reason = "" if passed else "paired CI or worker fairness gate did not pass"
        result = {
            "schema_id": "lions.performance.book-12-channel-topology-case.v1",
            "schema_version": 1,
            "case_id": case["id"],
            "dimensions": dimensions,
            "classification": "shared-host-trend",
            "status": status,
            "reason": reason,
            "samples_per_implementation": arguments.samples,
            "warmups_per_implementation": 1,
            "messages_per_sample": 65536,
            "checksum": pairs[0]["lions"]["checksum"],
            "checksum_mismatches": 0,
            "elapsed_ns": {
                "lions": descriptive([pair["lions"]["elapsed_ns"] for pair in pairs]),
                "go1.24.6": descriptive([
                    pair["go1.24.6"]["elapsed_ns"] for pair in pairs]),
            },
            "lions_over_go": ratio,
            "lions_worker_fairness_min_over_max": fairness,
            "fairness_passed": fairness_passed,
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
            "case_id": case["id"], "status": status,
            "ratio_median": ratio["median"], "ratio_ci95_low": ratio["ci95_low"],
            "ratio_ci95_high": ratio["ci95_high"],
            "fairness_median": fairness["median"],
        })

    write_json(report_path, {
        "schema_id": "lions.performance.book-12-channel-topology-matrix.v1",
        "schema_version": 1,
        "plan_id": manifest["plan_id"],
        "manifest_sha256": file_sha256(manifest_path),
        "family": FAMILY_ID,
        "classification": "shared-host-trend",
        "performance_conclusion": False,
        "samples_per_implementation": arguments.samples,
        "case_count": len(cases),
        "messages_per_sample": 65536,
        "checksum_mismatches": 0,
        "summaries": summaries,
        "environment": {
            "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(), "go_version": version.stdout.strip(),
            "lions_binary_sha256": file_sha256(lions),
            "go_binary_sha256": file_sha256(go_binary),
            "go_source_sha256": file_sha256(go_source),
        },
    })
    write_json(ledger_path, {
        "schema_id": "lions.performance.book-12-expanded-results.v1",
        "schema_version": 1,
        "manifest_sha256": file_sha256(manifest_path),
        "results": ledger,
    })
    passed = sum(item["status"] == "pass" for item in summaries)
    print("PASS Book 12 channel topology matrix: cases={} pass={} measured-fail={} checksum-mismatches=0".format(
        len(cases), passed, len(cases) - passed))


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
    return parser.parse_args()


def main():
    arguments = parse_args()
    if arguments.describe:
        print(json.dumps({"plan_id": PLAN_ID, "families": [FAMILY_ID]}, sort_keys=True))
        return 0
    try:
        for name in ("lions", "go", "go_source", "artifact_directory", "report",
                     "results_ledger"):
            require(getattr(arguments, name) is not None, "--{} is required".format(
                name.replace("_", "-")))
        run(arguments)
        return 0
    except (HarnessError, OSError, ValueError, subprocess.TimeoutExpired,
            json.JSONDecodeError) as error:
        print("FAIL Book 12 channel topology matrix: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
