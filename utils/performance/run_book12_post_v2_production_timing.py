#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Measure the five Book 12 post-v2 R4 production capabilities against Go."""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SCENARIOS = (
    # Keep each timed region comfortably above process/clock noise.  These
    # counts do not change the kernels or input sizes; they only amortize the
    # fresh-process harness used for the paired comparison.
    ("map-hint", 64, 4096),
    ("pointer-slice-make", 64, 131072),
    ("interface-slice-make", 64, 32768),
    ("nested-map-container", 64, 32768),
    ("nested-slice-container", 64, 131072),
)
RESULT = re.compile(
    r"RESULT (\S+) (\d+) (\d+) (\d+) (\d+) (\d+) ([0-9]+(?:\.[0-9]+)?)")


class GateError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise GateError(message)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def input_file(value, label):
    path = Path(value).resolve()
    require(path.is_file(), "{} is missing: {}".format(label, path))
    return path


def output_directory(value):
    path = Path(value).resolve()
    output_root = (REPO_ROOT / "out").resolve()
    require(path != output_root and output_root in path.parents,
            "artifact directory must be a child of repository out/")
    return path


def execute(command, environment, timeout=180):
    started = time.perf_counter_ns()
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(REPO_ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False)
    elapsed_ns = time.perf_counter_ns() - started
    if completed.returncode != 0:
        raise GateError("command failed ({}):\n{}{}".format(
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


def ratio_summary(identifier, values):
    seed = 0xB012F400 ^ sum((index + 1) * ord(character)
                            for index, character in enumerate(identifier))
    generator = random.Random(seed)
    bootstrap = [statistics.median(generator.choices(values, k=len(values)))
                 for _ in range(10000)]
    return {
        "median": statistics.median(values),
        "ci95_low": percentile(bootstrap, 0.025),
        "ci95_high": percentile(bootstrap, 0.975),
        "bootstrap_resamples": 10000,
        "seed": seed,
    }


def parse_result(binary, scenario, size, iterations, environment):
    completed, process_elapsed_ns = execute(
        [binary, scenario, size, iterations], environment)
    match = RESULT.fullmatch(completed.stdout.strip())
    require(match is not None, "result protocol mismatch: " + completed.stdout)
    require(match.group(1) == scenario and int(match.group(2)) == size and
            int(match.group(3)) == iterations,
            "result identity mismatch for " + scenario)
    elapsed_ns = int(match.group(6))
    require(elapsed_ns > 0, "zero internal duration for " + scenario)
    return {
        "checksum": int(match.group(4)),
        "allocations": int(match.group(5)),
        "elapsed_ns": elapsed_ns,
        "ns_per_operation": float(match.group(7)),
        "process_elapsed_ns": process_elapsed_ns,
        "startup_overhead_ns": max(0, process_elapsed_ns - elapsed_ns),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lions-binary", required=True)
    parser.add_argument("--capability-report", required=True)
    parser.add_argument("--map-hint-source", required=True)
    parser.add_argument("--pointer-slice-source", required=True)
    parser.add_argument("--interface-slice-source", required=True)
    parser.add_argument("--nested-map-source", required=True)
    parser.add_argument("--nested-slice-source", required=True)
    parser.add_argument("--go-adapter", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--samples", type=int, default=20)
    arguments = parser.parse_args()

    try:
        require(arguments.samples >= 15, "at least 15 paired samples are required")
        lions_binary = input_file(arguments.lions_binary, "Lions binary")
        capability_report = input_file(arguments.capability_report, "capability report")
        go = input_file(arguments.go, "Go tool")
        adapter = input_file(arguments.go_adapter, "Go adapter")
        source_arguments = (
            ("map_hint_source", "map hint source"),
            ("pointer_slice_source", "pointer slice source"),
            ("interface_slice_source", "interface slice source"),
            ("nested_map_source", "nested map source"),
            ("nested_slice_source", "nested slice source"),
        )
        sources = [input_file(getattr(arguments, name), label)
                   for name, label in source_arguments]
        capability = json.loads(capability_report.read_text(encoding="utf-8"))
        require(capability.get("capability_gaps") == 0 and
                capability.get("pass_count") == 5,
                "R4 capability gate is not closed")
        require(capability["environment"]["binary_sha256"] == sha256(lions_binary),
                "Lions binary no longer matches the capability report")

        artifact = output_directory(arguments.artifact_directory)
        report = Path(arguments.report).resolve()
        require(report.parent == artifact, "report must be inside artifact directory")
        if artifact.exists():
            shutil.rmtree(str(artifact))
        artifact.mkdir(parents=True)
        compiler_tmp = artifact / "compiler-tmp"
        go_cache = artifact / "go-build-cache"
        go_path = artifact / "go-path"
        go_tmp = artifact / "go-tmp"
        for directory in (compiler_tmp, go_cache, go_path, go_tmp):
            directory.mkdir()
        environment = os.environ.copy()
        environment.update({"LC_ALL": "C", "TZ": "UTC", "TMPDIR": str(compiler_tmp)})
        go_environment = environment.copy()
        go_environment.update({
            "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
            "GO111MODULE": "off", "CGO_ENABLED": "0", "GOMAXPROCS": "1",
            "GOCACHE": str(go_cache), "GOPATH": str(go_path),
            "GOTMPDIR": str(go_tmp),
        })
        go_version = execute([go, "version"], go_environment)[0].stdout.strip()
        require("go1.24.6" in go_version, "unexpected Go baseline: " + go_version)

        generated = artifact / "book12-post-v2-capabilities-go.go"
        bodies = []
        for source in sources:
            text = source.read_text(encoding="utf-8")
            marker = "package coveragematrix"
            require(text.count(marker) == 1,
                    "source package declaration changed: " + str(source))
            bodies.append(text.split(marker, 1)[1].lstrip())
        generated.write_text("package main\n\n" + adapter.read_text(encoding="utf-8") +
                             "\n".join(bodies), encoding="utf-8")
        go_binary = artifact / "book12-post-v2-capabilities-go"
        _, go_compile_elapsed_ns = execute(
            [go, "build", "-trimpath", "-ldflags=-buildid=", "-o", go_binary,
             generated], go_environment)

        implementations = (
            ("lions", lions_binary, environment),
            ("go1.24.6", go_binary, go_environment),
        )
        generator = random.Random(0xB012F400)
        results = []
        for scenario, size, iterations in SCENARIOS:
            warm = {name: parse_result(binary, scenario, size, iterations, env)
                    for name, binary, env in implementations}
            require(warm["lions"]["checksum"] == warm["go1.24.6"]["checksum"],
                    "warmup checksum mismatch for " + scenario)
            pairs = []
            for sample_index in range(arguments.samples):
                order = list(implementations)
                generator.shuffle(order)
                pair = {"sample": sample_index}
                for name, binary, env in order:
                    pair[name] = parse_result(binary, scenario, size, iterations, env)
                require(pair["lions"]["checksum"] == pair["go1.24.6"]["checksum"],
                        "checksum mismatch for " + scenario)
                pairs.append(pair)
            ratios = [pair["lions"]["ns_per_operation"] /
                      pair["go1.24.6"]["ns_per_operation"] for pair in pairs]
            ratio = ratio_summary(scenario, ratios)
            results.append({
                "id": scenario, "status": ("pass" if ratio["ci95_high"] <= 0.7693
                                              else "measured-fail"),
                "size": size, "iterations_per_process": iterations,
                "samples_per_implementation": arguments.samples,
                "checksum": pairs[0]["lions"]["checksum"],
                "checksum_mismatches": 0,
                "lions_over_go": ratio,
                "ns_per_operation": {
                    name: descriptive([pair[name]["ns_per_operation"] for pair in pairs])
                    for name in ("lions", "go1.24.6")
                },
                "process_elapsed_ns": {
                    name: descriptive([pair[name]["process_elapsed_ns"] for pair in pairs])
                    for name in ("lions", "go1.24.6")
                },
                "startup_overhead_ns": {
                    name: descriptive([pair[name]["startup_overhead_ns"] for pair in pairs])
                    for name in ("lions", "go1.24.6")
                },
                "lions_allocations_per_operation": descriptive([
                    pair["lions"]["allocations"] / float(iterations) for pair in pairs]),
                "raw_pairs": pairs,
            })

        payload = {
            "schema_id": "lions.performance.book-12-post-v2-r4-production-timing.v1",
            "schema_version": 1,
            "classification": "shared-host-trend",
            "performance_conclusion": False,
            "case_count": len(results),
            "pass_count": sum(item["status"] == "pass" for item in results),
            "measured_fail_count": sum(item["status"] == "measured-fail"
                                       for item in results),
            "checksum_mismatches": 0,
            "results": results,
            "compile_and_binary_cost": {
                "lions": capability["compile_cost"],
                "go1.24.6": {
                    "compile_elapsed_ns": go_compile_elapsed_ns,
                    "binary_bytes": go_binary.stat().st_size,
                },
            },
            "environment": {
                "platform": platform.platform(), "machine": platform.machine(),
                "python": platform.python_version(), "go_version": go_version,
                "lions_binary_sha256": sha256(lions_binary),
                "go_binary_sha256": sha256(go_binary),
                "capability_report_sha256": sha256(capability_report),
                "go_adapter_sha256": sha256(adapter),
                "source_sha256": {source.name: sha256(source) for source in sources},
                "runner_sha256": sha256(Path(__file__).resolve()),
            },
        }
        report.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        print("PASS Book 12 post-v2 R4 production timing: cases={} pass={} "
              "measured-fail={} checksum-mismatches=0".format(
                  payload["case_count"], payload["pass_count"],
                  payload["measured_fail_count"]))
        print("REPORT " + str(report))
        return 0
    except (GateError, OSError, ValueError, subprocess.TimeoutExpired,
            json.JSONDecodeError) as error:
        print("FAIL Book 12 post-v2 R4 production timing: " + str(error),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
