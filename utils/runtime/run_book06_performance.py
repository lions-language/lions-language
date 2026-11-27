#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Capture the trend-only Book 6 object-model Lions/Go baseline."""

import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time


KERNELS = ["string", "slice", "map", "interface", "closure", "defer"]
OUTPUT = re.compile(r"^checksum=([0-9]+) allocations=([0-9]+)$")


def run(command, environment=None):
    started = time.perf_counter_ns()
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, check=False, env=environment)
    elapsed = time.perf_counter_ns() - started
    if completed.returncode != 0:
        raise ValueError("command failed: {}\n{}{}".format(
            " ".join(command), completed.stdout, completed.stderr))
    match = OUTPUT.match(completed.stdout.strip())
    if match is None:
        raise ValueError("benchmark output does not match the protocol: " + completed.stdout)
    return elapsed, int(match.group(1)), int(match.group(2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lions", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--go-source", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument("--samples", type=int, default=8)
    arguments = parser.parse_args()
    try:
        if arguments.iterations <= 0 or arguments.samples < 3:
            raise ValueError("iterations must be positive and samples must be at least three")
        work = Path(arguments.work_dir).resolve()
        work.mkdir(parents=True, exist_ok=True)
        go_binary = work / "book06-benchmark-go"
        (work / "go-build-cache").mkdir(exist_ok=True)
        (work / "tmp").mkdir(exist_ok=True)
        go_environment = os.environ.copy()
        go_environment.update({
            "GOROOT": str(Path(arguments.go).resolve().parents[1]),
            "GOTOOLCHAIN": "local",
            "GOENV": "off",
            "GO111MODULE": "off",
            "GOCACHE": str(work / "go-build-cache"),
            "TMPDIR": str(work / "tmp"),
            "CGO_ENABLED": "0",
            "GOMAXPROCS": "1",
        })
        built = subprocess.run([arguments.go, "build", "-trimpath", "-o", str(go_binary),
                                arguments.go_source], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, check=False,
                               env=go_environment)
        if built.returncode != 0:
            raise ValueError("Go benchmark build failed:\n" + built.stdout + built.stderr)
        raw_samples = []
        summaries = []
        for kernel in KERNELS:
            checksums = {}
            for implementation, executable in (("lions", arguments.lions),
                                                ("go1.24.6", str(go_binary))):
                environment = go_environment if implementation == "go1.24.6" else None
                run([executable, kernel, str(arguments.iterations)], environment)
                durations = []
                allocation_counts = []
                for sample in range(arguments.samples):
                    elapsed, checksum, allocations = run(
                        [executable, kernel, str(arguments.iterations)], environment)
                    checksums[implementation] = checksum
                    durations.append(elapsed)
                    allocation_counts.append(allocations)
                    raw_samples.append({
                        "kernel": kernel,
                        "implementation": implementation,
                        "sample": sample,
                        "elapsed_ns": elapsed,
                        "checksum": checksum,
                        "allocations": allocations,
                    })
                summaries.append({
                    "kernel": kernel,
                    "implementation": implementation,
                    "median_elapsed_ns": int(statistics.median(durations)),
                    "min_elapsed_ns": min(durations),
                    "max_elapsed_ns": max(durations),
                    "allocation_count_min": min(allocation_counts),
                    "allocation_count_max": max(allocation_counts),
                })
            if checksums.get("lions") != checksums.get("go1.24.6"):
                raise ValueError("checksum difference for kernel " + kernel)
        report = {
            "schema_version": 1,
            "id": "book-06-object-performance-v1",
            "classification": "trend-only",
            "performance_conclusion": False,
            "go_baseline": "go1.24.6",
            "kernels": KERNELS,
            "iterations": arguments.iterations,
            "valid_samples_per_implementation": arguments.samples,
            "checksum_differences": 0,
            "lions_binary_size": Path(arguments.lions).stat().st_size,
            "go_binary_size": go_binary.stat().st_size,
            "summaries": summaries,
            "raw_samples": raw_samples,
        }
        report_path = Path(arguments.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        print("PASS Book 6 performance: 6 object kernels, Lions/Go checksums equal, trend-only")
        return 0
    except (OSError, ValueError) as error:
        print("FAIL Book 6 performance: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
