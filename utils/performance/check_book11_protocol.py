#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and validate the Book 11 same-source core benchmark protocol."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from common import HarnessError, parse_go_benchmark_output


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "utils/performance/build_book11_core.py"
EXPECTED_CAPSULE = "CAPSULE 257923704 294155693 599423733 446496"
COMMON_METRICS = {
    "ns/op", "B/op", "allocs/op", "cpu-ns/op", "max-rss-B",
    "op-p50-ns", "op-p95-ns", "op-p99-ns", "op-max-ns",
}
GC_METRICS = {
    "forced-gc-count/op", "forced-gc-wall-ns/op", "forced-gc-p50-ns",
    "forced-gc-p95-ns", "forced-gc-p99-ns", "forced-gc-max-ns",
    "deep-ns/op", "churn-ns/op", "dense-ns/op", "large-ns/op", "cleanup-ns/op",
    "provider-collections/op", "provider-reclaimed-objects/op", "provider-reclaimed-B/op",
    "provider-scanned-objects/op", "provider-pause-total-ns/op", "provider-pause-p50-ns",
    "provider-pause-p95-ns", "provider-pause-p99-ns", "provider-pause-max-ns",
    "heap-live-peak-B", "heap-committed-peak-B",
}
SCHEDULER_METRICS = {
    "operations/s", "adapter-calibration-ns/op", "select-first/op", "select-second/op",
    "fairness-imbalance", "scheduler-spawns/op", "scheduler-dispatches/op",
    "scheduler-parks/op", "scheduler-wakes/op", "scheduler-cancels/op",
    "scheduler-local-enqueues/op", "scheduler-global-enqueues/op",
    "scheduler-runnext-enqueues/op", "blocked-select-wall-ns", "blocked-select-outcome",
    "blocking-provider-parks", "blocking-provider-wakes", "blocking-provider-consumed",
    "blocking-provider-cancels", "blocking-provider-rejected-transitions",
}
FAMILIES = {
    "slice": ("BenchmarkBook11Slice", 4, COMMON_METRICS),
    "map": ("BenchmarkBook11Map", 2, COMMON_METRICS),
    "gc": ("BenchmarkBook11GC", 1, COMMON_METRICS | GC_METRICS),
    "scheduler": ("BenchmarkBook11Scheduler", 4, COMMON_METRICS | SCHEDULER_METRICS),
}


def require(condition, message):
    if not condition:
        raise HarnessError(message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, environment, expect_success=True):
    completed = subprocess.run(
        [str(item) for item in command],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=240,
    )
    if expect_success and completed.returncode != 0:
        raise HarnessError(
            "command failed ({}):\n{}{}".format(
                " ".join(str(item) for item in command), completed.stdout, completed.stderr
            )
        )
    if not expect_success and completed.returncode == 0:
        raise HarnessError("negative protocol command unexpectedly succeeded")
    return completed


def sink(output):
    values = [line for line in output.splitlines() if line.startswith("SINK ")]
    require(len(values) == 1, "benchmark output does not contain exactly one sink")
    return values[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--book10-handoff", type=Path, required=True)
    parser.add_argument("--runtime-library", type=Path, required=True)
    parser.add_argument("--include-root", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-objcopy", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        try:
            artifact.relative_to(ROOT.resolve())
        except ValueError:
            raise HarnessError("protocol artifact directory escaped the repository")
        if artifact.exists():
            shutil.rmtree(str(artifact))
        (artifact / "bin").mkdir(parents=True)
        environment = os.environ.copy()
        environment["TMPDIR"] = str(artifact / "tool-tmp")
        (artifact / "tool-tmp").mkdir()

        go_binary = artifact / "bin/go.test"
        lions_binary = artifact / "bin/lions.test"
        common = [
            sys.executable,
            "-B",
            BUILDER,
            "--source",
            arguments.source.resolve(),
            "--book10-handoff",
            arguments.book10_handoff.resolve(),
        ]
        go_build = run(
            common + ["--variant", "go", "--go", arguments.go.resolve(), "--output", go_binary],
            environment,
        )
        lions_command = common + [
                "--variant", "lions",
                "--producer", arguments.producer.resolve(),
                "--runtime-library", arguments.runtime_library.resolve(),
                "--include-root", arguments.include_root.resolve(),
                "--clang", arguments.clang.resolve(),
                "--llvm-objcopy", arguments.llvm_objcopy.resolve(),
                "--llvm-readobj", arguments.llvm_readobj.resolve(),
                "--output", lions_binary,
            ]
        if arguments.sanitize_runtime:
            lions_command.append("--sanitize-runtime")
        lions_build = run(lions_command, environment)
        stackmaps = [artifact / "build-lions/llvm-stackmaps.bin",
                     artifact / "build-lions/lions-stackmaps.bin"]
        for stackmap in stackmaps:
            require(stackmap.is_file() and stackmap.stat().st_size > 0,
                    "Lions benchmark stack-map artifact is missing")

        go_correctness = run([go_binary, "correctness"], environment)
        lions_correctness = run(
            [lions_binary, stackmaps[0], stackmaps[1], "correctness"], environment
        )
        lions_embedded_correctness = run([lions_binary, "correctness"], environment)
        require(go_correctness.stdout.strip() == EXPECTED_CAPSULE,
                "Go correctness output differs from the frozen capsule")
        require(lions_correctness.stdout.strip() == EXPECTED_CAPSULE,
                "Lions correctness output differs from the frozen capsule")
        require(lions_embedded_correctness.stdout == lions_correctness.stdout,
                "Lions embedded/external stack-map correctness outputs differ")
        startup_phases = run([lions_binary, "startup-phases"], environment)
        phase_lines = [line for line in startup_phases.stdout.splitlines()
                       if line.startswith("STARTUP_PHASE ")]
        require(len(phase_lines) == 1 and
                "metadata-acquire-ns=" in phase_lines[0] and
                "metadata-parse-ns=" in phase_lines[0] and
                "scheduler-init-ns=" in phase_lines[0],
                "Lions embedded startup phase inventory is incomplete")

        samples = []
        for family, (name, iterations, expected_metrics) in FAMILIES.items():
            go_sample = run(
                [go_binary, "benchmark", family, str(iterations)], environment
            )
            lions_sample = run(
                [lions_binary, "benchmark", family, str(iterations)],
                environment,
            )
            parsed_go = parse_go_benchmark_output(go_sample.stdout, name)
            parsed_lions = parse_go_benchmark_output(lions_sample.stdout, name)
            for variant, parsed in (("go", parsed_go), ("lions", parsed_lions)):
                require(parsed["iterations"] == iterations,
                        variant + " benchmark iteration count changed")
                require(set(parsed["metrics"]) == expected_metrics,
                        variant + " benchmark metric inventory changed")
                require(parsed["metrics"]["ns/op"] > 0.0 and
                        parsed["metrics"]["B/op"] >= 0.0 and
                        parsed["metrics"]["allocs/op"] >= 0.0 and
                        parsed["metrics"]["cpu-ns/op"] >= 0.0 and
                        parsed["metrics"]["max-rss-B"] > 0.0 and
                        parsed["metrics"]["op-p50-ns"] > 0.0 and
                        parsed["metrics"]["op-max-ns"] >= parsed["metrics"]["op-p99-ns"] >=
                        parsed["metrics"]["op-p95-ns"] >= parsed["metrics"]["op-p50-ns"],
                        variant + " benchmark emitted an invalid metric")
                if family == "gc":
                    require(parsed["metrics"]["forced-gc-count/op"] > 0.0 and
                            parsed["metrics"]["forced-gc-max-ns"] >=
                            parsed["metrics"]["forced-gc-p99-ns"] >=
                            parsed["metrics"]["forced-gc-p95-ns"] >=
                            parsed["metrics"]["forced-gc-p50-ns"] > 0.0 and
                            parsed["metrics"]["provider-pause-max-ns"] >=
                            parsed["metrics"]["provider-pause-p99-ns"] >=
                            parsed["metrics"]["provider-pause-p95-ns"] >=
                            parsed["metrics"]["provider-pause-p50-ns"] > 0.0 and
                            parsed["metrics"]["heap-live-peak-B"] > 0.0 and
                            parsed["metrics"]["heap-committed-peak-B"] > 0.0,
                            variant + " GC metric ordering or resource gauge is invalid")
                if family == "scheduler":
                    require(parsed["metrics"]["operations/s"] > 0.0 and
                            parsed["metrics"]["select-first/op"] +
                            parsed["metrics"]["select-second/op"] == 1.0 and
                            parsed["metrics"]["fairness-imbalance"] <= 0.25 and
                            parsed["metrics"]["blocked-select-wall-ns"] > 0.0 and
                            parsed["metrics"]["blocked-select-outcome"] == 220.0,
                            variant + " scheduler throughput/outcome contract is invalid")
                    if variant == "go":
                        require(all(parsed["metrics"][metric] == -1.0 for metric in (
                            "blocking-provider-parks", "blocking-provider-wakes",
                            "blocking-provider-consumed", "blocking-provider-cancels",
                            "blocking-provider-rejected-transitions")),
                            "Go unavailable scheduler provider counters lost their sentinel")
                    else:
                        require(parsed["metrics"]["blocking-provider-parks"] >= 1.0 and
                                parsed["metrics"]["blocking-provider-wakes"] >= 1.0 and
                                parsed["metrics"]["blocking-provider-consumed"] >= 1.0 and
                                parsed["metrics"]["blocking-provider-cancels"] == 0.0 and
                                parsed["metrics"]["blocking-provider-rejected-transitions"] == 0.0,
                                "Lions blocked-select provider lifecycle counters are invalid")
            require(sink(go_sample.stdout) == sink(lions_sample.stdout),
                    family + " Go/Lions benchmark sink differs")
            samples.append({
                "family": family,
                "benchmark_name": name,
                "iterations": iterations,
                "go": parsed_go,
                "lions": parsed_lions,
                "sink": sink(go_sample.stdout),
            })

        run([go_binary, "benchmark", "unknown", "1"], environment, expect_success=False)
        run(
            [lions_binary, stackmaps[0], stackmaps[1], "benchmark", "unknown", "1"],
            environment,
            expect_success=False,
        )
        report = {
            "schema_version": 1,
            "id": "book-11-core-benchmark-protocol-v1",
            "classification": "protocol-only",
            "source": {
                "path": "tests/Stdlib/Inputs/book10_core_capsules.go",
                "sha256": sha256(arguments.source.resolve()),
            },
            "book10_handoff_sha256": sha256(arguments.book10_handoff.resolve()),
            "correctness_output": EXPECTED_CAPSULE,
            "go_binary_sha256": sha256(go_binary),
            "lions_binary_sha256": sha256(lions_binary),
            "go_build_output": go_build.stdout.strip(),
            "lions_build_output": lions_build.stdout.strip(),
            "lions_startup_phases": phase_lines[0],
            "samples": samples,
            "performance_conclusion": False,
            "gating_passed": True,
        }
        report_path = arguments.report.resolve()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = report_path.with_suffix(report_path.suffix + ".new")
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(report_path)
        print("PASS Book 11 core benchmark protocol: frozen source, 4/4 checksums, "
              "4/4 Go/Lions metric and sink contracts exact, performance_conclusion=false")
        return 0
    except (HarnessError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL Book 11 core benchmark protocol: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
