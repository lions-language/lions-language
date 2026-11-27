#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build, audit, and sample the Book 5 allocation-free Lions/Go micro suite."""

import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import statistics
import subprocess
import sys
import time


MASK64 = (1 << 64) - 1
KERNELS = {
    "integer": "BenchmarkBook05IntegerMix",
    "branch": "BenchmarkBook05BranchMix",
    "call": "BenchmarkBook05CallMultiReturn",
}
DISALLOWED_ALLOCATION_SYMBOLS = (
    "malloc", "calloc", "realloc", "free", "_Znwm", "_Znam", "_ZdlPv", "_ZdaPv",
)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def file_record(path):
    path = Path(path).resolve()
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError("missing or empty allocation-free artifact: " + str(path))
    return {"path": str(path), "size": path.stat().st_size, "sha256": sha256(path)}


def atomic_json(path, value):
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def invoke(command, environment=None, expected=0, timeout=120):
    started = time.monotonic()
    try:
        completed = subprocess.run(
            [str(value) for value in command], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, universal_newlines=True, env=environment,
            timeout=timeout,
        )
        result = {
            "command": [str(value) for value in command],
            "exit_code": completed.returncode,
            "expected_exit_code": expected,
            "duration_seconds": round(time.monotonic() - started, 6),
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except subprocess.TimeoutExpired as error:
        result = {
            "command": [str(value) for value in command],
            "exit_code": None,
            "expected_exit_code": expected,
            "duration_seconds": round(time.monotonic() - started, 6),
            "stdout": error.stdout or "",
            "stderr": error.stderr or "",
            "timeout": True,
        }
    if result["exit_code"] != expected:
        raise ValueError(
            "command returned {} instead of {}: {}\n{}{}".format(
                result["exit_code"], expected, " ".join(result["command"]),
                result["stdout"], result["stderr"]
            )
        )
    return result


def signed(value):
    value &= MASK64
    return value - (1 << 64) if value & (1 << 63) else value


def oracle(kernel, seed, iterations):
    value = seed & MASK64
    for index in range(iterations):
        if kernel == "integer":
            value = (value * 1664525 + 1013904223 + index) & MASK64
        elif kernel == "branch":
            if signed(value) < 0:
                value = (value * 3 + index + 1) & MASK64
            else:
                value = (value * 5 - index - 7) & MASK64
        elif kernel == "call":
            left = (value * 3 + index + 1) & MASK64
            right = (value - index * 5) & MASK64
            value = (left + right) & MASK64
        else:
            raise ValueError("unknown allocation-free oracle kernel: " + kernel)
    return value


def parse_benchmark_output(text, kernel):
    checksum_match = re.search(r"^checksum=(\d+)$", text, flags=re.MULTILINE)
    benchmark_match = re.search(
        r"^{}\s+(\d+)\s+([0-9]+(?:\.[0-9]+)?)\s+ns/op$".format(
            re.escape(KERNELS[kernel])
        ),
        text,
        flags=re.MULTILINE,
    )
    if checksum_match is None or benchmark_match is None:
        raise ValueError("invalid allocation-free benchmark output for " + kernel)
    iterations = int(benchmark_match.group(1))
    nanoseconds_per_operation = float(benchmark_match.group(2))
    if iterations <= 0 or nanoseconds_per_operation <= 0:
        raise ValueError("non-positive allocation-free benchmark result")
    return {
        "checksum": int(checksum_match.group(1)),
        "iterations": iterations,
        "nanoseconds_per_operation": nanoseconds_per_operation,
    }


def distribution(values):
    ordered = sorted(values)
    return {
        "samples": len(values),
        "minimum_ns_per_op": ordered[0],
        "median_ns_per_op": statistics.median(ordered),
        "maximum_ns_per_op": ordered[-1],
    }


def bootstrap_ratio(lions, go, seed, resamples=10000):
    if len(lions) != len(go) or not lions:
        raise ValueError("paired bootstrap requires equal non-empty samples")
    generator = random.Random(seed)
    ratios = []
    for _ in range(resamples):
        indexes = [generator.randrange(len(lions)) for _ in lions]
        lions_median = statistics.median([lions[index] for index in indexes])
        go_median = statistics.median([go[index] for index in indexes])
        ratios.append(lions_median / go_median)
    ratios.sort()
    lower = ratios[int(0.025 * (len(ratios) - 1))]
    upper = ratios[int(0.975 * (len(ratios) - 1))]
    return {
        "kind": "lions-ns-per-op-over-go-ns-per-op",
        "median_ratio": statistics.median(lions) / statistics.median(go),
        "confidence_level": 0.95,
        "ci_lower": lower,
        "ci_upper": upper,
        "bootstrap_resamples": resamples,
    }


def self_test():
    if oracle("integer", 1, 3) != 9875514160940279693:
        raise ValueError("allocation-free integer oracle self-test failed")
    if oracle("branch", 1, 3) != 18446744073709551607:
        raise ValueError("allocation-free branch oracle self-test failed")
    if oracle("call", 1, 3) != 61:
        raise ValueError("allocation-free call oracle self-test failed")
    parsed = parse_benchmark_output(
        "checksum=17\nBenchmarkBook05IntegerMix 10 2.500000000 ns/op\n", "integer"
    )
    if parsed != {"checksum": 17, "iterations": 10,
                  "nanoseconds_per_operation": 2.5}:
        raise ValueError("allocation-free output parser self-test failed")
    ratio = bootstrap_ratio([1.0] * 30, [1.0] * 30, 7, 100)
    if ratio["median_ratio"] != 1.0 or ratio["ci_lower"] != 1.0 or ratio["ci_upper"] != 1.0:
        raise ValueError("allocation-free bootstrap self-test failed")


def go_environment(go, work):
    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "GOROOT": str(Path(go).resolve().parents[1]),
        "GO111MODULE": "off",
        "GOENV": "off",
        "GOTOOLCHAIN": "local",
        "GOCACHE": str(Path(work) / "go-build-cache"),
        "TMPDIR": str(Path(work) / "tmp"),
        "CGO_ENABLED": "0",
        "GOMAXPROCS": "1",
    }
    return environment


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--lions")
    parser.add_argument("--clang")
    parser.add_argument("--llvm-readobj")
    parser.add_argument("--llvm-objdump")
    parser.add_argument("--go")
    parser.add_argument("--kernel-source")
    parser.add_argument("--go-driver")
    parser.add_argument("--lions-driver")
    parser.add_argument("--work-dir")
    parser.add_argument("--report")
    arguments = parser.parse_args()
    try:
        self_test()
        if arguments.self_test:
            print("PASS Book 5 allocation-free benchmark self-test")
            return 0
        required = (
            "lions", "clang", "llvm_readobj", "llvm_objdump", "go",
            "kernel_source", "go_driver", "lions_driver", "work_dir", "report",
        )
        missing = [name for name in required if getattr(arguments, name) is None]
        if missing:
            raise ValueError("missing allocation-free arguments: " + ", ".join(missing))

        work = Path(arguments.work_dir).resolve()
        work.mkdir(parents=True, exist_ok=True)
        report_path = Path(arguments.report).resolve()
        kernel_source = Path(arguments.kernel_source).resolve()
        go_driver = Path(arguments.go_driver).resolve()
        lions_driver = Path(arguments.lions_driver).resolve()
        (work / "tmp").mkdir(parents=True, exist_ok=True)
        go_env = go_environment(arguments.go, work)
        commands = []

        commands.append(invoke([arguments.lions, "benchmark", work]))
        objects = {
            name: work / ("book05-bench-" + name + ".o")
            for name in ("integer", "branch", "pair", "call")
        }
        lions_executable = work / "book05-bench-lions"
        go_executable = work / "book05-bench-go"
        go_kernel_object = work / "book05-bench-go-kernels.o"
        commands.append(invoke([
            arguments.clang, "-std=c++20", "-O2", "-fuse-ld=lld", lions_driver,
            objects["integer"], objects["branch"], objects["call"], objects["pair"],
            "-o", lions_executable,
        ]))
        commands.append(invoke([
            arguments.go, "build", "-trimpath", "-o", go_executable,
            kernel_source, go_driver,
        ], environment=go_env))
        escape = invoke([
            arguments.go, "tool", "compile", "-m=2", "-o", go_kernel_object,
            kernel_source,
        ], environment=go_env)
        commands.append(escape)
        escape_text = escape["stdout"] + escape["stderr"]
        escape_diagnostics = sum(
            escape_text.count(fragment)
            for fragment in ("escapes to heap", "moved to heap")
        )
        if escape_diagnostics != 0:
            raise ValueError("Go allocation-free kernels contain heap escape diagnostics")

        readobj = invoke([
            arguments.llvm_readobj, "--symbols", "--relocations",
            objects["integer"], objects["branch"], objects["call"], objects["pair"],
        ])
        disassembly = invoke([
            arguments.llvm_objdump, "-d", objects["integer"], objects["branch"],
            objects["call"], objects["pair"],
        ])
        commands.extend([readobj, disassembly])
        audit_text = readobj["stdout"] + disassembly["stdout"]
        for symbol in (
                "lions$book05$2Fbench$2Dinteger", "lions$book05$2Fbench$2Dbranch",
                "lions$book05$2Fbench$2Dcall", "lions$book05$2Fbench$2Dpair"):
            if symbol not in audit_text:
                raise ValueError("allocation-free object audit misses " + symbol)
        symbol_names = re.findall(
            r"^\s*Name:\s+(\S+)", readobj["stdout"], flags=re.MULTILINE
        )
        disallowed_matches = {
            symbol: symbol_names.count(symbol)
            for symbol in DISALLOWED_ALLOCATION_SYMBOLS if symbol in symbol_names
        }
        runtime_symbols = [
            symbol for symbol in symbol_names if symbol.startswith("lions.rt.v0.")
        ]
        if runtime_symbols:
            disallowed_matches["lions.rt.v0.*"] = len(runtime_symbols)
        if disallowed_matches:
            raise ValueError("allocation-free objects reference allocator/runtime symbols")
        if disassembly["stdout"].count("callq") < 1:
            raise ValueError("call/multiple-return benchmark lost its call boundary")
        readobj_path = work / "book05-bench-lions-readobj.txt"
        disassembly_path = work / "book05-bench-lions-disassembly.txt"
        escape_path = work / "book05-bench-go-escape.txt"
        readobj_path.write_text(readobj["stdout"], encoding="utf-8")
        disassembly_path.write_text(disassembly["stdout"], encoding="utf-8")
        escape_path.write_text(escape_text, encoding="utf-8")

        seed_bits = 0x123456789ABCDEF0
        seed_argument = hex(seed_bits)
        correctness_iterations = 10000
        performance_iterations = 5000000
        valid_samples = 30
        warmups = 2
        schedule_seed = 20260826
        correctness = {}
        for kernel in KERNELS:
            expected = oracle(kernel, seed_bits, correctness_iterations)
            observed = {}
            for variant, executable, environment in (
                    ("lions", lions_executable, None),
                    ("go", go_executable, go_env)):
                result = invoke([
                    executable, kernel, str(correctness_iterations), seed_argument,
                ], environment=environment)
                commands.append(result)
                parsed = parse_benchmark_output(result["stdout"], kernel)
                if parsed["checksum"] != expected:
                    raise ValueError(
                        "{} {} checksum differs from the independent oracle".format(
                            variant, kernel
                        )
                    )
                observed[variant] = parsed["checksum"]
            correctness[kernel] = {
                "iterations": correctness_iterations,
                "oracle_checksum": expected,
                "lions_checksum": observed["lions"],
                "go_checksum": observed["go"],
            }

        raw_samples = []
        performance_checksums = {}
        schedule_generator = random.Random(schedule_seed)
        for kernel_index, kernel in enumerate(KERNELS):
            for phase, pair_count in (("warmup", warmups),
                                      ("measurement", valid_samples)):
                for pair_index in range(pair_count):
                    order = ["lions", "go"]
                    schedule_generator.shuffle(order)
                    pair_checksums = {}
                    for order_index, variant in enumerate(order):
                        executable = lions_executable if variant == "lions" else go_executable
                        environment = None if variant == "lions" else go_env
                        result = invoke([
                            executable, kernel, str(performance_iterations), seed_argument,
                        ], environment=environment)
                        parsed = parse_benchmark_output(result["stdout"], kernel)
                        if parsed["iterations"] != performance_iterations:
                            raise ValueError("allocation-free benchmark changed operation count")
                        timed_region_ns = (
                            parsed["nanoseconds_per_operation"] * performance_iterations
                        )
                        if timed_region_ns < 1000000:
                            raise ValueError(
                                "allocation-free timed region is shorter than one millisecond"
                            )
                        pair_checksums[variant] = parsed["checksum"]
                        raw_samples.append({
                            "kernel": kernel,
                            "phase": phase,
                            "pair_index": pair_index,
                            "order_index": order_index,
                            "variant": variant,
                            "iterations": performance_iterations,
                            "checksum": parsed["checksum"],
                            "nanoseconds_per_operation":
                                parsed["nanoseconds_per_operation"],
                            "timed_region_nanoseconds": timed_region_ns,
                            "external_duration_seconds": result["duration_seconds"],
                            "command": result["command"],
                        })
                    if pair_checksums["lions"] != pair_checksums["go"]:
                        raise ValueError(
                            "Lions/Go performance checksum differs for " + kernel
                        )
                    previous = performance_checksums.get(kernel)
                    if previous is not None and previous != pair_checksums["lions"]:
                        raise ValueError("allocation-free checksum is not deterministic")
                    performance_checksums[kernel] = pair_checksums["lions"]

        kernel_summaries = {}
        for kernel_index, kernel in enumerate(KERNELS):
            by_variant = {}
            for variant in ("lions", "go"):
                values = [
                    sample["nanoseconds_per_operation"] for sample in raw_samples
                    if sample["kernel"] == kernel and sample["phase"] == "measurement" and
                    sample["variant"] == variant
                ]
                if len(values) != valid_samples:
                    raise ValueError("allocation-free valid sample count is not exact")
                by_variant[variant] = values
            kernel_summaries[kernel] = {
                "benchmark": KERNELS[kernel],
                "iterations_per_sample": performance_iterations,
                "checksum": performance_checksums[kernel],
                "lions": distribution(by_variant["lions"]),
                "go": distribution(by_variant["go"]),
                "paired_ratio": bootstrap_ratio(
                    by_variant["lions"], by_variant["go"],
                    schedule_seed + kernel_index,
                ),
            }

        report = {
            "schema_version": 1,
            "id": "book-05-allocation-free-performance-v1",
            "classification": "trend-only",
            "performance_conclusion": False,
            "protocol": {
                "same_kernel_semantics": True,
                "runtime_seed": seed_argument,
                "correctness_iterations": correctness_iterations,
                "iterations_per_sample": performance_iterations,
                "warmups_per_variant": warmups,
                "valid_samples_per_variant": valid_samples,
                "schedule_seed": schedule_seed,
                "randomized_ab_order": True,
                "minimum_timed_region_nanoseconds": 1000000,
                "metric": "ns/op",
                "metric_direction": "lower-is-better",
            },
            "sources": {
                "kernel": file_record(kernel_source),
                "go_driver": file_record(go_driver),
                "lions_driver": file_record(lions_driver),
            },
            "binaries": {
                "lions": file_record(lions_executable),
                "go": file_record(go_executable),
            },
            "objects": {name: file_record(path) for name, path in objects.items()},
            "allocation_audit": {
                "lions_disallowed_allocation_symbol_matches": 0,
                "lions_runtime_declaration_references": 0,
                "go_kernel_heap_escape_diagnostics": escape_diagnostics,
                "call_boundary_preserved": True,
                "lions_readobj": file_record(readobj_path),
                "lions_disassembly": file_record(disassembly_path),
                "go_escape_analysis": file_record(escape_path),
            },
            "correctness": correctness,
            "kernels": kernel_summaries,
            "raw_samples": raw_samples,
            "commands": commands,
        }
        atomic_json(report_path, report)
        print(
            "PASS Book 5 allocation-free performance: 3 kernels x 2 variants x "
            "30 samples, 0 heap/runtime paths, trend-only"
        )
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 5 allocation-free performance: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
