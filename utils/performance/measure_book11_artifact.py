#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Emit one Book 11 compiler/artifact or fresh-process startup sample."""

import argparse
import hashlib
import json
import os
import resource
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "utils/performance/build_book11_core.py"
EXPECTED_CAPSULE = "CAPSULE 257923704 294155693 599423733 446496"


class MeasurementError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise MeasurementError(message)


def repository_file(path, label):
    resolved = Path(path).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise MeasurementError("{} escaped the repository: {}".format(label, resolved))
    require(resolved.is_file(), "{} is missing: {}".format(label, resolved))
    return resolved


def repository_output(path):
    resolved = Path(path).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise MeasurementError("artifact output escaped the repository: {}".format(resolved))
    return resolved


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def usage_cpu_ns(value):
    return (value.ru_utime + value.ru_stime) * 1.0e9


def execute(command, environment):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic_ns()
    completed = subprocess.run(
        [str(item) for item in command],
        cwd=str(ROOT),
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=300,
    )
    wall_ns = time.monotonic_ns() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if completed.returncode != 0:
        raise MeasurementError(
            "command failed ({}):\n{}{}".format(
                " ".join(str(item) for item in command), completed.stdout, completed.stderr
            )
        )
    return completed, {
        "wall_ns": float(wall_ns),
        "cpu_ns": usage_cpu_ns(after) - usage_cpu_ns(before),
        "peak_rss_bytes": float(after.ru_maxrss) * 1024.0,
    }


def builder_command(arguments):
    command = [
        sys.executable,
        "-B",
        BUILDER,
        "--variant",
        arguments.variant,
        "--source",
        arguments.source,
        "--book10-handoff",
        arguments.book10_handoff,
        "--output",
        arguments.output,
    ]
    if arguments.cache_state == "warm":
        command.append("--reuse-build-root")
    if arguments.verified_warm_cache:
        command.append("--verified-warm-cache")
    if arguments.variant == "go":
        command.extend(["--go", arguments.go])
    else:
        command.extend(
            [
                "--producer", arguments.producer,
                "--runtime-library", arguments.runtime_library,
                "--include-root", arguments.include_root,
                "--clang", arguments.clang,
                "--llvm-objcopy", arguments.llvm_objcopy,
                "--llvm-readobj", arguments.llvm_readobj,
            ]
        )
    return command


def measure_build(arguments, environment):
    completed, metrics = execute(builder_command(arguments), environment)
    require(arguments.output.is_file(), "compiler measurement did not produce the binary")
    require(completed.stdout.startswith("BUILT "), "builder identity output is missing")
    try:
        builder_identity = json.loads(completed.stdout[len("BUILT "):])
    except json.JSONDecodeError as error:
        raise MeasurementError("builder identity is not canonical JSON: {}".format(error))
    build_root = arguments.output.parent.parent / ("build-" + arguments.variant)
    object_path = build_root / "book10-core-capsules.o"
    object_bytes = float(object_path.stat().st_size) if object_path.is_file() else -1.0
    benchmark = (
        "BenchmarkBook11CompilerClean"
        if arguments.cache_state == "clean"
        else "BenchmarkBook11CompilerWarm"
    )
    identity = {
        "binary_sha256": sha256(arguments.output),
        "binary_bytes": arguments.output.stat().st_size,
        "cache_state": arguments.cache_state,
        "object_bytes": int(object_bytes),
        "variant": arguments.variant,
        "verified_warm_cache": builder_identity.get("warm_cache_state", "disabled"),
    }
    print("ARTIFACT " + json.dumps(identity, sort_keys=True, separators=(",", ":")))
    print(
        "{} 1 {:.9f} ns/op {:.9f} cpu-ns/op {:.9f} peak-rss-B {:.9f} binary-B "
        "{:.9f} object-B".format(
            benchmark,
            metrics["wall_ns"],
            metrics["cpu_ns"],
            metrics["peak_rss_bytes"],
            float(arguments.output.stat().st_size),
            object_bytes,
        )
    )
    print("SINK " + sha256(arguments.output)[:16])


def measure_startup(arguments, environment):
    output = repository_file(arguments.output, "startup binary")
    command = [output]
    if arguments.variant == "lions" and not arguments.embedded_stackmaps:
        command.extend(
            [
                repository_file(arguments.physical_stackmap, "physical stack map"),
                repository_file(arguments.semantic_stackmap, "semantic stack map"),
            ]
        )
    command.append("correctness")
    completed, metrics = execute(command, environment)
    require(completed.stdout.strip() == EXPECTED_CAPSULE,
            "fresh-process startup correctness output changed")
    print(
        "BenchmarkBook11Startup 1 {:.9f} ns/op {:.9f} cpu-ns/op {:.9f} peak-rss-B "
        "{:.9f} binary-B".format(
            metrics["wall_ns"], metrics["cpu_ns"], metrics["peak_rss_bytes"],
            float(output.stat().st_size)
        )
    )
    print("SINK " + sha256(output)[:16])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("build", "startup"), required=True)
    parser.add_argument("--cache-state", choices=("clean", "warm"), default="clean")
    parser.add_argument("--variant", choices=("go", "lions"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--book10-handoff", type=Path)
    parser.add_argument("--go", type=Path)
    parser.add_argument("--producer", type=Path)
    parser.add_argument("--runtime-library", type=Path)
    parser.add_argument("--include-root", type=Path)
    parser.add_argument("--clang", type=Path)
    parser.add_argument("--llvm-objcopy", type=Path)
    parser.add_argument("--llvm-readobj", type=Path)
    parser.add_argument("--verified-warm-cache", action="store_true")
    parser.add_argument("--physical-stackmap", type=Path)
    parser.add_argument("--semantic-stackmap", type=Path)
    parser.add_argument("--embedded-stackmaps", action="store_true")
    arguments = parser.parse_args()
    try:
        arguments.output = repository_output(arguments.output)
        environment = os.environ.copy()
        if arguments.mode == "build":
            required = [arguments.source, arguments.book10_handoff]
            required += [arguments.go] if arguments.variant == "go" else [
                arguments.producer, arguments.runtime_library, arguments.include_root,
                arguments.clang, arguments.llvm_objcopy, arguments.llvm_readobj,
            ]
            require(all(value is not None for value in required),
                    "compiler measurement tool arguments are incomplete")
            measure_build(arguments, environment)
        else:
            if arguments.variant == "lions" and not arguments.embedded_stackmaps:
                require(arguments.physical_stackmap is not None and
                        arguments.semantic_stackmap is not None,
                        "Lions startup measurement requires both stack maps")
            measure_startup(arguments, environment)
        return 0
    except (MeasurementError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("ERROR " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
