#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and compare the four frozen Book 10 core-runtime capsules."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CAPSULE_SOURCE = ROOT / "tests/Stdlib/Inputs/book10_core_capsules.go"


def run(command, *, env=None):
    return subprocess.run([str(item) for item in command], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, timeout=180)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".new")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def capsule_line(output):
    for line in output.splitlines():
        if line.startswith("CAPSULE "):
            fields = line.split()
            require(len(fields) == 5, "capsule output does not have four checksums")
            return line, [int(value) for value in fields[1:]]
    raise ValueError("capsule output is missing")


def counter_line(output):
    for line in output.splitlines():
        if not line.startswith("COUNTERS "):
            continue
        result = {}
        for field in line.split()[1:]:
            name, separator, raw = field.partition("=")
            require(separator == "=" and name and raw.isdigit(),
                    "capsule counter field is malformed: " + field)
            result[name.replace("-", "_")] = int(raw)
        required = {
            "allocations", "allocated_bytes", "peak_live_bytes", "live_bytes",
            "goroutines", "dispatches", "readies", "exits", "local_enqueues",
            "global_enqueues", "stolen", "parks", "wait_prepared",
            "wait_committed", "wait_woken", "wait_cancelled", "wait_consumed",
            "stack_relocations", "rejected_wait_transitions", "invariant_checks",
        }
        require(set(result) == required, "capsule counter inventory is not exact")
        require(result["allocations"] > 0 and result["allocated_bytes"] > 0 and
                result["peak_live_bytes"] > 0 and result["live_bytes"] == 0 and
                result["goroutines"] > 0 and result["dispatches"] > 0 and
                result["parks"] > 0 and result["wait_committed"] > 0 and
                result["wait_woken"] > 0 and result["wait_consumed"] > 0 and
                result["rejected_wait_transitions"] == 0,
                "capsule raw counters do not prove the frozen runtime lifecycle")
        return line, result
    raise ValueError("capsule raw counters are missing")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--runtime-library", type=Path, required=True)
    parser.add_argument("--include-root", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-objcopy", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--go-root", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    arguments = parser.parse_args()

    try:
        source = arguments.source.resolve()
        require(source == CAPSULE_SOURCE.resolve(),
                "capsule source is not the frozen repository input")
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(artifact)
        artifact.mkdir(parents=True)
        build_tmp = artifact / "tool-tmp"
        build_tmp.mkdir()
        # The repository contract forbids task intermediates in /tmp.  Every
        # compiler/linker subprocess inherits this managed task directory.
        os.environ["TMPDIR"] = str(build_tmp)
        if arguments.sanitize_runtime:
            # Every CMake target in the sanitize profile is instrumented,
            # including the producer itself.  Apply the same deterministic
            # policy to all subprocesses, not only to the linked capsule.
            os.environ["ASAN_OPTIONS"] = "detect_leaks=0:strict_string_checks=1"
            os.environ["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        for path in (arguments.producer, source, arguments.driver,
                     arguments.runtime_library, arguments.clang,
                     arguments.llvm_objcopy, arguments.llvm_readobj):
            require(path.resolve().is_file(), "missing capsule input: " + str(path))

        produced = run([arguments.producer.resolve(), source, artifact])
        require(produced.returncode == 0 and
                "PRODUCED Book 10 core capsules: bodies=11" in produced.stdout,
                "Lions capsule production failed: " + produced.stdout + produced.stderr)
        object_path = artifact / "book10-core-capsules.o"
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         "--sections", object_path])
        require(inspected.returncode == 0 and
                inspected.stdout.count("lions.rt.v0.allocate") >= 2 and
                inspected.stdout.count("lions.rt.v2.slice_make_pointer_free") >= 3 and
                inspected.stdout.count("lions.rt.v2.map_make_stack") == 4 and
                inspected.stdout.count("lions.rt.v1.map_destroy_stack") == 4 and
                re.search(r"lions\.rt\.v2\.map_make(?![A-Za-z0-9_.])",
                          inspected.stdout) is None and
                "lions.rt.v3.map_range_next" in inspected.stdout and
                "lions.rt.v0.hash_aggregate" in inspected.stdout and
                "lions.rt.v0.equal_aggregate" in inspected.stdout and
                "lions.rt.v0.hash_interface" in inspected.stdout and
                "lions.rt.v0.equal_interface" in inspected.stdout and
                "lions.rt.v3.channel_make" in inspected.stdout and
                "lions.rt.v2.channel_send" in inspected.stdout and
                "lions.rt.v2.channel_select" in inspected.stdout and
                "ud2" not in inspected.stdout,
                "Lions capsule object lost its provider/section contract")

        physical = artifact / "llvm-stackmaps.bin"
        semantic = artifact / "lions-stackmaps.bin"
        for section, destination in ((".llvm_stackmaps", physical),
                                     (".lions.stackmaps", semantic)):
            dumped = run([arguments.llvm_objcopy.resolve(),
                          "--dump-section=" + section + "=" + str(destination), object_path])
            require(dumped.returncode == 0 and destination.is_file() and
                    destination.stat().st_size > 0,
                    "failed to extract " + section + ": " + dumped.stderr)

        executable = artifact / "book10-core-capsules-lions"
        link = [arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie",
                "-fno-exceptions", "-fno-rtti", "-I", arguments.include_root.resolve(),
                arguments.driver.resolve(), object_path, arguments.runtime_library.resolve(),
                "-lstdc++", "-lm", "-pthread", "-o", executable]
        if arguments.sanitize_runtime:
            link[1:1] = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        linked = run(link)
        require(linked.returncode == 0,
                "Lions capsule driver link failed: " + linked.stdout + linked.stderr)
        lions_env = os.environ.copy()
        lions = run([executable, physical, semantic], env=lions_env)
        require(lions.returncode == 0 and "EVIDENCE fairness=" in lions.stdout,
                "Lions capsule execution failed: " + lions.stdout + lions.stderr)
        lions_line, lions_checksums = capsule_line(lions.stdout)
        counters_line, counters = counter_line(lions.stdout)

        go_source = artifact / "book10-core-capsules-go.go"
        transformed = source.read_text(encoding="utf-8").replace(
            "package corecapsules", "package main\n\nimport \"runtime\"", 1)
        transformed += """

func main() {
	const sliceN = 64
	const mapN = 64
	const graphDepth = 256
	const churnRounds = 24
	const churnNodes = 48
	const denseNodes = 96
	const largeElements = 4096
	const rounds = 64
	sliceChecksum := SliceWork(sliceN)
	mapChecksum := MapWork(mapN)
	graph := BuildGraph(graphDepth)
	runtime.GC()
	deepChecksum := GraphChecksum(graph)
	churnChecksum := 0
	for index := 0; index < churnRounds; index++ {
		churn := BuildGraph(churnNodes)
		runtime.GC()
		churnChecksum = (churnChecksum*31 + GraphChecksum(churn)) % 1000000007
		churn = nil
		runtime.GC()
	}
	dense := BuildDenseGraph(denseNodes)
	runtime.GC()
	denseChecksum := DenseGraphChecksum(dense)
	largeChecksum := LargeObjectChecksum(largeElements)
	runtime.GC()
	gcChecksum := deepChecksum
	gcChecksum = (gcChecksum*1009 + churnChecksum) % 1000000007
	gcChecksum = (gcChecksum*1009 + denseChecksum) % 1000000007
	gcChecksum = (gcChecksum*1009 + largeChecksum) % 1000000007
	schedulerChecksum := 0
	for index := 0; index < rounds; index++ {
		first := MakeChannel(1)
		second := MakeChannel(1)
		if index%2 == 0 {
			Send(first, index+11)
		} else {
			Send(second, index+11)
		}
		schedulerChecksum += (index + 1) * SelectReceive(first, second)
	}
	println("CAPSULE", sliceChecksum, mapChecksum, gcChecksum, schedulerChecksum)
}
"""
        go_source.write_text(transformed, encoding="utf-8")
        go_binary = arguments.go_root.resolve() / "bin" / "go"
        require(go_binary.is_file(), "pinned Go executable is missing")
        go_env = os.environ.copy()
        go_env.update({
            "GO111MODULE": "off",
            "GOENV": "off",
            "GOROOT": str(arguments.go_root.resolve()),
            "GOCACHE": str(artifact / "go-cache"),
            "GOMODCACHE": str(artifact / "go-mod-cache"),
            "GOTMPDIR": str(artifact / "go-tmp"),
        })
        (artifact / "go-cache").mkdir()
        (artifact / "go-mod-cache").mkdir()
        (artifact / "go-tmp").mkdir()
        go = run([go_binary, "run", go_source], env=go_env)
        require(go.returncode == 0, "Go capsule execution failed: " + go.stdout + go.stderr)
        go_line, go_checksums = capsule_line(go.stdout + go.stderr)
        require(go_checksums == lions_checksums,
                "Go/Lions checksum mismatch: " + go_line + " != " + lions_line)

        families = ("slice", "map", "gc", "scheduler")
        report = {
            "schema_version": 2,
            "id": "book-10-core-capsules-v2",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "source": {"path": str(source.relative_to(ROOT)), "sha256": sha256(source)},
            "inputs": {"slice_n": 64, "map_n": 64, "gc_graph_depth": 256,
                       "gc_churn_rounds": 24, "gc_churn_nodes": 48,
                       "gc_dense_nodes": 96, "gc_large_elements": 4096,
                       "scheduler_rounds": 64},
            "operation_contract": "book10-core-operations-v2",
            "gc_adapter": "external-force-collect-v2",
            "stdlib_dependency_policy": "workload-import-free; go-driver-runtime-only",
            "capsules": [
                {"id": "B10-W00" + str(index + 1), "family": family,
                 "checksum": lions_checksums[index], "go_checksum": go_checksums[index],
                 "ready": True}
                for index, family in enumerate(families)
            ],
            "lions": {"object_sha256": sha256(object_path),
                      "binary_sha256": sha256(executable),
                      "output": lions_line,
                      "evidence": next(line for line in lions.stdout.splitlines()
                                       if line.startswith("EVIDENCE ")),
                      "counters_output": counters_line,
                      "raw_counters": counters},
            "go": {"driver_sha256": sha256(go_source), "output": go_line},
            "correctness_mismatches": 0,
            "performance_conclusion": False,
            "gating_passed": True,
        }
        write_json(arguments.report.resolve(), report)
        print("PASS Book 10 core capsules: 4/4 frozen Go/Lions checksums, "
              "production source/object/input identity exact, performance_conclusion=false")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 10 core capsules: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
