#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Compile, inspect, link, and execute the five Book 12 post-v2 R4 capabilities."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CAPABILITIES = (
    ("map-hint", "map_hint_source", ("V2MapHint",),
     ("lions.rt.v4.map_make_stack",
      "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range"),
     ("lions.rt.v3.map_make_stack", "lions.rt.v6.map_assign_fast64_trusted")),
    ("pointer-slice-make", "pointer_slice_source",
     ("V2PointerSliceMake", "V2PointerSliceMakeCheck"), ("lions.rt.v0.allocate",), ()),
    ("interface-slice-make", "interface_slice_source",
     ("V2InterfaceSliceMake", "V2InterfaceSliceMakeCheck"), ("lions.rt.v0.allocate",), ()),
    ("nested-map-container", "nested_map_source", ("V2NestedMap",),
     ("lions.rt.v2.map_make_stack", "lions.rt.v7.map_lookup_fast64x64_trusted",
      "lions.rt.v7.map_lookup_fast64x64",
      "lions.rt.v7.map_assign_fast64_trusted_native_pointer_no_range",
      "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range"),
     ("lions.rt.v3.map_assign", "lions.rt.v3.map_lookup",
      "lions.rt.v6.map_assign_fast64_trusted")),
    ("nested-slice-container", "nested_slice_source", ("V2NestedSlice",),
     ("lions.rt.v2.slice_make_pointer_free",), ("lions.rt.v0.allocate",)),
)
EXPECTED_STDOUT = (
    "PASS Book 12 post-v2 R4 capabilities: map-hint=345344 pointer-slice=77 "
    "interface-slice=99 nested-map=161 nested-slice=61 gaps=0 allocations=0 live=0\n"
)


class GateError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise GateError(message)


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


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def execute(command, environment, timeout=180):
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(REPO_ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False)
    if completed.returncode != 0:
        raise GateError("command failed ({}):\n{}{}".format(
            " ".join(str(item) for item in command), completed.stdout, completed.stderr))
    return completed


def relocation_count(inspection, symbol):
    return len(re.findall(r"R_[A-Z0-9_]+\s+" + re.escape(symbol) + r"(?:\s|$)",
                          inspection, flags=re.MULTILINE))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--map-hint-source", required=True)
    parser.add_argument("--map-placement-source", required=True)
    parser.add_argument("--pointer-slice-source", required=True)
    parser.add_argument("--interface-slice-source", required=True)
    parser.add_argument("--nested-map-source", required=True)
    parser.add_argument("--nested-slice-source", required=True)
    parser.add_argument("--driver", required=True)
    parser.add_argument("--runtime-library", required=True)
    parser.add_argument("--basic-library", required=True)
    parser.add_argument("--include-root", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-readobj", required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()

    try:
        names = (
            ("producer", "producer"), ("map_hint_source", "map hint source"),
            ("map_placement_source", "map placement source"),
            ("pointer_slice_source", "pointer slice source"),
            ("interface_slice_source", "interface slice source"),
            ("nested_map_source", "nested map source"),
            ("nested_slice_source", "nested slice source"), ("driver", "driver"),
            ("runtime_library", "Runtime archive"), ("basic_library", "Basic archive"),
            ("clang", "clang++"), ("llvm_readobj", "llvm-readobj"),
        )
        inputs = {name: input_file(getattr(arguments, name), label) for name, label in names}
        include_root = Path(arguments.include_root).resolve()
        require(include_root.is_dir(), "include root is missing")
        artifact = output_directory(arguments.artifact_directory)
        report = Path(arguments.report).resolve()
        require(report.parent == artifact, "report must be inside the artifact directory")
        if artifact.exists():
            shutil.rmtree(str(artifact))
        artifact.mkdir(parents=True)
        compiler_tmp = artifact / "compiler-tmp"
        compiler_tmp.mkdir()
        environment = os.environ.copy()
        environment.update({"LC_ALL": "C", "TZ": "UTC", "TMPDIR": str(compiler_tmp)})
        if arguments.sanitize_runtime:
            options = [item for item in environment.get("ASAN_OPTIONS", "").split(":")
                       if item]
            if not any(item.startswith("detect_leaks=") for item in options):
                options.append("detect_leaks=0")
            if not any(item.startswith("halt_on_error=") for item in options):
                options.append("halt_on_error=1")
            environment["ASAN_OPTIONS"] = ":".join(options)

        objects = []
        results = []
        producer_elapsed_ns = 0
        for (identifier, source_name, expected_bodies, expected_providers,
             forbidden_providers) in CAPABILITIES:
            source = inputs[source_name]
            object_path = artifact / (identifier + ".o")
            compile_started = time.perf_counter_ns()
            produced = execute([inputs["producer"], source, object_path], environment)
            compile_elapsed_ns = time.perf_counter_ns() - compile_started
            producer_elapsed_ns += compile_elapsed_ns
            bodies = tuple(line.split(" ", 2)[2].rsplit(".", 1)[-1]
                           for line in produced.stdout.splitlines() if line.startswith("BODY "))
            require(bodies == expected_bodies,
                    "{} body inventory changed: {}".format(identifier, bodies))
            inspection = execute(
                [inputs["llvm_readobj"], "--symbols", "--relocations", object_path],
                environment).stdout
            relocations = {symbol: relocation_count(inspection, symbol)
                           for symbol in expected_providers + forbidden_providers}
            require(all(relocations[symbol] > 0 for symbol in expected_providers),
                    "{} lost a required provider relocation: {}".format(
                        identifier, relocations))
            require(all(relocations[symbol] == 0 for symbol in forbidden_providers),
                    "{} retained a forbidden provider relocation: {}".format(
                        identifier, relocations))
            objects.append(object_path)
            results.append({
                "id": identifier, "status": "pass", "bodies": list(bodies),
                "provider_relocations": relocations,
                "producer_elapsed_ns": compile_elapsed_ns,
                "source_sha256": sha256(source), "object_sha256": sha256(object_path),
            })

        placement_object = artifact / "map-placement.o"
        placement_started = time.perf_counter_ns()
        execute([inputs["producer"], inputs["map_placement_source"], placement_object], environment)
        producer_elapsed_ns += time.perf_counter_ns() - placement_started
        placement_inspection = execute(
            [inputs["llvm_readobj"], "--symbols", "--relocations", placement_object],
            environment).stdout
        placement_expected = {
            "lions.rt.v4.map_make_stack": 4,
            "lions.rt.v3.map_make": 16,
            "lions.rt.v2.map_make": 2,
            "lions.rt.v6.map_assign_fast64_trusted": 1,
        }
        placement_providers = {symbol: relocation_count(placement_inspection, symbol)
                               for symbol in placement_expected}
        require(placement_providers == placement_expected,
                "map placement budget/range provider inventory changed: " +
                repr(placement_providers))
        objects.append(placement_object)

        binary = artifact / "book12-post-v2-r4-capabilities"
        link_started = time.perf_counter_ns()
        link_command = [
            inputs["clang"], "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti",
            "-no-pie", "-Wl,--build-id=none", "-I", include_root, inputs["driver"],
        ] + objects + [inputs["runtime_library"], inputs["basic_library"], "-lstdc++", "-lm",
                       "-pthread"]
        if arguments.sanitize_runtime:
            link_command.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        link_command.extend(["-o", binary])
        execute(link_command, environment)
        link_elapsed_ns = time.perf_counter_ns() - link_started
        executed = execute([binary], environment)
        require(executed.stderr == "" and executed.stdout == EXPECTED_STDOUT,
                "capability runtime oracle changed: " + executed.stdout + executed.stderr)
        placement_run = execute([binary, "--placement-regressions"], environment)
        require(placement_run.stderr == "" and placement_run.stdout ==
                "PASS Book 12 map placement: budget/containment/range, roots=0 live=0\n",
                "map placement runtime oracle changed: " +
                placement_run.stdout + placement_run.stderr)

        payload = {
            "schema_id": "lions.performance.book-12-post-v2-r4-capabilities.v1",
            "schema_version": 1, "classification": "correctness-gate",
            "performance_conclusion": False, "capability_count": len(results),
            "pass_count": len(results), "deferred_count": 0, "capability_gaps": 0,
            "results": results, "stdout": executed.stdout.strip(),
            "map_placement_regressions": {
                "status": "pass", "stdout": placement_run.stdout.strip(),
                "provider_relocations": placement_providers,
                "source_sha256": sha256(inputs["map_placement_source"]),
                "object_sha256": sha256(placement_object),
            },
            "compile_cost": {
                "producer_elapsed_ns": producer_elapsed_ns,
                "link_elapsed_ns": link_elapsed_ns,
                "total_elapsed_ns": producer_elapsed_ns + link_elapsed_ns,
                "binary_bytes": binary.stat().st_size,
            },
            "environment": {
                "producer_sha256": sha256(inputs["producer"]),
                "runtime_sha256": sha256(inputs["runtime_library"]),
                "basic_sha256": sha256(inputs["basic_library"]),
                "driver_sha256": sha256(inputs["driver"]),
                "runner_sha256": sha256(Path(__file__).resolve()),
                "binary_sha256": sha256(binary),
                "sanitize_runtime": arguments.sanitize_runtime,
            },
        }
        report.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(EXPECTED_STDOUT.rstrip())
        print("REPORT " + str(report))
        return 0
    except (GateError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL Book 12 post-v2 R4 capabilities: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
