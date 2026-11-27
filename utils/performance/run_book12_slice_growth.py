#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Compile and run the Book 12 M04 production slice-growth correctness gate."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


EXPECTED_BODIES = [
    "book12/coverage-matrix.SliceGrow64",
    "book12/coverage-matrix.SliceGrowSmall",
    "book12/coverage-matrix.SliceGrowThreshold",
    "book12/coverage-matrix.SliceGrowSmooth",
]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def file(path, label):
    result = Path(path).resolve()
    require(result.is_file(), label + " is missing: " + str(result))
    return result


def output_directory(path):
    repository = Path(__file__).resolve().parents[2]
    output_root = (repository / "out").resolve()
    result = Path(path).resolve()
    require(result != output_root and output_root in result.parents,
            "artifact directory must be a child of repository out/")
    return result


def execute(command, environment):
    completed = subprocess.run(
        [str(item) for item in command], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, env=environment)
    require(completed.returncode == 0,
            "command failed ({}):\n{}{}".format(
                completed.returncode, completed.stdout, completed.stderr))
    return completed


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--driver", required=True)
    parser.add_argument("--runtime-library", required=True)
    parser.add_argument("--basic-library", required=True)
    parser.add_argument("--include-root", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-objcopy", required=True)
    parser.add_argument("--llvm-readobj", required=True)
    parser.add_argument("--llvm-objdump", required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()
    try:
        producer = file(arguments.producer, "producer")
        source = file(arguments.source, "source")
        driver = file(arguments.driver, "driver")
        runtime = file(arguments.runtime_library, "Runtime archive")
        basic = file(arguments.basic_library, "Basic archive")
        include_root = Path(arguments.include_root).resolve()
        require(include_root.is_dir(), "include root is missing")
        clang = file(arguments.clang, "clang++")
        objcopy = file(arguments.llvm_objcopy, "llvm-objcopy")
        readobj = file(arguments.llvm_readobj, "llvm-readobj")
        objdump = file(arguments.llvm_objdump, "llvm-objdump")
        artifact = output_directory(arguments.artifact_directory)
        report = Path(arguments.report).resolve()
        require(report.parent == artifact, "report must be inside the artifact directory")
        if artifact.exists():
            shutil.rmtree(str(artifact))
        artifact.mkdir(parents=True)
        compiler_tmp = artifact / "compiler-tmp"
        compiler_tmp.mkdir()
        environment = os.environ.copy()
        environment["TMPDIR"] = str(compiler_tmp)
        if arguments.sanitize_runtime:
            options = [item for item in environment.get("ASAN_OPTIONS", "").split(":") if item]
            if not any(item.startswith("detect_leaks=") for item in options):
                options.append("detect_leaks=0")
            if not any(item.startswith("halt_on_error=") for item in options):
                options.append("halt_on_error=1")
            environment["ASAN_OPTIONS"] = ":".join(options)

        object_path = artifact / "book12-slice-growth.o"
        produced = execute([producer, source, object_path], environment)
        bodies = [line.split(" ", 2)[2] for line in produced.stdout.splitlines()
                  if line.startswith("BODY ")]
        require(bodies == EXPECTED_BODIES,
                "production body identity/order changed: " + repr(bodies))
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "producer did not emit an ELF object")

        inspected = execute([readobj, "--symbols", "--relocations", object_path], environment)
        providers = {
            "slice_make_pointer_free_v2": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v2.slice_make_pointer_free"),
            "go_panic_v1": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.go_panic"),
        }
        require(providers == {"slice_make_pointer_free_v2": 2, "go_panic_v1": 3},
                "production provider relocation set changed: " + repr(providers))
        stackmap_dump = execute([readobj, "--stackmap", object_path], environment)
        patchpoint_ids = re.findall(r"Record ID: ([0-9]+)", stackmap_dump.stdout)
        require(len(patchpoint_ids) == 7 and len(set(patchpoint_ids)) == 7,
                "optimized physical stack map contains a missing or duplicated patchpoint ID")
        disassembled = execute([objdump, "--disassemble", object_path], environment)
        require("ud2" not in disassembled.stdout,
                "production object retained an llvm.trap instruction")

        physical = artifact / "llvm-stackmaps.bin"
        semantic = artifact / "lions-stackmaps.bin"
        execute([objcopy, "--dump-section=.llvm_stackmaps=" + str(physical), object_path],
                environment)
        execute([objcopy, "--dump-section=.lions.stackmaps=" + str(semantic), object_path],
                environment)
        require(physical.stat().st_size >= 16 and semantic.stat().st_size >= 24,
                "production stack-map sections are malformed")

        executable = artifact / "book12-slice-growth"
        link = [
            clang, "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti", "-no-pie",
            "-Wl,--build-id=none", "-I", include_root, driver, object_path, runtime, basic,
            "-lstdc++", "-lm", "-pthread",
        ]
        if arguments.sanitize_runtime:
            link.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        link.extend(["-o", executable])
        execute(link, environment)
        executed = execute([executable, physical, semantic], environment)
        expected = ("PASS Book 12 M04 slice growth production: grow=64064065 "
                    "small=5006006 threshold=257512001 smooth=513832001 "
                    "allocations=7 live=0\n")
        require(executed.stdout == expected,
                "production growth/link-run result changed: " + executed.stdout)

        result = {
            "schema_id": "lions.book12.m04-slice-growth-correctness.v1",
            "schema_version": 1,
            "classification": "correctness-gate",
            "performance_conclusion": False,
            "source_sha256": sha256(source),
            "producer_sha256": sha256(producer),
            "runtime_sha256": sha256(runtime),
            "object_sha256": sha256(object_path),
            "executable_sha256": sha256(executable),
            "body_symbols": bodies,
            "provider_relocations": providers,
            "physical_patchpoint_ids": [int(value) for value in patchpoint_ids],
            "stackmap_bytes": {"physical": physical.stat().st_size,
                               "semantic": semantic.stat().st_size},
            "result": executed.stdout.rstrip("\n"),
        }
        report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        sys.stdout.write(executed.stdout)
        print("REPORT " + str(report))
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print("FAIL Book 12 M04 slice growth production: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
