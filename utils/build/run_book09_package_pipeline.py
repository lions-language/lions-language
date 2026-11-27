#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build, inspect, link, run, and report the Book 09 package pipeline fixture."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def run(command):
    return subprocess.run(
        [str(item) for item in command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--lion", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--harness", type=Path, required=True)
    parser.add_argument("--direct-harness", type=Path, required=True)
    parser.add_argument("--global-harness", type=Path, required=True)
    parser.add_argument("--helpers-harness", type=Path, required=True)
    parser.add_argument("--direct-source", type=Path, action="append", required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        arguments.artifact_directory.mkdir(parents=True, exist_ok=True)
        produced = run([arguments.producer, arguments.artifact_directory])
        require(produced.returncode == 0,
                "package producer failed: " + produced.stdout + produced.stderr)
        require("PASS Book 9 package pipeline" in produced.stdout,
                "package producer did not emit its stable success marker")

        objects = [
            ("O0", arguments.artifact_directory / "book09-package-o0.o"),
            ("O0-reversed",
             arguments.artifact_directory / "book09-package-o0-reversed.o"),
            ("O2", arguments.artifact_directory / "book09-package-o2.o"),
        ]
        required_symbols = [
            "lions$book09$2Fpipeline$2Eadd",
            "lions$book09$2Fpipeline$2Eidentity",
            "lions$book09$2Fpipeline$2EAnswer",
        ]
        object_reports = []
        link_run_cases = 0
        package_relative_debug = True
        for profile, object_path in objects:
            require(object_path.read_bytes()[:4] == b"\x7fELF",
                    profile + " did not produce ELF")
            inspected = run([arguments.llvm_readobj, "--symbols", "--sections",
                             object_path])
            require(inspected.returncode == 0,
                    profile + " object inspection failed: " + inspected.stderr)
            for symbol in required_symbols:
                require(symbol in inspected.stdout,
                        profile + " object is missing " + symbol)
            debug_strings = run([
                arguments.llvm_readobj, "--string-dump=.debug_line_str",
                object_path,
            ])
            require(debug_strings.returncode == 0,
                    profile + " debug provenance inspection failed: " +
                    debug_strings.stderr)
            for source_name in ("a.go", "b.go", "c.go"):
                require(source_name in debug_strings.stdout,
                        profile + " debug provenance is missing " + source_name)
            forbidden_roots = {str(ROOT), str(arguments.direct_source[0].parent)}
            package_relative_debug = package_relative_debug and all(
                root not in debug_strings.stdout for root in forbidden_roots)
            executable = arguments.artifact_directory / (
                "book09-package-" + profile.lower() + "-run")
            linked = run([arguments.clang, "-fuse-ld=lld", arguments.harness,
                          object_path, "-o", executable])
            require(linked.returncode == 0,
                    profile + " link failed: " + linked.stdout + linked.stderr)
            executed = run([executable])
            require(executed.returncode == 0,
                    profile + " executable returned " + str(executed.returncode))
            link_run_cases += 1
            object_reports.append({
                "profile": profile,
                "sha256": digest(object_path),
                "elf": True,
                "required_symbols": len(required_symbols),
            })
            require(len(object_reports[-1]["sha256"]) == 64 and
                    all(character in "0123456789abcdef"
                        for character in object_reports[-1]["sha256"]),
                    profile + " object digest is not canonical SHA-256")

        input_order_exact = objects[0][1].read_bytes() == objects[1][1].read_bytes()
        require(input_order_exact,
                "reversing CLI/package source order changed O0 object bytes")
        require(package_relative_debug,
                "package object debug provenance contains a checkout path")
        require(len(arguments.direct_source) == 3,
                "direct package fixture must contain exactly three sources")
        direct_objects = []
        for label, source_order in (
                ("forward", arguments.direct_source),
                ("reversed", list(reversed(arguments.direct_source)))):
            direct_object = arguments.artifact_directory / (
                "book09-package-direct-" + label + ".o")
            compiled = run([arguments.lion, "-O0", "-o", direct_object] +
                           source_order)
            require(compiled.returncode == 0,
                    "direct " + label + " compile failed: " +
                    compiled.stdout + compiled.stderr)
            require(direct_object.read_bytes()[:4] == b"\x7fELF",
                    "direct " + label + " output is not ELF")
            debug_strings = run([
                arguments.llvm_readobj, "--string-dump=.debug_line_str",
                direct_object,
            ])
            require(debug_strings.returncode == 0,
                    "direct " + label + " debug provenance inspection failed")
            for source_name in ("a.go", "b.go", "c.go"):
                require(source_name in debug_strings.stdout,
                        "direct " + label + " debug provenance is missing " +
                        source_name)
            package_relative_debug = package_relative_debug and all(
                root not in debug_strings.stdout for root in forbidden_roots)
            direct_executable = arguments.artifact_directory / (
                "book09-package-direct-" + label + "-run")
            linked = run([arguments.clang, "-fuse-ld=lld",
                          arguments.direct_harness, direct_object,
                          "-o", direct_executable])
            require(linked.returncode == 0,
                    "direct " + label + " link failed: " + linked.stderr)
            executed = run([direct_executable])
            require(executed.returncode == 0,
                    "direct " + label + " executable failed")
            link_run_cases += 1
            direct_objects.append(direct_object)
        direct_input_order_exact = (
            direct_objects[0].read_bytes() == direct_objects[1].read_bytes())
        require(direct_input_order_exact,
                "direct package input order changed object bytes")
        require(package_relative_debug,
                "direct package debug provenance contains a checkout path")
        global_init_runs = 0
        for package_name, harness in (
                ("global", arguments.global_harness),
                ("helpers", arguments.helpers_harness)):
            for optimization in ("o0", "o2"):
                object_path = arguments.artifact_directory / (
                    "book09-" + package_name + "-" + optimization + ".o")
                require(object_path.read_bytes()[:4] == b"\x7fELF",
                        package_name + " " + optimization + " is not ELF")
                executable = arguments.artifact_directory / (
                    "book09-" + package_name + "-" + optimization + "-run")
                linked = run([arguments.clang, "-fuse-ld=lld", harness,
                              object_path, "-o", executable])
                require(linked.returncode == 0,
                        package_name + " " + optimization +
                        " link failed: " + linked.stderr)
                executed = run([executable])
                require(executed.returncode == 0,
                        package_name + " " + optimization +
                        " executable failed")
                link_run_cases += 1
                if package_name == "global":
                    global_init_runs += 1
        report = {
            "schema_version": 1,
            "id": "book-09-package-pipeline-v1",
            "target": "x86_64-unknown-linux-gnu",
            "source_files": 3,
            "body_symbols": 3,
            "package_cases": 3,
            "objects": object_reports,
            "input_order_exact": input_order_exact,
            "direct_objects": len(direct_objects),
            "direct_input_order_exact": direct_input_order_exact,
            "package_relative_debug": package_relative_debug,
            "global_objects": 2,
            "helpers_objects": 2,
            "global_init_runs": global_init_runs,
            "link_run_cases": link_run_cases,
            "semantic_failures": 1,
            "hir_failures": 1,
            "published_partial_objects": 0,
        }
        schema = json.loads((ROOT / "config" / "quality" / "schemas" /
                             "book-09-package-pipeline-v1.schema.json").read_text(
                                 encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 9 package pipeline: 3 packages, O0/O2 link-run, order exact, fail closed")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 9 package pipeline: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
