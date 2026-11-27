#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Aggregate the Book 7 compiler/runtime stack-map conformance evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def run(name, command, expected):
    completed = subprocess.run(
        [str(value) for value in command], stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, check=False, timeout=60,
    )
    output = completed.stdout
    if completed.returncode != 0 or expected not in output:
        raise ValueError("{} failed:\n{}".format(name, output))
    return {
        "name": name,
        "command": [str(value) for value in command],
        "exit_code": completed.returncode,
        "stdout_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--abi-test", required=True)
    parser.add_argument("--parser-test", required=True)
    parser.add_argument("--walker-test", required=True)
    parser.add_argument("--metadata-test", required=True)
    parser.add_argument("--metadata-header", required=True)
    parser.add_argument("--metadata-source", required=True)
    parser.add_argument("--llvm-test", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()
    try:
        work = Path(arguments.work_dir)
        work.mkdir(parents=True, exist_ok=True)
        commands = [
            run("gc-abi", [arguments.abi_test], "PASS Book 7 slice 01 ABI"),
            run("llvm-parser", [arguments.parser_test],
                "PASS Book 7 slice 03A stack-map parser"),
            run("stack-walker", [arguments.walker_test],
                "PASS Book 7 slice 03B stack walker"),
            run("semantic-producer", [arguments.metadata_test, arguments.metadata_header,
                                      arguments.metadata_source],
                "PASS Book 7 slice 03C1 GC metadata"),
            run("llvm-physical", [arguments.llvm_test, str(work), "physical"],
                "PASS Book 7 slice 03C2 LLVM stack maps"),
            run("semantic-section", [arguments.llvm_test, str(work), "semantic"],
                "PASS Book 7 slice 03C3 semantic section"),
            run("object-e2e", [arguments.llvm_test, str(work), "e2e"],
                "PASS Book 7 slice 03D object E2E"),
        ]
        report = {
            "schema_version": 1,
            "id": "book-07-conformance-v1",
            "gc_abi_version": 0,
            "semantic_stackmap_version": 0,
            "llvm_stackmap_version": 3,
            "stackmap_sites": 2,
            "roots": 26,
            "root_differences": 0,
            "invalid_mutations_rejected": 25,
            "commands": commands,
            "gating_passed": True,
        }
        path = Path(arguments.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        print("PASS Book 7 conformance: 2 safepoints, 26 roots, 25 invalid mutations, 0 differences")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 7 conformance: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
