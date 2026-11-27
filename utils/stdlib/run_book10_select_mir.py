#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project
"""Inspect and link-run the Book 10 typed Select MIR/LLVM producer."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def run(command, environment=None):
    completed = subprocess.run([str(item) for item in command], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True,
                               env=environment)
    if completed.returncode != 0:
        raise RuntimeError("command failed ({}):\n{}\n{}".format(
            completed.returncode, completed.stdout, completed.stderr))
    return completed


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--llvm-objdump", type=Path, required=True)
    parser.add_argument("--include-root", type=Path, required=True)
    parser.add_argument("--runtime-library", type=Path, required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    environment = None
    if arguments.sanitize_runtime:
        environment = os.environ.copy()
        options = [item for item in environment.get("ASAN_OPTIONS", "").split(":") if item]
        if not any(item.startswith("detect_leaks=") for item in options):
            options.append("detect_leaks=0")
        environment["ASAN_OPTIONS"] = ":".join(options)
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(artifact)
        artifact.mkdir(parents=True)
        produced = run([arguments.producer.resolve(), artifact], environment)
        require("PRODUCED Book 10 typed Select MIR fixture: bodies=3, mutations=12, "
                "blocking/default/empty CFG exact" in produced.stdout,
                "typed Select MIR producer did not report its exact contract")
        bodies = [line[5:] for line in produced.stdout.splitlines() if line.startswith("BODY ")]
        require(bodies == ["book10/select-mir.Blocking", "book10/select-mir.Default",
                           "book10/select-mir.Empty"],
                "typed Select MIR body identity/order changed: " + repr(bodies))

        object_path = artifact / "book10-select-mir.o"
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "typed Select MIR producer did not publish ELF")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        select_v1 = inspected.stdout.count("R_X86_64_PLT32 lions.rt.v2.channel_select")
        select_v0 = inspected.stdout.count("R_X86_64_PLT32 lions.rt.v0.select")
        require(select_v1 == 3 and select_v0 == 0,
                "typed Select provider relocation set changed: v1={}, v0={}".format(
                    select_v1, select_v0))
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require("ud2" not in disassembled.stdout,
                "typed Select MIR object retained a terminal trap")

        executable = artifact / "book10-select-mir"
        command = [arguments.clang.resolve(), "-std=c++20", "-O2", "-fno-exceptions",
                   "-fno-rtti", "-I", arguments.include_root.resolve(),
                   arguments.driver.resolve(), object_path,
                   arguments.runtime_library.resolve(), "-lstdc++", "-lm", "-pthread"]
        if arguments.sanitize_runtime:
            command.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        command.extend(["-o", executable])
        run(command)
        executed = run([executable], environment)
        expected = ("select-mir-ok winner=83 default=-1 close=0 cancel=-2 empty=-2 "
                    "parks=2 cancelled=2\n")
        require(executed.stdout == expected,
                "typed Select MIR link-run result changed: " + executed.stdout)

        report = {
            "schema_version": 1,
            "id": "book-10-select-mir-production-v1",
            "object_sha256": digest(object_path),
            "executable_sha256": digest(executable),
            "body_symbols": bodies,
            "provider_relocations": {"channel_select_v2": select_v1,
                                     "operation_select_v0": select_v0},
            "mutations_rejected": 12,
            "behavior": {"second_case_winner": 83, "default": -1,
                         "closed_receive_zero": 0, "cancel_panic_edge": -2,
                         "empty_select_park_then_cancel": -2,
                         "parks": 2, "cancelled": 2},
            "trap_instructions": 0,
            "passed": True,
        }
        arguments.report.resolve().parent.mkdir(parents=True, exist_ok=True)
        arguments.report.resolve().write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("PASS Book 10 typed Select MIR: v1 frame producer, 12 verifier mutations, "
              "winner/default/close/cancel/empty park exact")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print("FAIL Book 10 typed Select MIR: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
