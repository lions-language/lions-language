#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project
"""Inspect and link-run the Book 10 real-source Select producer."""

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
    parser.add_argument("--llvm-objcopy", type=Path, required=True)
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
        require("PRODUCED Book 10 source Select fixture: bodies=14, "
                "scalar/pointer/aggregate/interface receive/send/default/break CFG exact" in
                produced.stdout,
                "source Select producer did not report its exact contract")
        bodies = [line[5:] for line in produced.stdout.splitlines() if line.startswith("BODY ")]
        require(bodies == ["book10/select-production.Receive",
                           "book10/select-production.ReceiveOK",
                           "book10/select-production.Assign",
                           "book10/select-production.Send",
                           "book10/select-production.Break",
                           "book10/select-production.MakePointer",
                           "book10/select-production.PointerReceive",
                           "book10/select-production.PointerSend",
                           "book10/select-production.MakePayload",
                           "book10/select-production.PayloadReceive",
                           "book10/select-production.PayloadSend",
                           "book10/select-production.MakeAny",
                           "book10/select-production.AnyReceive",
                           "book10/select-production.AnySend"],
                "source Select body identity/order changed: " + repr(bodies))

        object_path = artifact / "book10-select-production.o"
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "source Select producer did not publish ELF")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        select_v1 = inspected.stdout.count("R_X86_64_PLT32 lions.rt.v2.channel_select")
        try_select_v3 = inspected.stdout.count(
            "R_X86_64_PLT32 lions.rt.v3.channel_try_select")
        select_v0 = inspected.stdout.count("R_X86_64_PLT32 lions.rt.v0.select")
        channel_make = inspected.stdout.count("R_X86_64_PLT32 lions.rt.v3.channel_make")
        go_panic = inspected.stdout.count("R_X86_64_PLT32 lions.rt.v1.go_panic")
        require(select_v1 == 11 and try_select_v3 == 5 and select_v0 == 0 and
                channel_make == 3 and go_panic >= 11,
                "source Select relocation set changed: v2={}, try-v3={}, v0={}, make={}, "
                "panic={}".format(select_v1, try_select_v3, select_v0, channel_make,
                                  go_panic))
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require("ud2" not in disassembled.stdout,
                "source Select production object retained a terminal trap")

        physical_section_path = artifact / "book10-select-production.llvm-stackmaps.bin"
        semantic_section_path = artifact / "book10-select-production.lions-stackmaps.bin"
        run([arguments.llvm_objcopy.resolve(),
             "--dump-section=.llvm_stackmaps=" + str(physical_section_path), object_path])
        run([arguments.llvm_objcopy.resolve(),
             "--dump-section=.lions.stackmaps=" + str(semantic_section_path), object_path])
        physical_section = physical_section_path.read_bytes()
        semantic_section = semantic_section_path.read_bytes()
        require(len(physical_section) >= 16 and physical_section[0] == 3 and
                int.from_bytes(physical_section[4:8], "little") == 14 and
                int.from_bytes(physical_section[12:16], "little") == 14,
                "source Select physical stack-map scope changed")
        require(len(semantic_section) >= 24,
                "source Select semantic stack-map section is malformed")
        semantic_sites = int.from_bytes(semantic_section[16:20], "little")
        semantic_roots = int.from_bytes(semantic_section[20:24], "little")
        relocation_sites = sum(
            (int.from_bytes(semantic_section[24 + index * 32 + 28:
                                             24 + index * 32 + 32], "little") & 1) != 0
            for index in range(semantic_sites))
        require(semantic_sites == 14 and semantic_roots == 21 and relocation_sites == 11,
                "source Select semantic stack-map scope changed")

        executable = artifact / "book10-select-production"
        command = [arguments.clang.resolve(), "-std=c++20", "-O2", "-fno-exceptions",
                   "-fno-rtti", "-I", arguments.include_root.resolve(),
                   arguments.driver.resolve(), object_path,
                   arguments.runtime_library.resolve(), "-lstdc++", "-lm", "-pthread"]
        if arguments.sanitize_runtime:
            command.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        command.extend(["-o", executable])
        run(command)
        executed = run([executable, physical_section_path, semantic_section_path], environment)
        expected = ("select-source-ok winner=2083 close=-3 assign=-4 receive-default=-1 "
                    "send-winner=2 send-default=0 break=8/9 blocking=2089 "
                    "pointer=149/163 pointer-close=1 payload=173:37/181:41 "
                    "any=191/193 any-close=1 relocated=197/199:43/211 "
                    "roots=0 committed=1x2stw parks=5 wakes=5 relocations=4\n")
        require(executed.stdout == expected,
                "source Select link-run result changed: " + executed.stdout)

        report = {
            "schema_version": 1,
            "id": "book-10-select-source-production-v1",
            "object_sha256": digest(object_path),
            "executable_sha256": digest(executable),
            "body_symbols": bodies,
            "provider_relocations": {"channel_select_v1": select_v1,
                                     "channel_try_select_v3": try_select_v3,
                                     "operation_select_v0": select_v0,
                                     "channel_make_v2": channel_make,
                                     "go_panic_v1": go_panic},
            "stack_maps": {"physical_functions": 14, "physical_records": 14,
                           "semantic_sites": semantic_sites,
                           "semantic_roots": semantic_roots,
                           "relocation_sites": relocation_sites,
                           "runtime_installed": True},
            "behavior": {"receive_second_case": 2083, "closed_comma_ok": -3,
                         "assigned_comma_ok": -4,
                         "receive_default": -1, "send_second_case": 2,
                         "send_default": 0, "selected_break": 8,
                         "default_break": 9, "blocking_wake": 2089,
                         "pointer_receive": 149, "pointer_send": 163,
                         "pointer_closed_zero": True,
                         "payload_receive": {"value": 173, "tag": 37},
                         "payload_send": {"value": 181, "tag": 41},
                         "interface_receive": 191, "interface_send": 193,
                         "interface_closed_zero": True, "live_bytes_after_release": 0,
                         "relocated_pointer_receive": 197,
                         "relocated_payload_receive": {"value": 199, "tag": 43},
                         "relocated_interface_receive": 211,
                         "committed_select_waiters": 1,
                         "committed_select_stw_cycles_each": 2,
                         "committed_select_receive": 223,
                         "parks": 5, "wakes": 5, "parked_stack_relocations": 4},
            "trap_instructions": 0,
            "passed": True,
        }
        arguments.report.resolve().parent.mkdir(parents=True, exist_ok=True)
        arguments.report.resolve().write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("PASS Book 10 source Select: HIR/MIR/LLVM v1 producer, "
              "scalar/pointer/aggregate/interface roots, default/break/blocking exact")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print("FAIL Book 10 source Select: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
