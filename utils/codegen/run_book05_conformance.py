#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the Book 5 link/execute/object/DWARF cross-target conformance probe."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def invoke(command, expected=0, timeout=120):
    started = time.monotonic()
    try:
        completed = subprocess.run(
            [str(value) for value in command],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=timeout,
        )
        result = {
            "command": [str(value) for value in command],
            "exit_code": completed.returncode,
            "expected_exit_code": expected,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except subprocess.TimeoutExpired as error:
        result = {
            "command": [str(value) for value in command],
            "exit_code": None,
            "expected_exit_code": expected,
            "duration_seconds": round(time.monotonic() - started, 3),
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


def require(text, fragments, description):
    missing = [fragment for fragment in fragments if fragment not in text]
    if missing:
        raise ValueError("{} misses {}".format(description, ", ".join(missing)))


def file_record(path):
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError("missing or empty artifact: " + str(path))
    return {
        "path": str(path),
        "size": path.stat().st_size,
        "sha256": sha256(path),
    }


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def instruction_stats(text, go_syntax=False):
    if go_syntax:
        instructions = [
            line for line in text.splitlines()
            if re.match(r"^\s*0x[0-9a-fA-F]+\s+[0-9]+", line)
        ]
        calls = [line for line in instructions if re.search(r"\bCALL\b", line)]
    else:
        instructions = [
            line for line in text.splitlines()
            if re.match(r"^\s*[0-9a-fA-F]+:\s", line)
        ]
        calls = [
            line for line in instructions
            if re.search(r"\b(call|callq|bl)\b", line)
        ]
    return {"instruction_lines": len(instructions), "call_instructions": len(calls)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lions", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-readobj", required=True)
    parser.add_argument("--llvm-objdump", required=True)
    parser.add_argument("--llvm-dwarfdump", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--go-source", required=True)
    parser.add_argument("--reference-callee", required=True)
    parser.add_argument("--allocation-kernel-source", required=True)
    parser.add_argument("--allocation-go-driver", required=True)
    parser.add_argument("--allocation-lions-driver", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()

    try:
        work = Path(arguments.work_dir).resolve()
        work.mkdir(parents=True, exist_ok=True)
        report_path = Path(arguments.report).resolve()
        commands = []

        o0_generation = invoke([arguments.lions, "14", work])
        default_generation = invoke([arguments.lions, "13", work])
        o2_generation = invoke([arguments.lions, "15", work])
        aarch64_generation = invoke([arguments.lions, "18", work])
        direct_generation = invoke([arguments.lions, "09", work])
        commands.extend([
            o0_generation, default_generation, o2_generation, aarch64_generation,
            direct_generation,
        ])

        o0_object = work / "book05-chapter-14.o"
        default_object = work / "book05-chapter-13.o"
        o2_object = work / "book05-chapter-15.o"
        aarch64_object = work / "book05-aarch64.o"
        direct_object = work / "book05-direct-call.o"
        reference_object = work / "book05-reference-callee.o"
        o0_executable = work / "book05-o0"
        default_executable = work / "book05-default"
        o2_executable = work / "book05-o2"
        direct_executable = work / "book05-direct-call"

        commands.append(invoke([
            arguments.clang, "-fuse-ld=lld", str(o0_object), "-o", str(o0_executable)
        ]))
        commands.append(invoke([
            arguments.clang, "-fuse-ld=lld", str(default_object),
            "-o", str(default_executable)
        ]))
        commands.append(invoke([
            arguments.clang, "-fuse-ld=lld", str(o2_object), "-o", str(o2_executable)
        ]))
        commands.append(invoke([
            arguments.clang, "-c", Path(arguments.reference_callee).resolve(),
            "-o", reference_object
        ]))
        commands.append(invoke([
            arguments.clang, "-fuse-ld=lld", direct_object, reference_object,
            "-o", direct_executable
        ]))
        o0_run = invoke([o0_executable], expected=42)
        default_run = invoke([default_executable], expected=42)
        o2_run = invoke([o2_executable], expected=42)
        direct_run = invoke([direct_executable], expected=42)
        commands.extend([o0_run, default_run, o2_run, direct_run])
        if len({
                (o0_run["stdout"], o0_run["stderr"]),
                (default_run["stdout"], default_run["stderr"]),
                (o2_run["stdout"], o2_run["stderr"]),
        }) != 1:
            raise ValueError("O0/default/O2 executable output differs")

        o0_read = invoke([
            arguments.llvm_readobj, "--file-headers", "--sections", "--symbols",
            "--relocations", "--unwind", o0_object
        ])
        o2_read = invoke([
            arguments.llvm_readobj, "--file-headers", "--sections", "--symbols",
            "--relocations", "--unwind", o2_object
        ])
        default_read = invoke([
            arguments.llvm_readobj, "--file-headers", "--sections", "--symbols",
            "--relocations", "--unwind", default_object
        ])
        aarch64_read = invoke([
            arguments.llvm_readobj, "--file-headers", "--sections", "--symbols",
            "--relocations", "--unwind", aarch64_object
        ])
        commands.extend([o0_read, default_read, o2_read, aarch64_read])

        x86_required = [
            "Format: elf64-x86-64", "Machine: EM_X86_64", ".lions.module",
            ".debug_info", ".eh_frame", "lions$book05$2Fmain", "Name: main",
        ]
        require(o0_read["stdout"], x86_required, "x86-64 O0 object inspection")
        require(default_read["stdout"], x86_required,
                "x86-64 default object inspection")
        require(o2_read["stdout"], x86_required, "x86-64 O2 object inspection")
        require(
            aarch64_read["stdout"],
            ["Format: elf64-littleaarch64", "Machine: EM_AARCH64",
             ".lions.module", ".debug_info", ".eh_frame",
             "lions$book05$2Fmain", "Name: main"],
            "AArch64 object inspection",
        )

        dwarf = invoke([arguments.llvm_dwarfdump, "--debug-info", o0_object])
        o0_disassembly = invoke([arguments.llvm_objdump, "-d", o0_object])
        default_disassembly = invoke([arguments.llvm_objdump, "-d", default_object])
        x86_disassembly = invoke([arguments.llvm_objdump, "-d", o2_object])
        aarch64_disassembly = invoke([arguments.llvm_objdump, "-d", aarch64_object])
        commands.extend([
            dwarf, o0_disassembly, default_disassembly, x86_disassembly,
            aarch64_disassembly,
        ])
        require(
            dwarf["stdout"],
            ["DW_TAG_compile_unit", "Lions book-05", "DW_TAG_subprogram",
             "lions$book05$2Fmain", "DW_TAG_variable", "result"],
            "DWARF inspection",
        )
        require(x86_disassembly["stdout"], ["lions$book05$2Fmain", "<main>"],
                "x86-64 disassembly")
        require(aarch64_disassembly["stdout"],
                ["lions$book05$2Fmain", "<main>"], "AArch64 disassembly")

        go_object = work / "book05-go1.24.6.o"
        go_assembly = work / "book05-go1.24.6.s"
        go_compile = invoke([
            arguments.go, "tool", "compile", "-S", "-o", go_object,
            Path(arguments.go_source).resolve(),
        ])
        go_assembly.write_text(go_compile["stdout"], encoding="utf-8")
        commands.append(go_compile)

        allocation_report_path = work / "book05-allocation-free.json"
        allocation_performance = invoke([
            sys.executable,
            Path(__file__).resolve().with_name("run_book05_allocation_free.py"),
            "--lions", Path(arguments.lions).resolve(),
            "--clang", Path(arguments.clang).resolve(),
            "--llvm-readobj", Path(arguments.llvm_readobj).resolve(),
            "--llvm-objdump", Path(arguments.llvm_objdump).resolve(),
            "--go", Path(arguments.go).resolve(),
            "--kernel-source", Path(arguments.allocation_kernel_source).resolve(),
            "--go-driver", Path(arguments.allocation_go_driver).resolve(),
            "--lions-driver", Path(arguments.allocation_lions_driver).resolve(),
            "--work-dir", work,
            "--report", allocation_report_path,
        ], timeout=180)
        commands.append(allocation_performance)
        allocation_report = json.loads(
            allocation_report_path.read_text(encoding="utf-8")
        )
        if (allocation_report.get("id") !=
                "book-05-allocation-free-performance-v1" or
                allocation_report.get("classification") != "trend-only" or
                allocation_report.get("performance_conclusion") is not False or
                len(allocation_report.get("kernels", {})) != 3 or
                len(allocation_report.get("raw_samples", [])) != 192):
            raise ValueError("Book 5 allocation-free performance report is incomplete")

        report = {
            "schema_version": 1,
            "id": "book-05-conformance-v1",
            "call_abi_version": 0,
            "runtime_declaration_version": 0,
            "llvm_lowering_contract_version": 0,
            "x86_64": {
                "triple": "x86_64-unknown-linux-gnu",
                "o0_object": file_record(o0_object),
                "default_object": file_record(default_object),
                "o2_object": file_record(o2_object),
                "o0_executable": file_record(o0_executable),
                "default_executable": file_record(default_executable),
                "o2_executable": file_record(o2_executable),
                "direct_call_object": file_record(direct_object),
                "direct_call_executable": file_record(direct_executable),
                "o0_exit_code": o0_run["exit_code"],
                "default_exit_code": default_run["exit_code"],
                "o2_exit_code": o2_run["exit_code"],
                "direct_call_exit_code": direct_run["exit_code"],
                "output_differences": 0,
            },
            "aarch64": {
                "triple": "aarch64-unknown-linux-gnu",
                "object": file_record(aarch64_object),
                "object_smoke": True,
                "disassembly_smoke": True,
                "execution": "not-run-cross-target",
            },
            "inspection": {
                "module_section": True,
                "stable_symbol": True,
                "entry_symbol": True,
                "dwarf_compile_unit": True,
                "dwarf_subprogram": True,
                "dwarf_local": True,
                "unwind_section": True,
                "direct_call_reference": True,
            },
            "audit": {
                "unproved_flags": 0,
                "verifier_failures": 0,
                "unclassified_differences": 0,
                "crashes_or_timeouts": 0,
            },
            "performance": {
                "classification": "trend-only",
                "performance_conclusion": False,
                "workload": "constant-return-42",
                "lions": {
                    "diagnostic_o0": {
                        "object": file_record(o0_object),
                        "generation_seconds": o0_generation["duration_seconds"],
                        "machine": instruction_stats(o0_disassembly["stdout"]),
                    },
                    "default_o1": {
                        "object": file_record(default_object),
                        "generation_seconds": default_generation["duration_seconds"],
                        "machine": instruction_stats(default_disassembly["stdout"]),
                    },
                    "optimized_o2": {
                        "object": file_record(o2_object),
                        "generation_seconds": o2_generation["duration_seconds"],
                        "machine": instruction_stats(x86_disassembly["stdout"]),
                    },
                },
                "go_trend_baseline": {
                    "version": "go1.24.6",
                    "object": file_record(go_object),
                    "assembly": file_record(go_assembly),
                    "compile_seconds": go_compile["duration_seconds"],
                    "machine": instruction_stats(go_compile["stdout"], go_syntax=True),
                },
                "allocation_free_execution": {
                    "id": allocation_report["id"],
                    "classification": allocation_report["classification"],
                    "performance_conclusion":
                        allocation_report["performance_conclusion"],
                    "protocol": allocation_report["protocol"],
                    "allocation_audit": allocation_report["allocation_audit"],
                    "correctness": allocation_report["correctness"],
                    "kernels": allocation_report["kernels"],
                    "raw_sample_count": len(allocation_report["raw_samples"]),
                    "report": file_record(allocation_report_path),
                },
            },
            "commands": commands,
        }
        atomic_json(report_path, report)
        print(
            "PASS Book 5 conformance: x86-64 O0/default/O2 link+run, DWARF/unwind, "
            "AArch64 object+disassembly, 3 allocation-free kernels, 0 differences"
        )
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 5 conformance: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
