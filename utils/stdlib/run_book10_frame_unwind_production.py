#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project
"""Build and link-run the Book 10 cross-language-frame unwind vertical slice."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path


def run(command):
    completed = subprocess.run([str(item) for item in command], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True)
    if completed.returncode != 0:
        raise RuntimeError("command failed ({}):\n{}\n{}".format(
            completed.returncode, completed.stdout, completed.stderr))
    return completed


def run_status(command):
    return subprocess.run([str(item) for item in command], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def mangle(stable_name):
    result = "lions$"
    hexadecimal = "0123456789ABCDEF"
    for byte in stable_name.encode("utf-8"):
        character = chr(byte)
        if character.isascii() and (character.isalnum() or character == "_"):
            result += character
        else:
            result += "$" + hexadecimal[byte >> 4] + hexadecimal[byte & 15]
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--llvm-objdump", type=Path, required=True)
    parser.add_argument("--include-root", type=Path, required=True)
    parser.add_argument("--runtime-library", type=Path, required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(artifact)
        artifact.mkdir(parents=True)
        produced = run([arguments.producer.resolve(), artifact])
        require("PRODUCED Book 10 frame unwind fixture: bodies=18, managed=17, "
                "registrations=18, normal-epilogues=8, panic-sites=8, recover-sites=2, "
                "named-results=1"
                in produced.stdout,
                "frame unwind producer did not close the expected HIR/MIR fixture")
        stable_names = [line[5:] for line in produced.stdout.splitlines()
                        if line.startswith("BODY ")]
        require(stable_names == [
            "book10/frame-unwind-production.Record",
            "book10/frame-unwind-production.Recovering",
            "book10/frame-unwind-production.Inner",
            "book10/frame-unwind-production.Middle",
            "book10/frame-unwind-production.Outer",
            "book10/frame-unwind-production.NormalInner",
            "book10/frame-unwind-production.NormalOuter",
            "book10/frame-unwind-production.PanicReplacement",
            "book10/frame-unwind-production.RecoverAndRepanic",
            "book10/frame-unwind-production.InnerReplacement",
            "book10/frame-unwind-production.OuterReplacement",
            "book10/frame-unwind-production.InnerRepanic",
            "book10/frame-unwind-production.OuterRepanic",
            "book10/frame-unwind-production.NamedInner",
            "book10/frame-unwind-production.NamedOuter",
            "book10/frame-unwind-production.NilPanic",
            "book10/frame-unwind-production.InnerUnrecovered",
            "book10/frame-unwind-production.OuterUnrecovered",
        ], "frame unwind producer body order/identity changed")
        symbols = [mangle(name) for name in stable_names]
        object_path = artifact / "book10-frame-unwind-production.o"
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "frame unwind producer did not publish an ELF object")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        for symbol in symbols:
            require("Name: " + symbol in inspected.stdout,
                    "frame unwind object lost body symbol " + symbol)
        provider_symbols = {
            "current_context": "lions.rt.v1.current_execution_context",
            "enter_frame": "lions.rt.v2.enter_language_frame",
            "leave_frame": "lions.rt.v2.leave_language_frame",
            "register_defer": "lions.rt.v1.register_frame_defer",
            "run_defers": "lions.rt.v1.run_frame_defers",
            "begin_panic": "lions.rt.v1.begin_frame_panic",
            "checkpoint": "lions.rt.v2.language_frame_checkpoint",
            "recover": "lions.rt.v0.recover",
        }
        relocation_counts = {
            name: inspected.stdout.count("R_X86_64_PLT32 " + symbol)
            for name, symbol in provider_symbols.items()
        }
        require(relocation_counts == {
            "current_context": 0,
            "enter_frame": 17,
            "leave_frame": 19,
            "register_defer": 18,
            "run_defers": 8,
            "begin_panic": 8,
            "checkpoint": 13,
            "recover": 2,
        }, "frame unwind provider relocation set/count is not exact: " +
                str(relocation_counts))
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require("ud2" not in disassembled.stdout,
                "frame unwind object retained a terminal trap")

        harness = artifact / "frame_unwind_harness.cpp"
        harness.write_text(
            "#include \"lions/Basic/GoPanicABI.h\"\n"
            "#include <cstdint>\n#include <cstdio>\n#include <cstdlib>\n"
            "extern \"C\" void Outer(std::int64_t*) asm(\"" + symbols[4] + "\");\n"
            "extern \"C\" void NormalOuter(std::int64_t*) asm(\"" + symbols[6] + "\");\n"
            "extern \"C\" void OuterReplacement(std::int64_t*) asm(\"" + symbols[10] + "\");\n"
            "extern \"C\" void OuterRepanic(std::int64_t*) asm(\"" + symbols[12] + "\");\n"
            "extern \"C\" std::int64_t NamedOuter() asm(\"" + symbols[14] + "\");\n"
            "extern \"C\" void NilPanic() asm(\"" + symbols[15] + "\");\n"
            "extern \"C\" void OuterUnrecovered(std::int64_t*) asm(\"" + symbols[17] + "\");\n"
            "static std::int64_t*unrecovered_trace=nullptr;\n"
            "extern \"C\" [[noreturn]] void lions_rt_v1_go_panic(const void*raw) noexcept "
            "__asm__(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" [[noreturn]] void lions_rt_v1_go_panic(const void*raw) noexcept {"
            "auto*f=static_cast<const lions::panicabi::FrameV1*>(raw);"
            "bool valid=f&&f->abi_version==1&&f->frame_size==40&&"
            "f->reason==lions::panicabi::ReasonV1::RuntimeStatus&&f->runtime_status==12&&"
            "unrecovered_trace&&*unrecovered_trace==21;std::_Exit(valid?72:99);}\n"
            "int main(int argc,char**argv){if(argc==2){std::int64_t trace=0;"
            "unrecovered_trace=&trace;OuterUnrecovered(&trace);return 88;}"
            "std::int64_t panic_trace=0;Outer(&panic_trace);"
            "if(panic_trace!=321)return 2;std::int64_t normal_trace=0;"
            "NormalOuter(&normal_trace);if(normal_trace!=465)return 3;"
            "std::int64_t replacement_trace=0;OuterReplacement(&replacement_trace);"
            "if(replacement_trace!=21)return 4;std::int64_t repanic_trace=0;"
            "OuterRepanic(&repanic_trace);if(repanic_trace!=21)return 5;"
            "auto named_result=NamedOuter();if(named_result!=57)return 6;NilPanic();"
            "std::printf(\"frame-unwind-production-ok panic=%lld normal=%lld replacement=%lld repanic=%lld named=%lld nil=recovered\\n\","
            "static_cast<long long>(panic_trace),static_cast<long long>(normal_trace),"
            "static_cast<long long>(replacement_trace),static_cast<long long>(repanic_trace),"
            "static_cast<long long>(named_result));"
            "return 0;}\n",
            encoding="utf-8")
        executable = artifact / "frame-unwind-production"
        link_command = [arguments.clang.resolve(), "-std=c++20", "-O2", "-fno-exceptions",
                        "-fno-rtti", "-I", arguments.include_root.resolve(), harness,
                        object_path, arguments.runtime_library.resolve(), "-lstdc++", "-lm",
                        "-pthread"]
        if arguments.sanitize_runtime:
            link_command.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        link_command.extend(["-o", executable])
        run(link_command)
        executed = run([executable])
        require(executed.stdout ==
                "frame-unwind-production-ok panic=321 normal=465 replacement=21 repanic=21 named=57 nil=recovered\n",
                "cross-frame unwind/normal-return result changed")
        unrecovered = run_status([executable, "unrecovered"])
        require(unrecovered.returncode == 72,
                "cross-frame unrecovered panic did not terminate after all owner defers")

        report = {
            "schema_version": 1,
            "id": "book-10-frame-unwind-production-v1",
            "object_sha256": digest(object_path),
            "executable_sha256": digest(executable),
            "body_symbols": stable_names,
            "provider_relocations": relocation_counts,
            "managed_body_count": 17,
            "panic_trace": 321,
            "normal_trace": 465,
            "replacement_trace": 21,
            "recover_repanic_trace": 21,
            "named_result_after_recovery": 57,
            "nil_panic": "normalized-and-recovered",
            "unrecovered_exit_code": 72,
            "unrecovered_defer_trace": 21,
            "skipped_after_panic_digits": [9, 8, 7],
            "recovery_owner": "outer-language-frame",
            "trap_instructions": 0,
            "runtime": "production-library",
            "passed": True,
        }
        arguments.report.resolve().parent.mkdir(parents=True, exist_ok=True)
        arguments.report.resolve().write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("PASS Book 10 frame unwind production: outer recover skips inner/middle/outer "
              "post-panic paths, per-frame defers exactly once, normal nesting, nested "
              "replacement/repanic, panic(nil), unrecovered terminal")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print("FAIL Book 10 frame unwind production: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
