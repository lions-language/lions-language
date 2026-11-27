#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project
"""Build and link-run the Book 10 production panic payload vertical slice."""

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
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(artifact)
        artifact.mkdir(parents=True)
        produced = run([arguments.producer.resolve(), artifact])
        require("PRODUCED Book 10 panic production fixture: int/string/string-expression/"
                "pointer/interface payloads=5, aggregate-negative=1" in produced.stdout,
                "panic producer did not close the expected source/HIR/MIR fixture")
        stable_names = [line[5:] for line in produced.stdout.splitlines()
                        if line.startswith("BODY ")]
        require(stable_names == [
            "book10/panic-production.PanicInt",
            "book10/panic-production.PanicString",
            "book10/panic-production.PanicStringExpr",
            "book10/panic-production.PanicPointer",
            "book10/panic-production.PanicAny",
        ], "panic producer body order/identity changed")
        symbols = [mangle(name) for name in stable_names]
        object_path = artifact / "book10-panic-production.o"
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "panic producer did not publish an ELF object")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        for symbol in symbols:
            require("Name: " + symbol in inspected.stdout,
                    "panic production object lost body symbol " + symbol)
        relocation_counts = {
            "interface_box": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v0.interface_box"),
            "allocate": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v0.allocate"),
            "slice_make_pointer_free": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v2.slice_make_pointer_free"),
            "current_context": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.current_execution_context"),
            "enter_frame": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v2.enter_language_frame"),
            "begin_panic": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.begin_frame_panic"),
            "leave_frame": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v2.leave_language_frame"),
            "go_panic": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.go_panic"),
        }
        require(relocation_counts == {
            "interface_box": 4,
            "allocate": 0,
            "slice_make_pointer_free": 2,
            "current_context": 0,
            "enter_frame": 5,
            "begin_panic": 5,
            "leave_frame": 5,
            "go_panic": 12,
        }, "panic provider relocation set/count is not exact: " + str(relocation_counts))
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require("ud2" not in disassembled.stdout,
                "panic production object retained a terminal trap")

        harness = artifact / "panic_harness.cpp"
        harness.write_text(
            "#include \"lions/Basic/GoPanicABI.h\"\n"
            "#include \"lions/Runtime/Core.h\"\n"
            "#include \"lions/Runtime/ExecutionContextABI.h\"\n"
            "#include \"lions/Runtime/LanguageFrameABI.h\"\n"
            "#include \"lions/Runtime/OperationABI.h\"\n"
            "#include <cstdint>\n#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n"
            "namespace abi=lions::runtime::abi; namespace contextabi=lions::runtime::contextabi;"
            "namespace frameabi=lions::runtime::frameabi;\n"
            "struct Node{std::int64_t value;};\n"
            "static int box_calls=0,allocate_calls=0,slice_make_calls=0,current_calls=0,enter_calls=0,begin_calls=0,leave_calls=0,"
            "failure_mode=0;static std::uint64_t next_token=1,active_token=0;\n"
            "static Node pointer_node{17}; static int context_sentinel=0; static int any_anchor=9;\n"
            "static abi::TypeDescriptor any_type=[](){abi::TypeDescriptor t;"
            "t.kind=abi::TypeKind::Int;t.alignment=8;t.flags=abi::TypeComparable|"
            "abi::TypeRegularMemory|abi::TypeDirectInterface;t.size=8;t.type_hash=0xB10024;"
            "t.name=\"harness.any.int\";return t;}();\n"
            "extern \"C\" void PanicInt(std::int64_t) asm(\"" + symbols[0] + "\");\n"
            "extern \"C\" void PanicString(abi::String) asm(\"" + symbols[1] + "\");\n"
            "extern \"C\" void PanicStringExpr(abi::String) asm(\"" + symbols[2] + "\");\n"
            "extern \"C\" void PanicPointer(Node*) asm(\"" + symbols[3] + "\");\n"
            "extern \"C\" void PanicAny(abi::EmptyInterface) asm(\"" + symbols[4] + "\");\n"
            "extern \"C\" std::int32_t lions_rt_v0_interface_box(void*) noexcept "
            "__asm__(\"lions.rt.v0.interface_box\");\n"
            "extern \"C\" std::int32_t lions_rt_v0_allocate(void*) noexcept "
            "__asm__(\"lions.rt.v0.allocate\");\n"
            "extern \"C\" std::int32_t slice_make_pointer_free(lions::runtime::Runtime*,std::uintptr_t,std::uintptr_t,std::uintptr_t,void**) noexcept "
            "__asm__(\"lions.rt.v2.slice_make_pointer_free\");\n"
            "extern \"C\" std::int32_t enter_frame(lions::runtime::ExecutionContext**,std::uint64_t*) noexcept "
            "__asm__(\"lions.rt.v2.enter_language_frame\");\n"
            "extern \"C\" std::int32_t begin_panic(void*) noexcept "
            "__asm__(\"lions.rt.v1.begin_frame_panic\");\n"
            "extern \"C\" std::int32_t leave_frame(lions::runtime::ExecutionContext*,std::uint64_t) noexcept "
            "__asm__(\"lions.rt.v2.leave_language_frame\");\n"
            "extern \"C\" [[noreturn]] void lions_rt_v1_go_panic(const void*) noexcept "
            "__asm__(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" abi::Status lions_rt_v0_hash_string(const abi::TypeDescriptor&,const void*,std::uint64_t,std::uint64_t&out) noexcept {out=0;return abi::Status::Ok;}\n"
            "extern \"C\" abi::Status lions_rt_v0_equal_string(const abi::TypeDescriptor&,const void*,const void*,bool&out) noexcept {out=false;return abi::Status::Ok;}\n"
            "extern \"C\" std::int32_t lions_rt_v0_interface_box(void *raw) noexcept {"
            "auto*f=static_cast<abi::InterfaceBoxFrame*>(raw);"
            "if(!f||f->header.helper_version!=0||f->header.frame_size!=sizeof(*f)||"
            "f->header.operation!=abi::RuntimeOperation::InterfaceBox||!f->type||!f->source||!f->result)"
            "return 14;++box_calls;if(failure_mode==1)return 4;f->result->type=f->type;"
            "if((f->type->flags&abi::TypeDirectInterface)!=0){std::uintptr_t bits=0;"
            "std::memcpy(&bits,f->source,static_cast<std::size_t>(f->type->size));"
            "f->result->data=reinterpret_cast<void*>(bits);}else{"
            "f->result->data=const_cast<void*>(f->source);}return 0;}\n"
            "extern \"C\" std::int32_t lions_rt_v0_allocate(void *raw) noexcept {"
            "auto*f=static_cast<abi::AllocateFrame*>(raw);"
            "if(!f||f->header.helper_version!=0||f->header.frame_size!=sizeof(*f)||"
            "f->header.operation!=abi::RuntimeOperation::Allocate||f->header.reserved||"
            "f->header.runtime||!f->type||!f->type->size||!f->result)return 14;"
            "auto count=f->count?f->count:1;*f->result=std::calloc(count,f->type->size);"
            "if(!*f->result)return 4;++allocate_calls;return 0;}\n"
            "extern \"C\" std::int32_t slice_make_pointer_free(lions::runtime::Runtime*runtime,std::uintptr_t size,std::uintptr_t alignment,std::uintptr_t capacity,void**result) noexcept {"
            "if(runtime||!size||!alignment||!capacity||!result)return 2;"
            "*result=std::calloc(capacity,size);if(!*result)return 4;++slice_make_calls;return 0;}\n"
            "extern \"C\" std::int32_t lions_rt_v1_current_execution_context(void *raw) noexcept {"
            "auto*f=static_cast<contextabi::CurrentFrameV1*>(raw);"
            "if(!f||f->abi_version!=1||f->frame_size!=40||!f->result||!f->goroutine_id||"
            "f->flags!=0||f->reserved!=0)return 14;++current_calls;if(failure_mode==2)return 14;"
            "*f->result=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel);"
            "*f->goroutine_id=77;return 0;}\n"
            "extern \"C\" std::int32_t enter_frame(lions::runtime::ExecutionContext**context,std::uint64_t*token) noexcept {"
            "if(!context||!token||active_token)return 14;++current_calls;"
            "if(failure_mode==2)return 14;*context="
            "reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel);"
            "++enter_calls;if(failure_mode==4)return 14;active_token=next_token++;"
            "*token=active_token;return 0;}\n"
            "extern \"C\" std::int32_t begin_panic(void *raw) noexcept {"
            "auto*f=static_cast<frameabi::BeginPanicFrameV1*>(raw);"
            "if(!f||f->header.abi_version!=1||f->header.frame_size!=64||f->header.runtime||"
            "f->header.context!=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel)||"
            "f->header.flags||f->header.reserved||!f->token||f->token!=active_token||"
            "!f->payload.type||!f->recovery_owner)return 14;bool ok=false;"
            "if(begin_calls==0)ok=f->payload.type->kind==abi::TypeKind::Int&&"
            "reinterpret_cast<std::uintptr_t>(f->payload.data)==42;"
            "else if(begin_calls==1){auto*s=static_cast<const abi::String*>(f->payload.data);"
            "ok=f->payload.type->kind==abi::TypeKind::String&&s&&s->length==5&&"
            "std::memcmp(s->data,\"panic\",5)==0;}"
            "else if(begin_calls==2){auto*s=static_cast<const abi::String*>(f->payload.data);"
            "ok=f->payload.type->kind==abi::TypeKind::String&&s&&s->length==16&&"
            "std::memcmp(s->data,\"prefix:pa:suffix\",16)==0;}"
            "else if(begin_calls==3)ok=f->payload.type->kind==abi::TypeKind::Pointer&&"
            "f->payload.data==&pointer_node;"
            "else if(begin_calls==4)ok=f->payload.type==&any_type&&f->payload.data==&any_anchor;"
            "++begin_calls;if(!ok)return 1;if(failure_mode==3)return 12;"
            "*f->recovery_owner=f->token;return 0;}\n"
            "extern \"C\" std::int32_t leave_frame(lions::runtime::ExecutionContext*context,std::uint64_t token) noexcept {"
            "if(context!=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel)||"
            "!token||token!=active_token)return 14;"
            "++leave_calls;if(failure_mode==5)return 9;active_token=0;return 0;}\n"
            "extern \"C\" [[noreturn]] void lions_rt_v1_go_panic(const void*raw) noexcept {"
            "auto*f=static_cast<const lions::panicabi::FrameV1*>(raw);"
            "if(!f||f->abi_version!=1||f->frame_size!=40||"
            "f->reason!=lions::panicabi::ReasonV1::RuntimeStatus)std::_Exit(99);"
            "std::_Exit(40+static_cast<int>(f->runtime_status));}\n"
            "int main(int argc,char**argv){if(argc==2){failure_mode=argv[1][0]-'0';"
            "PanicInt(42);return 88;}const std::uint8_t text[]={'p','a','n','i','c'};"
            "PanicInt(42);PanicString({text,5});PanicStringExpr({text,5});"
            "PanicPointer(&pointer_node);"
            "PanicAny({&any_type,&any_anchor});"
            "if(box_calls!=4||allocate_calls!=0||slice_make_calls!=2||current_calls!=5||enter_calls!=5||begin_calls!=5||"
            "leave_calls!=5||active_token)return 2;"
            "std::printf(\"panic-production-ok box=%d current=%d enter=%d begin=%d leave=%d gid=77\\n\","
            "box_calls,current_calls,enter_calls,begin_calls,leave_calls);return 0;}\n",
            encoding="utf-8")
        executable = artifact / "panic-production"
        run([arguments.clang.resolve(), "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti",
             "-I", arguments.include_root.resolve(), harness, object_path, "-o", executable])
        executed = run([executable])
        require(executed.stdout ==
                "panic-production-ok box=4 current=5 enter=5 begin=5 leave=5 gid=77\n",
                "panic production link-run payload/context result changed")
        failure_codes = {}
        for mode, status in ((1, 4), (2, 14), (3, 12), (4, 14), (5, 9)):
            failed = run_status([executable, str(mode)])
            require(failed.returncode == 40 + status,
                    "panic provider failure mode {} returned {}, expected {}".format(
                        mode, failed.returncode, 40 + status))
            failure_codes[str(mode)] = failed.returncode

        report = {
            "schema_version": 1,
            "id": "book-10-panic-production-v1",
            "object_sha256": digest(object_path),
            "executable_sha256": digest(executable),
            "body_symbols": stable_names,
            "provider_relocations": relocation_counts,
            "payload_cases": ["int", "string", "string-expression", "pointer", "interface"],
            "current_goroutine_id": 77,
            "aggregate_negative": True,
            "provider_failure_exit_codes": failure_codes,
            "trap_instructions": 0,
            "passed": True,
        }
        arguments.report.resolve().parent.mkdir(parents=True, exist_ok=True)
        arguments.report.resolve().write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("PASS Book 10 panic production: int/string/string-expression/pointer/interface payloads, "
              "current-context, begin-panic, provider failures and aggregate negative exact")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print("FAIL Book 10 panic production: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
