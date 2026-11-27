#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project
"""Build and link-run the Book 10 production direct-defer vertical slice."""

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
        require("PRODUCED Book 10 defer production fixture: bodies=9, registrations=8, "
                "recover-ops=2" in produced.stdout,
                "defer producer did not close the expected HIR/MIR fixture")
        stable_names = [line[5:] for line in produced.stdout.splitlines()
                        if line.startswith("BODY ")]
        require(stable_names == [
            "book10/defer-production.Record",
            "book10/defer-production.Normal",
            "book10/defer-production.Panicking",
            "book10/defer-production.Recovering",
            "book10/defer-production.IndirectRecover",
            "book10/defer-production.RecoverOutside",
            "book10/defer-production.DeferredRecoverNormally",
            "book10/defer-production.RecoveredPanic",
            "book10/defer-production.IndirectPanic",
        ], "defer producer body order/identity changed")
        symbols = [mangle(name) for name in stable_names]
        object_path = artifact / "book10-defer-production.o"
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "defer producer did not publish an ELF object")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        for symbol in symbols:
            require("Name: " + symbol in inspected.stdout,
                    "defer production object lost body symbol " + symbol)
        relocation_counts = {
            "make_closure": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v0.make_closure"),
            "current_context": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.current_execution_context"),
            "enter_frame": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v2.enter_language_frame"),
            "register_defer": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.register_frame_defer"),
            "run_defers": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.run_frame_defers"),
            "interface_box": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v0.interface_box"),
            "begin_panic": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.begin_frame_panic"),
            "checkpoint": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v2.language_frame_checkpoint"),
            "leave_frame": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v2.leave_language_frame"),
            "recover": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v0.recover"),
            "go_panic": inspected.stdout.count(
                "R_X86_64_PLT32 lions.rt.v1.go_panic"),
        }
        require(relocation_counts == {
            "make_closure": 8,
            "current_context": 0,
            "enter_frame": 8,
            "register_defer": 8,
            "run_defers": 2,
            "interface_box": 3,
            "begin_panic": 3,
            "checkpoint": 1,
            "leave_frame": 8,
            "recover": 2,
            "go_panic": 12,
        }, "defer provider relocation set/count is not exact: " + str(relocation_counts))
        require(inspected.stdout.count(".defer.") >= 8 and
                "Name: lions.compiler.v1.defer_invocation" in inspected.stdout,
                "defer closure adapter thunks are absent from the object")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require("ud2" not in disassembled.stdout,
                "defer production object retained a terminal trap")

        harness = artifact / "defer_harness.cpp"
        harness.write_text(
            "#include \"lions/Basic/GoPanicABI.h\"\n"
            "#include \"lions/Runtime/ExecutionContextABI.h\"\n"
            "#include \"lions/Runtime/LanguageFrameABI.h\"\n"
            "#include \"lions/Runtime/OperationABI.h\"\n"
            "#include <cstdint>\n#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n"
            "namespace abi=lions::runtime::abi; namespace contextabi=lions::runtime::contextabi;"
            "namespace frameabi=lions::runtime::frameabi;\n"
            "using RawClosure=std::int32_t(*)(void*,void*,const void*,void*);\n"
            "static int context_sentinel=0,runtime_sentinel=0,invocation_sentinel=0;\n"
            "static int failure_mode=0,make_calls=0,current_calls=0,enter_calls=0,"
            "register_calls=0;\n"
            "static int run_calls=0,box_calls=0,begin_calls=0,recover_calls=0,"
            "checkpoint_calls=0,leave_calls=0;\n"
            "static bool panic_active=false,recovered=false;static std::uintptr_t panic_value=0;"
            "static const abi::TypeDescriptor*panic_type=nullptr;\n"
            "struct OwnedDefer{std::uint64_t owner;abi::Closure closure;};"
            "static std::int64_t*active_slot=nullptr;static OwnedDefer defers[8]{};"
            "static int defer_count=0,frame_depth=0;static std::uint64_t frames[16]{};"
            "static std::uint64_t next_token=1,active_defer_owner=0,recovery_owner=0,"
            "pending_recovery_owner=0;\n"
            "extern \"C\" void Normal(std::int64_t*,std::int64_t) asm(\"" + symbols[1] + "\");\n"
            "extern \"C\" void Panicking(std::int64_t*) asm(\"" + symbols[2] + "\");\n"
            "extern \"C\" abi::EmptyInterface RecoverOutside() asm(\"" + symbols[5] + "\");\n"
            "extern \"C\" void DeferredRecoverNormally() asm(\"" + symbols[6] + "\");\n"
            "extern \"C\" void RecoveredPanic(std::int64_t*) asm(\"" + symbols[7] + "\");\n"
            "extern \"C\" void IndirectPanic(std::int64_t*) asm(\"" + symbols[8] + "\");\n"
            "static std::int32_t invoke_all(){while(defer_count!=0){auto d=defers[--defer_count];"
            "auto raw=reinterpret_cast<RawClosure>(d.closure.code);"
            "auto previous=active_defer_owner;active_defer_owner=d.owner;"
            "auto s=raw(&runtime_sentinel,d.closure.environment,&invocation_sentinel,nullptr);"
            "active_defer_owner=previous;"
            "if(s!=0&&s!=13)return s;}return 0;}\n"
            "extern \"C\" std::int32_t make_closure(void*) noexcept "
            "__asm__(\"lions.rt.v0.make_closure\");\n"
            "extern \"C\" std::int32_t enter_frame(lions::runtime::ExecutionContext**,std::uint64_t*) noexcept "
            "__asm__(\"lions.rt.v2.enter_language_frame\");\n"
            "extern \"C\" std::int32_t register_defer(void*) noexcept "
            "__asm__(\"lions.rt.v1.register_frame_defer\");\n"
            "extern \"C\" std::int32_t run_defers(void*) noexcept "
            "__asm__(\"lions.rt.v1.run_frame_defers\");\n"
            "extern \"C\" std::int32_t interface_box(void*) noexcept "
            "__asm__(\"lions.rt.v0.interface_box\");\n"
            "extern \"C\" std::int32_t begin_panic(void*) noexcept "
            "__asm__(\"lions.rt.v1.begin_frame_panic\");\n"
            "extern \"C\" std::int32_t checkpoint(lions::runtime::ExecutionContext*,std::uint64_t,lions::runtime::LanguageFrameDisposition*) noexcept "
            "__asm__(\"lions.rt.v2.language_frame_checkpoint\");\n"
            "extern \"C\" std::int32_t leave_frame(lions::runtime::ExecutionContext*,std::uint64_t) noexcept "
            "__asm__(\"lions.rt.v2.leave_language_frame\");\n"
            "extern \"C\" void recover_provider(void*) noexcept "
            "__asm__(\"lions.rt.v0.recover\");\n"
            "extern \"C\" [[noreturn]] void go_panic(const void*) noexcept "
            "__asm__(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" abi::Status lions_rt_v0_hash_aggregate(const abi::TypeDescriptor&,const void*,std::uint64_t,std::uint64_t&out) noexcept {out=0;return abi::Status::Ok;}\n"
            "extern \"C\" abi::Status lions_rt_v0_equal_aggregate(const abi::TypeDescriptor&,const void*,const void*,bool&out) noexcept {out=false;return abi::Status::Ok;}\n"
            "extern \"C\" std::int32_t make_closure(void*raw) noexcept {"
            "auto*f=static_cast<abi::MakeClosureFrame*>(raw);"
            "if(!f||f->header.helper_version!=0||f->header.frame_size!=sizeof(*f)||"
            "f->header.operation!=abi::RuntimeOperation::MakeClosure||f->header.runtime||"
            "!f->code||!f->result)return 14;++make_calls;if(failure_mode==1)return 4;"
            "void*copy=nullptr;if(f->environment_type){auto*t=f->environment_type;"
            "if(t->kind!=abi::TypeKind::Struct||t->size!=16||t->alignment!=8||"
            "t->pointer_bytes!=8||t->pointer_bitmap_bytes!=2||!t->pointer_bitmap||"
            "t->pointer_bitmap[0]!=1||t->pointer_bitmap[1]!=0||!f->environment)return 3;"
            "copy=std::malloc(static_cast<std::size_t>(t->size));if(!copy)return 4;"
            "std::memcpy(copy,f->environment,static_cast<std::size_t>(t->size));}"
            "*f->result={f->code,copy};return 0;}\n"
            "extern \"C\" std::int32_t lions_rt_v1_current_execution_context(void*raw) noexcept {"
            "auto*f=static_cast<contextabi::CurrentFrameV1*>(raw);"
            "if(!f||f->abi_version!=1||f->frame_size!=40||f->runtime||!f->result||"
            "!f->goroutine_id||f->flags||f->reserved)return 14;++current_calls;"
            "if(failure_mode==2)return 14;*f->result="
            "reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel);"
            "*f->goroutine_id=91;return 0;}\n"
            "extern \"C\" std::int32_t enter_frame(lions::runtime::ExecutionContext**context,std::uint64_t*token) noexcept {"
            "if(!context||!token||frame_depth==16)return 14;++current_calls;"
            "if(failure_mode==2)return 14;*context="
            "reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel);"
            "++enter_calls;auto value=next_token++;frames[frame_depth++]=value;*token=value;"
            "return 0;}\n"
            "extern \"C\" std::int32_t register_defer(void*raw) noexcept {"
            "auto*f=static_cast<frameabi::RegisterDeferFrameV1*>(raw);"
            "if(!f||f->header.abi_version!=1||f->header.frame_size!=56||f->header.runtime||"
            "f->header.context!=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel)||"
            "f->header.flags||f->header.reserved||!f->token||frame_depth==0||"
            "frames[frame_depth-1]!=f->token||!f->closure.code)return 14;"
            "++register_calls;if(failure_mode==3)return 1;if(defer_count==8)return 14;"
            "defers[defer_count++]={f->token,f->closure};return 0;}\n"
            "extern \"C\" std::int32_t run_defers(void*raw) noexcept {"
            "auto*f=static_cast<frameabi::TokenFrameV1*>(raw);"
            "if(!f||f->header.abi_version!=1||f->header.frame_size!=40||f->header.runtime||"
            "f->header.context!=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel)||"
            "f->header.flags||f->header.reserved||!f->token||frame_depth==0||"
            "frames[frame_depth-1]!=f->token)return 14;++run_calls;if(failure_mode==4)return 9;"
            "while(defer_count&&defers[defer_count-1].owner==f->token){auto d=defers[--defer_count];"
            "auto raw_call=reinterpret_cast<RawClosure>(d.closure.code);"
            "auto previous=active_defer_owner;active_defer_owner=d.owner;"
            "auto s=raw_call(&runtime_sentinel,d.closure.environment,&invocation_sentinel,nullptr);"
            "active_defer_owner=previous;if(s!=0&&s!=13)return s;}return 0;}\n"
            "extern \"C\" std::int32_t interface_box(void*raw) noexcept {"
            "auto*f=static_cast<abi::InterfaceBoxFrame*>(raw);"
            "if(!f||f->header.helper_version!=0||f->header.frame_size!=sizeof(*f)||"
            "f->header.operation!=abi::RuntimeOperation::InterfaceBox||!f->type||"
            "!f->source||!f->result)return 14;++box_calls;std::uintptr_t bits=0;"
            "std::memcpy(&bits,f->source,static_cast<std::size_t>(f->type->size));"
            "f->result->type=f->type;f->result->data=reinterpret_cast<void*>(bits);return 0;}\n"
            "extern \"C\" void recover_provider(void*raw) noexcept {"
            "auto*f=static_cast<abi::RecoverFrame*>(raw);"
            "if(!f||f->header.helper_version!=0||f->header.frame_size!=sizeof(*f)||"
            "f->header.operation!=abi::RuntimeOperation::Recover||f->header.runtime||"
            "f->invocation!=reinterpret_cast<lions::runtime::DeferInvocation*>(&invocation_sentinel)||"
            "!f->payload||f->invocation_version!=0)std::_Exit(98);++recover_calls;"
            "*f->payload={};if(panic_active){f->payload->type=panic_type;"
            "f->payload->data=reinterpret_cast<void*>(panic_value);recovered=true;"
            "recovery_owner=active_defer_owner;}}\n"
            "extern \"C\" std::int32_t begin_panic(void*raw) noexcept {"
            "auto*f=static_cast<frameabi::BeginPanicFrameV1*>(raw);"
            "if(!f||f->header.abi_version!=1||f->header.frame_size!=64||f->header.runtime||"
            "f->header.context!=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel)||"
            "f->header.flags||f->header.reserved||!f->token||frame_depth==0||"
            "frames[frame_depth-1]!=f->token||!f->payload.type||"
            "f->payload.type->kind!=abi::TypeKind::Int||!f->recovery_owner)return 14;"
            "auto value=reinterpret_cast<std::uintptr_t>(f->payload.data);"
            "if(value!=5&&value!=42&&value!=43)return 1;++begin_calls;panic_active=true;"
            "recovered=false;recovery_owner=0;panic_value=value;panic_type=f->payload.type;"
            "auto s=invoke_all();panic_active=false;if(s!=0)return s;if(!recovered)return 12;"
            "pending_recovery_owner=recovery_owner;*f->recovery_owner=recovery_owner;return 0;}\n"
            "extern \"C\" std::int32_t checkpoint(lions::runtime::ExecutionContext*context,std::uint64_t token,lions::runtime::LanguageFrameDisposition*disposition) noexcept {"
            "if(context!=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel)||"
            "!token||frame_depth==0||frames[frame_depth-1]!=token||!disposition)return 14;"
            "++checkpoint_calls;*disposition=pending_recovery_owner==0?lions::runtime::LanguageFrameDisposition::Continue:"
            "pending_recovery_owner==token?lions::runtime::LanguageFrameDisposition::RecoveryOwner:"
            "lions::runtime::LanguageFrameDisposition::Unwind;return 0;}\n"
            "extern \"C\" std::int32_t leave_frame(lions::runtime::ExecutionContext*context,std::uint64_t token) noexcept {"
            "if(context!=reinterpret_cast<lions::runtime::ExecutionContext*>(&context_sentinel)||"
            "!token||frame_depth==0||frames[frame_depth-1]!=token||"
            "(defer_count&&defers[defer_count-1].owner==token))return 14;++leave_calls;"
            "if(pending_recovery_owner==token)pending_recovery_owner=0;--frame_depth;return 0;}\n"
            "extern \"C\" [[noreturn]] void go_panic(const void*raw) noexcept {"
            "auto*f=static_cast<const lions::panicabi::FrameV1*>(raw);"
            "int expected=failure_mode==1?4:failure_mode==2?14:failure_mode==3?1:"
            "failure_mode==4?9:(failure_mode==5||failure_mode==6)?12:-1;"
            "bool valid=f&&f->abi_version==1&&f->frame_size==40&&"
            "f->reason==lions::panicabi::ReasonV1::RuntimeStatus&&"
            "static_cast<int>(f->runtime_status)==expected;"
            "if(failure_mode==5)valid=valid&&active_slot&&*active_slot==7&&make_calls==1&&"
            "current_calls==1&&enter_calls==1&&register_calls==1&&box_calls==1&&"
            "begin_calls==1&&leave_calls==0&&defer_count==0;"
            "if(failure_mode==6)valid=valid&&active_slot&&*active_slot==4&&make_calls==2&&"
            "current_calls==3&&enter_calls==3&&register_calls==2&&box_calls==1&&begin_calls==1&&"
            "recover_calls==0&&checkpoint_calls==1&&leave_calls==2&&defer_count==0;"
            "std::_Exit(valid?60+expected:99);}\n"
            "int main(int argc,char**argv){std::int64_t slot=0;active_slot=&slot;"
            "if(argc==2){failure_mode=argv[1][0]-'0';if(failure_mode==5)Panicking(&slot);"
            "else if(failure_mode==6)IndirectPanic(&slot);"
            "else Normal(&slot,1);return 88;}Normal(&slot,1);"
            "if(slot!=21)return 2;auto outside=RecoverOutside();"
            "if(outside.type||outside.data||recover_calls)return 3;DeferredRecoverNormally();"
            "slot=0;RecoveredPanic(&slot);"
            "if(slot!=3||make_calls!=5||current_calls!=6||enter_calls!=6||register_calls!=5||"
            "run_calls!=2||box_calls!=1||begin_calls!=1||recover_calls!=2||"
            "checkpoint_calls!=0||leave_calls!=6||defer_count!=0||frame_depth!=0)return 4;"
            "std::printf(\"defer-production-ok value=%lld make=%d current=%d enter=%d register=%d run=%d recover=%d leave=%d gid=91\\n\","
            "static_cast<long long>(slot),make_calls,current_calls,enter_calls,register_calls,"
            "run_calls,recover_calls,leave_calls);"
            "return 0;}\n",
            encoding="utf-8")
        executable = artifact / "defer-production"
        run([arguments.clang.resolve(), "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti",
             "-I", arguments.include_root.resolve(), harness, object_path, "-o", executable])
        executed = run([executable])
        require(executed.stdout ==
                "defer-production-ok value=3 make=5 current=6 enter=6 register=5 run=2 recover=2 leave=6 gid=91\n",
                "defer production LIFO/capture/direct-recover result changed")
        failure_codes = {}
        for mode, status in ((1, 4), (2, 14), (3, 1), (4, 9), (5, 12), (6, 12)):
            failed = run_status([executable, str(mode)])
            require(failed.returncode == 60 + status,
                    "defer failure mode {} returned {}, expected {}".format(
                        mode, failed.returncode, 60 + status))
            failure_codes[str(mode)] = failed.returncode

        report = {
            "schema_version": 1,
            "id": "book-10-defer-production-v1",
            "object_sha256": digest(object_path),
            "executable_sha256": digest(executable),
            "body_symbols": stable_names,
            "provider_relocations": relocation_counts,
            "normal_result": 21,
            "capture_timing": "registration",
            "order": "lifo",
            "panic_defer_result": 7,
            "recovered_panic_defer_result": 3,
            "indirect_recover_panic_defer_result": 4,
            "recover_calls": 2,
            "recover_outside_defer": "nil",
            "recover_during_normal_defer": "nil",
            "nested_call_recover": "nil",
            "current_goroutine_id": 91,
            "provider_failure_exit_codes": failure_codes,
            "trap_instructions": 0,
            "scope": "direct package calls in one language frame",
            "passed": True,
        }
        arguments.report.resolve().parent.mkdir(parents=True, exist_ok=True)
        arguments.report.resolve().write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("PASS Book 10 defer/recover production: capture, LIFO, panic unwind, direct "
              "recover, nil/indirect rules, context and failures exact")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print("FAIL Book 10 defer production: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
