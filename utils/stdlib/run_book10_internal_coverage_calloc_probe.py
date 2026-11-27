#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/coverage/calloc package."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config" / "quality" / "book-10-inventory.json"
BOOTSTRAP = ROOT / "config" / "quality" / "book-10-bootstrap.json"
PACKAGE = "internal/coverage/calloc"
SOURCE = "src/internal/coverage/calloc/batchcounteralloc.go"
EVIDENCE = "stdlib.internal-coverage-calloc-production-probe"
EXPECTED_SUCCESS = "PROBE status=success packages=1 root=" + PACKAGE


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(command):
    return subprocess.run([str(item) for item in command], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def symbol(name):
    encoded = ""
    for byte in (PACKAGE + "." + name).encode("utf-8"):
        character = chr(byte)
        encoded += character if character.isalnum() or character == "_" else "${:02X}".format(byte)
    return "lions$" + encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--go-root", type=Path, required=True)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--llvm-objdump", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(str(artifact))
        source_root = artifact / "source"
        package_root = source_root / "internal" / "coverage" / "calloc"
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/coverage/calloc probe requires Go 1.24.6")

        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == [SOURCE],
                "internal/coverage/calloc inventory closure changed")
        record = next(item for item in package["source_records"] if item["path"] == SOURCE)
        source = go_root / SOURCE
        require(source.is_file() and sha256(source) == record["sha256"],
                "internal/coverage/calloc source digest changed")
        shutil.copyfile(str(source), str(package_root / "batchcounteralloc.go"))

        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] == EVIDENCE and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/coverage/calloc publication record is incomplete or contradictory")

        archive = artifact / "internal-coverage-calloc.lia"
        object_path = artifact / "internal-coverage-calloc.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/coverage/calloc production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")

        allocate_symbol = symbol("(*BatchCounterAlloc).AllocateCounters")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        require(inspected.returncode == 0 and allocate_symbol in inspected.stdout and
                "lions.rt.v0.allocate" in inspected.stdout and
                "lions.rt.v0.typed_copy" in inspected.stdout and
                "lions.rt.v1.go_panic" in inspected.stdout,
                "internal/coverage/calloc object lost its method or provider relocations")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/coverage/calloc object retained an llvm.trap instruction")

        adapter = artifact / "internal-coverage-calloc-adapter.ll"
        adapter.write_text(
            "%Slice = type { ptr, i64, i64 }\n"
            "declare %Slice @\"" + allocate_symbol + "\"(ptr, i64)\n"
            "define void @Book10AllocateCounters(ptr %self, i64 %count, ptr %out_data, ptr %out_len, ptr %out_cap) {\n"
            "  %result = call %Slice @\"" + allocate_symbol + "\"(ptr %self, i64 %count)\n"
            "  %data = extractvalue %Slice %result, 0\n"
            "  %len = extractvalue %Slice %result, 1\n"
            "  %cap = extractvalue %Slice %result, 2\n"
            "  store ptr %data, ptr %out_data\n"
            "  store i64 %len, ptr %out_len\n"
            "  store i64 %cap, ptr %out_cap\n"
            "  ret void\n}\n",
            encoding="utf-8")
        adapter_object = artifact / "internal-coverage-calloc-adapter.o"
        compiled_adapter = run([arguments.clang.resolve(), "-c", adapter,
                                "-o", adapter_object])
        require(compiled_adapter.returncode == 0,
                "internal/coverage/calloc ABI adapter compile failed: " +
                compiled_adapter.stderr)

        runtime = artifact / "internal-coverage-calloc-runtime.cpp"
        runtime.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdlib>\n#include <cstring>\n"
            "struct Header{std::uint32_t version,size,operation,reserved;void*runtime;};\n"
            "struct DescriptorPrefix{std::uint32_t version;std::uint8_t kind,alignment;std::uint16_t reserved;std::uint32_t flags;std::uint64_t size;};\n"
            "struct AllocateFrame{Header header;const DescriptorPrefix*type;std::uintptr_t count;void**result;};\n"
            "struct TypedCopyFrame{Header header;const DescriptorPrefix*type;void*destination;const void*source;};\n"
            "struct GoPanicFrame{std::uint32_t version,size,reason,flags;std::int64_t value,bound;std::int32_t status;std::uint32_t reserved;};\n"
            "extern \"C\" int Book10AllocationCalls=0,Book10AllocationStatus=0,Book10TypedCopyCalls=0;\n"
            "extern \"C\" std::uint64_t Book10AllocationCounts[8]{};\n"
            "extern \"C\" int Book10ExpectedReason=-1,Book10ExpectedStatus=0,Book10ExpectedExit=99;\n"
            "extern \"C\" std::int64_t Book10ExpectedValue=0,Book10ExpectedBound=0;\n"
            "extern \"C\" std::int32_t Allocate(void*) asm(\"lions.rt.v0.allocate\");\n"
            "extern \"C\" void TypedCopy(void*) asm(\"lions.rt.v0.typed_copy\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*) asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" std::int32_t Allocate(void*raw){auto*f=static_cast<AllocateFrame*>(raw);"
            "if(f==nullptr||f->header.version!=0||f->header.size!=sizeof(AllocateFrame)||f->header.operation!=0||"
            "f->header.reserved!=0||f->type==nullptr||f->type->version!=0||f->type->kind!=3||"
            "f->type->alignment!=4||f->type->reserved!=0||f->type->flags!=7||f->type->size!=4||"
            "f->result==nullptr||f->count>(1u<<20))return 14;if(Book10AllocationStatus!=0)return Book10AllocationStatus;"
            "Book10AllocationCounts[Book10AllocationCalls]=f->count;*f->result=std::calloc(f->count==0?1:f->count,f->type->size);"
            "if(*f->result==nullptr)return 4;++Book10AllocationCalls;return 0;}\n"
            "extern \"C\" void TypedCopy(void*raw){auto*f=static_cast<TypedCopyFrame*>(raw);"
            "if(f==nullptr||f->header.version!=0||f->header.size!=sizeof(TypedCopyFrame)||f->header.operation!=1||"
            "f->header.reserved!=0||f->header.runtime!=nullptr||f->type==nullptr||f->type->version!=0||"
            "f->type->size!=24||f->destination==nullptr||f->source==nullptr)std::_Exit(98);"
            "std::memcpy(f->destination,f->source,f->type->size);++Book10TypedCopyCalls;}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*raw){auto*f=static_cast<const GoPanicFrame*>(raw);"
            "if(f==nullptr||f->version!=1||f->size!=sizeof(GoPanicFrame)||f->flags!=1||f->reserved!=0||"
            "int(f->reason)!=Book10ExpectedReason||f->value!=Book10ExpectedValue||f->bound!=Book10ExpectedBound||"
            "f->status!=Book10ExpectedStatus)std::_Exit(99);std::_Exit(Book10ExpectedExit);}\n",
            encoding="utf-8")
        runtime_object = artifact / "internal-coverage-calloc-runtime.o"
        compiled_runtime = run([arguments.clang.resolve(), "-fno-exceptions", "-fno-rtti",
                                "-c", runtime, "-o", runtime_object])
        require(compiled_runtime.returncode == 0,
                "internal/coverage/calloc runtime stub compile failed: " +
                compiled_runtime.stderr)

        harness = artifact / "internal-coverage-calloc-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n"
            "struct Slice{std::uint32_t*data;std::int64_t length,capacity;};\n"
            "extern \"C\" void Book10AllocateCounters(Slice*,std::int64_t,std::uint32_t**,std::int64_t*,std::int64_t*);\n"
            "extern \"C\" int Book10AllocationCalls,Book10TypedCopyCalls;extern \"C\" std::uint64_t Book10AllocationCounts[8];\n"
            "static Slice take(Slice&s,std::int64_t n){Slice r{};Book10AllocateCounters(&s,n,&r.data,&r.length,&r.capacity);return r;}\n"
            "int main(){Slice state{};auto z=take(state,0);if(z.data||z.length||z.capacity||Book10AllocationCalls)return 1;"
            "auto a=take(state,3);if(!a.data||a.length!=3||a.capacity!=8192||state.data!=a.data+3||state.length!=8189||state.capacity!=8189)return 2;"
            "if(a.data[0]||a.data[1]||a.data[2])return 3;a.data[0]=11;a.data[1]=22;a.data[2]=33;"
            "auto b=take(state,2);if(b.data!=a.data+3||b.length!=2||b.capacity!=8189||state.data!=a.data+5||state.length!=8187||state.capacity!=8187)return 4;"
            "if(a.data[0]!=11||a.data[1]!=22||a.data[2]!=33||b.data[0]||b.data[1])return 5;"
            "auto rest=take(state,8187);if(rest.data!=a.data+5||rest.length!=8187||rest.capacity!=8187||state.length||state.capacity)return 6;"
            "auto next=take(state,1);if(!next.data||next.data==a.data||next.length!=1||next.capacity!=8192||state.length!=8191||state.capacity!=8191)return 7;"
            "auto large=take(state,8193);if(!large.data||large.data==next.data||large.length!=8193||large.capacity!=8193||state.length||state.capacity)return 8;"
            "if(Book10AllocationCalls!=3||Book10TypedCopyCalls!=9||Book10AllocationCounts[0]!=8192||Book10AllocationCounts[1]!=8192||Book10AllocationCounts[2]!=8193)return 9;"
            "std::puts(\"calloc-ok\");return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-coverage-calloc-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                      "-fno-rtti", harness, adapter_object, runtime_object, object_path,
                      "-o", executable])
        require(linked.returncode == 0,
                "internal/coverage/calloc harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "calloc-ok\n",
                "internal/coverage/calloc allocation/reuse vectors failed: " +
                executed.stdout + executed.stderr + " exit=" + str(executed.returncode))

        panic_cases = [
            ("negative-count", 72, 2, -1, 0, 6,
             "Slice state{};Slice out{};Book10AllocateCounters(&state,-1,&out.data,&out.length,&out.capacity);"),
            ("allocation-status", 73, 4, 8192, 0, 4,
             "Book10AllocationStatus=4;Slice state{};Slice out{};Book10AllocateCounters(&state,1,&out.data,&out.length,&out.capacity);"),
        ]
        for name, expected_exit, reason, value, bound, status, body in panic_cases:
            case = artifact / (name + ".cpp")
            case.write_text(
                "#include <cstdint>\nstruct Slice{std::uint32_t*data;std::int64_t length,capacity;};\n"
                "extern \"C\" void Book10AllocateCounters(Slice*,std::int64_t,std::uint32_t**,std::int64_t*,std::int64_t*);\n"
                "extern \"C\" int Book10AllocationStatus,Book10ExpectedReason,Book10ExpectedStatus,Book10ExpectedExit;\n"
                "extern \"C\" std::int64_t Book10ExpectedValue,Book10ExpectedBound;\n"
                "int main(){Book10ExpectedReason=" + str(reason) +
                ";Book10ExpectedValue=" + str(value) +
                ";Book10ExpectedBound=" + str(bound) +
                ";Book10ExpectedStatus=" + str(status) +
                ";Book10ExpectedExit=" + str(expected_exit) + ";" + body + "return 1;}\n",
                encoding="utf-8")
            case_executable = artifact / (name + "-run")
            case_linked = run([arguments.clang.resolve(), "-fuse-ld=lld",
                               "-fno-exceptions", "-fno-rtti", case, adapter_object,
                               runtime_object, object_path, "-o", case_executable])
            require(case_linked.returncode == 0,
                    name + " link failed: " + case_linked.stderr)
            case_executed = run([case_executable])
            require(case_executed.returncode == expected_exit,
                    name + " panic frame mismatch: expected " + str(expected_exit) +
                    ", got " + str(case_executed.returncode))

        report = {
            "schema_version": 1,
            "id": "book-10-internal-coverage-calloc-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 0,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "method_symbols": 1,
            "zero_length_cases": 1,
            "chunk_allocation_cases": 2,
            "large_allocation_cases": 1,
            "backing_reuse_cases": 2,
            "scalar_element_bits": 32,
            "bounds_panic_cases": 1,
            "runtime_status_panic_cases": 1,
            "typed_copy_calls": 9,
            "typed_copy_relocations": 2,
            "provider_relocations": 3,
            "llvm_traps": 0,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/coverage/calloc: production archive, uint32 batch allocation/reuse, bounds and allocation-status panics")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/coverage/calloc: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
