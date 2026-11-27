#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/coverage/uleb128 package."""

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
PACKAGE = "internal/coverage/uleb128"
SOURCE = "src/internal/coverage/uleb128/uleb128.go"
EVIDENCE = "stdlib.internal-coverage-uleb128-production-probe"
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
        package_root = source_root / "internal" / "coverage" / "uleb128"
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/coverage/uleb128 probe requires Go 1.24.6")

        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == [SOURCE],
                "internal/coverage/uleb128 inventory closure changed")
        record = next(item for item in package["source_records"]
                      if item["path"] == SOURCE)
        source = go_root / SOURCE
        require(source.is_file() and sha256(source) == record["sha256"],
                "internal/coverage/uleb128 source digest changed")
        shutil.copyfile(str(source), str(package_root / "uleb128.go"))

        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] == EVIDENCE and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/coverage/uleb128 publication record is incomplete or contradictory")

        archive = artifact / "internal-coverage-uleb128.lia"
        object_path = artifact / "internal-coverage-uleb128.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/coverage/uleb128 production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")

        append_symbol = symbol("AppendUleb128")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        require(inspected.returncode == 0 and append_symbol in inspected.stdout and
                "lions.rt.v0.allocate" in inspected.stdout and
                "lions.rt.v1.go_panic" in inspected.stdout,
                "internal/coverage/uleb128 object lost its function or provider relocations")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/coverage/uleb128 object retained an llvm.trap instruction")

        adapter = artifact / "internal-coverage-uleb128-adapter.ll"
        adapter.write_text(
            "%Slice = type {{ ptr, i64, i64 }}\n"
            "declare %Slice @\"{}\"(%Slice, i64)\n"
            "define void @Book10AppendUleb128(ptr %data, i64 %len, i64 %cap, i64 %value, "
            "ptr %out_data, ptr %out_len, ptr %out_cap) {{\n"
            "entry:\n"
            "  %s0 = insertvalue %Slice poison, ptr %data, 0\n"
            "  %s1 = insertvalue %Slice %s0, i64 %len, 1\n"
            "  %s2 = insertvalue %Slice %s1, i64 %cap, 2\n"
            "  %result = call %Slice @\"{}\"(%Slice %s2, i64 %value)\n"
            "  %d = extractvalue %Slice %result, 0\n"
            "  %n = extractvalue %Slice %result, 1\n"
            "  %c = extractvalue %Slice %result, 2\n"
            "  store ptr %d, ptr %out_data\n"
            "  store i64 %n, ptr %out_len\n"
            "  store i64 %c, ptr %out_cap\n"
            "  ret void\n}}\n".format(append_symbol, append_symbol),
            encoding="utf-8")
        adapter_object = artifact / "internal-coverage-uleb128-adapter.o"
        compiled_adapter = run([arguments.clang.resolve(), "-c", adapter,
                                "-o", adapter_object])
        require(compiled_adapter.returncode == 0,
                "internal/coverage/uleb128 ABI adapter compile failed: " +
                compiled_adapter.stderr)

        runtime = artifact / "internal-coverage-uleb128-runtime.cpp"
        runtime.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdlib>\n"
            "struct Header{std::uint32_t version,size,operation,reserved;void*runtime;};\n"
            "struct AllocateFrame{Header header;const void*type;std::uintptr_t count;void**result;};\n"
            "struct GoPanicFrame{std::uint32_t version,size,reason,flags;std::int64_t value,bound;std::int32_t status;std::uint32_t reserved;};\n"
            "extern \"C\" int Book10AllocationCalls=0,Book10AllocationStatus=0;\n"
            "extern \"C\" int Book10ExpectedReason=-1,Book10ExpectedStatus=0,Book10ExpectedExit=99;\n"
            "extern \"C\" std::int64_t Book10ExpectedValue=0,Book10ExpectedBound=0;\n"
            "extern \"C\" std::int32_t Allocate(void*) asm(\"lions.rt.v0.allocate\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*) asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" std::int32_t Allocate(void*raw){auto*f=static_cast<AllocateFrame*>(raw);"
            "if(f==nullptr||f->header.version!=0||f->header.size!=sizeof(AllocateFrame)||"
            "f->header.operation!=0||f->header.reserved!=0||f->type==nullptr||f->result==nullptr||"
            "f->count>(1u<<20))return 14;if(Book10AllocationStatus!=0)return Book10AllocationStatus;"
            "*f->result=std::calloc(f->count==0?1:f->count,1);if(*f->result==nullptr)return 4;"
            "++Book10AllocationCalls;return 0;}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*raw){auto*f=static_cast<const GoPanicFrame*>(raw);"
            "if(f==nullptr||f->version!=1||f->size!=sizeof(GoPanicFrame)||f->flags!=1||f->reserved!=0||"
            "int(f->reason)!=Book10ExpectedReason||f->value!=Book10ExpectedValue||f->bound!=Book10ExpectedBound||"
            "f->status!=Book10ExpectedStatus)std::_Exit(99);std::_Exit(Book10ExpectedExit);}\n",
            encoding="utf-8")
        runtime_object = artifact / "internal-coverage-uleb128-runtime.o"
        compiled_runtime = run([arguments.clang.resolve(), "-fno-exceptions", "-fno-rtti",
                                "-c", runtime, "-o", runtime_object])
        require(compiled_runtime.returncode == 0,
                "internal/coverage/uleb128 runtime stub compile failed: " +
                compiled_runtime.stderr)

        harness = artifact / "internal-coverage-uleb128-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n"
            "extern \"C\" void Book10AppendUleb128(std::uint8_t*,std::int64_t,std::int64_t,std::uint64_t,std::uint8_t**,std::int64_t*,std::int64_t*);\n"
            "extern \"C\" int Book10AllocationCalls;\n"
            "static bool same(const std::uint8_t*p,std::int64_t n,const std::uint8_t*w,std::int64_t wn){if(n!=wn)return false;for(std::int64_t i=0;i<n;++i)if(p[i]!=w[i])return false;return true;}\n"
            "static bool check(std::uint64_t v,const std::uint8_t*w,std::int64_t wn){std::uint8_t*d=nullptr;std::int64_t n=0,c=0;Book10AppendUleb128(nullptr,0,0,v,&d,&n,&c);return d!=nullptr&&c>=n&&same(d,n,w,wn);}\n"
            "int main(){std::uint8_t reuse[12]{0xaa};std::uint8_t*d=nullptr;std::int64_t n=0,c=0;"
            "Book10AppendUleb128(reuse,1,12,0,&d,&n,&c);if(d!=reuse||n!=2||c!=12||reuse[0]!=0xaa||reuse[1]!=0)return 1;"
            "if(Book10AllocationCalls!=0)return 2;const std::uint8_t a[]{0x7f};if(!check(127,a,1))return 3;"
            "const std::uint8_t b[]{0x80,0x01};if(!check(128,b,2))return 4;"
            "const std::uint8_t x[]{0xe5,0x8e,0x26};if(!check(624485,x,3))return 5;"
            "const std::uint8_t m[]{0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x01};"
            "if(!check(UINT64_MAX,m,10))return 6;if(Book10AllocationCalls<4)return 7;"
            "std::puts(\"uleb128-ok\");return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-coverage-uleb128-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                      "-fno-rtti", harness, adapter_object, runtime_object, object_path,
                      "-o", executable])
        require(linked.returncode == 0,
                "internal/coverage/uleb128 harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "uleb128-ok\n",
                "internal/coverage/uleb128 vectors failed: " + executed.stdout +
                executed.stderr + " exit=" + str(executed.returncode))

        panic_source = artifact / "allocation-status.cpp"
        panic_source.write_text(
            "#include <cstdint>\n"
            "extern \"C\" void Book10AppendUleb128(std::uint8_t*,std::int64_t,std::int64_t,std::uint64_t,std::uint8_t**,std::int64_t*,std::int64_t*);\n"
            "extern \"C\" int Book10AllocationStatus,Book10ExpectedReason,Book10ExpectedStatus,Book10ExpectedExit;\n"
            "extern \"C\" std::int64_t Book10ExpectedValue,Book10ExpectedBound;\n"
            "int main(){Book10AllocationStatus=4;Book10ExpectedReason=4;Book10ExpectedValue=1;"
            "Book10ExpectedBound=0;Book10ExpectedStatus=4;Book10ExpectedExit=71;"
            "std::uint8_t*d=nullptr;std::int64_t n=0,c=0;"
            "Book10AppendUleb128(nullptr,0,0,0,&d,&n,&c);return 1;}\n",
            encoding="utf-8")
        panic_executable = artifact / "allocation-status-run"
        panic_linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                            "-fno-rtti", panic_source, adapter_object, runtime_object,
                            object_path, "-o", panic_executable])
        require(panic_linked.returncode == 0,
                "internal/coverage/uleb128 allocation-status link failed: " +
                panic_linked.stderr)
        panic_executed = run([panic_executable])
        require(panic_executed.returncode == 71,
                "internal/coverage/uleb128 allocation-status panic frame mismatch")

        report = {
            "schema_version": 1,
            "id": "book-10-internal-coverage-uleb128-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 0,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "exported_function_symbols": 1,
            "encoding_vectors": 5,
            "append_reuse_cases": 1,
            "append_growth_cases": 4,
            "runtime_status_panic_cases": 1,
            "provider_relocations": 2,
            "llvm_traps": 0,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/coverage/uleb128: production archive, 5 encodings, append reuse/growth, allocation panic")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/coverage/uleb128: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
