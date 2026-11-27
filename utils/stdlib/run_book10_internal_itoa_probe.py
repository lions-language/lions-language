#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/itoa package."""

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
PACKAGE = "internal/itoa"
EXPECTED_SUCCESS = "PROBE status=success packages=1 root=internal/itoa"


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
        package_root = source_root / "internal" / "itoa"
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/itoa probe requires Go 1.24.6")
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == ["src/internal/itoa/itoa.go"],
                "internal/itoa inventory closure changed")
        record = next(item for item in package["source_records"]
                      if item["path"] == package["go_files"][0])
        source = go_root / record["path"]
        require(source.is_file() and sha256(source) == record["sha256"],
                "internal/itoa source digest changed")
        shutil.copyfile(str(source), str(package_root / "itoa.go"))
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] == "stdlib.internal-itoa-production-probe" and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/itoa publication record is incomplete or contradictory")

        archive = artifact / "internal-itoa.lia"
        object_path = artifact / "internal-itoa.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/itoa production build failed: " + completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")
        functions = ("Itoa", "Uitoa", "Uitox")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", object_path])
        require(inspected.returncode == 0 and
                all(symbol(name) in inspected.stdout for name in functions) and
                "lions.rt.v0.allocate" in inspected.stdout and
                "lions.rt.v1.go_panic" in inspected.stdout,
                "internal/itoa object lost a function body or runtime relocation")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/itoa object retained an llvm.trap instruction")

        adapter = artifact / "internal-itoa-adapter.ll"
        declarations = []
        wrappers = []
        for name in functions:
            declarations.append('declare %String @"{}"(i64)'.format(symbol(name)))
            wrappers.append(
                'define void @Book10{name}(i64 %value, ptr %data, ptr %length) {{\n'
                '  %result = call %String @"{symbol}"(i64 %value)\n'
                '  %d = extractvalue %String %result, 0\n'
                '  %n = extractvalue %String %result, 1\n'
                '  store ptr %d, ptr %data\n  store i64 %n, ptr %length\n  ret void\n}}\n'.format(
                    name=name, symbol=symbol(name)))
        adapter.write_text("%String = type { ptr, i64 }\n" + "\n".join(declarations) +
                           "\n" + "".join(wrappers), encoding="utf-8")
        adapter_object = artifact / "internal-itoa-adapter.o"
        compiled_adapter = run([arguments.clang.resolve(), "-c", adapter, "-o", adapter_object])
        require(compiled_adapter.returncode == 0,
                "internal/itoa ABI adapter compile failed: " + compiled_adapter.stderr)

        runtime = artifact / "internal-itoa-runtime.cpp"
        runtime.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdlib>\n"
            "struct Header { std::uint32_t version, size, operation, reserved; void *runtime; };\n"
            "struct AllocateFrame { Header header; const void *type; std::uintptr_t count; void **result; };\n"
            "struct GoPanicFrame { std::uint32_t version, size, reason, flags; std::int64_t value, bound; std::int32_t status; std::uint32_t reserved; };\n"
            "extern \"C\" int Book10AllocationCalls = 0;\n"
            "extern \"C\" int Book10AllocationStatus = 0;\n"
            "extern \"C\" int Book10ExpectedReason = -1;\n"
            "extern \"C\" std::int64_t Book10ExpectedValue = 0;\n"
            "extern \"C\" std::int64_t Book10ExpectedBound = 0;\n"
            "extern \"C\" int Book10ExpectedStatus = 0;\n"
            "extern \"C\" int Book10ExpectedExit = 99;\n"
            "extern \"C\" std::int32_t Allocate(void *) asm(\"lions.rt.v0.allocate\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *) asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" std::int32_t Allocate(void *raw) {\n"
            "  auto *frame = static_cast<AllocateFrame *>(raw);\n"
            "  if (frame == nullptr || frame->header.version != 0 || frame->header.size != sizeof(AllocateFrame) ||\n"
            "      frame->header.operation != 0 || frame->header.reserved != 0 || frame->type == nullptr ||\n"
            "      frame->result == nullptr || frame->count > (1u << 20)) return 14;\n"
            "  if (Book10AllocationStatus != 0) return Book10AllocationStatus;\n"
            "  *frame->result = std::calloc(frame->count == 0 ? 1 : frame->count, 1);\n"
            "  if (*frame->result == nullptr) return 4;\n"
            "  ++Book10AllocationCalls; return 0;\n}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *raw) {\n"
            "  auto *frame = static_cast<const GoPanicFrame *>(raw);\n"
            "  if (frame == nullptr || frame->version != 1 || frame->size != sizeof(GoPanicFrame) ||\n"
            "      frame->flags != 1 || frame->reserved != 0 || int(frame->reason) != Book10ExpectedReason ||\n"
            "      frame->value != Book10ExpectedValue || frame->bound != Book10ExpectedBound ||\n"
            "      frame->status != Book10ExpectedStatus) std::_Exit(99);\n"
            "  std::_Exit(Book10ExpectedExit);\n}\n", encoding="utf-8")
        runtime_object = artifact / "internal-itoa-runtime.o"
        compiled_runtime = run([arguments.clang.resolve(), "-fno-exceptions", "-fno-rtti",
                                "-c", runtime, "-o", runtime_object])
        require(compiled_runtime.returncode == 0,
                "internal/itoa runtime stub compile failed: " + compiled_runtime.stderr)

        harness = artifact / "internal-itoa-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n#include <cstring>\n"
            "extern \"C\" void Book10Itoa(std::int64_t,const char**,std::int64_t*);\n"
            "extern \"C\" void Book10Uitoa(std::uint64_t,const char**,std::int64_t*);\n"
            "extern \"C\" void Book10Uitox(std::uint64_t,const char**,std::int64_t*);\n"
            "extern \"C\" int Book10AllocationCalls;\n"
            "static bool same(const char *data,std::int64_t size,const char *want){return size==std::int64_t(std::strlen(want))&&std::memcmp(data,want,size)==0;}\n"
            "int main(){const char*d=nullptr;std::int64_t n=0;int k=1;\n"
            "struct S{std::int64_t v;const char*w;};const S s[]={{INT64_MIN,\"-9223372036854775808\"},{INT32_MIN,\"-2147483648\"},{-999,\"-999\"},{-100,\"-100\"},{-1,\"-1\"},{0,\"0\"},{1,\"1\"},{100,\"100\"},{999,\"999\"},{INT32_MAX,\"2147483647\"},{INT64_MAX,\"9223372036854775807\"}};\n"
            "for(const auto&x:s){Book10Itoa(x.v,&d,&n);if(!same(d,n,x.w))return k;++k;}\n"
            "struct U{std::uint64_t v;const char*w;};const U u[]={{0,\"0\"},{1,\"1\"},{100,\"100\"},{999,\"999\"},{UINT32_MAX,\"4294967295\"},{UINT64_MAX,\"18446744073709551615\"}};\n"
            "for(const auto&x:u){Book10Uitoa(x.v,&d,&n);if(!same(d,n,x.w))return k;++k;}\n"
            "const U x[]={{0,\"0x0\"},{1,\"0x1\"},{15,\"0xf\"},{100,\"0x64\"},{999,\"0x3e7\"},{UINT32_MAX,\"0xffffffff\"},{UINT64_MAX,\"0xffffffffffffffff\"}};\n"
            "for(const auto&v:x){Book10Uitox(v.v,&d,&n);if(!same(d,n,v.w))return k;++k;}\n"
            "if(Book10AllocationCalls!=26)return 90;std::puts(\"itoa-ok\");return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-itoa-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                      "-fno-rtti", harness, adapter_object, runtime_object, object_path,
                      "-o", executable])
        require(linked.returncode == 0, "internal/itoa harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "itoa-ok\n",
                "internal/itoa vectors failed: " + executed.stdout + executed.stderr +
                " exit=" + str(executed.returncode))

        panic_source = artifact / "allocation-status.cpp"
        panic_source.write_text(
            "#include <cstdint>\n"
            "extern \"C\" void Book10Uitoa(std::uint64_t,const char**,std::int64_t*);\n"
            "extern \"C\" int Book10AllocationStatus,Book10ExpectedReason,Book10ExpectedStatus,Book10ExpectedExit;\n"
            "extern \"C\" std::int64_t Book10ExpectedValue,Book10ExpectedBound;\n"
            "int main(){Book10AllocationStatus=4;Book10ExpectedReason=4;Book10ExpectedValue=1;"
            "Book10ExpectedBound=0;Book10ExpectedStatus=4;Book10ExpectedExit=71;"
            "const char*d=nullptr;std::int64_t n=0;Book10Uitoa(1,&d,&n);return 1;}\n",
            encoding="utf-8")
        panic_executable = artifact / "allocation-status-run"
        panic_linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                            "-fno-rtti", panic_source, adapter_object, runtime_object, object_path,
                            "-o", panic_executable])
        require(panic_linked.returncode == 0,
                "internal/itoa allocation-status link failed: " + panic_linked.stderr)
        panic_executed = run([panic_executable])
        require(panic_executed.returncode == 71,
                "internal/itoa allocation-status panic frame mismatch")

        report = {
            "schema_version": 1,
            "id": "book-10-internal-itoa-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 0,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "exported_function_symbols": 3,
            "itoa_vectors": 11,
            "uitoa_vectors": 6,
            "uitox_vectors": 7,
            "link_run_cases": 24,
            "successful_allocations": 26,
            "runtime_status_panic_cases": 1,
            "go_panic_provider_relocations": 1,
            "llvm_traps": 0,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/itoa: production archive, 3 functions, 24 conversion vectors, allocation panic")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/itoa: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
