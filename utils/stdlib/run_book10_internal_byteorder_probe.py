#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/byteorder package."""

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
PACKAGE = "internal/byteorder"
EXPECTED_SUCCESS = "PROBE status=success packages=1 root=internal/byteorder"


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


def append_adapter(name, bits):
    function = symbol(name)
    return """
define void @Book10{name}(ptr %data, i64 %len, i64 %cap, i{bits} %value,
                          ptr %out_data, ptr %out_len, ptr %out_cap) {{
entry:
  %s0 = insertvalue %Slice poison, ptr %data, 0
  %s1 = insertvalue %Slice %s0, i64 %len, 1
  %s2 = insertvalue %Slice %s1, i64 %cap, 2
  %result = call %Slice @"{function}"(%Slice %s2, i{bits} %value)
  %result_data = extractvalue %Slice %result, 0
  %result_len = extractvalue %Slice %result, 1
  %result_cap = extractvalue %Slice %result, 2
  store ptr %result_data, ptr %out_data
  store i64 %result_len, ptr %out_len
  store i64 %result_cap, ptr %out_cap
  ret void
}}
""".format(name=name, bits=bits, function=function)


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
        package_root = source_root / "internal" / "byteorder"
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/byteorder probe requires Go 1.24.6")
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == ["src/internal/byteorder/byteorder.go"],
                "internal/byteorder inventory closure changed")
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] ==
                "stdlib.internal-byteorder-production-probe" and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/byteorder publication record is incomplete or contradictory")
        record = next(item for item in package["source_records"]
                      if item["path"] == package["go_files"][0])
        source = go_root / record["path"]
        require(source.is_file() and sha256(source) == record["sha256"],
                "internal/byteorder source digest changed")
        shutil.copyfile(str(source), str(package_root / "byteorder.go"))

        archive = artifact / "internal-byteorder.lia"
        object_path = artifact / "internal-byteorder.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/byteorder production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")

        functions = []
        for endian in ("LE", "BE"):
            for bits in (16, 32, 64):
                functions.extend([endian + "Uint" + str(bits),
                                  endian + "PutUint" + str(bits),
                                  endian + "AppendUint" + str(bits)])
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", object_path])
        require(inspected.returncode == 0 and
                all(symbol(name) in inspected.stdout for name in functions) and
                "lions.rt.v0.allocate" in inspected.stdout and
                "lions.rt.v1.go_panic" in inspected.stdout,
                "internal/byteorder object lost an exported body or runtime relocation")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/byteorder object retained an llvm.trap instruction")

        adapter = artifact / "internal-byteorder-adapter.ll"
        declarations = []
        wrappers = []
        for endian in ("LE", "BE"):
            for bits in (16, 32, 64):
                name = endian + "AppendUint" + str(bits)
                declarations.append('declare %Slice @"{}"(%Slice, i{})'.format(
                    symbol(name), bits))
                wrappers.append(append_adapter(name, bits))
        adapter.write_text("%Slice = type { ptr, i64, i64 }\n" +
                           "\n".join(declarations) + "\n" + "".join(wrappers),
                           encoding="utf-8")
        adapter_object = artifact / "internal-byteorder-adapter.o"
        compiled_adapter = run([arguments.clang.resolve(), "-c", adapter, "-o", adapter_object])
        require(compiled_adapter.returncode == 0,
                "append ABI adapter compile failed: " + compiled_adapter.stderr)

        runtime = artifact / "internal-byteorder-runtime.cpp"
        runtime.write_text(
            "#include <cstddef>\n"
            "#include <cstdint>\n"
            "#include <cstdlib>\n"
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
            "  ++Book10AllocationCalls;\n"
            "  return 0;\n"
            "}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *raw) {\n"
            "  auto *frame = static_cast<const GoPanicFrame *>(raw);\n"
            "  if (frame == nullptr || frame->version != 1 || frame->size != sizeof(GoPanicFrame) ||\n"
            "      frame->flags != 1 || frame->reserved != 0 || int(frame->reason) != Book10ExpectedReason ||\n"
            "      frame->value != Book10ExpectedValue || frame->bound != Book10ExpectedBound ||\n"
            "      frame->status != Book10ExpectedStatus) std::_Exit(99);\n"
            "  std::_Exit(Book10ExpectedExit);\n"
            "}\n", encoding="utf-8")
        runtime_object = artifact / "internal-byteorder-runtime.o"
        compiled_runtime = run([arguments.clang.resolve(), "-fno-exceptions", "-fno-rtti",
                                "-c", runtime, "-o", runtime_object])
        require(compiled_runtime.returncode == 0,
                "byteorder runtime stub compile failed: " + compiled_runtime.stderr)

        declarations_cpp = []
        wrappers_cpp = []
        for endian in ("LE", "BE"):
            for bits in (16, 32, 64):
                integer = "std::uint{}_t".format(bits)
                declarations_cpp.append(
                    'extern "C" {integer} {name}(std::uint8_t *, std::int64_t, std::int64_t) asm("{symbol}");'.format(
                        integer=integer, name=endian + "Uint" + str(bits),
                        symbol=symbol(endian + "Uint" + str(bits))))
                declarations_cpp.append(
                    'extern "C" void {name}(std::uint8_t *, std::int64_t, std::int64_t, {integer}) asm("{symbol}");'.format(
                        integer=integer, name=endian + "PutUint" + str(bits),
                        symbol=symbol(endian + "PutUint" + str(bits))))
                wrappers_cpp.append(
                    'extern "C" void Book10{name}(std::uint8_t *, std::int64_t, std::int64_t, {integer}, std::uint8_t **, std::int64_t *, std::int64_t *);'.format(
                        name=endian + "AppendUint" + str(bits), integer=integer))
        harness = artifact / "internal-byteorder-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n" +
            "\n".join(declarations_cpp + wrappers_cpp) + "\n" +
            "extern \"C\" int Book10AllocationCalls;\n"
            "static bool same(const std::uint8_t *a, const std::uint8_t *b, int n) { for (int i=0;i<n;++i) if (a[i]!=b[i]) return false; return true; }\n"
            "int main() {\n"
            "  const std::uint8_t le[8]{8,7,6,5,4,3,2,1};\n"
            "  const std::uint8_t be[8]{1,2,3,4,5,6,7,8};\n"
            "  if (LEUint16(const_cast<std::uint8_t*>(le),8,8)!=0x0708u || LEUint32(const_cast<std::uint8_t*>(le),8,8)!=0x05060708u || LEUint64(const_cast<std::uint8_t*>(le),8,8)!=0x0102030405060708ull) return 1;\n"
            "  if (BEUint16(const_cast<std::uint8_t*>(be),8,8)!=0x0102u || BEUint32(const_cast<std::uint8_t*>(be),8,8)!=0x01020304u || BEUint64(const_cast<std::uint8_t*>(be),8,8)!=0x0102030405060708ull) return 2;\n"
            "  std::uint8_t put[8]{}; LEPutUint16(put,8,8,0x0102u); if (put[0]!=2||put[1]!=1) return 3;\n"
            "  LEPutUint32(put,8,8,0x01020304u); const std::uint8_t le4[4]{4,3,2,1}; if(!same(put,le4,4)) return 4;\n"
            "  LEPutUint64(put,8,8,0x0102030405060708ull); if(!same(put,le,8)) return 5;\n"
            "  BEPutUint16(put,8,8,0x0102u); if (put[0]!=1||put[1]!=2) return 6;\n"
            "  BEPutUint32(put,8,8,0x01020304u); const std::uint8_t be4[4]{1,2,3,4}; if(!same(put,be4,4)) return 7;\n"
            "  BEPutUint64(put,8,8,0x0102030405060708ull); if(!same(put,be,8)) return 8;\n"
            "  std::uint8_t r16[3]{0xa5}; std::uint8_t *d=nullptr; std::int64_t n=0,c=0; Book10LEAppendUint16(r16,1,3,0x0102u,&d,&n,&c); if(d!=r16||n!=3||c!=3||r16[1]!=2||r16[2]!=1) return 9;\n"
            "  std::uint8_t r32[5]{0xa5}; Book10LEAppendUint32(r32,1,5,0x01020304u,&d,&n,&c); if(d!=r32||n!=5||c!=5||!same(r32+1,le4,4)) return 10;\n"
            "  std::uint8_t r64[9]{0xa5}; Book10LEAppendUint64(r64,1,9,0x0102030405060708ull,&d,&n,&c); if(d!=r64||n!=9||c!=9||!same(r64+1,le,8)) return 11;\n"
            "  std::uint8_t b16[3]{0xa5}; Book10BEAppendUint16(b16,1,3,0x0102u,&d,&n,&c); if(d!=b16||n!=3||c!=3||b16[1]!=1||b16[2]!=2) return 12;\n"
            "  std::uint8_t b32[5]{0xa5}; Book10BEAppendUint32(b32,1,5,0x01020304u,&d,&n,&c); if(d!=b32||n!=5||c!=5||!same(b32+1,be4,4)) return 13;\n"
            "  std::uint8_t b64[9]{0xa5}; Book10BEAppendUint64(b64,1,9,0x0102030405060708ull,&d,&n,&c); if(d!=b64||n!=9||c!=9||!same(b64+1,be,8)) return 14;\n"
            "  if(Book10AllocationCalls!=0) return 15;\n"
            "  std::uint8_t growth[1]{0xa5}; Book10LEAppendUint64(growth,1,1,0x0102030405060708ull,&d,&n,&c);\n"
            "  if(d==growth||n!=9||c!=9||d[0]!=0xa5||!same(d+1,le,8)||growth[0]!=0xa5||Book10AllocationCalls!=1) return 16;\n"
            "  std::puts(\"byteorder-ok\"); return 0;\n}\n",
            encoding="utf-8")
        executable = artifact / "internal-byteorder-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
                      "-fno-rtti", harness, adapter_object, runtime_object, object_path,
                      "-o", executable])
        require(linked.returncode == 0,
                "internal/byteorder harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "byteorder-ok\n",
                "internal/byteorder vectors or append alias semantics failed: " +
                executed.stdout + executed.stderr)

        panic_cases = [
            ("decode-short", 61, 0, 1, 1, 6,
             "extern \"C\" std::uint16_t LEUint16(std::uint8_t*,std::int64_t,std::int64_t) asm(\"{}\"); int main(){{std::uint8_t b[1]{{}}; return LEUint16(b,1,1);}}".format(symbol("LEUint16"))),
            ("put-short", 62, 0, 7, 7, 6,
             "extern \"C\" void BEPutUint64(std::uint8_t*,std::int64_t,std::int64_t,std::uint64_t) asm(\"{}\"); int main(){{std::uint8_t b[7]{{}}; BEPutUint64(b,7,7,1);}}".format(symbol("BEPutUint64"))),
            ("append-status", 63, 4, 2, 0, 4,
             "extern \"C\" int Book10AllocationStatus; extern \"C\" void Book10LEAppendUint16(std::uint8_t*,std::int64_t,std::int64_t,std::uint16_t,std::uint8_t**,std::int64_t*,std::int64_t*); int main(){{Book10AllocationStatus=4;std::uint8_t*d=nullptr;std::int64_t n=0,c=0;Book10LEAppendUint16(nullptr,0,0,1,&d,&n,&c);}}"),
        ]
        for case_name, expected_exit, reason, value, bound, status, body in panic_cases:
            case_source = artifact / (case_name + ".cpp")
            case_source.write_text(
                "#include <cstdint>\nextern \"C\" int Book10ExpectedReason,Book10ExpectedStatus,Book10ExpectedExit;\n"
                "extern \"C\" std::int64_t Book10ExpectedValue,Book10ExpectedBound;\n" +
                body.replace("int main(){", "int case_main(){") + "\n"
                "int main(){Book10ExpectedReason=" + str(reason) +
                ";Book10ExpectedValue=" + str(value) +
                ";Book10ExpectedBound=" + str(bound) +
                ";Book10ExpectedStatus=" + str(status) +
                ";Book10ExpectedExit=" + str(expected_exit) +
                ";return case_main();}\n", encoding="utf-8")
            case_executable = artifact / (case_name + "-run")
            case_linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
                               "-fno-rtti", case_source, adapter_object, runtime_object,
                               object_path, "-o", case_executable])
            require(case_linked.returncode == 0,
                    case_name + " link failed: " + case_linked.stderr)
            case_executed = run([case_executable])
            require(case_executed.returncode == expected_exit,
                    case_name + " panic frame mismatch: expected " + str(expected_exit) +
                    ", got " + str(case_executed.returncode))

        report = {
            "schema_version": 1,
            "id": "book-10-internal-byteorder-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "provider_requirements": 0,
            "dependencies": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "exported_function_symbols": 18,
            "decode_vectors": 6,
            "put_vectors": 6,
            "append_vectors": 6,
            "append_reuse_cases": 6,
            "append_growth_cases": 1,
            "short_slice_panic_cases": 2,
            "runtime_status_panic_cases": 1,
            "go_panic_provider_relocations": 1,
            "llvm_traps": 0,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/byteorder: production archive, 18 functions, LE/BE vectors, append reuse/growth, 3 panic paths")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/byteorder: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
