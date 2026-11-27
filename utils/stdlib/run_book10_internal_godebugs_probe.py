#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/godebugs package."""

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
PACKAGE = "internal/godebugs"
EXPECTED_SUCCESS = "PROBE status=success packages=1 root=internal/godebugs"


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
        package_root = source_root / "internal" / "godebugs"
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/godebugs probe requires Go 1.24.6")
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == ["src/internal/godebugs/table.go"],
                "internal/godebugs inventory closure changed")
        record = next(item for item in package["source_records"]
                      if item["path"] == package["go_files"][0])
        source = go_root / record["path"]
        require(source.is_file() and sha256(source) == record["sha256"],
                "internal/godebugs source digest changed")
        shutil.copyfile(str(source), str(package_root / "table.go"))
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] ==
                "stdlib.internal-godebugs-production-probe" and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/godebugs publication record is incomplete or contradictory")

        archive = artifact / "internal-godebugs.lia"
        object_path = artifact / "internal-godebugs.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/godebugs production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", object_path])
        require(inspected.returncode == 0 and symbol("Lookup") in inspected.stdout and
                symbol("All") in inspected.stdout and
                "lions.rt.v1.go_panic" in inspected.stdout,
                "internal/godebugs object lost Lookup, All, or the checked bounds boundary")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/godebugs object retained an llvm.trap instruction")

        adapter = artifact / "internal-godebugs-adapter.ll"
        adapter.write_text(
            "%String = type {{ ptr, i64 }}\n"
            "%Info = type {{ %String, %String, i64, %String, i1 }}\n"
            "%Slice = type {{ ptr, i64, i64 }}\n"
            "declare ptr @\"{}\"(%String)\n"
            "@\"{}\" = external global %Slice\n"
            "define ptr @Book10Lookup(ptr %data, i64 %length) {{\n"
            "  %a = insertvalue %String undef, ptr %data, 0\n"
            "  %s = insertvalue %String %a, i64 %length, 1\n"
            "  %r = call ptr @\"{}\"(%String %s)\n"
            "  ret ptr %r\n}}\n"
            "define ptr @Book10AllData() {{\n"
            "  %s = load %Slice, ptr @\"{}\"\n"
            "  %p = extractvalue %Slice %s, 0\n"
            "  ret ptr %p\n}}\n"
            "define i64 @Book10AllLength() {{\n"
            "  %s = load %Slice, ptr @\"{}\"\n"
            "  %n = extractvalue %Slice %s, 1\n"
            "  ret i64 %n\n}}\n".format(
                symbol("Lookup"), symbol("All"), symbol("Lookup"),
                symbol("All"), symbol("All")), encoding="utf-8")
        adapter_object = artifact / "internal-godebugs-adapter.o"
        compiled_adapter = run([arguments.clang.resolve(), "-c", adapter, "-o", adapter_object])
        require(compiled_adapter.returncode == 0,
                "internal/godebugs ABI adapter compile failed: " + compiled_adapter.stderr)

        runtime = artifact / "internal-godebugs-runtime.cpp"
        runtime.write_text(
            "#include <cstdlib>\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *) "
            "asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *) { std::_Exit(99); }\n",
            encoding="utf-8")
        runtime_object = artifact / "internal-godebugs-runtime.o"
        compiled_runtime = run([arguments.clang.resolve(), "-fno-exceptions", "-fno-rtti",
                                "-c", runtime, "-o", runtime_object])
        require(compiled_runtime.returncode == 0,
                "internal/godebugs runtime stub compile failed: " + compiled_runtime.stderr)

        harness = artifact / "internal-godebugs-harness.cpp"
        harness.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdio>\n#include <cstring>\n"
            "struct String { const char *data; std::int64_t length; };\n"
            "struct Info { String name; String package_name; std::int64_t changed; String old; bool opaque; };\n"
            "static_assert(sizeof(String)==16 && offsetof(Info,name)==0 && "
            "offsetof(Info,package_name)==16 && offsetof(Info,changed)==32 && "
            "offsetof(Info,old)==40 && offsetof(Info,opaque)==56 && sizeof(Info)==64);\n"
            "extern \"C\" const Info *Book10Lookup(const char*,std::int64_t);\n"
            "extern \"C\" const Info *Book10AllData();\n"
            "extern \"C\" std::int64_t Book10AllLength();\n"
            "static bool same(String s,const char*w){return s.length==std::int64_t(std::strlen(w))&&"
            "std::memcmp(s.data,w,s.length)==0;}\n"
            "static const Info* lookup(const char*s){return Book10Lookup(s,std::strlen(s));}\n"
            "int main(){const Info*all=Book10AllData();if(!all||Book10AllLength()!=42)return 1;\n"
            "if(!same(all[0].name,\"allowmultiplevcs\")||!same(all[0].package_name,\"cmd/go\")||"
            "all[0].changed||all[0].old.length||all[0].opaque)return 2;\n"
            "if(!same(all[20].name,\"multipathtcp\")||!same(all[20].package_name,\"net\")||"
            "all[20].changed!=24||!same(all[20].old,\"0\")||all[20].opaque)return 3;\n"
            "if(!same(all[21].name,\"netdns\")||!all[21].opaque)return 4;\n"
            "if(!same(all[23].name,\"panicnil\")||!same(all[23].package_name,\"runtime\")||"
            "all[23].changed!=21||!same(all[23].old,\"1\")||all[23].opaque)return 5;\n"
            "if(!same(all[41].name,\"zipinsecurepath\")||"
            "!same(all[41].package_name,\"archive/zip\"))return 6;\n"
            "if(lookup(\"allowmultiplevcs\")!=all||lookup(\"multipathtcp\")!=all+20||"
            "lookup(\"netdns\")!=all+21||lookup(\"panicnil\")!=all+23||"
            "lookup(\"zipinsecurepath\")!=all+41)return 7;\n"
            "if(lookup(\"\")||lookup(\"allowmultiplevc\")||lookup(\"allowmultiplevcsx\")||"
            "lookup(\"middlemissing\")||lookup(\"zzzz\"))return 8;\n"
            "std::puts(\"godebugs-ok\");return 0;}\n", encoding="utf-8")
        executable = artifact / "internal-godebugs-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                      "-fno-rtti", harness, adapter_object, runtime_object, object_path,
                      "-o", executable])
        require(linked.returncode == 0,
                "internal/godebugs harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "godebugs-ok\n",
                "internal/godebugs table/Lookup vectors failed: " +
                executed.stdout + executed.stderr + " exit=" + str(executed.returncode))

        report = {
            "schema_version": 1,
            "id": "book-10-internal-godebugs-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 0,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "table_records": 42,
            "table_field_vectors": 5,
            "lookup_found_vectors": 5,
            "lookup_missing_vectors": 5,
            "backing_pointer_identity": True,
            "go_panic_provider_relocations": 1,
            "llvm_traps": 0,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/godebugs: production archive, 42 records, 10 Lookup vectors, backing identity")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/godebugs: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
