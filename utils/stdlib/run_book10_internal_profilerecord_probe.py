#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/profilerecord package."""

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
PACKAGE = "internal/profilerecord"
SOURCE = "src/internal/profilerecord/profilerecord.go"
EXPECTED_SUCCESS = "PROBE status=success packages=1 root=internal/profilerecord"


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


def mangle(stable_name):
    encoded = ""
    for byte in stable_name.encode("utf-8"):
        character = chr(byte)
        encoded += character if character.isalnum() or character == "_" else "${:02X}".format(byte)
    return "lions$" + encoded


def method_symbol(name):
    return mangle(PACKAGE + ".(*MemProfileRecord)." + name)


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
        package_root = source_root / "internal" / "profilerecord"
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/profilerecord probe requires Go 1.24.6")
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == [SOURCE],
                "internal/profilerecord inventory closure changed")
        record = next(item for item in package["source_records"]
                      if item["path"] == SOURCE)
        source = go_root / SOURCE
        require(source.is_file() and sha256(source) == record["sha256"],
                "internal/profilerecord source digest changed")
        shutil.copyfile(str(source), str(package_root / "profilerecord.go"))
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] ==
                "stdlib.internal-profilerecord-production-probe" and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/profilerecord publication record is incomplete or contradictory")

        archive = artifact / "internal-profilerecord.lia"
        object_path = artifact / "internal-profilerecord.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/profilerecord production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        symbols = [method_symbol("InUseBytes"), method_symbol("InUseObjects")]
        require(inspected.returncode == 0 and all(name in inspected.stdout for name in symbols),
                "internal/profilerecord object lost a method body")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/profilerecord object retained an llvm.trap instruction")

        harness = artifact / "internal-profilerecord-harness.cpp"
        harness.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdio>\n"
            "struct Slice { std::uintptr_t *data; std::int64_t length; std::int64_t capacity; };\n"
            "struct StackRecord { Slice stack; };\n"
            "struct MemProfileRecord { std::int64_t alloc_bytes; std::int64_t free_bytes; "
            "std::int64_t alloc_objects; std::int64_t free_objects; Slice stack; };\n"
            "struct BlockProfileRecord { std::int64_t count; std::int64_t cycles; Slice stack; };\n"
            "static_assert(sizeof(Slice)==24 && alignof(Slice)==8);\n"
            "static_assert(sizeof(StackRecord)==24 && offsetof(StackRecord,stack)==0);\n"
            "static_assert(sizeof(MemProfileRecord)==56 && "
            "offsetof(MemProfileRecord,alloc_bytes)==0 && "
            "offsetof(MemProfileRecord,free_bytes)==8 && "
            "offsetof(MemProfileRecord,alloc_objects)==16 && "
            "offsetof(MemProfileRecord,free_objects)==24 && "
            "offsetof(MemProfileRecord,stack)==32);\n"
            "static_assert(sizeof(BlockProfileRecord)==40 && "
            "offsetof(BlockProfileRecord,count)==0 && "
            "offsetof(BlockProfileRecord,cycles)==8 && "
            "offsetof(BlockProfileRecord,stack)==16);\n"
            "extern \"C\" std::int64_t InUseBytes(const MemProfileRecord*) asm(\"" +
            symbols[0] + "\");\n"
            "extern \"C\" std::int64_t InUseObjects(const MemProfileRecord*) asm(\"" +
            symbols[1] + "\");\n"
            "int main(){const MemProfileRecord records[]={{100,40,9,2,{}},"
            "{0,0,0,0,{}},{-5,-9,-7,-11,{}},{7,20,3,8,{}}};\n"
            "const std::int64_t bytes[]={60,0,4,-13};"
            "const std::int64_t objects[]={7,0,4,-5};\n"
            "for(int i=0;i<4;++i){if(InUseBytes(&records[i])!=bytes[i])return 1+i;"
            "if(InUseObjects(&records[i])!=objects[i])return 5+i;}\n"
            "std::puts(\"profilerecord-ok\");return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-profilerecord-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                      "-fno-rtti", harness, object_path, "-o", executable])
        require(linked.returncode == 0,
                "internal/profilerecord harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "profilerecord-ok\n",
                "internal/profilerecord method vectors failed: " +
                executed.stdout + executed.stderr + " exit=" + str(executed.returncode))

        report = {
            "schema_version": 1,
            "id": "book-10-internal-profilerecord-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 0,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "record_layouts": 3,
            "pointer_receiver_method_symbols": 2,
            "method_vectors": 8,
            "llvm_traps": 0,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/profilerecord: production archive, 3 layouts, 2 pointer methods, 8 vectors")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/profilerecord: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
