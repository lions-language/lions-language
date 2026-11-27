#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the Go 1.24.6 internal/asan and internal/msan fallback packages."""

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
PACKAGES = {
    "internal/asan": {
        "sources": ["src/internal/asan/doc.go", "src/internal/asan/noasan.go"],
        "functions": ["Read", "Write"],
    },
    "internal/msan": {
        "sources": ["src/internal/msan/doc.go", "src/internal/msan/nomsan.go"],
        "functions": ["Read", "Write", "Malloc", "Free", "Move"],
    },
}
EVIDENCE = "stdlib.internal-sanitizer-stubs-production-probe"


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


def symbol(package, name):
    encoded = ""
    for byte in (package + "." + name).encode("utf-8"):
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
        unsafe_root = source_root / "unsafe"
        unsafe_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "sanitizer fallback probe requires Go 1.24.6")
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        inventory_packages = {item["import_path"]: item for item in inventory["packages"]}
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publications = {item["import_path"]: item for item in bootstrap["packages"]}
        unsafe = inventory_packages["unsafe"]
        shutil.copyfile(str(go_root / unsafe["go_files"][0]), str(unsafe_root / "unsafe.go"))

        objects = []
        reports = []
        for package_name, expected in PACKAGES.items():
            package = inventory_packages[package_name]
            require(package["normal_dependencies"] == ["unsafe"] and
                    package["providers"] == [] and package["go_files"] == expected["sources"],
                    package_name + " inventory closure changed")
            package_root = source_root / package_name
            package_root.mkdir(parents=True)
            source_records = {item["path"]: item for item in package["source_records"]}
            for source_name in expected["sources"]:
                source = go_root / source_name
                require(source.is_file() and sha256(source) == source_records[source_name]["sha256"],
                        package_name + " source digest changed")
                shutil.copyfile(str(source), str(package_root / Path(source_name).name))
            publication = publications[package_name]
            require(publication["status"] == "portable-compiled" and
                    publication["provider_count"] == 0 and
                    publication["evidence_id"] == EVIDENCE and
                    publication["archive_built"] and publication["sdk_publishable"],
                    package_name + " publication record is incomplete or contradictory")
            stem = package_name.replace("/", "-")
            archive = artifact / (stem + ".lia")
            object_path = artifact / (stem + ".o")
            completed = run([arguments.probe.resolve(), source_root, package_name, archive,
                             artifact / ("cache-" + stem), arguments.linker.resolve(), object_path])
            expected_success = "PROBE status=success packages=2 root=" + package_name
            require(completed.returncode == 0 and completed.stdout.strip() == expected_success,
                    package_name + " production build failed: " +
                    completed.stdout + completed.stderr)
            require(archive.is_file() and archive.stat().st_size > 0 and
                    object_path.read_bytes()[:4] == b"\x7fELF",
                    package_name + " did not publish archive and primary object")
            inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                             object_path])
            names = [symbol(package_name, name) for name in expected["functions"]]
            require(inspected.returncode == 0 and
                    all(name in inspected.stdout for name in names) and
                    "lions.rt." not in inspected.stdout,
                    package_name + " object lost a fallback body or gained a provider relocation")
            disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
            require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                    package_name + " fallback object retained an llvm.trap instruction")
            objects.append(object_path)
            reports.append({
                "package": package_name,
                "sources": len(expected["sources"]),
                "function_symbols": len(names),
                "provider_relocations": 0,
                "publication_status": publication["status"],
            })

        harness = artifact / "internal-sanitizer-stubs-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n"
            "extern \"C\" void ARead(void*,std::uint64_t) asm(\"" +
            symbol("internal/asan", "Read") + "\");\n"
            "extern \"C\" void AWrite(void*,std::uint64_t) asm(\"" +
            symbol("internal/asan", "Write") + "\");\n"
            "extern \"C\" void MRead(void*,std::uint64_t) asm(\"" +
            symbol("internal/msan", "Read") + "\");\n"
            "extern \"C\" void MWrite(void*,std::uint64_t) asm(\"" +
            symbol("internal/msan", "Write") + "\");\n"
            "extern \"C\" void MMalloc(void*,std::uint64_t) asm(\"" +
            symbol("internal/msan", "Malloc") + "\");\n"
            "extern \"C\" void MFree(void*,std::uint64_t) asm(\"" +
            symbol("internal/msan", "Free") + "\");\n"
            "extern \"C\" void MMove(void*,void*,std::uint64_t) asm(\"" +
            symbol("internal/msan", "Move") + "\");\n"
            "int main(){std::uint8_t left[4]={1,2,3,4},right[4]={5,6,7,8};"
            "ARead(left,4);AWrite(left,4);MRead(left,4);MWrite(left,4);MMalloc(left,4);"
            "MFree(left,4);MMove(left,right,4);"
            "if(left[0]!=1||left[3]!=4||right[0]!=5||right[3]!=8)return 1;"
            "std::puts(\"sanitizer-stubs-ok\");return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-sanitizer-stubs-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                      "-fno-rtti", harness] + objects + ["-o", executable])
        require(linked.returncode == 0,
                "sanitizer fallback harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "sanitizer-stubs-ok\n",
                "sanitizer fallback no-op behavior changed: " +
                executed.stdout + executed.stderr + " exit=" + str(executed.returncode))

        report = {
            "schema_version": 1,
            "id": "book-10-internal-sanitizer-stubs-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "packages": reports,
            "dependencies_per_package": 1,
            "provider_requirements": 0,
            "production_archives_built": len(PACKAGES),
            "function_symbols": sum(item["function_symbols"] for item in reports),
            "noop_vectors": 7,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal sanitizer fallbacks: asan/msan production archives, 7 no-op functions, zero provider relocations")
        return 0
    except (OSError, KeyError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal sanitizer fallbacks: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
