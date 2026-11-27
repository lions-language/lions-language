#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/coverage package."""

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
PACKAGE = "internal/coverage"
SOURCES = ["src/internal/coverage/defs.go", "src/internal/coverage/pkid.go"]
EVIDENCE = "stdlib.internal-coverage-production-probe"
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
        package_root = source_root / "internal" / "coverage"
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/coverage probe requires Go 1.24.6")

        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == SOURCES,
                "internal/coverage inventory closure changed")
        records = {item["path"]: item for item in package["source_records"]}
        for relative in SOURCES:
            source = go_root / relative
            require(source.is_file() and relative in records and
                    sha256(source) == records[relative]["sha256"],
                    "internal/coverage source digest changed: " + relative)
            shutil.copyfile(str(source), str(package_root / Path(relative).name))

        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] == EVIDENCE and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/coverage publication record is incomplete or contradictory")

        archive = artifact / "internal-coverage.lia"
        object_path = artifact / "internal-coverage.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/coverage production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")

        mode_string = symbol("(CounterMode).String")
        parse_mode = symbol("ParseCounterMode")
        granularity_string = symbol("(CounterGranularity).String")
        round4 = symbol("Round4")
        hard_coded = symbol("HardCodedPkgID")
        meta_magic = symbol("CovMetaMagic")
        counter_magic = symbol("CovCounterMagic")
        runtime_packages = symbol("rtPkgs")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        require(inspected.returncode == 0 and
                all(item in inspected.stdout for item in
                    (mode_string, parse_mode, granularity_string, round4, hard_coded,
                     meta_magic, counter_magic, runtime_packages)) and
                "Size: 224" in inspected.stdout and "lions.rt." not in inspected.stdout,
                "internal/coverage object lost symbols, array layout, or gained a provider")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/coverage object retained an llvm.trap instruction")

        harness = artifact / "internal-coverage-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n#include <cstring>\n"
            "struct GoString{const char*data;std::int64_t size;};\n"
            "static GoString gs(const char*value){return {value,std::int64_t(std::strlen(value))};}\n"
            "static bool eq(GoString value,const char*expected){const auto size=std::int64_t(std::strlen(expected));return value.size==size&&std::memcmp(value.data,expected,std::size_t(size))==0;}\n"
            "extern \"C\" GoString ModeString(std::uint8_t) asm(\"" + mode_string + "\");\n"
            "extern \"C\" std::uint8_t ParseMode(GoString) asm(\"" + parse_mode + "\");\n"
            "extern \"C\" GoString GranularityString(std::uint8_t) asm(\"" + granularity_string + "\");\n"
            "extern \"C\" std::int64_t Round(std::int64_t) asm(\"" + round4 + "\");\n"
            "extern \"C\" std::int64_t PackageID(GoString) asm(\"" + hard_coded + "\");\n"
            "extern \"C\" std::uint8_t MetaMagic[4] asm(\"" + meta_magic + "\");\n"
            "extern \"C\" std::uint8_t CounterMagic[4] asm(\"" + counter_magic + "\");\n"
            "extern \"C\" GoString RuntimePackages[14] asm(\"" + runtime_packages + "\");\n"
            "int main(){\n"
            " const char*modes[]={\"<invalid>\",\"set\",\"count\",\"atomic\",\"regonly\",\"testmain\",\"<invalid>\"};\n"
            " for(std::uint8_t i=0;i<7;++i)if(!eq(ModeString(i),modes[i]))return 1;\n"
            " const char*parsed[]={\"set\",\"count\",\"atomic\",\"regonly\",\"testmain\",\"other\"};\n"
            " for(std::uint8_t i=0;i<6;++i)if(ParseMode(gs(parsed[i]))!=(i<5?i+1:0))return 2;\n"
            " const char*granularity[]={\"<invalid>\",\"perblock\",\"perfunc\",\"<invalid>\"};\n"
            " for(std::uint8_t i=0;i<4;++i)if(!eq(GranularityString(i),granularity[i]))return 3;\n"
            " const std::int64_t input[]={0,1,3,4,5,7,8};const std::int64_t output[]={0,4,4,4,8,8,8};\n"
            " for(unsigned i=0;i<7;++i)if(Round(input[i])!=output[i])return 4;\n"
            " if(PackageID(gs(\"internal/cpu\"))!=-2||PackageID(gs(\"internal/abi\"))!=-8||PackageID(gs(\"runtime\"))!=-15||PackageID(gs(\"missing\"))!=-1)return 5;\n"
            " const std::uint8_t meta[]={0,0x63,0x76,0x6d};const std::uint8_t counter[]={0,0x63,0x77,0x6d};\n"
            " if(std::memcmp(MetaMagic,meta,4)||std::memcmp(CounterMagic,counter,4)||!eq(RuntimePackages[0],\"internal/cpu\")||!eq(RuntimePackages[6],\"internal/abi\")||!eq(RuntimePackages[13],\"runtime\"))return 6;\n"
            " return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-coverage-vectors"
        linked = run([arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld",
                      "-fno-exceptions", "-fno-rtti", harness, object_path,
                      "-o", executable])
        require(linked.returncode == 0,
                "internal/coverage harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0,
                "internal/coverage vectors failed with exit {}: {}{}".format(
                    executed.returncode, executed.stdout, executed.stderr))

        report = {
            "schema_version": 1,
            "id": "book-10-internal-coverage-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "source_files": len(SOURCES),
            "dependencies": 0,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "function_symbols": 5,
            "global_symbols": 3,
            "mode_string_vectors": 7,
            "parse_mode_vectors": 6,
            "granularity_vectors": 4,
            "round4_vectors": 7,
            "package_id_vectors": 4,
            "global_initializer_vectors": 5,
            "link_run_cases": 33,
            "provider_relocations": 0,
            "llvm_traps": 0,
            "partial_objects": 0,
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/coverage: production archive, enum/string switches, inferred array globals, 33 link-run cases, zero providers")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/coverage: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
