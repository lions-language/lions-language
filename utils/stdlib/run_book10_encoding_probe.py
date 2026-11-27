#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the pinned declaration-only Go 1.24.6 encoding package surface."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config" / "quality" / "book-10-inventory.json"
BOOTSTRAP = ROOT / "config" / "quality" / "book-10-bootstrap.json"
PACKAGE = "encoding"
SOURCE = "src/encoding/encoding.go"
EVIDENCE = "stdlib.encoding-production-probe"
EXPECTED_SUCCESS = "PROBE status=success packages=1 root=encoding"
EXPECTED_EXPORT = (
    "PASS Book 10 encoding export surface: 6 interfaces, 6 methods, "
    "12 API records, 3 invalid mutations"
)
EXPECTED_DESCRIPTOR = (
    "DESCRIPTOR-SURFACE named-interfaces=6 methods=6 signatures=4 plans=4"
)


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--surface-inspector", type=Path, required=True)
    parser.add_argument("--descriptor-inspector", type=Path, required=True)
    parser.add_argument("--go-root", type=Path, required=True)
    parser.add_argument("--linker", type=Path, required=True)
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
        package_root = source_root / PACKAGE
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "encoding probe requires Go 1.24.6")

        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == [SOURCE] and package["test_go_files"] == [] and
                package["external_test_go_files"] == [] and
                package["required_api_records"] == 12 and
                package["required_api_digest"] ==
                "dbfc9324ff7ba1a2ba01ac263ab33143e9191a3194388ba12fd72c986e2184a2",
                "encoding inventory/API closure changed")
        record = next(item for item in package["source_records"] if item["path"] == SOURCE)
        source = go_root / SOURCE
        require(source.is_file() and sha256(source) == record["sha256"],
                "encoding source digest changed")
        shutil.copyfile(str(source), str(package_root / "encoding.go"))

        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] == EVIDENCE and
                publication["archive_built"] and publication["sdk_publishable"],
                "encoding publication record is incomplete or contradictory")

        archive = artifact / "encoding.lia"
        object_path = artifact / "encoding.o"
        compiled = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                        artifact / "cache", arguments.linker.resolve(), object_path])
        require(compiled.returncode == 0 and compiled.stdout.strip() == EXPECTED_SUCCESS,
                "encoding production build failed: " + compiled.stdout + compiled.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "encoding production build did not emit Lions archive/ELF")

        surface = run([arguments.surface_inspector.resolve(), archive])
        require(surface.returncode == 0 and surface.stdout.strip() == EXPECTED_EXPORT,
                "encoding export surface validation failed: " +
                surface.stdout + surface.stderr)
        descriptor = run([arguments.descriptor_inspector.resolve(),
                          "--inspect-encoding-surface", archive])
        require(descriptor.returncode == 0 and
                descriptor.stdout.strip() == EXPECTED_DESCRIPTOR,
                "encoding descriptor surface validation failed: " +
                descriptor.stdout + descriptor.stderr)

        inspected = run([arguments.llvm_readobj.resolve(), "--sections", "--symbols",
                         "--relocations", object_path])
        require(inspected.returncode == 0 and ".lions.desc.v1" in inspected.stdout and
                re.search(r"Name: \.text .*?Size: 0\n", inspected.stdout,
                          flags=re.DOTALL) is not None and
                "lions.rt." not in inspected.stdout,
                "encoding declaration-only object has code/provider relocations or no descriptor")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "encoding declaration-only object retained an llvm.trap instruction")

        report = {
            "schema_version": 1,
            "id": "book-10-encoding-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 0,
            "provider_requirements": 0,
            "required_api_records": 12,
            "exported_interfaces": 6,
            "exported_interface_methods": 6,
            "descriptor_signatures": 4,
            "descriptor_call_plans": 4,
            "executable_body_count": 0,
            "declaration_only": True,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "negative_surface_mutations": 3,
            "provider_relocations": 0,
            "llvm_traps": 0,
            "partial_objects": 0,
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 encoding: production archive, 6 interface types/methods, 12 API records, descriptor/export exact, 3 mutations")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 encoding: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
