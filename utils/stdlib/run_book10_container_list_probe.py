#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build, inspect, link, and run the pinned Go 1.24.6 container/list package."""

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
BEHAVIOR = ROOT / "tests" / "Stdlib" / "Book10ContainerListBehavior.cpp"
PACKAGE = "container/list"
SOURCE = "src/container/list/list.go"
TEST_SOURCE = "src/container/list/list_test.go"
EXAMPLE_SOURCE = "src/container/list/example_test.go"
EVIDENCE = "stdlib.container-list-production-probe"
EXPECTED_SUCCESS = "PROBE status=success packages=1 root=container/list"
EXPECTED_EXPORT = (
    "PASS Book 10 container/list export surface: 2 types, 1 field, "
    "18 functions/methods, 21 API records, 4 invalid mutations"
)
EXPECTED_DESCRIPTOR = (
    "DESCRIPTOR-LIST named-types=2 fields=6 methods=22 signatures=14 plans=14"
)
EXPECTED_SOURCE_DIGESTS = {
    SOURCE: "88d1eadd6ac199fe42872bf52ff71264235fa51b0c5034be3d099fcfddcf640e",
    TEST_SOURCE: "5d52840374dce311e2750a403599d138e84c0bcba727f8a8a836b9ee8770d87b",
    EXAMPLE_SOURCE: "05ce508beb79196721c215d7a94a0ff59291058f0a61005c2dada6bf83a40855",
}
FUNCTIONS = (
    "(*Element).Next", "(*Element).Prev", "(*List).Init", "New", "(*List).Len",
    "(*List).Front", "(*List).Back", "(*List).lazyInit", "(*List).insert",
    "(*List).insertValue", "(*List).remove", "(*List).move", "(*List).Remove",
    "(*List).PushFront", "(*List).PushBack", "(*List).InsertBefore",
    "(*List).InsertAfter", "(*List).MoveToFront", "(*List).MoveToBack",
    "(*List).MoveBefore", "(*List).MoveAfter", "(*List).PushBackList",
    "(*List).PushFrontList",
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


def symbol(name):
    encoded = ""
    for byte in (PACKAGE + "." + name).encode("utf-8"):
        character = chr(byte)
        encoded += character if character.isalnum() or character == "_" else "${:02X}".format(byte)
    return "lions$" + encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--surface-inspector", type=Path, required=True)
    parser.add_argument("--descriptor-inspector", type=Path, required=True)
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
        package_root = source_root / PACKAGE
        package_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "container/list probe requires Go 1.24.6")

        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == [] and package["providers"] == [] and
                package["go_files"] == [SOURCE] and package["test_go_files"] == [TEST_SOURCE] and
                package["external_test_go_files"] == [EXAMPLE_SOURCE] and
                package["required_api_records"] == 21 and
                package["required_api_digest"] ==
                "edfeaa544d911b4403be92e6a9dd254b0e2fc8332c5bd444bca4871f587ec81b",
                "container/list inventory/API closure changed")
        records = {item["path"]: item for item in package["source_records"]}
        for relative, expected_digest in EXPECTED_SOURCE_DIGESTS.items():
            source = go_root / relative
            require(relative in records and records[relative]["sha256"] == expected_digest and
                    source.is_file() and sha256(source) == expected_digest,
                    relative + " digest changed")
        shutil.copyfile(str(go_root / SOURCE), str(package_root / "list.go"))

        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] == EVIDENCE and
                publication["archive_built"] and publication["sdk_publishable"],
                "container/list publication record is incomplete or contradictory")

        archive = artifact / "container-list.lia"
        object_path = artifact / "container-list.o"
        compiled = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                        artifact / "cache", arguments.linker.resolve(), object_path])
        require(compiled.returncode == 0 and compiled.stdout.strip() == EXPECTED_SUCCESS,
                "container/list production build failed: " + compiled.stdout + compiled.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "container/list build did not emit a Lions archive and primary ELF object")

        surface = run([arguments.surface_inspector.resolve(), archive])
        require(surface.returncode == 0 and surface.stdout.strip() == EXPECTED_EXPORT,
                "container/list export surface validation failed: " +
                surface.stdout + surface.stderr)
        descriptor = run([arguments.descriptor_inspector.resolve(),
                          "--inspect-container-list-surface", archive])
        require(descriptor.returncode == 0 and
                descriptor.stdout.strip() == EXPECTED_DESCRIPTOR,
                "container/list descriptor surface validation failed: " +
                descriptor.stdout + descriptor.stderr)

        inspected = run([arguments.llvm_readobj.resolve(), "--sections", "--symbols",
                         object_path])
        require(inspected.returncode == 0 and ".lions.desc.v1" in inspected.stdout and
                all(symbol(name) in inspected.stdout for name in FUNCTIONS),
                "container/list object lost a body symbol or descriptor section")
        relocations = run([arguments.llvm_readobj.resolve(), "--relocations", object_path])
        require(relocations.returncode == 0 and
                relocations.stdout.count("lions.rt.v0.allocate") == 2 and
                relocations.stdout.count("lions.rt.v0.typed_copy") == 31 and
                relocations.stdout.count("lions.rt.v1.go_panic") == 2,
                "container/list provider relocation closure changed")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "container/list object retained an llvm.trap instruction")

        executable = artifact / "container-list-run"
        linked = run([arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld",
                      "-fno-exceptions", "-fno-rtti", BEHAVIOR, object_path,
                      "-o", executable])
        require(linked.returncode == 0,
                "container/list behavior harness link failed: " + linked.stderr)
        executed = run([executable])
        matched = re.fullmatch(
            r"container-list-ok allocations=([0-9]+) typed-copies=([0-9]+)\n",
            executed.stdout)
        require(executed.returncode == 0 and matched is not None and
                int(matched.group(1)) == 55 and int(matched.group(2)) == 407,
                "container/list upstream behavior vectors failed: " +
                executed.stdout + executed.stderr)
        panicked = run([executable, "--allocation-panic"])
        require(panicked.returncode == 63,
                "container/list allocation failure did not emit the exact Go panic frame")

        report = {
            "schema_version": 1,
            "id": "book-10-container-list-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 0,
            "provider_requirements": 0,
            "required_api_records": 21,
            "exported_types": 2,
            "exported_fields": 1,
            "exported_functions_and_methods": 18,
            "private_method_bodies": 5,
            "executable_body_count": 23,
            "descriptor_types": 26,
            "descriptor_signatures": 14,
            "descriptor_call_plans": 14,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "negative_surface_mutations": 4,
            "upstream_vector_cases": 10,
            "upstream_test_source_digest": EXPECTED_SOURCE_DIGESTS[TEST_SOURCE],
            "upstream_test_files_compiled": 0,
            "upstream_test_blocker": "testing package is not yet SDK-publishable",
            "allocation_calls": int(matched.group(1)),
            "typed_copy_calls": int(matched.group(2)),
            "allocate_relocations": 2,
            "typed_copy_relocations": 31,
            "go_panic_relocations": 2,
            "allocation_failure_cases": 1,
            "llvm_traps": 0,
            "partial_objects": 0,
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 container/list: production archive, 23 bodies, 21 API records, "
              "10 upstream behavior vectors, heap typed-copy barrier, allocation panic")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 container/list: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
