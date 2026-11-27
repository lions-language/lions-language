#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned internal/runtime/sys portable Go bodies."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config/quality/book-10-inventory.json"
BOOTSTRAP = ROOT / "config/quality/book-10-bootstrap.json"
BEHAVIOR = ROOT / "tests/Stdlib/Book10InternalRuntimeSysBehavior.cpp"
PACKAGE = "internal/runtime/sys"
EVIDENCE = "stdlib.internal-runtime-sys-production-probe"
EXPECTED_SUCCESS = "PROBE status=success packages=3 root=internal/runtime/sys"
EXPECTED_SOURCE_DIGEST = "187f76d5d96cd47a6fd5295f6958a2806d252160477d45657fc005f2f90853ae"
FUNCTIONS = (
    "TrailingZeros32", "TrailingZeros64", "TrailingZeros8", "Len64",
    "OnesCount64", "LeadingZeros64", "LeadingZeros8", "Len8", "Bswap64",
    "Bswap32", "Prefetch", "PrefetchStreamed", "EnableDIT", "DITEnabled",
    "DisableDIT",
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
    return "lions$internal$2Fruntime$2Fsys$2E" + name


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
        source_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/runtime/sys probe requires Go 1.24.6")

        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        packages = {item["import_path"]: item for item in inventory["packages"]}
        package = packages[PACKAGE]
        require(package["normal_dependencies"] == ["internal/goarch", "internal/goos"] and
                package["selected_source_records_digest"] == EXPECTED_SOURCE_DIGEST and
                package["required_api_records"] == 0 and len(package["go_files"]) == 7,
                "internal/runtime/sys inventory or selected source closure changed")
        providers = package["providers"]
        require(len(providers) == 2 and
                {item["source"] for item in providers} == {
                    "src/internal/runtime/sys/empty.s",
                    "src/internal/runtime/sys/intrinsics.go",
                } and
                all(item["disposition"] == "deferred/book-18" for item in providers),
                "internal/runtime/sys provider ownership changed")

        selected = set()
        pending = [PACKAGE]
        while pending:
            current = pending.pop()
            if current in selected:
                continue
            selected.add(current)
            pending.extend(packages[current]["normal_dependencies"])
        require(selected == {"internal/goarch", "internal/goos", PACKAGE},
                "internal/runtime/sys dependency closure changed")
        staged = []
        for current in sorted(selected):
            records = {item["path"]: item for item in packages[current]["source_records"]}
            for relative in packages[current]["go_files"]:
                source = go_root / relative
                require(relative in records and source.is_file() and
                        sha256(source) == records[relative]["sha256"],
                        "internal/runtime/sys source digest mismatch: " + relative)
                destination = source_root / Path(relative).relative_to("src")
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(source), str(destination))
                staged.append(relative)

        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "provider-deferred" and
                publication["provider_count"] == 2 and
                publication["evidence_id"] == "" and
                not publication["archive_built"] and not publication["sdk_publishable"],
                "internal/runtime/sys tracked publication is falsely publishable")

        archive = artifact / "internal-runtime-sys.lia"
        object_path = artifact / "internal-runtime-sys.o"
        compiled = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                        artifact / "cache", arguments.linker.resolve(), object_path])
        require(compiled.returncode == 0 and compiled.stdout.strip() == EXPECTED_SUCCESS,
                "internal/runtime/sys production build failed: " +
                compiled.stdout + compiled.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "internal/runtime/sys probe did not emit a Lions archive and ELF object")

        inspected = run([arguments.llvm_readobj.resolve(), "--sections", "--symbols",
                         "--relocations", object_path])
        require(inspected.returncode == 0 and ".lions.desc.v1" in inspected.stdout and
                all(symbol(name) in inspected.stdout for name in FUNCTIONS) and
                symbol("DITSupported") in inspected.stdout and
                "lions.rt." not in inspected.stdout and
                symbol("GetCallerPC") not in inspected.stdout and
                symbol("GetCallerSP") not in inspected.stdout and
                symbol("GetClosurePtr") not in inspected.stdout,
                "internal/runtime/sys object body/provider closure changed")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/runtime/sys object retained an llvm.trap instruction")

        executable = artifact / "internal-runtime-sys-run"
        linked = run([arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld",
                      "-fno-exceptions", "-fno-rtti", BEHAVIOR, object_path,
                      "-o", executable])
        require(linked.returncode == 0,
                "internal/runtime/sys behavior harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and
                executed.stdout == "runtime-sys-ok vectors=39\n",
                "internal/runtime/sys behavior vectors failed: " +
                executed.stdout + executed.stderr)

        report = {
            "schema_version": 1,
            "id": "book-10-internal-runtime-sys-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependency_packages": sorted(selected - {PACKAGE}),
            "staged_go_sources": len(staged),
            "selected_source_records_digest": EXPECTED_SOURCE_DIGEST,
            "executable_body_count": len(FUNCTIONS),
            "declaration_only_intrinsics": 3,
            "behavior_vectors": 39,
            "provider_requirements": 2,
            "deferred_provider_sources_linked": 0,
            "runtime_provider_relocations": 0,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "probe_archive_built": True,
            "archive_published": False,
            "llvm_traps": 0,
            "evidence_id": EVIDENCE,
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/runtime/sys: 15 portable bodies, 39 vectors, "
              "zero runtime relocations; SDK publication remains blocked by 2 Book 18 providers")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/runtime/sys: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
