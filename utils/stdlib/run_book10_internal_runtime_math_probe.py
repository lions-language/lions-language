#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/runtime/math package."""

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
PACKAGE = "internal/runtime/math"
DEPENDENCY = "internal/goarch"
EXPECTED_SUCCESS = "PROBE status=success packages=2 root=internal/runtime/math"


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
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(str(artifact))
        source_root = artifact / "source"
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/runtime/math probe requires Go 1.24.6")
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        packages = {item["import_path"]: item for item in inventory["packages"]}
        package = packages[PACKAGE]
        require(package["normal_dependencies"] == [DEPENDENCY] and
                package["providers"] == [] and
                package["go_files"] == ["src/internal/runtime/math/math.go"],
                "internal/runtime/math inventory closure changed")
        dependency = packages[DEPENDENCY]
        require(dependency["providers"] == [], "internal/goarch provider closure changed")
        for record in (dependency, package):
            for source_record in record["source_records"]:
                if source_record["path"] not in record["go_files"]:
                    continue
                source = go_root / source_record["path"]
                require(source.is_file() and sha256(source) == source_record["sha256"],
                        source_record["path"] + " digest changed")
                destination = source_root / Path(source_record["path"]).relative_to("src")
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(source), str(destination))
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] ==
                "stdlib.internal-runtime-math-production-probe" and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/runtime/math publication record is incomplete or contradictory")

        archive = artifact / "internal-runtime-math.lia"
        object_path = artifact / "internal-runtime-math.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/runtime/math production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", object_path])
        require(inspected.returncode == 0 and
                all(symbol(name) in inspected.stdout for name in ("MulUintptr", "Mul64", "Add64")),
                "internal/runtime/math object lost an exported function body")

        adapter = artifact / "internal-runtime-math-adapter.ll"
        adapter.write_text(
            "%PairUB = type { i64, i1 }\n"
            "%PairUU = type { i64, i64 }\n"
            "declare %PairUB @\"" + symbol("MulUintptr") + "\"(i64, i64)\n"
            "declare %PairUU @\"" + symbol("Mul64") + "\"(i64, i64)\n"
            "declare %PairUU @\"" + symbol("Add64") + "\"(i64, i64, i64)\n"
            "define void @Book10MulUintptr(i64 %a, i64 %b, ptr %product, ptr %overflow) {\n"
            "  %r = call %PairUB @\"" + symbol("MulUintptr") + "\"(i64 %a, i64 %b)\n"
            "  %p = extractvalue %PairUB %r, 0\n"
            "  %o = extractvalue %PairUB %r, 1\n"
            "  store i64 %p, ptr %product\n  store i1 %o, ptr %overflow\n  ret void\n}\n"
            "define void @Book10Mul64(i64 %x, i64 %y, ptr %hi, ptr %lo) {\n"
            "  %r = call %PairUU @\"" + symbol("Mul64") + "\"(i64 %x, i64 %y)\n"
            "  %h = extractvalue %PairUU %r, 0\n  %l = extractvalue %PairUU %r, 1\n"
            "  store i64 %h, ptr %hi\n  store i64 %l, ptr %lo\n  ret void\n}\n"
            "define void @Book10Add64(i64 %x, i64 %y, i64 %carry, ptr %sum, ptr %out) {\n"
            "  %r = call %PairUU @\"" + symbol("Add64") + "\"(i64 %x, i64 %y, i64 %carry)\n"
            "  %s = extractvalue %PairUU %r, 0\n  %c = extractvalue %PairUU %r, 1\n"
            "  store i64 %s, ptr %sum\n  store i64 %c, ptr %out\n  ret void\n}\n",
            encoding="utf-8")
        adapter_object = artifact / "internal-runtime-math-adapter.o"
        compiled_adapter = run([arguments.clang.resolve(), "-c", adapter, "-o", adapter_object])
        require(compiled_adapter.returncode == 0,
                "internal/runtime/math ABI adapter compile failed: " + compiled_adapter.stderr)
        harness = artifact / "internal-runtime-math-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n"
            "extern \"C\" void Book10MulUintptr(std::uint64_t,std::uint64_t,std::uint64_t*,bool*);\n"
            "extern \"C\" void Book10Mul64(std::uint64_t,std::uint64_t,std::uint64_t*,std::uint64_t*);\n"
            "extern \"C\" void Book10Add64(std::uint64_t,std::uint64_t,std::uint64_t,std::uint64_t*,std::uint64_t*);\n"
            "int main(){std::uint64_t a=0,b=0;bool o=false;\n"
            "Book10MulUintptr(3,7,&a,&o);if(a!=21||o)return 1;\n"
            "Book10MulUintptr(~0ull,2,&a,&o);if(a!=~1ull||!o)return 2;\n"
            "Book10MulUintptr(0,~0ull,&a,&o);if(a!=0||o)return 3;\n"
            "Book10Mul64(~0ull,2,&a,&b);if(a!=1||b!=~1ull)return 4;\n"
            "Book10Mul64(0x123456789abcdef0ull,0xfedcba9876543210ull,&a,&b);"
            "if(a!=0x121fa00ad77d7422ull||b!=0x236d88fe5618cf00ull)return 5;\n"
            "Book10Add64(~0ull,0,1,&a,&b);if(a!=0||b!=1)return 6;\n"
            "Book10Add64(~0ull,~0ull,1,&a,&b);if(a!=~0ull||b!=1)return 7;\n"
            "Book10Add64(1,2,0,&a,&b);if(a!=3||b!=0)return 8;\n"
            "std::puts(\"runtime-math-ok\");return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-runtime-math-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-fno-exceptions",
                      "-fno-rtti", harness, adapter_object, object_path, "-o", executable])
        require(linked.returncode == 0, "internal/runtime/math link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "runtime-math-ok\n",
                "internal/runtime/math vector mismatch: " + executed.stdout + executed.stderr)
        report = {
            "schema_version": 1,
            "id": "book-10-internal-runtime-math-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 1,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "exported_function_symbols": 3,
            "multi_result_functions": 3,
            "uintptr_vectors": 3,
            "mul64_vectors": 2,
            "add64_vectors": 3,
            "link_run_cases": 8,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/runtime/math: production archive, 3 multi-result functions, 8 arithmetic vectors")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/runtime/math: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
