#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and check the Book 12 v2 production map/slice generality batch."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_BODIES = [
    "book12/coverage-matrix.V2MapUpdateExisting",
    "book12/coverage-matrix.V2MapDelete",
    "book12/coverage-matrix.V2MapClear",
    "book12/coverage-matrix.V2MapIterDense",
    "book12/coverage-matrix.V2MapIterSparse",
    "book12/coverage-matrix.V2SliceAppendInPlace",
    "book12/coverage-matrix.V2SliceGrowOnce",
    "book12/coverage-matrix.V2SliceAppendVariadic",
    "book12/coverage-matrix.V2SliceSelfAppend",
    "book12/coverage-matrix.V2SlicePartialClear",
    "book12/coverage-matrix.V2SliceLenCap",
]
MAP_KERNELS = (
    "map-update-existing",
    "map-delete",
    "map-clear",
    "map-iter-dense",
    "map-iter-sparse",
)
SLICE_KERNELS = (
    "slice-append-in-place",
    "slice-grow-once",
    "slice-append-variadic",
    "slice-self-append",
    "slice-partial-clear",
    "slice-len-cap",
)
MAP_SIZES = (0, 1, 8, 9, 64, 513)
SLICE_SIZES = (4, 255, 256, 257, 512, 513)
RESULT = re.compile(
    r"^RESULT ([a-z0-9-]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) "
    r"([0-9]+) ([0-9]+(?:\.[0-9]+)?)$")
HINT_DIAGNOSTIC = "executable HIR checked map make requires a scalar map type and no hint"


class GateError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise GateError(message)


def input_file(path, label):
    result = Path(path).resolve()
    require(result.is_file(), "{} is missing: {}".format(label, result))
    return result


def output_directory(path):
    output_root = (ROOT / "out").resolve()
    result = Path(path).resolve()
    require(result != output_root and output_root in result.parents,
            "artifact directory must be a child of repository out/")
    return result


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def execute(command, environment, timeout=180, check=True):
    completed = subprocess.run(
        [str(value) for value in command], cwd=str(ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False)
    if check and completed.returncode != 0:
        raise GateError("command failed ({}):\n{}{}".format(
            completed.returncode, completed.stdout, completed.stderr))
    return completed


def expected_value(kernel, size):
    n = size
    if kernel == "map-update-existing":
        return (15 * n * (n - 1) // 2 + 12 * n) * 10 + n
    if kernel == "map-delete":
        odds = n // 2
        return (7 * odds * odds + 3 * odds) * 10 + odds
    if kernel == "map-clear":
        return 0
    if kernel == "map-iter-dense":
        return (14 * n * (n - 1) // 2 + 5 * n) * 10 + n
    if kernel == "map-iter-sparse":
        odds = n // 2
        return (16 * odds * odds + 9 * odds) * 10 + odds
    if kernel == "slice-append-in-place":
        return 1 + (3 * n + 1) + (n + 1) * 10 + (n + 1) * 100
    if kernel == "slice-grow-once":
        return 2 + (5 * n + 2) + (n + 1) * 10
    if kernel == "slice-append-variadic":
        return 3 + (7 * (n - 1) + 3) + n * 10 + n * 100
    if kernel == "slice-self-append":
        return (16 + (11 * n - 6) + 5 + (11 * n - 6) +
                (2 * n - 1) * 10 + (2 * n - 1) * 100)
    if kernel == "slice-partial-clear":
        begin = n // 4
        end = n * 3 // 4
        cleared = (begin + 1 + end) * (end - begin) // 2
        return (n * (n + 1) // 2 - cleared) * 10 + n
    if kernel == "slice-len-cap":
        total = 13 * n * (n - 1) // 2 + 7 * n
        return total * 10 + n * 100 + n
    raise GateError("missing semantic oracle for " + kernel)


def run_case(binary, prefix, kernel, size, environment):
    completed = execute(
        [binary] + list(prefix) + [kernel, size, 1], environment, timeout=120)
    match = RESULT.fullmatch(completed.stdout.strip())
    require(match is not None, "result protocol mismatch: " + completed.stdout)
    require(match.group(1) == kernel and int(match.group(2)) == size and
            int(match.group(3)) == 1,
            "result identity mismatch for {}-{}".format(kernel, size))
    return {
        "checksum": int(match.group(4)),
        "allocation_count": int(match.group(5)),
        "elapsed_ns": int(match.group(6)),
        "ns_per_outer": float(match.group(7)),
    }


def relocation_count(inspection, symbol):
    return len(re.findall(
        r"R_[A-Z0-9_]+\s+" + re.escape(symbol) + r"(?:\s|$)", inspection,
        flags=re.MULTILINE))


def expected_counts_contract():
    return {
        "lions.rt.v2.map_make_stack": 5,
        "lions.rt.v6.map_assign_fast64_trusted": 6,
        "lions.rt.v6.map_lookup_fast64_trusted": 3,
        "lions.rt.v6.map_delete_fast64_trusted": 2,
        "lions.rt.v1.map_clear": 1,
        "lions.rt.v3.map_range_next": 4,
        "lions.rt.v2.map_length": 5,
        "lions.rt.v1.map_destroy_stack": 5,
        "lions.rt.v2.slice_make_pointer_free": 10,
        "memmove": 3,
    }


def current_counts_contract():
    # Keep the frozen MX10-B1 contract intact. No-range functions use word
    # assign, range functions retain sequence bookkeeping, and all int values
    # use the additive fixed-word lookup ABI.
    counts = expected_counts_contract()
    counts["lions.rt.v6.map_assign_fast64_trusted"] = 2
    counts["lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range"] = 4
    counts["lions.rt.v6.map_lookup_fast64_trusted"] = 0
    counts["lions.rt.v7.map_lookup_fast64x64_trusted"] = 3
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--contract", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--map-hint-source", required=True)
    parser.add_argument("--driver", required=True)
    parser.add_argument("--go-adapter", required=True)
    parser.add_argument("--runtime-library", required=True)
    parser.add_argument("--basic-library", required=True)
    parser.add_argument("--include-root", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-objcopy", required=True)
    parser.add_argument("--llvm-readobj", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()

    try:
        producer = input_file(arguments.producer, "producer")
        contract_path = input_file(arguments.contract, "frozen batch contract")
        source = input_file(arguments.source, "production source")
        hint_source = input_file(arguments.map_hint_source, "map hint capability source")
        driver = input_file(arguments.driver, "Lions driver")
        go_adapter = input_file(arguments.go_adapter, "Go adapter")
        runtime = input_file(arguments.runtime_library, "Runtime archive")
        basic = input_file(arguments.basic_library, "Basic archive")
        clang = input_file(arguments.clang, "clang++")
        objcopy = input_file(arguments.llvm_objcopy, "llvm-objcopy")
        readobj = input_file(arguments.llvm_readobj, "llvm-readobj")
        go = input_file(arguments.go, "Go tool")
        include_root = Path(arguments.include_root).resolve()
        require(include_root.is_dir(), "include root is missing: " + str(include_root))
        artifact = output_directory(arguments.artifact_directory)
        report = Path(arguments.report).resolve()
        require(report.parent == artifact, "report must be inside the artifact directory")

        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        require(contract.get("schema_id") ==
                "lions.performance.book-12-v2-mx10-batch-contract.v1" and
                contract.get("status") == "frozen",
                "v2 MX10 batch contract identity/status changed")
        require(contract.get("production_bodies") == EXPECTED_BODIES,
                "v2 MX10 body contract changed")
        axes = contract.get("axes", {})
        require(axes.get("map", {}).get("kernels") == list(MAP_KERNELS) and
                axes.get("map", {}).get("sizes") == list(MAP_SIZES) and
                axes.get("slice", {}).get("kernels") == list(SLICE_KERNELS) and
                axes.get("slice", {}).get("sizes") == list(SLICE_SIZES) and
                contract.get("expected_case_count") == 66,
                "v2 MX10 scenario axes changed")
        require(contract.get("provider_relocations") == expected_counts_contract(),
                "v2 MX10 provider contract changed")

        if artifact.exists():
            shutil.rmtree(str(artifact))
        artifact.mkdir(parents=True)
        compiler_tmp = artifact / "compiler-tmp"
        compiler_tmp.mkdir()
        environment = os.environ.copy()
        environment["TMPDIR"] = str(compiler_tmp)
        if arguments.sanitize_runtime:
            options = [item for item in environment.get("ASAN_OPTIONS", "").split(":")
                       if item]
            if not any(item.startswith("detect_leaks=") for item in options):
                options.append("detect_leaks=0")
            if not any(item.startswith("halt_on_error=") for item in options):
                options.append("halt_on_error=1")
            environment["ASAN_OPTIONS"] = ":".join(options)

        hint_object = artifact / "map-hint-capability.o"
        hint_probe = execute([producer, hint_source, hint_object], environment, check=False)
        hint_output = hint_probe.stdout + hint_probe.stderr
        if hint_probe.returncode == 0:
            require(hint_object.is_file(),
                    "successful map hint capability probe did not retain an object")
            hint_status = "pass"
        else:
            require(HINT_DIAGNOSTIC in hint_output and not hint_object.exists(),
                    "map hint capability failed outside its historical diagnostic")
            hint_status = "deferred-language-capability"

        object_path = artifact / "production-generality.o"
        produced = execute([producer, source, object_path], environment)
        bodies = [line.split(" ", 2)[2] for line in produced.stdout.splitlines()
                  if line.startswith("BODY ")]
        require(bodies == EXPECTED_BODIES,
                "production body identity/order changed: " + repr(bodies))
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "producer did not emit an ELF object")

        inspected = execute([readobj, "--symbols", "--relocations", object_path], environment)
        provider_symbols = tuple(current_counts_contract())
        relocation_counts = {
            symbol: relocation_count(inspected.stdout, symbol)
            for symbol in provider_symbols
        }
        expected_counts = current_counts_contract()
        require(relocation_counts == expected_counts,
                "production provider relocation set changed: " + repr(relocation_counts))

        stackmaps = execute([readobj, "--stackmap", object_path], environment)
        patchpoint_ids = [int(value) for value in
                          re.findall(r"Record ID: ([0-9]+)", stackmaps.stdout)]
        require(patchpoint_ids and len(patchpoint_ids) == len(set(patchpoint_ids)),
                "physical stack map has no records or duplicate patchpoint IDs")
        physical = artifact / "llvm-stackmaps.bin"
        semantic = artifact / "lions-stackmaps.bin"
        execute([objcopy, "--dump-section=.llvm_stackmaps=" + str(physical), object_path],
                environment)
        execute([objcopy, "--dump-section=.lions.stackmaps=" + str(semantic), object_path],
                environment)
        require(physical.stat().st_size >= 16 and semantic.stat().st_size >= 24,
                "production stack-map sections are malformed")

        lions_binary = artifact / "book12-v2-production-generality-lions"
        link = [
            clang, "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti", "-no-pie",
            "-Wl,--build-id=none", "-I", include_root, driver, object_path, runtime, basic,
            "-lstdc++", "-lm", "-pthread",
        ]
        if arguments.sanitize_runtime:
            link.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        link.extend(["-o", lions_binary])
        execute(link, environment)

        source_text = source.read_text(encoding="utf-8")
        require(source_text.count("package coveragematrix") == 1,
                "production package declaration is not exact")
        adapter_text = go_adapter.read_text(encoding="utf-8")
        import_start = adapter_text.find("import (")
        import_end = adapter_text.find("\n)\n", import_start)
        require(import_start == 0 and import_end >= 0, "Go adapter import block is malformed")
        imports = adapter_text[:import_end + 3]
        adapter_body = adapter_text[import_end + 3:]
        generated_go = artifact / "book12_v2_production_generality_go.go"
        generated_go.write_text(
            source_text.replace("package coveragematrix", "package main\n\n" + imports, 1) +
            adapter_body, encoding="utf-8")

        go_binary = artifact / "book12-v2-production-generality-go"
        go_cache = artifact / "go-build-cache"
        go_path = artifact / "go-path"
        go_tmp = artifact / "go-tmp"
        for directory in (go_cache, go_path, go_tmp):
            directory.mkdir()
        go_environment = environment.copy()
        go_environment.update({
            "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
            "GO111MODULE": "off", "CGO_ENABLED": "0", "GOMAXPROCS": "1",
            "GOCACHE": str(go_cache), "GOPATH": str(go_path),
            "GOTMPDIR": str(go_tmp),
        })
        execute([go, "build", "-trimpath", "-ldflags=-buildid=", "-o", go_binary,
                 generated_go], go_environment)
        go_version = execute([go, "version"], go_environment).stdout.strip()
        require("go1.24.6" in go_version, "unexpected Go baseline: " + go_version)

        cases = ([(kernel, size) for kernel in MAP_KERNELS for size in MAP_SIZES] +
                 [(kernel, size) for kernel in SLICE_KERNELS for size in SLICE_SIZES])
        results = []
        for kernel, size in cases:
            oracle = expected_value(kernel, size)
            lions = run_case(lions_binary, (physical, semantic), kernel, size, environment)
            go_result = run_case(go_binary, (), kernel, size, go_environment)
            require(lions["checksum"] == oracle,
                    "Lions/oracle mismatch for {}-{}: {} != {}".format(
                        kernel, size, lions["checksum"], oracle))
            require(go_result["checksum"] == oracle,
                    "Go/oracle mismatch for {}-{}: {} != {}".format(
                        kernel, size, go_result["checksum"], oracle))
            results.append({
                "id": "{}-{}".format(kernel, size), "kernel": kernel, "size": size,
                "semantic_oracle": oracle,
                "lions_checksum": lions["checksum"],
                "go1.24.6_checksum": go_result["checksum"],
                "status": "pass",
            })

        result = {
            "schema_id": "lions.performance.book-12-v2-production-generality-smoke.v1",
            "schema_version": 1,
            "classification": "correctness-gate",
            "performance_conclusion": False,
            "scope": "V2-MX10 production operation generality batch 1",
            "contract_sha256": sha256(contract_path),
            "case_count": len(results),
            "checksum_mismatches": 0,
            "results": results,
            "capability_probes": [{
                "id": "map-capacity-hint",
                "status": hint_status,
                "expected_failure": False,
                "exit_code": hint_probe.returncode,
                "diagnostic": hint_output.strip(),
                "source_sha256": sha256(hint_source),
            }],
            "compiler_inventory": {
                "historical_provider_relocations": expected_counts_contract(),
                "post_v2_provider_replacements": {
                    "lions.rt.v6.map_assign_fast64_trusted":
                        "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range (no range only)",
                    "lions.rt.v6.map_lookup_fast64_trusted":
                        "lions.rt.v7.map_lookup_fast64x64_trusted",
                },
                "bodies": bodies,
                "provider_relocations": relocation_counts,
                "physical_patchpoint_ids": patchpoint_ids,
            },
            "coverage": {
                "map_kernels": list(MAP_KERNELS), "map_sizes": list(MAP_SIZES),
                "slice_kernels": list(SLICE_KERNELS), "slice_sizes": list(SLICE_SIZES),
                "post_growth_exact_capacity":
                    "excluded: Go does not specify a shared exact growth policy",
            },
            "environment": {
                "platform": platform.platform(), "machine": platform.machine(),
                "python": platform.python_version(), "go_version": go_version,
                "sanitize_runtime": arguments.sanitize_runtime,
                "contract_sha256": sha256(contract_path),
                "source_sha256": sha256(source), "producer_sha256": sha256(producer),
                "map_hint_source_sha256": sha256(hint_source),
                "driver_sha256": sha256(driver), "go_adapter_sha256": sha256(go_adapter),
                "runner_sha256": sha256(Path(__file__).resolve()),
                "runtime_sha256": sha256(runtime), "basic_sha256": sha256(basic),
                "object_sha256": sha256(object_path),
                "lions_binary_sha256": sha256(lions_binary),
                "go_binary_sha256": sha256(go_binary),
            },
        }
        report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        print("PASS Book 12 v2 production generality: {}/{} semantic oracles exact, "
              "11/11 production bodies, map-hint capability={}, "
              "performance_conclusion=false".format(
                  len(results), len(results), hint_status))
        print("REPORT " + str(report))
        return 0
    except (GateError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL Book 12 v2 production generality: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
