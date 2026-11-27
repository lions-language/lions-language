#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the Book 12 v2 MX10-B2 production type/escape correctness gate."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
KERNELS = (
    "map-string-mixed", "map-pair-mixed", "map-interface-mixed",
    "map-pointer-local",
)
SIZES = (0, 1, 8, 9, 64, 513)
TYPE_BODIES = [
    "book12/coverage-matrix.V2MapStringMixed",
    "book12/coverage-matrix.V2MapPairMixed",
    "book12/coverage-matrix.V2MapInterfaceMixed",
    "book12/coverage-matrix.V2MapPointerLocal",
]
POINTER_SLICE_BODIES = [
    "book12/coverage-matrix.V2PointerSliceStore",
    "book12/coverage-matrix.V2PointerSliceCopy",
    "book12/coverage-matrix.V2PointerSliceClear",
]
RESULT = re.compile(r"^RESULT ([a-z0-9-]+) ([0-9]+) 1 ([0-9]+)$")
POINTER_SLICE_RESULT = (
    "PASS Book 12 v2 pointer slice production: store=1094 copy=116 clear=54 "
    "replacement-finalizers=1 roots=0 live=0\n")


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
        [str(item) for item in command], cwd=str(ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False)
    if check and completed.returncode != 0:
        raise GateError("command failed ({}):\n{}{}".format(
            completed.returncode, completed.stdout, completed.stderr))
    return completed


def relocation_count(inspection, symbol):
    return len(re.findall(r"R_[A-Z0-9_]+\s+" + re.escape(symbol) + r"(?:\s|$)",
                          inspection, flags=re.MULTILINE))


def expected_value(kernel, n):
    if kernel == "map-string-mixed":
        values = {}
        for index in range(n):
            values["alpha"] = values.get("alpha", 0) + index + 1
            values["beta"] = values.get("beta", 0) + index + 2
            values["gamma"] = values.get("gamma", 0) + index + 3
            if index % 3 == 2:
                values.pop("beta", None)
        return sum(values.values()) * 10 + len(values)
    odds = n // 2
    if kernel == "map-pair-mixed":
        return (19 * odds * odds + 20 * odds) * 10 + odds
    if kernel == "map-interface-mixed":
        return (6 * odds * odds + 14 * odds) * 10 + odds
    if kernel == "map-pointer-local":
        return (7 * odds * odds + 13 * odds) * 10 + odds
    raise GateError("missing oracle for " + kernel)


def capability_probe(producer, source, object_path, expected, environment, identifier):
    completed = execute([producer, source, object_path], environment, check=False)
    output = completed.stdout + completed.stderr
    if completed.returncode == 0:
        require(object_path.is_file(), identifier + " capability object is missing")
        status = "pass"
    else:
        require(expected in output and not object_path.exists(),
                identifier + " capability failed outside its historical diagnostic")
        status = "deferred-language-capability"
    return {
        "id": identifier, "status": status,
        "exit_code": completed.returncode, "diagnostic": output.strip(),
        "source_sha256": sha256(source),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", required=True)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--types-source", required=True)
    parser.add_argument("--types-driver", required=True)
    parser.add_argument("--types-go-adapter", required=True)
    parser.add_argument("--pointer-slice-source", required=True)
    parser.add_argument("--pointer-slice-driver", required=True)
    parser.add_argument("--pointer-slice-make-source", required=True)
    parser.add_argument("--interface-slice-make-source", required=True)
    parser.add_argument("--nested-map-source", required=True)
    parser.add_argument("--nested-slice-source", required=True)
    parser.add_argument("--map-escape-runner", required=True)
    parser.add_argument("--map-escape-source", required=True)
    parser.add_argument("--map-escape-driver", required=True)
    parser.add_argument("--runtime-library", required=True)
    parser.add_argument("--basic-library", required=True)
    parser.add_argument("--include-root", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-objcopy", required=True)
    parser.add_argument("--llvm-readobj", required=True)
    parser.add_argument("--llvm-objdump", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()

    try:
        names = (
            ("contract", "contract"), ("producer", "producer"),
            ("types_source", "types source"), ("types_driver", "types driver"),
            ("types_go_adapter", "types Go adapter"),
            ("pointer_slice_source", "pointer slice source"),
            ("pointer_slice_driver", "pointer slice driver"),
            ("pointer_slice_make_source", "pointer slice make source"),
            ("interface_slice_make_source", "interface slice make source"),
            ("nested_map_source", "nested map source"),
            ("nested_slice_source", "nested slice source"),
            ("map_escape_runner", "map escape runner"),
            ("map_escape_source", "map escape source"),
            ("map_escape_driver", "map escape driver"),
            ("runtime_library", "Runtime archive"),
            ("basic_library", "Basic archive"), ("clang", "clang++"),
            ("llvm_objcopy", "llvm-objcopy"), ("llvm_readobj", "llvm-readobj"),
            ("llvm_objdump", "llvm-objdump"), ("go", "Go tool"),
        )
        inputs = {name: input_file(getattr(arguments, name), label) for name, label in names}
        include_root = Path(arguments.include_root).resolve()
        require(include_root.is_dir(), "include root is missing")
        artifact = output_directory(arguments.artifact_directory)
        report = Path(arguments.report).resolve()
        require(report.parent == artifact, "report must be inside artifact directory")

        contract = json.loads(inputs["contract"].read_text(encoding="utf-8"))
        require(contract.get("contract_id") == "book-12-v2-mx10-type-escape-batch2" and
                contract.get("status") == "frozen" and
                contract.get("expected_pass_cases") == 28,
                "MX10-B2 contract identity/count changed")
        type_provider_contract = contract["type_provider_relocations"]
        pointer_provider_contract = contract["pointer_slice_provider_relocations"]
        probe_contract = {item["id"]: item["expected_diagnostic"]
                          for item in contract["capability_probes"]}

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

        capabilities = []
        for identifier, source_name in (
                ("pointer-slice-make", "pointer_slice_make_source"),
                ("interface-slice-make", "interface_slice_make_source"),
                ("nested-map-container", "nested_map_source"),
                ("nested-slice-container", "nested_slice_source")):
            capabilities.append(capability_probe(
                inputs["producer"], inputs[source_name],
                artifact / (identifier + "-must-not-exist.o"),
                probe_contract[identifier], environment, identifier))

        types_object = artifact / "production-types.o"
        produced = execute(
            [inputs["producer"], inputs["types_source"], types_object], environment)
        type_bodies = [line.split(" ", 2)[2] for line in produced.stdout.splitlines()
                       if line.startswith("BODY ")]
        require(type_bodies == TYPE_BODIES, "production type body order changed")
        inspection = execute(
            [inputs["llvm_readobj"], "--symbols", "--relocations", types_object],
            environment).stdout
        current_type_provider_contract = dict(type_provider_contract)
        # The immutable MX10-B2 contract recorded the generic pointer-value
        # map assignment.  Post-v2 R4 replaces that one relocation with the
        # rooted trusted fast64 path; preserve the historical contract and
        # make the approved transition explicit in this regression runner.
        current_type_provider_contract["lions.rt.v3.map_assign"] = 0
        current_type_provider_contract["lions.rt.v6.map_assign_fast64_trusted"] = 1
        type_providers = {symbol: relocation_count(inspection, symbol)
                          for symbol in current_type_provider_contract}
        require(type_providers == current_type_provider_contract,
                "production type provider set changed: " + repr(type_providers))
        require("lions.rt.v6.map_delete_fast64_trusted" not in inspection,
                "pointer-value map delete regressed to incompatible trusted provider")

        physical = artifact / "types-llvm-stackmaps.bin"
        semantic = artifact / "types-lions-stackmaps.bin"
        execute([inputs["llvm_objcopy"], "--dump-section=.llvm_stackmaps=" + str(physical),
                 types_object], environment)
        execute([inputs["llvm_objcopy"], "--dump-section=.lions.stackmaps=" + str(semantic),
                 types_object], environment)
        types_binary = artifact / "production-types-lions"
        type_link = [
            inputs["clang"], "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti",
            "-no-pie", "-Wl,--build-id=none", "-I", include_root,
            inputs["types_driver"], types_object, inputs["runtime_library"],
            inputs["basic_library"], "-lstdc++", "-lm", "-pthread",
        ]
        if arguments.sanitize_runtime:
            type_link.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        type_link.extend(["-o", types_binary])
        execute(type_link, environment)

        source_text = inputs["types_source"].read_text(encoding="utf-8")
        adapter_text = inputs["types_go_adapter"].read_text(encoding="utf-8")
        import_end = adapter_text.find("\n)\n")
        require(adapter_text.startswith("import (") and import_end >= 0,
                "types Go adapter import block is malformed")
        generated_go = artifact / "production_types_go.go"
        generated_go.write_text(
            source_text.replace("package coveragematrix",
                                "package main\n\n" + adapter_text[:import_end + 3], 1) +
            adapter_text[import_end + 3:], encoding="utf-8")
        go_cache = artifact / "go-build-cache"
        go_path = artifact / "go-path"
        go_tmp = artifact / "go-tmp"
        for directory in (go_cache, go_path, go_tmp):
            directory.mkdir()
        go_environment = environment.copy()
        go_environment.update({
            "GOROOT": str(inputs["go"].parents[1]), "GOTOOLCHAIN": "local",
            "GOENV": "off", "GO111MODULE": "off", "CGO_ENABLED": "0",
            "GOMAXPROCS": "1", "GOCACHE": str(go_cache), "GOPATH": str(go_path),
            "GOTMPDIR": str(go_tmp),
        })
        go_binary = artifact / "production-types-go"
        execute([inputs["go"], "build", "-trimpath", "-ldflags=-buildid=", "-o",
                 go_binary, generated_go], go_environment)
        go_version = execute([inputs["go"], "version"], go_environment).stdout.strip()
        require("go1.24.6" in go_version, "unexpected Go baseline: " + go_version)

        results = []
        for kernel in KERNELS:
            for size in SIZES:
                oracle = expected_value(kernel, size)
                observed = {}
                for name, binary, prefix, run_environment in (
                        ("lions", types_binary, (physical, semantic), environment),
                        ("go1.24.6", go_binary, (), go_environment)):
                    completed = execute(
                        [binary] + list(prefix) + [kernel, size, 1], run_environment)
                    match = RESULT.fullmatch(completed.stdout.strip())
                    require(match is not None and match.group(1) == kernel and
                            int(match.group(2)) == size,
                            "result protocol mismatch for {}-{}".format(kernel, size))
                    observed[name] = int(match.group(3))
                require(observed["lions"] == oracle and observed["go1.24.6"] == oracle,
                        "type oracle mismatch for {}-{}: {}".format(kernel, size, observed))
                results.append({
                    "id": "{}-{}".format(kernel, size), "kernel": kernel, "size": size,
                    "semantic_oracle": oracle, "lions_checksum": observed["lions"],
                    "go1.24.6_checksum": observed["go1.24.6"], "status": "pass",
                })

        pointer_object = artifact / "pointer-slice-ops.o"
        produced_pointer = execute(
            [inputs["producer"], inputs["pointer_slice_source"], pointer_object], environment)
        pointer_bodies = [line.split(" ", 2)[2] for line in produced_pointer.stdout.splitlines()
                          if line.startswith("BODY ")]
        require(pointer_bodies == POINTER_SLICE_BODIES,
                "pointer slice body order changed")
        pointer_inspection = execute(
            [inputs["llvm_readobj"], "--relocations", pointer_object], environment).stdout
        pointer_providers = {symbol: relocation_count(pointer_inspection, symbol)
                             for symbol in pointer_provider_contract}
        require(pointer_providers == pointer_provider_contract,
                "pointer slice providers changed: " + repr(pointer_providers))
        pointer_binary = artifact / "pointer-slice-lions"
        pointer_link = [
            inputs["clang"], "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti",
            "-no-pie", "-Wl,--build-id=none", "-I", include_root,
            inputs["pointer_slice_driver"], pointer_object, inputs["runtime_library"],
            inputs["basic_library"], "-lstdc++", "-lm", "-pthread",
        ]
        if arguments.sanitize_runtime:
            pointer_link.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        pointer_link.extend(["-o", pointer_binary])
        execute(pointer_link, environment)
        pointer_run = execute([pointer_binary], environment)
        require(pointer_run.stdout == POINTER_SLICE_RESULT,
                "pointer slice production result changed: " + pointer_run.stdout)

        map_escape_artifact = artifact / "map-escape"
        map_escape_report = map_escape_artifact / "report.json"
        map_escape_command = [
            sys.executable, "-B", inputs["map_escape_runner"],
            "--producer", inputs["producer"], "--source", inputs["map_escape_source"],
            "--driver", inputs["map_escape_driver"],
            "--runtime-library", inputs["runtime_library"],
            "--basic-library", inputs["basic_library"], "--include-root", include_root,
            "--clang", inputs["clang"], "--llvm-objcopy", inputs["llvm_objcopy"],
            "--llvm-readobj", inputs["llvm_readobj"],
            "--llvm-objdump", inputs["llvm_objdump"],
            "--artifact-directory", map_escape_artifact, "--report", map_escape_report,
        ]
        if arguments.sanitize_runtime:
            map_escape_command.append("--sanitize-runtime")
        execute(map_escape_command, environment)
        map_escape = json.loads(map_escape_report.read_text(encoding="utf-8"))
        require(map_escape.get("result", "").startswith(
                    "PASS Book 12 M02 interface pointer production"),
                "returned map escape/root closure changed")

        all_results = results + [
            {"id": "pointer-slice-store-active-mark", "status": "pass",
             "semantic_oracle": 1094},
            {"id": "pointer-slice-copy-overlap-active-mark", "status": "pass",
             "semantic_oracle": 116},
            {"id": "pointer-slice-partial-clear-active-mark", "status": "pass",
             "semantic_oracle": 54},
            {"id": "returned-interface-pointer-map-root", "status": "pass",
             "semantic_oracle": "finalizers=2 roots=0 live=0"},
        ]
        require(len(all_results) == contract["expected_pass_cases"],
                "MX10-B2 pass count changed")
        result = {
            "schema_id": "lions.performance.book-12-v2-type-escape.v1",
            "schema_version": 1, "classification": "correctness-gate",
            "performance_conclusion": False,
            "contract_sha256": sha256(inputs["contract"]),
            "pass_count": len(all_results),
            "deferred_count": sum(item["status"] != "pass" for item in capabilities),
            "checksum_mismatches": 0, "results": all_results,
            "capability_probes": capabilities,
            "compiler_inventory": {
                "historical_type_provider_relocations": type_provider_contract,
                "type_bodies": type_bodies, "type_provider_relocations": type_providers,
                "post_v2_provider_replacements": {
                    "lions.rt.v3.map_assign": "lions.rt.v6.map_assign_fast64_trusted",
                },
                "pointer_slice_bodies": pointer_bodies,
                "pointer_slice_provider_relocations": pointer_providers,
            },
            "regressions": {
                "pointer_slice_store_write_barrier": "pass",
                "pointer_value_map_delete_provider_consistency": "pass",
            },
            "environment": {
                "go_version": go_version, "sanitize_runtime": arguments.sanitize_runtime,
                "producer_sha256": sha256(inputs["producer"]),
                "runtime_sha256": sha256(inputs["runtime_library"]),
                "basic_sha256": sha256(inputs["basic_library"]),
                "types_source_sha256": sha256(inputs["types_source"]),
                "pointer_slice_source_sha256": sha256(inputs["pointer_slice_source"]),
                "types_driver_sha256": sha256(inputs["types_driver"]),
                "pointer_slice_driver_sha256": sha256(inputs["pointer_slice_driver"]),
                "runner_sha256": sha256(Path(__file__).resolve()),
                "types_object_sha256": sha256(types_object),
                "pointer_slice_object_sha256": sha256(pointer_object),
                "map_escape_report_sha256": sha256(map_escape_report),
            },
        }
        report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        print("PASS Book 12 v2 type/escape: 28 pass, 4 capability probes, deferred={}, "
              "2 general lowering regressions closed, performance_conclusion=false".format(
                  sum(item["status"] != "pass" for item in capabilities)))
        print("REPORT " + str(report))
        return 0
    except (GateError, KeyError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL Book 12 v2 type/escape: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
