#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Produce, inspect, link, run, and differentially check Book 09 export metadata."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def run(command, *, cwd=None, environment=None):
    return subprocess.run(
        [str(item) for item in command],
        cwd=str(cwd) if cwd is not None else None,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--go-fixture", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    for field in ("producer", "clang", "llvm_readobj", "go", "go_fixture",
                  "artifact_directory", "report"):
        setattr(arguments, field, getattr(arguments, field).resolve())
    try:
        arguments.artifact_directory.mkdir(parents=True, exist_ok=True)
        candidate_report = arguments.artifact_directory / "producer-report.json"
        produced = run([
            arguments.producer,
            "--artifact-directory", arguments.artifact_directory,
            "--report", candidate_report,
        ])
        require(produced.returncode == 0,
                "export producer failed: " + produced.stdout + produced.stderr)
        require("PASS Book 9 export metadata candidate" in produced.stdout,
                "export producer did not emit its stable success marker")
        producer = json.loads(candidate_report.read_text(encoding="utf-8"))
        require(producer.get("production_semantic_path") is True,
                "producer bypassed finalized package semantics")
        require(producer.get("round_trip_exact") is True and
                producer.get("input_order_exact") is True and
                producer.get("alpha_renaming_stable") is True and
                producer.get("source_change_abi_stable") is True,
                "persistent metadata determinism checks did not pass")
        require(producer.get("rejected_mutations") == 15 and
                producer.get("rejected_imports") == 5 and
                producer.get("accepted_corruptions") == 0,
                "metadata rejection policy changed")
        require(producer.get("portable_v1_imported") is True and
                producer.get("portable_v1_escape_summary") is True and
                producer.get("portable_v1_private_globals") == 2,
                "portable-hir-v1 importer/escape evidence is incomplete")
        require(producer.get("portable_v2_imported") is True and
                producer.get("portable_v2_byte_exact") is True and
                producer.get("portable_v2_callee_references") == 2,
                "portable-hir-v2 importer/call evidence is incomplete")
        native_symbol = producer.get("native_symbol", "")
        require(native_symbol.startswith("lions$generic$2Dinstance$2Einstance$2Dsha256$3A"),
                "producer reported an invalid persistent instance symbol")

        objects = [
            arguments.artifact_directory / "book09-importer-b.o",
            arguments.artifact_directory / "book09-importer-c.o",
        ]
        weak_symbols = 0
        comdat_groups = 0
        package_relative_debug = True
        for object_path in objects:
            require(object_path.read_bytes()[:4] == b"\x7fELF",
                    object_path.name + " is not ELF")
            inspected = run([
                arguments.llvm_readobj, "--symbols", "--section-groups", object_path,
            ])
            require(inspected.returncode == 0,
                    object_path.name + " inspection failed: " + inspected.stderr)
            require(native_symbol in inspected.stdout,
                    object_path.name + " is missing the persistent instance symbol")
            require("Binding: Weak" in inspected.stdout,
                    object_path.name + " instance is not weak/linkonce")
            require("Type: COMDAT" in inspected.stdout and
                    "Signature: " + native_symbol in inspected.stdout,
                    object_path.name + " instance is not in its keyed COMDAT group")
            weak_symbols += 1
            comdat_groups += 1
            debug_strings = run([
                arguments.llvm_readobj, "--string-dump=.debug_line_str", object_path,
            ])
            require(debug_strings.returncode == 0 and
                    "generic.go" in debug_strings.stdout,
                    object_path.name + " lacks package-relative debug provenance")
            debug_payload = debug_strings.stdout.split("String dump of section", 1)[-1]
            package_relative_debug = package_relative_debug and str(ROOT) not in debug_payload
        byte_exact = objects[0].read_bytes() == objects[1].read_bytes()
        require(byte_exact, "B and C emitted different bytes for one InstanceKey")
        require(package_relative_debug,
                "imported generic debug provenance contains a checkout path")

        v1_objects = [
            arguments.artifact_directory / "book09-importer-v1-b.o",
            arguments.artifact_directory / "book09-importer-v1-c.o",
        ]
        v1_runtime_relocations = 0
        v1_private_global_relocations = 0
        for object_path in v1_objects:
            require(object_path.read_bytes()[:4] == b"\x7fELF",
                    object_path.name + " is not ELF")
            inspected = run([
                arguments.llvm_readobj, "--symbols", "--relocations", object_path,
            ])
            require(inspected.returncode == 0,
                    object_path.name + " inspection failed: " + inspected.stderr)
            require("lions.rt.v0.interface_box" in inspected.stdout and
                    "alwaysFalse" in inspected.stdout and
                    "escapeSink" in inspected.stdout and
                    "Binding: Weak" in inspected.stdout,
                    object_path.name + " lost its runtime/global/COMDAT lowering")
            v1_runtime_relocations += inspected.stdout.count("lions.rt.v0.interface_box")
            v1_private_global_relocations += inspected.stdout.count("alwaysFalse")
            v1_private_global_relocations += inspected.stdout.count("escapeSink")
        v1_byte_exact = v1_objects[0].read_bytes() == v1_objects[1].read_bytes()
        require(v1_byte_exact,
                "portable-hir-v1 consumers emitted different concrete objects")

        v2_objects = [
            arguments.artifact_directory / "book09-importer-v2-b.o",
            arguments.artifact_directory / "book09-importer-v2-c.o",
        ]
        v2_runtime_relocations = 0
        v2_direct_call_relocations = 0
        v2_method_call_relocations = 0
        for object_path in v2_objects:
            require(object_path.read_bytes()[:4] == b"\x7fELF",
                    object_path.name + " is not ELF")
            inspected = run([
                arguments.llvm_readobj, "--symbols", "--relocations", object_path,
            ])
            require(inspected.returncode == 0,
                    object_path.name + " inspection failed: " + inspected.stderr)
            require("lions.rt.v0.interface_box" in inspected.stdout and
                    "$2ETypeOf" in inspected.stdout and "$2EElem" in inspected.stdout and
                    "Binding: Weak" in inspected.stdout,
                    object_path.name + " lost its interface/direct/method-call lowering")
            v2_runtime_relocations += inspected.stdout.count("lions.rt.v0.interface_box")
            v2_direct_call_relocations += inspected.stdout.count("$2ETypeOf")
            v2_method_call_relocations += inspected.stdout.count("$2EElem")
        v2_byte_exact = v2_objects[0].read_bytes() == v2_objects[1].read_bytes()
        require(v2_byte_exact,
                "portable-hir-v2 consumers emitted different concrete objects")

        harness = arguments.artifact_directory / "book09-export-harness.cpp"
        harness.write_text(
            "#include <cstdint>\n"
            "#include <cstdio>\n"
            "extern \"C\" std::int64_t imported_identity(std::int64_t) asm(\"" +
            native_symbol + "\");\n"
            "int main() {\n"
            "  const auto result = imported_identity(42) + imported_identity(42);\n"
            "  std::printf(\"%lld\\n\", static_cast<long long>(result));\n"
            "  return result == 84 ? 0 : 1;\n"
            "}\n",
            encoding="utf-8",
        )
        executable = arguments.artifact_directory / "book09-export-run"
        linked = run([
            arguments.clang, "-fuse-ld=lld", harness, objects[0], objects[1],
            "-o", executable,
        ])
        require(linked.returncode == 0,
                "COMDAT link failed: " + linked.stdout + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout.strip() == "84",
                "linked imported generic returned the wrong value: " +
                executed.stdout + executed.stderr)

        go_environment = dict(os.environ)
        go_environment.update({
            "GOROOT": str(arguments.go.parent.parent),
            "GOCACHE": str(arguments.artifact_directory / "go-cache"),
            "GOMODCACHE": str(arguments.artifact_directory / "go-mod-cache"),
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "GOSUMDB": "off",
        })
        go_version = run([arguments.go, "version"], environment=go_environment)
        require(go_version.returncode == 0 and "go1.24.6" in go_version.stdout,
                "Book 09 generic differential requires the fixed Go 1.24.6 baseline")
        go_run = run([arguments.go, "run", "."], cwd=arguments.go_fixture,
                     environment=go_environment)
        require(go_run.returncode == 0 and go_run.stdout.strip() == "84",
                "Go generic reference failed: " + go_run.stdout + go_run.stderr)
        require(go_run.stdout == executed.stdout,
                "Lions and Go generic package outcomes differ")

        report = dict(producer)
        report.update({
            "target": "x86_64-unknown-linux-gnu",
            "consumer_objects": 2,
            "consumer_objects_byte_exact": byte_exact,
            "weak_symbols": weak_symbols,
            "comdat_groups": comdat_groups,
            "linked_instances": 1,
            "link_run_cases": 1,
            "go_differential_cases": 1,
            "go_version": go_version.stdout.strip(),
            "go_stdout": go_run.stdout.strip(),
            "lions_stdout": executed.stdout.strip(),
            "package_relative_debug": package_relative_debug,
            "portable_v1_consumer_objects": 2,
            "portable_v1_consumer_objects_byte_exact": v1_byte_exact,
            "portable_v1_runtime_symbol_observations": v1_runtime_relocations,
            "portable_v1_private_global_observations": v1_private_global_relocations,
            "portable_v2_consumer_objects": 2,
            "portable_v2_consumer_objects_byte_exact": v2_byte_exact,
            "portable_v2_runtime_symbol_observations": v2_runtime_relocations,
            "portable_v2_direct_call_observations": v2_direct_call_relocations,
            "portable_v2_method_call_observations": v2_method_call_relocations,
        })
        schema = json.loads((ROOT / "config" / "quality" / "schemas" /
                             "book-09-export-metadata-v1.schema.json").read_text(
                                 encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 9 export generics: semantic metadata, B/C COMDAT reuse, Go exact")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 9 export generics: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
