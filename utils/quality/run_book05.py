#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Configure, build, test, inspect, and record the complete Book 5 final gate."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree


ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "config/quality/book-05-corpus.json"
MANIFEST_SCHEMA = ROOT / "config/quality/schemas/book-05-quality-v1.schema.json"
REPORT_SCHEMA = ROOT / "config/quality/schemas/book-05-gate-report-v1.schema.json"
CONFORMANCE_SCHEMA = ROOT / "config/quality/schemas/book-05-conformance-v1.schema.json"
ALLOCATION_FREE_SCHEMA = (
    ROOT / "config/quality/schemas/book-05-allocation-free-performance-v1.schema.json"
)
PRESETS_PATH = ROOT / "CMakePresets.json"
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts/quality/book-05"
SANITIZER_ENVIRONMENT = {
    "ASAN_OPTIONS": "detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
}


def utc_now():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def run_command(command, log, environment=None, timeout=1800):
    started = time.monotonic()
    merged = os.environ.copy()
    if environment:
        merged.update(environment)
    completed = subprocess.run(
        [str(value) for value in command],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        universal_newlines=True, env=merged, timeout=timeout,
    )
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(completed.stdout, encoding="utf-8")
    return {
        "command": [str(value) for value in command],
        "exit_code": completed.returncode,
        "duration_seconds": round(time.monotonic() - started, 3),
        "log": str(log.relative_to(ROOT)),
        "log_sha256": sha256(log),
    }


def command_version(command):
    try:
        completed = subprocess.run(
            [str(value) for value in command], cwd=str(ROOT),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=20,
        )
        lines = completed.stdout.splitlines()
        return {"exit_code": completed.returncode,
                "first_line": lines[0] if lines else ""}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"exit_code": 127, "first_line": str(error)}


def git_state():
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(ROOT), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, universal_newlines=True,
    )
    status = subprocess.run(
        ["git", "status", "--porcelain", "--", "."], cwd=str(ROOT),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
    )
    return {
        "revision": revision.stdout.strip() if revision.returncode == 0 else "unknown",
        "dirty": status.returncode != 0 or bool(status.stdout),
        "status_entries": len(status.stdout.splitlines()) if status.returncode == 0 else None,
    }


def host_details():
    toolchain = ROOT / "out/toolchains/llvm23/bin"
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "processor_count": os.cpu_count(),
        "python": platform.python_version(),
        "cmake": command_version(["cmake", "--version"]),
        "ninja": command_version(["ninja", "--version"]),
        "compiler": command_version([toolchain / "clang++", "--version"]),
        "llvm_config": command_version([toolchain / "llvm-config", "--version"]),
        "llvm_targets": command_version([toolchain / "llvm-config", "--targets-built"]),
        "lld": command_version([toolchain / "ld.lld", "--version"]),
    }


def validate_presets():
    presets = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))
    expected = {"book-05-" + profile for profile in ("debug", "release", "sanitize")}
    for category in ("configurePresets", "buildPresets", "testPresets"):
        names = {entry.get("name") for entry in presets.get(category, [])}
        missing = expected - names
        if missing:
            raise ValueError("{} misses {}".format(category, ", ".join(sorted(missing))))
    tests = {entry["name"]: entry for entry in presets["testPresets"]}
    for name in expected:
        pattern = tests[name].get("filter", {}).get("include", {}).get("name")
        if pattern != "^book05\\.":
            raise ValueError(name + " does not select the exact book05 namespace")
    targets = subprocess.run(
        [str(ROOT / "out/toolchains/llvm23/bin/llvm-config"), "--targets-built"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, timeout=30,
    )
    if targets.returncode != 0 or targets.stdout.split() != ["X86", "AArch64"]:
        raise ValueError("installed LLVM target set must be exactly X86 AArch64")


def registered_tests(build_dir):
    completed = subprocess.run(
        ["ctest", "--test-dir", str(build_dir), "--show-only=json-v1"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, timeout=30,
    )
    if completed.returncode != 0:
        raise ValueError("could not inspect CTest registration: " + completed.stderr.strip())
    payload = json.loads(completed.stdout)
    return [test["name"] for test in payload.get("tests", [])]


def junit_totals(path):
    root = ElementTree.parse(str(path)).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    return {
        "tests": sum(int(suite.attrib.get("tests", 0)) for suite in suites),
        "failures": sum(int(suite.attrib.get("failures", 0)) for suite in suites),
        "errors": sum(int(suite.attrib.get("errors", 0)) for suite in suites),
        "skipped": sum(int(suite.attrib.get("skipped", 0)) for suite in suites),
    }


def validate_conformance(value):
    schema = json.loads(CONFORMANCE_SCHEMA.read_text(encoding="utf-8"))
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-05-conformance-v1.schema.json"):
        raise ValueError("Book 5 conformance schema identity is invalid")
    fields = {
        "schema_version", "id", "call_abi_version", "runtime_declaration_version",
        "llvm_lowering_contract_version", "x86_64", "aarch64", "inspection",
        "audit", "performance", "commands",
    }
    if (set(value) != fields or value.get("schema_version") != 1 or
            value.get("id") != "book-05-conformance-v1" or
            value.get("call_abi_version") != 0 or
            value.get("runtime_declaration_version") != 0 or
            value.get("llvm_lowering_contract_version") != 0):
        raise ValueError("Book 5 conformance identity/version is invalid")
    x86 = value.get("x86_64", {})
    aarch64 = value.get("aarch64", {})
    audit = value.get("audit", {})
    inspection = value.get("inspection", {})
    if (x86.get("triple") != "x86_64-unknown-linux-gnu" or
            x86.get("o0_exit_code") != 42 or
            x86.get("default_exit_code") != 42 or x86.get("o2_exit_code") != 42 or
            x86.get("direct_call_exit_code") != 42 or
            x86.get("output_differences") != 0):
        raise ValueError("x86-64 O0/default/O2 conformance is incomplete")
    if (aarch64.get("triple") != "aarch64-unknown-linux-gnu" or
            aarch64.get("object_smoke") is not True or
            aarch64.get("disassembly_smoke") is not True or
            aarch64.get("execution") != "not-run-cross-target"):
        raise ValueError("AArch64 object conformance is incomplete")
    if (set(inspection) != {
            "module_section", "stable_symbol", "entry_symbol", "dwarf_compile_unit",
            "dwarf_subprogram", "dwarf_local", "unwind_section",
            "direct_call_reference"} or
            not all(item is True for item in inspection.values())):
        raise ValueError("object/DWARF/unwind inspection is incomplete")
    if audit != {
            "unproved_flags": 0, "verifier_failures": 0,
            "unclassified_differences": 0, "crashes_or_timeouts": 0}:
        raise ValueError("Book 5 lowering audit is not clean")
    performance = value.get("performance", {})
    lions_performance = performance.get("lions", {})
    go_performance = performance.get("go_trend_baseline", {})
    if (performance.get("classification") != "trend-only" or
            performance.get("performance_conclusion") is not False or
            performance.get("workload") != "constant-return-42" or
            set(lions_performance) != {"diagnostic_o0", "default_o1", "optimized_o2"} or
            go_performance.get("version") != "go1.24.6"):
        raise ValueError("Book 5 codegen performance trend evidence is incomplete")
    for profile in lions_performance.values():
        if (profile.get("object", {}).get("size", 0) <= 0 or
                profile.get("machine", {}).get("instruction_lines", 0) <= 0 or
                profile.get("generation_seconds", -1) < 0):
            raise ValueError("Book 5 Lions performance profile is invalid")
    if (go_performance.get("object", {}).get("size", 0) <= 0 or
            go_performance.get("assembly", {}).get("size", 0) <= 0 or
            go_performance.get("machine", {}).get("instruction_lines", 0) <= 0 or
            go_performance.get("compile_seconds", -1) < 0):
        raise ValueError("Book 5 Go performance trend baseline is invalid")
    allocation = performance.get("allocation_free_execution", {})
    allocation_schema = json.loads(ALLOCATION_FREE_SCHEMA.read_text(encoding="utf-8"))
    if allocation_schema.get("$id") != (
            "https://lions-lang.invalid/schemas/"
            "book-05-allocation-free-performance-v1.schema.json"):
        raise ValueError("Book 5 allocation-free performance schema identity is invalid")
    if (set(allocation) != {
            "id", "classification", "performance_conclusion", "protocol",
            "allocation_audit", "correctness", "kernels", "raw_sample_count",
            "report"} or
            allocation.get("id") != "book-05-allocation-free-performance-v1" or
            allocation.get("classification") != "trend-only" or
            allocation.get("performance_conclusion") is not False or
            allocation.get("raw_sample_count") != 192 or
            allocation.get("report", {}).get("size", 0) <= 0):
        raise ValueError("Book 5 allocation-free performance identity is incomplete")
    if allocation.get("protocol") != {
            "same_kernel_semantics": True,
            "runtime_seed": "0x123456789abcdef0",
            "correctness_iterations": 10000,
            "iterations_per_sample": 5000000,
            "warmups_per_variant": 2,
            "valid_samples_per_variant": 30,
            "schedule_seed": 20260826,
            "randomized_ab_order": True,
            "minimum_timed_region_nanoseconds": 1000000,
            "metric": "ns/op",
            "metric_direction": "lower-is-better"}:
        raise ValueError("Book 5 allocation-free sampling protocol is incomplete")
    allocation_audit = allocation.get("allocation_audit", {})
    if (allocation_audit.get("lions_disallowed_allocation_symbol_matches") != 0 or
            allocation_audit.get("lions_runtime_declaration_references") != 0 or
            allocation_audit.get("go_kernel_heap_escape_diagnostics") != 0 or
            allocation_audit.get("call_boundary_preserved") is not True):
        raise ValueError("Book 5 allocation-free heap/runtime audit is not clean")
    correctness = allocation.get("correctness", {})
    kernels = allocation.get("kernels", {})
    if set(correctness) != {"integer", "branch", "call"} or set(kernels) != {
            "integer", "branch", "call"}:
        raise ValueError("Book 5 allocation-free kernel set is not exact")
    for name in ("integer", "branch", "call"):
        oracle = correctness[name]
        if (oracle.get("iterations") != 10000 or
                not isinstance(oracle.get("oracle_checksum"), int) or
                oracle.get("lions_checksum") != oracle.get("oracle_checksum") or
                oracle.get("go_checksum") != oracle.get("oracle_checksum")):
            raise ValueError("Book 5 allocation-free correctness oracle differs")
        kernel = kernels[name]
        if (kernel.get("iterations_per_sample") != 5000000 or
                not isinstance(kernel.get("checksum"), int)):
            raise ValueError("Book 5 allocation-free kernel summary is invalid")
        for variant in ("lions", "go"):
            distribution = kernel.get(variant, {})
            minimum = distribution.get("minimum_ns_per_op", 0)
            median = distribution.get("median_ns_per_op", 0)
            maximum = distribution.get("maximum_ns_per_op", 0)
            if (distribution.get("samples") != 30 or minimum <= 0 or
                    not minimum <= median <= maximum):
                raise ValueError("Book 5 allocation-free distribution is invalid")
        ratio = kernel.get("paired_ratio", {})
        if (ratio.get("kind") != "lions-ns-per-op-over-go-ns-per-op" or
                ratio.get("confidence_level") != 0.95 or
                ratio.get("bootstrap_resamples") != 10000 or
                ratio.get("ci_lower", 0) <= 0 or
                ratio.get("ci_upper", 0) < ratio.get("ci_lower", 0) or
                ratio.get("median_ratio", 0) <= 0):
            raise ValueError("Book 5 allocation-free paired ratio is invalid")
    if len(value.get("commands", [])) < 23:
        raise ValueError("Book 5 conformance command evidence is incomplete")


def copy_evidence(build_dir, profile_dir):
    source_report = build_dir / "book05-conformance.json"
    source_core = build_dir / "book05-artifacts/book05-conformance.json"
    if not source_report.is_file() or not source_core.is_file():
        raise ValueError("Book 5 tests did not produce conformance reports")
    report = json.loads(source_report.read_text(encoding="utf-8"))
    core = json.loads(source_core.read_text(encoding="utf-8"))
    validate_conformance(report)
    if core != {
            "schema_version": 1,
            "id": "book-05-conformance-v1",
            "call_abi_version": 0,
            "runtime_declaration_version": 0,
            "llvm_lowering_contract_version": 0,
            "target_triple": "x86_64-unknown-linux-gnu",
            "runtime_declarations": 21,
            "unproved_flags": 0,
            "verifier_failures": 0}:
        raise ValueError("Book 5 core conformance report is incomplete")

    destination_report = profile_dir / "book05-conformance.json"
    destination_core = profile_dir / "book05-core-conformance.json"
    shutil.copyfile(str(source_report), str(destination_report))
    shutil.copyfile(str(source_core), str(destination_core))
    binaries = {}
    source_work = build_dir / "book05-conformance"
    source_allocation = source_work / "book05-allocation-free.json"
    if not source_allocation.is_file():
        raise ValueError("Book 5 allocation-free raw report is missing")
    allocation_report = json.loads(source_allocation.read_text(encoding="utf-8"))
    if (allocation_report.get("id") != "book-05-allocation-free-performance-v1" or
            allocation_report.get("classification") != "trend-only" or
            allocation_report.get("performance_conclusion") is not False or
            len(allocation_report.get("raw_samples", [])) != 192 or
            report["performance"]["allocation_free_execution"]["report"]["sha256"] !=
            sha256(source_allocation)):
        raise ValueError("Book 5 allocation-free raw report is inconsistent")
    for name in (
            "book05-chapter-14.o", "book05-chapter-13.o", "book05-chapter-15.o",
            "book05-aarch64.o", "book05-o0", "book05-default", "book05-o2",
            "book05-direct-call.o", "book05-reference-callee.o",
            "book05-direct-call", "book05-go1.24.6.o", "book05-go1.24.6.s",
            "book05-allocation-free.json", "book05-bench-integer.o",
            "book05-bench-branch.o", "book05-bench-call.o", "book05-bench-pair.o",
            "book05-bench-lions", "book05-bench-go", "book05-bench-go-kernels.o",
            "book05-bench-lions-readobj.txt",
            "book05-bench-lions-disassembly.txt", "book05-bench-go-escape.txt"):
        source = source_work / name
        if not source.is_file() or source.stat().st_size == 0:
            raise ValueError("Book 5 conformance did not produce " + name)
        destination = profile_dir / name
        shutil.copyfile(str(source), str(destination))
        binaries[name] = {
            "path": str(destination.relative_to(ROOT)),
            "size": destination.stat().st_size,
            "sha256": sha256(destination),
        }
    return {
        "conformance": {
            "path": str(destination_report.relative_to(ROOT)),
            "sha256": sha256(destination_report),
            "summary": report,
        },
        "core_conformance": {
            "path": str(destination_core.relative_to(ROOT)),
            "sha256": sha256(destination_core),
            "summary": core,
        },
        "binaries": binaries,
        "allocation_free_performance": {
            "path": binaries["book05-allocation-free.json"]["path"],
            "sha256": binaries["book05-allocation-free.json"]["sha256"],
            "summary": report["performance"]["allocation_free_execution"],
        },
    }


def profile_run(profile, artifact_dir, required_tests, regressions, jobs):
    preset = "book-05-" + profile
    build_dir = ROOT / "out" / preset
    profile_dir = artifact_dir / profile
    profile_dir.mkdir(parents=True, exist_ok=True)
    environment = SANITIZER_ENVIRONMENT if profile == "sanitize" else {}
    commands = []
    commands.append(run_command(
        ["cmake", "--preset", preset], profile_dir / "configure.log",
        environment=environment,
    ))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    commands.append(run_command(
        ["cmake", "--build", "--preset", preset, "--parallel", str(jobs)],
        profile_dir / "build.log", environment=environment,
    ))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    registered = registered_tests(build_dir)
    actual_book05 = [name for name in registered if name.startswith("book05.")]
    if actual_book05 != required_tests:
        raise ValueError(
            "{} CTest Book 5 manifest has missing/extra/reordered tests".format(profile)
        )
    book_junit = profile_dir / "book05-junit.xml"
    commands.append(run_command(
        ["ctest", "--preset", preset, "--output-junit", str(book_junit)],
        profile_dir / "book05-ctest.log", environment=environment,
    ))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    book_totals = junit_totals(book_junit)
    if book_totals != {"tests": 23, "failures": 0, "errors": 0, "skipped": 0}:
        raise ValueError("{} Book 5 JUnit totals are not exact".format(profile))
    regression_totals = None
    if regressions:
        regression_junit = profile_dir / "book01-04-regression-junit.xml"
        commands.append(run_command(
            ["ctest", "--test-dir", str(build_dir), "-R", "^book0[1-4]\\.",
             "--output-on-failure", "--output-junit", str(regression_junit)],
            profile_dir / "book01-04-regression-ctest.log", environment=environment,
            timeout=7200,
        ))
        if commands[-1]["exit_code"] != 0:
            return {"profile": profile, "commands": commands, "passed": False}
        regression_totals = junit_totals(regression_junit)
        if regression_totals != {
                "tests": 68, "failures": 0, "errors": 0, "skipped": 0}:
            raise ValueError("{} Book 1-4 regression totals are not exact".format(profile))
    evidence = copy_evidence(build_dir, profile_dir)
    return {
        "profile": profile,
        "preset": preset,
        "registered_book05_tests": actual_book05,
        "book05_junit": str(book_junit.relative_to(ROOT)),
        "book05_totals": book_totals,
        "regression_totals": regression_totals,
        "commands": commands,
        "evidence": evidence,
        "passed": True,
    }


def validate_report(report):
    schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-05-gate-report-v1.schema.json"):
        raise ValueError("Book 5 gate report schema identity is invalid")
    fields = {
        "schema_version", "id", "book_tag", "started_at", "finished_at", "manifest",
        "git", "host", "profiles", "regressions_required", "totals", "gating_passed",
    }
    if (set(report) != fields or report["schema_version"] != 1 or
            report["id"] != "book-05-gate-report-v1" or
            report["book_tag"] != "book-05-final"):
        raise ValueError("Book 5 gate report does not match its version-1 schema")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact-dir", default=str(DEFAULT_ARTIFACT_DIR))
    parser.add_argument("--profiles", nargs="+", choices=["debug", "release", "sanitize"],
                        default=["debug", "release", "sanitize"])
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 8))
    parser.add_argument("--skip-regressions", action="store_true")
    parser.add_argument("--manifest-only", action="store_true")
    arguments = parser.parse_args()
    started = utc_now()
    try:
        artifact_dir = Path(arguments.artifact_dir).resolve()
        artifact_dir.relative_to((ROOT / "artifacts").resolve())
        if arguments.jobs < 1:
            raise ValueError("--jobs must be positive")
        check = subprocess.run(
            [sys.executable, str(ROOT / "utils/quality/check_book05.py"), "--check"],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=30,
        )
        if check.returncode != 0:
            raise ValueError(check.stdout.strip())
        validate_presets()
        if arguments.manifest_only:
            print("PASS Book 5 final runner preflight: manifest, schemas, presets, LLVM targets")
            return 0
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        artifact_dir.mkdir(parents=True, exist_ok=True)
        results = []
        for profile in arguments.profiles:
            value = profile_run(
                profile, artifact_dir, manifest["required_tests"],
                not arguments.skip_regressions, arguments.jobs,
            )
            results.append(value)
            if not value.get("passed"):
                break
        complete_profiles = arguments.profiles == ["debug", "release", "sanitize"]
        regressions_required = not arguments.skip_regressions
        gating_passed = (
            complete_profiles and regressions_required and len(results) == 3 and
            all(profile.get("passed") for profile in results)
        )
        totals = {
            "profiles_requested": len(arguments.profiles),
            "profiles_passed": sum(1 for profile in results if profile.get("passed")),
            "book05_tests_per_profile": 23,
            "book05_test_executions": sum(
                profile.get("book05_totals", {}).get("tests", 0) for profile in results
            ),
            "regression_tests_per_profile": 68,
            "regression_test_executions": sum(
                profile.get("regression_totals", {}).get("tests", 0)
                for profile in results if profile.get("regression_totals")
            ),
            "unproved_flags": 0 if all(profile.get("passed") for profile in results) else None,
            "verifier_failures": 0 if all(profile.get("passed") for profile in results) else None,
            "unclassified_differences": 0 if all(profile.get("passed") for profile in results) else None,
            "missing_tests": 0 if all(profile.get("passed") for profile in results) else None,
            "allocation_free_kernels_per_profile": 3,
            "allocation_free_valid_samples_per_variant": 30,
            "allocation_free_measurements": (
                len(results) * 3 * 2 * 30 if all(
                    profile.get("passed") for profile in results
                ) else None
            ),
        }
        report = {
            "schema_version": 1,
            "id": "book-05-gate-report-v1",
            "book_tag": "book-05-final",
            "started_at": started,
            "finished_at": utc_now(),
            "manifest": {
                "path": str(MANIFEST_PATH.relative_to(ROOT)),
                "sha256": sha256(MANIFEST_PATH),
                "schema": str(MANIFEST_SCHEMA.relative_to(ROOT)),
                "schema_sha256": sha256(MANIFEST_SCHEMA),
                "conformance_schema": str(CONFORMANCE_SCHEMA.relative_to(ROOT)),
                "conformance_schema_sha256": sha256(CONFORMANCE_SCHEMA),
                "allocation_free_performance_schema":
                    str(ALLOCATION_FREE_SCHEMA.relative_to(ROOT)),
                "allocation_free_performance_schema_sha256":
                    sha256(ALLOCATION_FREE_SCHEMA),
                "report_schema": str(REPORT_SCHEMA.relative_to(ROOT)),
                "report_schema_sha256": sha256(REPORT_SCHEMA),
            },
            "git": git_state(),
            "host": host_details(),
            "profiles": results,
            "regressions_required": regressions_required,
            "totals": totals,
            "gating_passed": gating_passed,
        }
        validate_report(report)
        atomic_json(artifact_dir / "report.json", report)
        if not gating_passed:
            print("FAIL Book 5 final gate: incomplete profile/regression evidence", file=sys.stderr)
            return 1
        print(
            "PASS book-05-final: 3 profiles x 23 tests, 3 x 68 Book 1-4 regressions, "
            "3 allocation-free Go/Lions kernels x 30 samples, "
            "x86 O0/O2 + AArch64 object, 0 failures/differences"
        )
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 5 final gate: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
