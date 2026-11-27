#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Configure, build, test, inspect, and record the complete Book 6 final gate."""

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

from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "config/quality/book-06-corpus.json"
MANIFEST_SCHEMA = ROOT / "config/quality/schemas/book-06-quality-v1.schema.json"
REPORT_SCHEMA = ROOT / "config/quality/schemas/book-06-gate-report-v1.schema.json"
CONFORMANCE_SCHEMA = ROOT / "config/quality/schemas/book-06-conformance-v1.schema.json"
PERFORMANCE_SCHEMA = ROOT / "config/quality/schemas/book-06-performance-v1.schema.json"
PRESETS_PATH = ROOT / "CMakePresets.json"
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts/quality/book-06"
SANITIZER_ENVIRONMENT = {
    "ASAN_OPTIONS": "detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
}
KERNELS = ["string", "slice", "map", "interface", "closure", "defer"]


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
        [str(value) for value in command], cwd=str(ROOT), stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, universal_newlines=True, env=merged, timeout=timeout,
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
            [str(value) for value in command], cwd=str(ROOT), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, universal_newlines=True, timeout=20,
        )
        lines = completed.stdout.splitlines()
        return {"exit_code": completed.returncode, "first_line": lines[0] if lines else ""}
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
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "processor_count": os.cpu_count(),
        "python": platform.python_version(),
        "cmake": command_version(["cmake", "--version"]),
        "ninja": command_version(["ninja", "--version"]),
        "compiler": command_version([ROOT / "out/toolchains/llvm23/bin/clang++", "--version"]),
        "go": command_version([
            ROOT.parent / "go-compiler-research/workspace/go/bin/go", "version",
        ]),
    }


def validate_presets():
    presets = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))
    expected = {"book-06-" + profile for profile in ("debug", "release", "sanitize")}
    for category in ("configurePresets", "buildPresets", "testPresets"):
        names = {entry.get("name") for entry in presets.get(category, [])}
        missing = expected - names
        if missing:
            raise ValueError("{} misses {}".format(category, ", ".join(sorted(missing))))
    tests = {entry["name"]: entry for entry in presets["testPresets"]}
    for name in expected:
        pattern = tests[name].get("filter", {}).get("include", {}).get("name")
        if pattern != "^book06\\.":
            raise ValueError(name + " does not select the exact book06 namespace")


def registered_tests(build_dir):
    completed = subprocess.run(
        ["ctest", "--test-dir", str(build_dir), "--show-only=json-v1"], cwd=str(ROOT),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30,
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
    validate_instance(value, schema)
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-06-conformance-v1.schema.json"):
        raise ValueError("Book 6 conformance schema identity is invalid")
    fields = {
        "schema_version", "id", "object_abi_version", "helper_abi_version",
        "layout_differences", "abi_measurements", "runtime_symbols",
        "invalid_frame_rejections",
        "producer", "consumer", "gating_passed",
    }
    if (set(value) != fields or value.get("schema_version") != 1 or
            value.get("id") != "book-06-conformance-v1" or
            value.get("object_abi_version") != 0 or
            value.get("helper_abi_version") != 0 or
            value.get("layout_differences") != 0 or
            value.get("abi_measurements") != 230 or
            value.get("runtime_symbols") != 27 or
            value.get("invalid_frame_rejections") != 5 or
            value.get("gating_passed") is not True):
        raise ValueError("Book 6 conformance report is incomplete")
    for side in ("producer", "consumer"):
        evidence = value.get(side, {})
        path = Path(evidence.get("path", ""))
        if (set(evidence) != {"path", "sha256"} or not path.is_file() or
                evidence.get("sha256") != sha256(path)):
            raise ValueError("Book 6 {} ABI evidence is invalid".format(side))


def validate_performance(value):
    schema = json.loads(PERFORMANCE_SCHEMA.read_text(encoding="utf-8"))
    validate_instance(value, schema)
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-06-performance-v1.schema.json"):
        raise ValueError("Book 6 performance schema identity is invalid")
    fields = {
        "schema_version", "id", "classification", "performance_conclusion",
        "go_baseline", "kernels", "iterations", "valid_samples_per_implementation",
        "checksum_differences", "lions_binary_size", "go_binary_size", "summaries",
        "raw_samples",
    }
    if (set(value) != fields or value.get("schema_version") != 1 or
            value.get("id") != "book-06-object-performance-v1" or
            value.get("classification") != "trend-only" or
            value.get("performance_conclusion") is not False or
            value.get("go_baseline") != "go1.24.6" or value.get("kernels") != KERNELS or
            value.get("iterations", 0) <= 0 or
            value.get("valid_samples_per_implementation") != 8 or
            value.get("checksum_differences") != 0 or
            value.get("lions_binary_size", 0) <= 0 or value.get("go_binary_size", 0) <= 0):
        raise ValueError("Book 6 performance identity/protocol is incomplete")
    summaries = value.get("summaries", [])
    expected_pairs = {(kernel, implementation) for kernel in KERNELS
                      for implementation in ("lions", "go1.24.6")}
    observed_pairs = {(entry.get("kernel"), entry.get("implementation"))
                      for entry in summaries}
    if len(summaries) != 12 or observed_pairs != expected_pairs:
        raise ValueError("Book 6 performance summaries are incomplete")
    raw = value.get("raw_samples", [])
    if len(raw) != 96:
        raise ValueError("Book 6 performance raw sample count is not exact")
    for pair in expected_pairs:
        samples = [entry for entry in raw
                   if (entry.get("kernel"), entry.get("implementation")) == pair]
        if (len(samples) != 8 or sorted(entry.get("sample") for entry in samples) !=
                list(range(8)) or any(entry.get("elapsed_ns", 0) <= 0 for entry in samples)):
            raise ValueError("Book 6 raw sample distribution is invalid")
    for kernel in KERNELS:
        checksums = {entry.get("checksum") for entry in raw if entry.get("kernel") == kernel}
        if len(checksums) != 1:
            raise ValueError("Book 6 checksum oracle differs for " + kernel)


def copy_evidence(build_dir, profile_dir):
    conformance_source = build_dir / "book06-conformance.json"
    performance_source = build_dir / "book06-performance.json"
    if not conformance_source.is_file() or not performance_source.is_file():
        raise ValueError("Book 6 tests did not produce conformance/performance reports")
    conformance = json.loads(conformance_source.read_text(encoding="utf-8"))
    performance = json.loads(performance_source.read_text(encoding="utf-8"))
    validate_conformance(conformance)
    validate_performance(performance)
    evidence = {}
    sources = {
        "book06-conformance.json": conformance_source,
        "book06-performance.json": performance_source,
        "book06-runtime-abi.json": build_dir / "book06-conformance/book06-runtime-abi.json",
        "book06-reference-abi.json": build_dir / "book06-conformance/book06-reference-abi.json",
    }
    for name, source in sources.items():
        if not source.is_file():
            raise ValueError("Book 6 test did not produce " + name)
        destination = profile_dir / name
        shutil.copyfile(str(source), str(destination))
        evidence[name] = {
            "path": str(destination.relative_to(ROOT)),
            "sha256": sha256(destination),
        }
    evidence["book06-conformance.json"]["summary"] = conformance
    evidence["book06-performance.json"]["summary"] = performance
    return evidence


def profile_run(profile, artifact_dir, required_tests, regression_test_count,
                regressions, jobs):
    preset = "book-06-" + profile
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
    actual_book06 = [name for name in registered if name.startswith("book06.")]
    if actual_book06 != required_tests:
        raise ValueError("{} CTest Book 6 manifest has missing/extra/reordered tests".format(
            profile))
    book_junit = profile_dir / "book06-junit.xml"
    commands.append(run_command(
        ["ctest", "--preset", preset, "--output-junit", str(book_junit)],
        profile_dir / "book06-ctest.log", environment=environment,
    ))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    book_totals = junit_totals(book_junit)
    if book_totals != {"tests": 22, "failures": 0, "errors": 0, "skipped": 0}:
        raise ValueError("{} Book 6 JUnit totals are not exact".format(profile))
    regression_totals = None
    if regressions:
        regression_junit = profile_dir / "book01-05-regression-junit.xml"
        commands.append(run_command(
            ["ctest", "--test-dir", str(build_dir), "-R", "^book0[1-5]\\.",
             "--output-on-failure", "--output-junit", str(regression_junit)],
            profile_dir / "book01-05-regression-ctest.log", environment=environment,
            timeout=7200,
        ))
        if commands[-1]["exit_code"] != 0:
            return {"profile": profile, "commands": commands, "passed": False}
        regression_totals = junit_totals(regression_junit)
        if regression_totals != {
                "tests": regression_test_count, "failures": 0, "errors": 0, "skipped": 0}:
            raise ValueError("{} Book 1-5 regression totals are not exact".format(profile))
    evidence = copy_evidence(build_dir, profile_dir)
    return {
        "profile": profile,
        "preset": preset,
        "registered_book06_tests": actual_book06,
        "book06_junit": str(book_junit.relative_to(ROOT)),
        "book06_totals": book_totals,
        "regression_totals": regression_totals,
        "commands": commands,
        "evidence": evidence,
        "passed": True,
    }


def validate_report(report):
    schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
    validate_instance(report, schema)
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-06-gate-report-v1.schema.json"):
        raise ValueError("Book 6 gate report schema identity is invalid")
    fields = {
        "schema_version", "id", "book_tag", "started_at", "finished_at", "manifest",
        "git", "host", "profiles", "regressions_required", "totals", "gating_passed",
    }
    if (set(report) != fields or report["schema_version"] != 1 or
            report["id"] != "book-06-gate-report-v1" or
            report["book_tag"] != "book-06-final"):
        raise ValueError("Book 6 gate report does not match its version-1 schema")
    if (not isinstance(report["started_at"], str) or not report["started_at"] or
            not isinstance(report["finished_at"], str) or not report["finished_at"] or
            not isinstance(report["manifest"], dict) or
            not isinstance(report["git"], dict) or not isinstance(report["host"], dict) or
            not isinstance(report["regressions_required"], bool) or
            not isinstance(report["gating_passed"], bool)):
        raise ValueError("Book 6 gate report has invalid scalar/object field types")
    profiles = report["profiles"]
    names = [profile.get("profile") for profile in profiles]
    if (len(names) != len(set(names)) or
            any(name not in ("debug", "release", "sanitize") for name in names) or
            any(not isinstance(profile.get("passed"), bool) for profile in profiles)):
        raise ValueError("Book 6 gate report profile records are invalid")
    expected_gate = (names == ["debug", "release", "sanitize"] and
                     report["regressions_required"] and
                     all(profile["passed"] for profile in profiles))
    if report["gating_passed"] != expected_gate:
        raise ValueError("Book 6 gate result is inconsistent with profile/regression evidence")
    totals = report["totals"]
    required_totals = {
        "profiles_requested", "profiles_passed", "book06_tests_per_profile",
        "book06_test_executions", "regression_tests_per_profile", "layout_differences",
        "checksum_differences", "unclassified_differences", "missing_tests",
    }
    if (set(totals) != required_totals or
            not isinstance(totals["profiles_requested"], int) or
            totals["profiles_requested"] < len(profiles) or
            totals["profiles_requested"] > 3 or
            totals["profiles_passed"] != sum(profile["passed"] for profile in profiles)):
        raise ValueError("Book 6 gate report totals are inconsistent")
    if report["gating_passed"] and (
            totals["book06_tests_per_profile"] != 22 or
            totals["book06_test_executions"] != 66 or
            totals["regression_tests_per_profile"] <= 0 or
            any(totals[name] != 0 for name in (
                "layout_differences", "checksum_differences",
                "unclassified_differences", "missing_tests"))):
        raise ValueError("passing Book 6 gate report does not contain exact zero-failure totals")


def self_test_report_validation():
    report = {
        "schema_version": 1,
        "id": "book-06-gate-report-v1",
        "book_tag": "book-06-final",
        "started_at": "test",
        "finished_at": "test",
        "manifest": {},
        "git": {},
        "host": {},
        "profiles": [{"profile": "debug", "passed": False}],
        "regressions_required": True,
        "totals": {
            "profiles_requested": 1,
            "profiles_passed": 0,
            "book06_tests_per_profile": 22,
            "book06_test_executions": 0,
            "regression_tests_per_profile": 0,
            "layout_differences": None,
            "checksum_differences": None,
            "unclassified_differences": None,
            "missing_tests": None,
        },
        "gating_passed": False,
    }
    validate_report(report)
    mutations = []
    value = dict(report); value["gating_passed"] = True; mutations.append(value)
    value = dict(report); value["unexpected"] = True; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate_report(mutation)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("Book 6 report validator accepted an invalid mutation")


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
            [sys.executable, str(ROOT / "utils/quality/check_book06.py"), "--check"],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=30,
        )
        if check.returncode != 0:
            raise ValueError(check.stdout.strip())
        validate_presets()
        if arguments.manifest_only:
            self_test_report_validation()
            print("PASS Book 6 final runner preflight: manifest, schema, presets, report self-test")
            return 0
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        regression_test_count = 0
        for relative in manifest["regression_manifests"].values():
            regression = json.loads((ROOT / relative).read_text(encoding="utf-8"))
            regression_test_count += len(regression["required_tests"])
        artifact_dir.mkdir(parents=True, exist_ok=True)
        results = []
        for profile in arguments.profiles:
            value = profile_run(
                profile, artifact_dir, manifest["required_tests"], regression_test_count,
                not arguments.skip_regressions, arguments.jobs,
            )
            results.append(value)
            if not value.get("passed"):
                break
        complete_profiles = arguments.profiles == ["debug", "release", "sanitize"]
        regressions_required = not arguments.skip_regressions
        gating_passed = (complete_profiles and regressions_required and len(results) == 3 and
                         all(profile.get("passed") for profile in results))
        all_passed = all(profile.get("passed") for profile in results)
        totals = {
            "profiles_requested": len(arguments.profiles),
            "profiles_passed": sum(1 for profile in results if profile.get("passed")),
            "book06_tests_per_profile": 22,
            "book06_test_executions": sum(
                profile.get("book06_totals", {}).get("tests", 0) for profile in results),
            "regression_tests_per_profile": regression_test_count,
            "layout_differences": 0 if all_passed else None,
            "checksum_differences": 0 if all_passed else None,
            "unclassified_differences": 0 if all_passed else None,
            "missing_tests": 0 if all_passed else None,
        }
        report = {
            "schema_version": 1,
            "id": "book-06-gate-report-v1",
            "book_tag": "book-06-final",
            "started_at": started,
            "finished_at": utc_now(),
            "manifest": {
                "path": str(MANIFEST_PATH.relative_to(ROOT)),
                "sha256": sha256(MANIFEST_PATH),
                "schema": str(MANIFEST_SCHEMA.relative_to(ROOT)),
                "schema_sha256": sha256(MANIFEST_SCHEMA),
                "report_schema": str(REPORT_SCHEMA.relative_to(ROOT)),
                "report_schema_sha256": sha256(REPORT_SCHEMA),
                "conformance_schema": str(CONFORMANCE_SCHEMA.relative_to(ROOT)),
                "conformance_schema_sha256": sha256(CONFORMANCE_SCHEMA),
                "performance_schema": str(PERFORMANCE_SCHEMA.relative_to(ROOT)),
                "performance_schema_sha256": sha256(PERFORMANCE_SCHEMA),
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
            print("FAIL Book 6 final gate: incomplete profile/regression evidence",
                  file=sys.stderr)
            return 1
        print("PASS book-06-final: 3 profiles x 22 tests, Book 1-5 regressions, 0 failures/differences")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 6 final gate: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
