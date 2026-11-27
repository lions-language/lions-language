#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Configure, test, soak, and record the complete Book 7 final gate."""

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
MANIFEST_PATH = ROOT / "config/quality/book-07-corpus.json"
MANIFEST_SCHEMA = ROOT / "config/quality/schemas/book-07-quality-v1.schema.json"
PRESETS_PATH = ROOT / "CMakePresets.json"
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts/quality/book-07"
SANITIZER_ENVIRONMENT = {
    "ASAN_OPTIONS": "detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
}
REPORT_NAMES = ("conformance", "torture", "performance", "soak")
KERNELS = ["allocation", "collection", "stack"]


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
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n",
                         encoding="utf-8")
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
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "processor_count": os.cpu_count(),
        "python": platform.python_version(),
        "cmake": command_version(["cmake", "--version"]),
        "ninja": command_version(["ninja", "--version"]),
        "compiler": command_version([
            ROOT / "out/toolchains/llvm23/bin/clang++", "--version",
        ]),
        "go": command_version([
            ROOT.parent / "go-compiler-research/workspace/go/bin/go", "version",
        ]),
    }


def load_schema(manifest, name):
    path = ROOT / manifest["report_schemas"][name]
    return path, json.loads(path.read_text(encoding="utf-8"))


def validate_conformance(value, schema):
    validate_instance(value, schema)
    expected = {
        "schema_version": 1,
        "id": "book-07-conformance-v1",
        "gc_abi_version": 0,
        "semantic_stackmap_version": 0,
        "llvm_stackmap_version": 3,
        "stackmap_sites": 2,
        "roots": 26,
        "root_differences": 0,
        "invalid_mutations_rejected": 25,
        "gating_passed": True,
    }
    if set(value) != set(expected) | {"commands"}:
        raise ValueError("Book 7 conformance fields are not exact")
    if any(value.get(name) != expected_value for name, expected_value in expected.items()):
        raise ValueError("Book 7 conformance counters are incomplete")
    if not isinstance(value["commands"], list) or len(value["commands"]) != 7:
        raise ValueError("Book 7 conformance command evidence is incomplete")


def validate_torture(value, schema):
    validate_instance(value, schema)
    expected = {
        "schema_version": 1,
        "id": "book-07-torture-v1",
        "stress_allocations": 8192,
        "forced_gc_cycles": 32,
        "host_threads": 4,
        "deep_recursion_frames": 80,
        "stack_growths": 7,
        "copied_bytes": 4288,
        "stack_adjustments": 127,
        "external_adjustments": 7,
        "correctness_failures": 0,
        "gating_passed": True,
    }
    if set(value) != set(expected) | {"commands"}:
        raise ValueError("Book 7 torture fields are not exact")
    if any(value.get(name) != expected_value for name, expected_value in expected.items()):
        raise ValueError("Book 7 torture counters are incomplete")
    if not isinstance(value["commands"], list) or len(value["commands"]) != 5:
        raise ValueError("Book 7 torture command evidence is incomplete")


def validate_performance(value, schema):
    validate_instance(value, schema)
    fields = {
        "schema_version", "id", "classification", "performance_conclusion",
        "go_baseline", "kernels", "iterations", "valid_samples_per_implementation",
        "checksum_differences", "summaries", "raw_samples",
    }
    if (set(value) != fields or value.get("schema_version") != 1 or
            value.get("id") != "book-07-memory-performance-v1" or
            value.get("classification") != "trend-only" or
            value.get("performance_conclusion") is not False or
            value.get("go_baseline") != "go1.24.6" or value.get("kernels") != KERNELS or
            value.get("iterations", 0) <= 0 or
            value.get("valid_samples_per_implementation") != 8 or
            value.get("checksum_differences") != 0):
        raise ValueError("Book 7 performance identity/protocol is incomplete")
    expected_pairs = {(kernel, implementation) for kernel in KERNELS
                      for implementation in ("lions", "go1.24.6")}
    summaries = value.get("summaries", [])
    if (len(summaries) != 6 or
            {(entry.get("kernel"), entry.get("implementation"))
             for entry in summaries} != expected_pairs):
        raise ValueError("Book 7 performance summaries are incomplete")
    raw = value.get("raw_samples", [])
    if len(raw) != 48:
        raise ValueError("Book 7 performance sample count is not exact")
    for pair in expected_pairs:
        samples = [entry for entry in raw
                   if (entry.get("kernel"), entry.get("implementation")) == pair]
        if (len(samples) != 8 or sorted(entry.get("sample") for entry in samples) !=
                list(range(8)) or any(entry.get("elapsed_ns", 0) <= 0 for entry in samples)):
            raise ValueError("Book 7 performance sample distribution is invalid")
    for kernel in KERNELS:
        checksums = {entry.get("checksum") for entry in raw
                     if entry.get("kernel") == kernel}
        if len(checksums) != 1:
            raise ValueError("Book 7 checksum oracle differs for " + kernel)


def validate_soak(value, schema, formal):
    validate_instance(value, schema)
    fields = {
        "schema_version", "id", "classification", "required_seconds",
        "requested_seconds", "elapsed_seconds", "started_at", "finished_at",
        "iterations", "workload_runs", "correctness_failures", "crashes_or_timeouts",
        "gating_passed",
    }
    if (set(value) != fields or value.get("schema_version") != 1 or
            value.get("id") != "book-07-soak-v1" or
            value.get("required_seconds") != 7200 or
            value.get("correctness_failures") != 0 or
            value.get("crashes_or_timeouts") != 0 or
            value.get("iterations", 0) <= 0 or
            value.get("workload_runs") != value.get("iterations") * 2):
        raise ValueError("Book 7 soak report identity/counters are invalid")
    if formal:
        if (value.get("classification") != "formal" or
                value.get("requested_seconds", 0) < 7200 or
                value.get("elapsed_seconds", 0) < 7200 or
                value.get("gating_passed") is not True):
            raise ValueError("Book 7 formal soak evidence is shorter than 7200 seconds")
    elif (value.get("classification") != "smoke" or
          value.get("gating_passed") is not False):
        raise ValueError("Book 7 smoke report was misclassified as final evidence")


def validate_presets():
    presets = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))
    expected = {"book-07-" + profile for profile in ("debug", "release", "sanitize")}
    for category in ("configurePresets", "buildPresets", "testPresets"):
        names = {entry.get("name") for entry in presets.get(category, [])}
        missing = expected - names
        if missing:
            raise ValueError("{} misses {}".format(category, ", ".join(sorted(missing))))
    tests = {entry["name"]: entry for entry in presets["testPresets"]}
    for name in expected:
        pattern = tests[name].get("filter", {}).get("include", {}).get("name")
        if pattern != "^book07\\.":
            raise ValueError(name + " does not select the exact book07 namespace")


def registered_tests(build_dir):
    completed = subprocess.run(
        ["ctest", "--test-dir", str(build_dir), "--show-only=json-v1"], cwd=str(ROOT),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30,
    )
    if completed.returncode != 0:
        raise ValueError("could not inspect CTest registration: " + completed.stderr.strip())
    return [test["name"] for test in json.loads(completed.stdout).get("tests", [])]


def junit_totals(path):
    root = ElementTree.parse(str(path)).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    return {
        "tests": sum(int(suite.attrib.get("tests", 0)) for suite in suites),
        "failures": sum(int(suite.attrib.get("failures", 0)) for suite in suites),
        "errors": sum(int(suite.attrib.get("errors", 0)) for suite in suites),
        "skipped": sum(int(suite.attrib.get("skipped", 0)) for suite in suites),
    }


def copy_profile_evidence(manifest, build_dir, profile_dir):
    sources = {
        "conformance": build_dir / "book07-conformance.json",
        "torture": build_dir / "book07-torture.json",
        "performance": build_dir / "book07-performance.json",
        "soak": build_dir / "book07-soak-smoke.json",
    }
    evidence = {}
    for name, source in sources.items():
        if not source.is_file():
            raise ValueError("Book 7 test did not produce " + source.name)
        value = json.loads(source.read_text(encoding="utf-8"))
        _, schema = load_schema(manifest, name)
        if name == "conformance":
            validate_conformance(value, schema)
        elif name == "torture":
            validate_torture(value, schema)
        elif name == "performance":
            validate_performance(value, schema)
        else:
            validate_soak(value, schema, formal=False)
        destination = profile_dir / source.name
        shutil.copyfile(str(source), str(destination))
        evidence[name] = {
            "path": str(destination.relative_to(ROOT)),
            "sha256": sha256(destination),
            "summary": value,
        }
    return evidence


def profile_run(manifest, profile, artifact_dir, regression_count, regressions, jobs):
    preset = "book-07-" + profile
    build_dir = ROOT / "out" / preset
    profile_dir = artifact_dir / profile
    profile_dir.mkdir(parents=True, exist_ok=True)
    environment = SANITIZER_ENVIRONMENT if profile == "sanitize" else {}
    commands = []
    commands.append(run_command(["cmake", "--preset", preset],
                                profile_dir / "configure.log", environment))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    commands.append(run_command(
        ["cmake", "--build", "--preset", preset, "--parallel", str(jobs)],
        profile_dir / "build.log", environment))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    actual = [name for name in registered_tests(build_dir) if name.startswith("book07.")]
    if actual != manifest["required_tests"]:
        raise ValueError(profile + " CTest Book 7 manifest has missing/extra/reordered tests")
    book_junit = profile_dir / "book07-junit.xml"
    commands.append(run_command(
        ["ctest", "--preset", preset, "--output-junit", str(book_junit)],
        profile_dir / "book07-ctest.log", environment, timeout=1800))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    book_totals = junit_totals(book_junit)
    if book_totals != {"tests": 45, "failures": 0, "errors": 0, "skipped": 0}:
        raise ValueError(profile + " Book 7 JUnit totals are not exact")
    regression_totals = None
    if regressions:
        regression_junit = profile_dir / "book01-06-regression-junit.xml"
        commands.append(run_command(
            ["ctest", "--test-dir", str(build_dir), "-R", "^book0[1-6]\\.",
             "--output-on-failure", "--output-junit", str(regression_junit)],
            profile_dir / "book01-06-regression-ctest.log", environment, timeout=7200))
        if commands[-1]["exit_code"] != 0:
            return {"profile": profile, "commands": commands, "passed": False}
        regression_totals = junit_totals(regression_junit)
        if regression_totals != {
                "tests": regression_count, "failures": 0, "errors": 0, "skipped": 0}:
            raise ValueError(profile + " Book 1-6 regression totals are not exact")
    evidence = copy_profile_evidence(manifest, build_dir, profile_dir)
    return {
        "profile": profile,
        "preset": preset,
        "registered_book07_tests": actual,
        "book07_junit": str(book_junit.relative_to(ROOT)),
        "book07_totals": book_totals,
        "regression_totals": regression_totals,
        "commands": commands,
        "evidence": evidence,
        "passed": True,
    }


def stability_evidence(results):
    smoke = None
    source = None
    for profile in results:
        if profile.get("profile") == "release" and profile.get("passed"):
            evidence = profile.get("evidence", {}).get("soak", {})
            smoke = evidence.get("summary")
            source = evidence.get("path")
            break
    smoke_passed = bool(
        smoke and smoke.get("classification") == "smoke" and
        smoke.get("requested_seconds", 0) >= 1 and
        smoke.get("elapsed_seconds", 0) >= 1 and
        smoke.get("iterations", 0) > 0 and
        smoke.get("workload_runs") == smoke.get("iterations", 0) * 2 and
        smoke.get("correctness_failures") == 0 and
        smoke.get("crashes_or_timeouts") == 0 and
        smoke.get("gating_passed") is False)
    return {
        "book_gate": {
            "classification": "development-smoke",
            "source": source,
            "requested_seconds": smoke.get("requested_seconds", 0) if smoke else 0,
            "elapsed_seconds": smoke.get("elapsed_seconds", 0) if smoke else 0,
            "workload_runs": smoke.get("workload_runs", 0) if smoke else 0,
            "correctness_failures": smoke.get("correctness_failures") if smoke else None,
            "crashes_or_timeouts": smoke.get("crashes_or_timeouts") if smoke else None,
            "passed": smoke_passed,
        },
        "prerelease": {
            "classification": "deferred",
            "required_seconds": 7200,
            "required_for_book_gate": False,
            "runner": "utils/runtime/run_book07_soak.py",
        },
    }


def validate_report(report, schema):
    validate_instance(report, schema)
    fields = {
        "schema_version", "id", "book_tag", "started_at", "finished_at", "manifest",
        "git", "host", "profiles", "regressions_required", "stability", "totals",
        "gating_passed",
    }
    if (set(report) != fields or report.get("schema_version") != 1 or
            report.get("id") != "book-07-gate-report-v1" or
            report.get("book_tag") != "book-07-final"):
        raise ValueError("Book 7 gate report identity/fields are invalid")
    profiles = report["profiles"]
    names = [profile.get("profile") for profile in profiles]
    if (len(names) != len(set(names)) or
            any(name not in ("debug", "release", "sanitize") for name in names) or
            any(not isinstance(profile.get("passed"), bool) for profile in profiles)):
        raise ValueError("Book 7 gate profile records are invalid")
    stability = report["stability"]
    if set(stability) != {"book_gate", "prerelease"}:
        raise ValueError("Book 7 stability policy fields are invalid")
    book_gate = stability["book_gate"]
    prerelease = stability["prerelease"]
    if (set(book_gate) != {
            "classification", "source", "requested_seconds", "elapsed_seconds",
            "workload_runs", "correctness_failures", "crashes_or_timeouts", "passed"} or
            book_gate.get("classification") != "development-smoke" or
            not isinstance(book_gate.get("passed"), bool) or
            prerelease != {
                "classification": "deferred",
                "required_seconds": 7200,
                "required_for_book_gate": False,
                "runner": "utils/runtime/run_book07_soak.py"}):
        raise ValueError("Book 7 stability evidence is invalid")
    expected_gate = (names == ["debug", "release", "sanitize"] and
                     report["regressions_required"] and
                     all(profile["passed"] for profile in profiles) and
                     book_gate["passed"])
    if report["gating_passed"] != expected_gate:
        raise ValueError("Book 7 gate result contradicts profile/regression/stability evidence")
    totals = report["totals"]
    required = {
        "profiles_requested", "profiles_passed", "book07_tests_per_profile",
        "book07_test_executions", "regression_tests_per_profile", "stability_smoke_seconds",
        "root_differences", "checksum_differences", "correctness_failures",
        "sanitizer_errors", "crashes_or_timeouts", "unclassified_differences",
        "missing_tests",
    }
    if (set(totals) != required or
            totals["profiles_passed"] != sum(profile["passed"] for profile in profiles)):
        raise ValueError("Book 7 gate totals are inconsistent")
    if report["gating_passed"] and (
            totals["profiles_requested"] != 3 or totals["book07_tests_per_profile"] != 45 or
            totals["book07_test_executions"] != 135 or
            totals["regression_tests_per_profile"] <= 0 or
            totals["stability_smoke_seconds"] < 1 or
            any(totals[name] != 0 for name in (
                "root_differences", "checksum_differences", "correctness_failures",
                "sanitizer_errors", "crashes_or_timeouts", "unclassified_differences",
                "missing_tests"))):
        raise ValueError("passing Book 7 report lacks exact zero-failure/smoke evidence")


def self_test_report(schema):
    report = {
        "schema_version": 1,
        "id": "book-07-gate-report-v1",
        "book_tag": "book-07-final",
        "started_at": "test",
        "finished_at": "test",
        "manifest": {},
        "git": {},
        "host": {},
        "profiles": [{"profile": "debug", "passed": False}],
        "regressions_required": True,
        "stability": {
            "book_gate": {
                "classification": "development-smoke",
                "source": None,
                "requested_seconds": 0,
                "elapsed_seconds": 0,
                "workload_runs": 0,
                "correctness_failures": None,
                "crashes_or_timeouts": None,
                "passed": False,
            },
            "prerelease": {
                "classification": "deferred",
                "required_seconds": 7200,
                "required_for_book_gate": False,
                "runner": "utils/runtime/run_book07_soak.py",
            },
        },
        "totals": {
            "profiles_requested": 1,
            "profiles_passed": 0,
            "book07_tests_per_profile": 45,
            "book07_test_executions": 0,
            "regression_tests_per_profile": 0,
            "stability_smoke_seconds": 0,
            "root_differences": None,
            "checksum_differences": None,
            "correctness_failures": None,
            "sanitizer_errors": None,
            "crashes_or_timeouts": None,
            "unclassified_differences": None,
            "missing_tests": None,
        },
        "gating_passed": False,
    }
    validate_report(report, schema)
    mutations = []
    value = dict(report); value["gating_passed"] = True; mutations.append(value)
    value = dict(report); value["unexpected"] = True; mutations.append(value)
    value = json.loads(json.dumps(report)); value["stability"]["prerelease"]["required_seconds"] = 60; mutations.append(value)
    value = json.loads(json.dumps(report)); value["stability"]["prerelease"]["required_for_book_gate"] = True; mutations.append(value)
    value = json.loads(json.dumps(report)); value["stability"]["book_gate"]["classification"] = "formal"; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try:
            validate_report(mutation, schema)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("Book 7 report validator accepted an invalid mutation")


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
            raise ValueError("jobs must be positive")
        check = subprocess.run(
            [sys.executable, str(ROOT / "utils/quality/check_book07.py"), "--check"],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=30,
        )
        if check.returncode != 0:
            raise ValueError(check.stdout.strip())
        validate_presets()
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        gate_schema_path, gate_schema = load_schema(manifest, "gate")
        if arguments.manifest_only:
            self_test_report(gate_schema)
            print("PASS Book 7 final runner preflight: manifest, schemas, presets, report self-test")
            return 0
        regression_count = 0
        for relative in manifest["regression_manifests"].values():
            regression = json.loads((ROOT / relative).read_text(encoding="utf-8"))
            regression_count += len(regression["required_tests"])
        artifact_dir.mkdir(parents=True, exist_ok=True)
        results = []
        for profile in arguments.profiles:
            result = profile_run(
                manifest, profile, artifact_dir, regression_count,
                not arguments.skip_regressions, arguments.jobs,
            )
            results.append(result)
            if not result.get("passed"):
                break
        complete_profiles = arguments.profiles == ["debug", "release", "sanitize"]
        regressions_required = not arguments.skip_regressions
        profiles_passed = (complete_profiles and len(results) == 3 and
                           all(profile.get("passed") for profile in results))
        stability = stability_evidence(results)
        all_profile_runs_passed = all(profile.get("passed") for profile in results)
        gating_passed = (profiles_passed and regressions_required and
                         stability["book_gate"]["passed"])
        totals = {
            "profiles_requested": len(arguments.profiles),
            "profiles_passed": sum(1 for profile in results if profile.get("passed")),
            "book07_tests_per_profile": 45,
            "book07_test_executions": sum(
                profile.get("book07_totals", {}).get("tests", 0) for profile in results),
            "regression_tests_per_profile": regression_count,
            "stability_smoke_seconds": stability["book_gate"]["elapsed_seconds"],
            "root_differences": 0 if all_profile_runs_passed else None,
            "checksum_differences": 0 if all_profile_runs_passed else None,
            "correctness_failures": 0 if all_profile_runs_passed else None,
            "sanitizer_errors": 0 if all_profile_runs_passed else None,
            "crashes_or_timeouts": 0 if all_profile_runs_passed else None,
            "unclassified_differences": 0 if all_profile_runs_passed else None,
            "missing_tests": 0 if all_profile_runs_passed else None,
        }
        report = {
            "schema_version": 1,
            "id": "book-07-gate-report-v1",
            "book_tag": "book-07-final",
            "started_at": started,
            "finished_at": utc_now(),
            "manifest": {
                "path": str(MANIFEST_PATH.relative_to(ROOT)),
                "sha256": sha256(MANIFEST_PATH),
                "schema": str(MANIFEST_SCHEMA.relative_to(ROOT)),
                "schema_sha256": sha256(MANIFEST_SCHEMA),
                "gate_schema": str(gate_schema_path.relative_to(ROOT)),
                "gate_schema_sha256": sha256(gate_schema_path),
            },
            "git": git_state(),
            "host": host_details(),
            "profiles": results,
            "regressions_required": regressions_required,
            "stability": stability,
            "totals": totals,
            "gating_passed": gating_passed,
        }
        validate_report(report, gate_schema)
        atomic_json(artifact_dir / "report.json", report)
        if not gating_passed:
            print("FAIL Book 7 final gate: incomplete profile/regression/smoke evidence",
                  file=sys.stderr)
            return 1
        print("PASS book-07-final: 3 profiles x 45 tests, Book 1-6 regressions, development smoke")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 7 final gate: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
