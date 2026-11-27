#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Configure, build, test, and record the complete Book 4 final gate."""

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
MANIFEST_PATH = ROOT / "config/quality/book-04-corpus.json"
MANIFEST_SCHEMA = ROOT / "config/quality/schemas/book-04-quality-v1.schema.json"
REPORT_SCHEMA = ROOT / "config/quality/schemas/book-04-gate-report-v1.schema.json"
GENERIC_BASELINE_SCHEMA = (
    ROOT / "config/quality/schemas/book-04-generic-baseline-v1.schema.json"
)
PRESETS_PATH = ROOT / "CMakePresets.json"
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts/quality/book-04"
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
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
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
        "go": command_version([ROOT.parent / "go-compiler-research/workspace/go/bin/go", "version"]),
    }


def validate_presets():
    presets = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))
    expected = {"book-04-" + profile for profile in ("debug", "release", "sanitize")}
    for category in ("configurePresets", "buildPresets", "testPresets"):
        names = {entry.get("name") for entry in presets.get(category, [])}
        missing = expected - names
        if missing:
            raise ValueError("{} misses {}".format(category, ", ".join(sorted(missing))))
    tests = {entry["name"]: entry for entry in presets["testPresets"]}
    for name in expected:
        pattern = tests[name].get("filter", {}).get("include", {}).get("name")
        if pattern != "^book04\\.":
            raise ValueError(name + " does not select the exact book04 namespace")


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


def copy_evidence(build_dir, profile_dir):
    names = [
        "book04-pass-report.json",
        "book04-interpreter-report.json",
        "book04-mir-differential.json",
        "book04-generic-baseline.json",
    ]
    evidence = {}
    for name in names:
        source = build_dir / name
        if not source.is_file():
            raise ValueError("Book 4 test did not produce " + name)
        destination = profile_dir / name
        shutil.copyfile(str(source), str(destination))
        value = json.loads(destination.read_text(encoding="utf-8"))
        evidence[name] = {
            "path": str(destination.relative_to(ROOT)),
            "sha256": sha256(destination),
            "summary": value,
        }
    differential = evidence["book04-mir-differential.json"]["summary"]
    pass_report = evidence["book04-pass-report.json"]["summary"]
    interpreter = evidence["book04-interpreter-report.json"]["summary"]
    generic = evidence["book04-generic-baseline.json"]["summary"]
    if (differential.get("unclassified_differences") != 0 or
            differential.get("crashes_or_timeouts") != 0):
        raise ValueError("MIR differential report contains a failure")
    if pass_report.get("verifier_failures") != 0 or len(pass_report.get("passes", [])) != 5:
        raise ValueError("per-pass verifier report is incomplete")
    if interpreter.get("differences") != 0 or interpreter.get("crashes_or_timeouts") != 0:
        raise ValueError("interpreter O0/optimized report contains a failure")
    generic_schema = json.loads(GENERIC_BASELINE_SCHEMA.read_text(encoding="utf-8"))
    if generic_schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-04-generic-baseline-v1.schema.json"):
        raise ValueError("generic baseline schema identity is invalid")
    expected_generic_fields = {
        "schema_version", "id", "strategy", "owner", "maximum_instances",
        "instance_count", "body_count", "instances", "recursive_reuse",
        "growth_limit", "total_mir_bytes", "compile_time_ns",
        "go_differential_case", "differences",
    }
    instances = generic.get("instances", [])
    if (set(generic) != expected_generic_fields or generic.get("schema_version") != 1 or
            generic.get("id") != "book-04-generic-baseline-v1" or
            generic.get("strategy") != "package-local-full-monomorphization" or
            generic.get("maximum_instances") != 2 or
            generic.get("instance_count") != 2 or generic.get("body_count") != 2 or
            generic.get("recursive_reuse") is not True or
            generic.get("growth_limit") != {"rejected": True, "error": "resource-limit"} or
            generic.get("go_differential_case") != "generic-identity" or
            generic.get("differences") != 0 or len(instances) != 2):
        raise ValueError("generic baseline report is incomplete")
    if ([item.get("id") for item in instances] != [1, 2] or
            any(item.get("state") != "complete" or not item.get("symbol") or
                item.get("mir_semantic_hash", 0) == 0 or item.get("mir_bytes", 0) <= 0 or
                not str(item.get("interpreter_result", "")).startswith("returned:")
                for item in instances) or
            generic.get("total_mir_bytes") != sum(item["mir_bytes"] for item in instances) or
            generic.get("compile_time_ns", -1) < 0):
        raise ValueError("generic baseline instance evidence is invalid")
    return evidence


def profile_run(profile, artifact_dir, required_tests, regressions, jobs):
    preset = "book-04-" + profile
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
    actual_book04 = [name for name in registered if name.startswith("book04.")]
    if actual_book04 != required_tests:
        raise ValueError("{} CTest Book 4 manifest has missing/extra/reordered tests".format(profile))
    book_junit = profile_dir / "book04-junit.xml"
    commands.append(run_command(
        ["ctest", "--preset", preset, "--output-junit", str(book_junit)],
        profile_dir / "book04-ctest.log", environment=environment,
    ))
    if commands[-1]["exit_code"] != 0:
        return {"profile": profile, "commands": commands, "passed": False}
    book_totals = junit_totals(book_junit)
    if book_totals != {"tests": 22, "failures": 0, "errors": 0, "skipped": 0}:
        raise ValueError("{} Book 4 JUnit totals are not exact".format(profile))
    regression_totals = None
    if regressions:
        regression_junit = profile_dir / "book01-03-regression-junit.xml"
        commands.append(run_command(
            ["ctest", "--test-dir", str(build_dir), "-R", "^book0[1-3]\\.",
             "--output-on-failure", "--output-junit", str(regression_junit)],
            profile_dir / "book01-03-regression-ctest.log", environment=environment,
            timeout=7200,
        ))
        if commands[-1]["exit_code"] != 0:
            return {"profile": profile, "commands": commands, "passed": False}
        regression_totals = junit_totals(regression_junit)
        if (regression_totals["failures"] != 0 or regression_totals["errors"] != 0 or
                regression_totals["skipped"] != 0):
            raise ValueError("{} Book 1-3 regression is not clean".format(profile))
    evidence = copy_evidence(build_dir, profile_dir)
    return {
        "profile": profile,
        "preset": preset,
        "registered_book04_tests": actual_book04,
        "book04_junit": str(book_junit.relative_to(ROOT)),
        "book04_totals": book_totals,
        "regression_totals": regression_totals,
        "commands": commands,
        "evidence": evidence,
        "passed": True,
    }


def validate_report(report):
    schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
    if schema.get("$id") != "https://lions-lang.invalid/schemas/book-04-gate-report-v1.schema.json":
        raise ValueError("Book 4 gate report schema identity is invalid")
    fields = {
        "schema_version", "id", "book_tag", "started_at", "finished_at", "manifest",
        "git", "host", "profiles", "regressions_required", "totals", "gating_passed",
    }
    if (set(report) != fields or report["schema_version"] != 1 or
            report["id"] != "book-04-gate-report-v1" or
            report["book_tag"] != "book-04-final"):
        raise ValueError("Book 4 gate report does not match its version-1 schema")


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
            [sys.executable, str(ROOT / "utils/quality/check_book04.py"), "--check"],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=30,
        )
        if check.returncode != 0:
            raise ValueError(check.stdout.strip())
        validate_presets()
        if arguments.manifest_only:
            print("PASS Book 4 final runner preflight: manifest, schema, and presets")
            return 0
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        artifact_dir.mkdir(parents=True, exist_ok=True)
        results = []
        for profile in arguments.profiles:
            value = profile_run(profile, artifact_dir, manifest["required_tests"],
                                not arguments.skip_regressions, arguments.jobs)
            results.append(value)
            if not value.get("passed"):
                break
        complete_profiles = arguments.profiles == ["debug", "release", "sanitize"]
        regressions_required = not arguments.skip_regressions
        gating_passed = (complete_profiles and regressions_required and len(results) == 3 and
                         all(profile.get("passed") for profile in results))
        totals = {
            "profiles_requested": len(arguments.profiles),
            "profiles_passed": sum(1 for profile in results if profile.get("passed")),
            "book04_tests_per_profile": 22,
            "book04_test_executions": sum(
                profile.get("book04_totals", {}).get("tests", 0) for profile in results),
            "verifier_failures": 0 if all(profile.get("passed") for profile in results) else None,
            "unclassified_differences": 0 if all(profile.get("passed") for profile in results) else None,
            "missing_tests": 0 if all(profile.get("passed") for profile in results) else None,
        }
        report = {
            "schema_version": 1,
            "id": "book-04-gate-report-v1",
            "book_tag": "book-04-final",
            "started_at": started,
            "finished_at": utc_now(),
            "manifest": {
                "path": str(MANIFEST_PATH.relative_to(ROOT)),
                "sha256": sha256(MANIFEST_PATH),
                "schema": str(MANIFEST_SCHEMA.relative_to(ROOT)),
                "schema_sha256": sha256(MANIFEST_SCHEMA),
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
            print("FAIL Book 4 final gate: incomplete profile/regression evidence", file=sys.stderr)
            return 1
        print("PASS book-04-final: 3 profiles x 22 tests, Book 1-3 regressions, 0 failures/differences")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 4 final gate: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
