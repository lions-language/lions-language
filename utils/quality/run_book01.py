#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run and record every Book 1 build, test, provenance, and sanitizer gate."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "config/quality/book-01-corpus.json"
DEFAULT_ARTIFACT_DIR = REPO_ROOT / "artifacts/quality/book-01"
DEFAULT_SDK = REPO_ROOT / "out/toolchains/llvm23"
PRESETS_PATH = REPO_ROOT / "CMakePresets.json"
PERFORMANCE_PLAN_PATH = REPO_ROOT / "config/performance/book-01-go-baseline.json"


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


def command_version(command):
    try:
        completed = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    except OSError as error:
        return {"command": command, "exit_code": 127, "first_line": str(error)}
    lines = completed.stdout.splitlines()
    return {
        "command": command,
        "exit_code": completed.returncode,
        "first_line": lines[0] if lines else "",
    }


def optional_text(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def proc_value(path, key):
    text = optional_text(path)
    if text is None:
        return None
    prefix = key + ":"
    for line in text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return None


def host_details():
    cpu_info = Path("/proc/cpuinfo")
    status = Path("/proc/self/status")
    memory = Path("/proc/meminfo")
    cgroup = optional_text(Path("/proc/self/cgroup"))
    libc_name, libc_version = platform.libc_ver()
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "libc": {"name": libc_name, "version": libc_version},
        "processor_count": os.cpu_count(),
        "cpu_model": proc_value(cpu_info, "model name"),
        "microcode": proc_value(cpu_info, "microcode"),
        "cpus_allowed_list": proc_value(status, "Cpus_allowed_list"),
        "memory_total": proc_value(memory, "MemTotal"),
        "numa_online": optional_text(Path("/sys/devices/system/node/online")),
        "cpu0_governor": optional_text(
            Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        ),
        "intel_pstate_no_turbo": optional_text(
            Path("/sys/devices/system/cpu/intel_pstate/no_turbo")
        ),
        "cgroup_sha256": hashlib.sha256(cgroup.encode("utf-8")).hexdigest()
        if cgroup is not None
        else None,
        "container_image_digest": None,
    }


def git_state():
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    status = subprocess.run(
        ["git", "status", "--porcelain", "--", "."],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    return {
        "revision": revision.stdout.strip() if revision.returncode == 0 else "unknown",
        "dirty": status.returncode != 0 or bool(status.stdout),
        "status_entries": len(status.stdout.splitlines()) if status.returncode == 0 else None,
    }


def run_record(name, command, log_path):
    started_at = utc_now()
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
        exit_code = completed.returncode
        output = completed.stdout
    except OSError as error:
        exit_code = 127
        output = str(error) + "\n"
    duration = time.monotonic() - started
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(output, encoding="utf-8")
    print(
        "{} {} ({:.2f}s)".format("PASS" if exit_code == 0 else "FAIL", name, duration),
        flush=True,
    )
    return {
        "name": name,
        "command": command,
        "started_at": started_at,
        "duration_seconds": round(duration, 3),
        "exit_code": exit_code,
        "ok": exit_code == 0,
        "log": str(log_path.relative_to(REPO_ROOT)),
    }


def parse_junit(path):
    if not path.is_file():
        return {
            "ok": False,
            "tests": [],
            "failures": ["missing JUnit report"],
            "skipped": [],
            "duplicates": [],
        }
    try:
        root = ElementTree.parse(str(path)).getroot()
    except (OSError, ElementTree.ParseError) as error:
        return {
            "ok": False,
            "tests": [],
            "failures": [str(error)],
            "skipped": [],
            "duplicates": [],
        }
    tests = []
    failures = []
    skipped = []
    for case in root.iter("testcase"):
        name = case.attrib.get("name", "<unnamed>")
        tests.append(name)
        if case.find("failure") is not None or case.find("error") is not None:
            failures.append(name)
        if case.find("skipped") is not None:
            skipped.append(name)
    duplicates = sorted({name for name in tests if tests.count(name) > 1})
    return {
        "ok": not failures and not skipped and not duplicates,
        "tests": tests,
        "failures": failures,
        "skipped": skipped,
        "duplicates": duplicates,
    }


def validate_manifest(manifest):
    required = {
        "schema_version",
        "id",
        "book",
        "target",
        "profiles",
        "vertical_source",
        "vertical_golden",
        "result_probe",
        "result_harness",
        "required_tests",
        "coverage",
    }
    missing = sorted(required.difference(manifest))
    if missing:
        raise ValueError("quality manifest is missing " + ", ".join(missing))
    unexpected = sorted(set(manifest).difference(required))
    if unexpected:
        raise ValueError("quality manifest has unexpected fields: " + ", ".join(unexpected))
    if manifest["schema_version"] != 1 or manifest["book"] != 1:
        raise ValueError("quality manifest has an unsupported identity")
    if manifest["id"] != "book-01-corpus-v1":
        raise ValueError("quality manifest has an unexpected id")
    if manifest["target"] != "x86_64-unknown-linux-gnu":
        raise ValueError("quality manifest has an unexpected target")
    expected_profiles = ["debug", "release", "sanitize"]
    if manifest["profiles"] != expected_profiles:
        raise ValueError("quality manifest must select debug, release, and sanitize in order")
    for field in ("vertical_source", "vertical_golden", "result_probe", "result_harness"):
        value = manifest[field]
        if not isinstance(value, str) or not value:
            raise ValueError("quality manifest has an invalid " + field)
        relative = Path(value)
        if relative.is_absolute():
            raise ValueError("quality manifest path must be repository-relative: " + value)
        resolved = (REPO_ROOT / relative).resolve()
        try:
            resolved.relative_to(REPO_ROOT.resolve())
        except ValueError:
            raise ValueError("quality manifest path escapes the repository: " + value)
        if not resolved.is_file():
            raise ValueError("quality manifest references missing " + manifest[field])
    required_tests = manifest["required_tests"]
    if (
        not isinstance(required_tests, list)
        or not required_tests
        or any(
            not isinstance(name, str) or not name.startswith("book01.")
            for name in required_tests
        )
        or len(set(required_tests)) != len(required_tests)
    ):
        raise ValueError("quality manifest required_tests must be unique book01.* names")
    coverage = manifest["coverage"]
    expected_coverage = {"positive", "negative", "recovery", "failure_containment"}
    if not isinstance(coverage, dict) or set(coverage) != expected_coverage:
        raise ValueError("quality manifest has an incomplete coverage classification")
    for classification, cases in coverage.items():
        if not isinstance(cases, list) or not cases or any(
            not isinstance(case, str) or not case for case in cases
        ) or len(set(cases)) != len(cases):
            raise ValueError("quality manifest has invalid " + classification + " coverage")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        action="append",
        choices=("debug", "release", "sanitize"),
        help="run one profile; repeat to select several (default: all three)",
    )
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument("--llvm-install", type=Path, default=DEFAULT_SDK)
    arguments = parser.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    performance_plan = json.loads(PERFORMANCE_PLAN_PATH.read_text(encoding="utf-8"))
    validate_manifest(manifest)
    profiles = arguments.profile or list(manifest["profiles"])
    if len(set(profiles)) != len(profiles):
        parser.error("a profile may only be selected once")
    artifact_dir = (
        arguments.artifact_dir
        if arguments.artifact_dir.is_absolute()
        else REPO_ROOT / arguments.artifact_dir
    ).resolve()
    artifact_root = (REPO_ROOT / "artifacts").resolve()
    try:
        artifact_dir.relative_to(artifact_root)
    except ValueError:
        parser.error("--artifact-dir must remain below the repository artifacts/ directory")
    logs_dir = artifact_dir / "logs"
    started_at = utc_now()

    environment = {
        "schema_version": 1,
        "captured_at": started_at,
        "gate": "book-01-final",
        "target": manifest["target"],
        "profiles": profiles,
        "host": host_details(),
        "git": git_state(),
        "manifest": {
            "path": str(MANIFEST_PATH.relative_to(REPO_ROOT)),
            "sha256": sha256(MANIFEST_PATH),
        },
        "cmake_presets": {
            "path": str(PRESETS_PATH.relative_to(REPO_ROOT)),
            "sha256": sha256(PRESETS_PATH),
        },
        "performance_plan": {
            "path": str(PERFORMANCE_PLAN_PATH.relative_to(REPO_ROOT)),
            "sha256": sha256(PERFORMANCE_PLAN_PATH),
            "seed": performance_plan["sampling"]["seed"],
            "classification": performance_plan["claims"]["required_classification"],
        },
        "sanitizer_policy": {
            "instrumentation": ["address", "undefined"],
            "asan_options": "detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
            "ubsan_options": "print_stacktrace=1:halt_on_error=1",
            "leak_detection_required": False,
            "leak_detection_reason": "runner rejects the LSan ptrace probe",
            "optional_lsan_test_preset": "book-01-sanitize-lsan",
        },
        "environment_whitelist": {
            name: os.environ.get(name)
            for name in (
                "LIONS_GO_SOURCE",
                "LIONS_LLVM_SOURCE",
                "LIONS_RUST_SOURCE",
                "LIONS_BUILD_JOBS",
                "TMPDIR",
            )
        },
        "llvm_install": str(arguments.llvm_install.resolve()),
        "tools": {
            "cmake": command_version(["cmake", "--version"]),
            "ninja": command_version(["ninja", "--version"]),
            "python": command_version([sys.executable, "--version"]),
            "clang": command_version([str(arguments.llvm_install / "bin/clang++"), "--version"]),
            "llvm_config": command_version(
                [str(arguments.llvm_install / "bin/llvm-config"), "--version"]
            ),
            "lld": command_version([str(arguments.llvm_install / "bin/ld.lld"), "--version"]),
            "go": command_version(
                [
                    str(
                        Path(
                            os.environ.get(
                                "LIONS_GO_SOURCE",
                                str(REPO_ROOT / "../go-compiler-research/workspace/go"),
                            )
                        )
                        / "bin/go"
                    ),
                    "version",
                ]
            ),
        },
    }
    atomic_json(artifact_dir / "environment.json", environment)
    atomic_json(
        artifact_dir / "corpus-manifest.json",
        {
            "source": str(MANIFEST_PATH.relative_to(REPO_ROOT)),
            "sha256": sha256(MANIFEST_PATH),
            "manifest": manifest,
        },
    )

    commands = []
    baseline_report = artifact_dir / "baseline-report.json"
    if baseline_report.exists():
        baseline_report.unlink()
    commands.append(
        run_record(
            "baseline",
            [
                sys.executable,
                str(REPO_ROOT / "utils/baseline/check.py"),
                "--scope",
                "all",
                "--llvm-install",
                str(arguments.llvm_install.resolve()),
                "--report",
                str(baseline_report),
            ],
            logs_dir / "baseline.log",
        )
    )

    profile_reports = []
    required_tests = set(manifest["required_tests"])
    for profile in profiles:
        preset = "book-01-" + profile
        profile_commands = []
        junit_path = artifact_dir / ("ctest-" + profile + ".xml")
        if junit_path.exists():
            junit_path.unlink()
        configure = run_record(
            profile + ".configure",
            ["cmake", "--fresh", "--preset", preset],
            logs_dir / (profile + "-configure.log"),
        )
        profile_commands.append(configure)
        if configure["ok"]:
            build = run_record(
                profile + ".build",
                ["cmake", "--build", "--preset", preset],
                logs_dir / (profile + "-build.log"),
            )
            profile_commands.append(build)
        if profile_commands[-1]["ok"]:
            test = run_record(
                profile + ".test",
                ["ctest", "--preset", preset, "--output-junit", str(junit_path)],
                logs_dir / (profile + "-test.log"),
            )
            profile_commands.append(test)
        parsed = parse_junit(junit_path)
        observed_tests = set(parsed["tests"])
        missing_tests = sorted(required_tests.difference(observed_tests))
        unexpected_tests = sorted(observed_tests.difference(required_tests))
        profile_ok = (
            all(record["ok"] for record in profile_commands)
            and parsed["ok"]
            and not missing_tests
            and not unexpected_tests
        )
        profile_reports.append(
            {
                "profile": profile,
                "ok": profile_ok,
                "commands": profile_commands,
                "tests": parsed["tests"],
                "test_count": len(parsed["tests"]),
                "failures": parsed["failures"],
                "skipped": parsed["skipped"],
                "duplicate_tests": parsed["duplicates"],
                "missing_required_tests": missing_tests,
                "unexpected_tests": unexpected_tests,
                "junit": str(junit_path.relative_to(REPO_ROOT)),
            }
        )
        commands.extend(profile_commands)

    complete_profile_set = set(profiles) == set(manifest["profiles"])
    ok = all(record["ok"] for record in commands) and all(
        profile["ok"] for profile in profile_reports
    )
    final_ok = ok and complete_profile_set
    environment["captured_finished_at"] = utc_now()
    environment["tools"]["lion"] = {
        profile: command_version(
            [str(REPO_ROOT / ("out/book-01-" + profile) / "lion"), "--version"]
        )
        for profile in profiles
    }
    atomic_json(artifact_dir / "environment.json", environment)
    test_report = {
        "schema_version": 1,
        "started_at": started_at,
        "finished_at": utc_now(),
        "ok": ok,
        "complete_profile_set": complete_profile_set,
        "profiles": profile_reports,
        "baseline_report": str(baseline_report.relative_to(REPO_ROOT)),
    }
    atomic_json(artifact_dir / "test-report.json", test_report)
    atomic_json(
        artifact_dir / "book-01-final.json",
        {
            "schema_version": 1,
            "gate": "book-01-final",
            "status": "passed" if final_ok else ("partial" if ok else "failed"),
            "generated_at": utc_now(),
            "profiles": profiles,
            "required_profiles": manifest["profiles"],
            "required_tests_per_profile": len(required_tests),
            "manifest_sha256": sha256(MANIFEST_PATH),
            "environment": "environment.json",
            "corpus_manifest": "corpus-manifest.json",
            "test_report": "test-report.json",
        },
    )
    if final_ok:
        print(
            "PASS book-01-final: {} profiles, {} tests per profile".format(
                len(profiles), len(required_tests)
            ),
            flush=True,
        )
        return 0
    if ok:
        print("PARTIAL book-01-final: all required profiles were not selected", file=sys.stderr)
    else:
        print("FAIL book-01-final; inspect {}".format(artifact_dir), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
