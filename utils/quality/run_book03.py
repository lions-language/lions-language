#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run and record the complete Book 3 static-semantics quality gate."""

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


ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "config/quality/book-03-corpus.json"
SCHEMA_PATH = ROOT / "config/quality/schemas/book-03-quality-v1.schema.json"
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts/quality/book-03"
DEFAULT_SDK = ROOT / "out/toolchains/llvm23"
PRESETS_PATH = ROOT / "CMakePresets.json"
BOOK_TAG = "book-03-final"
SANITIZER_ENVIRONMENT = {
    "ASAN_OPTIONS": "detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
}


def utc_now():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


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


def command_version(command, extra_environment=None):
    command = [str(value) for value in command]
    environment = os.environ.copy()
    if extra_environment:
        environment.update(extra_environment)
    try:
        completed = subprocess.run(
            command, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, env=environment,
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
    value = optional_text(path)
    if value is None:
        return None
    for line in value.splitlines():
        name, separator, contents = line.partition(":")
        if separator and name.strip() == key:
            return contents.strip()
    return None


def cpu_topology(path):
    value = optional_text(path)
    if value is None:
        return {
            "logical_cpus": None, "physical_cores": None, "sockets": None,
            "threads_per_core": None,
        }
    records = []
    for block in value.split("\n\n"):
        record = {}
        for line in block.splitlines():
            name, separator, contents = line.partition(":")
            if separator:
                record[name.strip()] = contents.strip()
        if "processor" in record:
            records.append(record)
    sockets = {
        record.get("physical id") for record in records
        if record.get("physical id") is not None
    }
    cores = {
        (record.get("physical id"), record.get("core id")) for record in records
        if record.get("physical id") is not None and record.get("core id") is not None
    }
    threads_per_core = None
    if cores and len(records) % len(cores) == 0:
        threads_per_core = len(records) // len(cores)
    return {
        "logical_cpus": len(records) if records else None,
        "physical_cores": len(cores) if cores else None,
        "sockets": len(sockets) if sockets else None,
        "threads_per_core": threads_per_core,
    }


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
        "cpu_topology": cpu_topology(cpu_info),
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
        if cgroup is not None else None,
        "container_image_digest": None,
    }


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


def book03_build_configuration():
    presets = load_json(PRESETS_PATH)
    presets_by_name = {
        preset["name"]: preset for preset in presets.get("configurePresets", [])
    }

    def resolve(name, trail=()):
        if name in trail:
            raise ValueError("cyclic configure preset inheritance: " + name)
        preset = presets_by_name.get(name)
        if preset is None:
            raise ValueError("missing configure preset: " + name)
        merged = {"cache_variables": {}}
        parents = preset.get("inherits", [])
        if isinstance(parents, str):
            parents = [parents]
        for parent in parents:
            inherited = resolve(parent, trail + (name,))
            merged.update({
                key: value for key, value in inherited.items()
                if key != "cache_variables"
            })
            merged["cache_variables"].update(inherited["cache_variables"])
        if "generator" in preset:
            merged["generator"] = preset["generator"]
        if "binaryDir" in preset:
            merged["binary_dir"] = preset["binaryDir"]
        merged["cache_variables"].update(preset.get("cacheVariables", {}))
        return merged

    result = {}
    for profile in ("debug", "release", "sanitize"):
        name = "book-03-" + profile
        result[profile] = resolve(name)
        result[profile]["preset"] = name
    return result


def resolve_repo_file(relative, field):
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError(field + " must be a non-empty repository-relative path")
    resolved = (ROOT / relative).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise ValueError(field + " escapes the repository")
    if not resolved.is_file():
        raise ValueError(field + " references a missing file: " + relative)
    return resolved


def validate_manifest(manifest, schema, coverage, focused, book01, book02):
    required = {
        "schema_version", "id", "book", "target", "profiles", "semantic_coverage",
        "focused_differential", "regression_manifests", "go_baseline",
        "corpus_policy", "required_tests", "coverage",
    }
    if set(manifest) != required:
        raise ValueError("Book 3 manifest fields do not match the version-1 contract")
    if (manifest["schema_version"], manifest["id"], manifest["book"]) != (
            1, "book-03-corpus-v1", 3):
        raise ValueError("Book 3 manifest identity is invalid")
    if schema.get("$id") != (
            "https://lions-lang.invalid/schemas/book-03-quality-v1.schema.json"):
        raise ValueError("Book 3 quality schema identity is invalid")
    if manifest["target"] != "x86_64-unknown-linux-gnu":
        raise ValueError("Book 3 target is not pinned")
    if manifest["profiles"] != ["debug", "release", "sanitize"]:
        raise ValueError("Book 3 profiles must be debug, release, sanitize in order")
    resolve_repo_file(manifest["semantic_coverage"], "semantic_coverage")
    resolve_repo_file(manifest["focused_differential"], "focused_differential")
    regressions = manifest["regression_manifests"]
    if regressions != {
            "book01": "config/quality/book-01-corpus.json",
            "book02": "config/quality/book-02-corpus.json"}:
        raise ValueError("Book 3 regression manifests are invalid")
    if book01.get("id") != "book-01-corpus-v1" or book02.get("id") != "book-02-corpus-v1":
        raise ValueError("Book 1/2 regression manifest identity is invalid")
    go = manifest["go_baseline"]
    if go != {
            "version": "go1.24.6",
            "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
            "language_version": "go1.24",
            "default_source": "../go-compiler-research/workspace/go"}:
        raise ValueError("Book 3 Go baseline is invalid")
    policy = manifest["corpus_policy"]
    expected_policy = {
        "types_inventory_files": 342,
        "types_units": 338,
        "types_accepted": 76,
        "types_rejected": 262,
        "compile_inventory_files": 3250,
        "compile_selected_units": 488,
        "compile_selected_accepted": 0,
        "compile_selected_rejected": 488,
        "compile_skipped_files": 2762,
        "compile_selection_method": (
            "go/types.TestStdTest+TestStdFixed rejecting errorcheck@go1.24.6"
        ),
        "jobs": 8,
        "timeout_seconds": 10,
        "allowed_differences": 0,
        "allowed_crashes_or_timeouts": 0,
    }
    if policy != expected_policy:
        raise ValueError("Book 3 corpus policy is invalid")
    expected_tests = ["book03.semantic-query-contract"]
    expected_tests.extend("book03.chapter-{:02d}".format(value) for value in range(1, 19))
    expected_tests.extend([
        "book03.static-semantics-coverage",
        "book03.static-semantics-coverage-selftest",
    ])
    if manifest["required_tests"] != expected_tests:
        raise ValueError("Book 3 required test set is invalid")
    classifications = manifest["coverage"]
    if set(classifications) != {"positive", "negative", "recovery", "regression"}:
        raise ValueError("Book 3 coverage classifications are incomplete")
    for name, cases in classifications.items():
        if not isinstance(cases, list) or not cases or len(cases) != len(set(cases)):
            raise ValueError("Book 3 " + name + " coverage is invalid")
    records = coverage.get("coverage_records", [])
    if len(records) != 19 or any(record.get("status") != "verified" for record in records):
        raise ValueError("Book 3 static-semantics coverage is not fully verified")
    if (focused.get("id") != "book-03-semantic-differential-v1" or
            len(focused.get("cases", [])) != 12 or
            focused.get("allowed_unclassified_differences") != 0):
        raise ValueError("Book 3 focused differential policy is invalid")


def parse_junit(path):
    if not path.is_file():
        return {
            "ok": False, "tests": [], "failures": ["missing JUnit"], "skipped": [],
            "duplicates": [],
        }
    try:
        root = ElementTree.parse(str(path)).getroot()
    except (OSError, ElementTree.ParseError) as error:
        return {
            "ok": False, "tests": [], "failures": [str(error)], "skipped": [],
            "duplicates": [],
        }
    tests, failures, skipped = [], [], []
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


def run_record(name, command, log_path, extra_environment=None):
    environment = os.environ.copy()
    if extra_environment:
        environment.update(extra_environment)
    started_at = utc_now()
    started = time.monotonic()
    try:
        completed = subprocess.run(
            [str(value) for value in command], cwd=str(ROOT), env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
        )
        exit_code, output = completed.returncode, completed.stdout
    except OSError as error:
        exit_code, output = 127, str(error) + "\n"
    duration = time.monotonic() - started
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(output, encoding="utf-8")
    print("{} {} ({:.2f}s)".format(
        "PASS" if exit_code == 0 else "FAIL", name, duration
    ), flush=True)
    return {
        "name": name,
        "command": [str(value) for value in command],
        "started_at": started_at,
        "duration_seconds": round(duration, 3),
        "exit_code": exit_code,
        "ok": exit_code == 0,
        "log": str(log_path.relative_to(ROOT)),
    }


def compare_tests(parsed, required):
    observed = set(parsed["tests"])
    expected = set(required)
    return sorted(expected - observed), sorted(observed - expected)


def focused_report_ok(report, policy):
    return bool(
        report and report.get("schema_version") == 1 and
        report.get("id") == "book-03-semantic-differential-report-v1" and
        report.get("baseline") == {
            "go_version": policy["version"], "go_revision": policy["revision"]
        } and report.get("results", {}).get("focused_cases") == 12 and
        report.get("results", {}).get("differences") == 0 and
        report.get("results", {}).get("unclassified_differences") == 0
    )


def semantic_corpus_report_ok(report, baseline, policy):
    if not report or report.get("schema_version") != 2 or report.get("id") != (
            "book-03-full-semantic-corpus-report-v2"):
        return False
    if report.get("baseline") != {
            "go_version": baseline["version"], "go_revision": baseline["revision"]}:
        return False
    inventory = report.get("inventory", {})
    if (inventory.get("types", {}).get("files") != policy["types_inventory_files"] or
            inventory.get("compile", {}).get("files") != policy["compile_inventory_files"]):
        return False
    types = report.get("types_corpus", {})
    type_results = types.get("results", [])
    if (
        types.get("units") != policy["types_units"] or
        types.get("files") != policy["types_inventory_files"] or
        types.get("go_types_accepted") != policy["types_accepted"] or
        types.get("go_types_rejected") != policy["types_rejected"] or
        types.get("matching_units") != policy["types_units"] or
        len(type_results) != policy["types_units"] or
        types.get("differences") != [] or types.get("crashes_or_timeouts") != [] or
        any(result.get("matches") is not True for result in type_results)
    ):
        return False
    compile_corpus = report.get("compile_corpus", {})
    compile_results = compile_corpus.get("results", [])
    skipped = compile_corpus.get("skipped", [])
    if (
        compile_corpus.get("inventory_files") != policy["compile_inventory_files"] or
        compile_corpus.get("selection_method") != policy["compile_selection_method"] or
        compile_corpus.get("selected_units") != policy["compile_selected_units"] or
        compile_corpus.get("go_types_accepted") != policy["compile_selected_accepted"] or
        compile_corpus.get("go_types_rejected") != policy["compile_selected_rejected"] or
        compile_corpus.get("matching_units") != policy["compile_selected_units"] or
        compile_corpus.get("skipped_units") != policy["compile_skipped_files"] or
        len(compile_results) != policy["compile_selected_units"] or
        len(skipped) != policy["compile_skipped_files"] or
        compile_corpus.get("differences") != [] or
        compile_corpus.get("crashes_or_timeouts") != [] or
        any(result.get("matches") is not True for result in compile_results)
    ):
        return False
    selected_ids = [result.get("id") for result in compile_results]
    skipped_ids = [result.get("id") for result in skipped]
    return bool(
        len(selected_ids) == len(set(selected_ids)) and
        len(skipped_ids) == len(set(skipped_ids)) and
        not (set(selected_ids) & set(skipped_ids)) and
        len(selected_ids) + len(skipped_ids) == policy["compile_inventory_files"] and
        all(result.get("reason") for result in skipped)
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", action="append", choices=("debug", "release", "sanitize"))
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument("--llvm-install", type=Path, default=DEFAULT_SDK)
    arguments = parser.parse_args()

    try:
        manifest = load_json(MANIFEST_PATH)
        schema = load_json(SCHEMA_PATH)
        coverage_path = ROOT / manifest["semantic_coverage"]
        focused_path = ROOT / manifest["focused_differential"]
        book01_path = ROOT / manifest["regression_manifests"]["book01"]
        book02_path = ROOT / manifest["regression_manifests"]["book02"]
        coverage = load_json(coverage_path)
        focused = load_json(focused_path)
        book01 = load_json(book01_path)
        book02 = load_json(book02_path)
        validate_manifest(manifest, schema, coverage, focused, book01, book02)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("FAIL book-03-final manifest: {}".format(error), file=sys.stderr)
        return 1

    profiles = arguments.profile or list(manifest["profiles"])
    if len(profiles) != len(set(profiles)):
        parser.error("a profile may only be selected once")
    artifact_dir = (
        arguments.artifact_dir if arguments.artifact_dir.is_absolute()
        else ROOT / arguments.artifact_dir
    ).resolve()
    try:
        artifact_dir.relative_to((ROOT / "artifacts").resolve())
    except ValueError:
        parser.error("--artifact-dir must remain below repository artifacts/")
    logs = artifact_dir / "logs"
    started_at = utc_now()
    llvm_install = arguments.llvm_install.resolve()
    go_source = Path(os.environ.get(
        "LIONS_GO_SOURCE", manifest["go_baseline"]["default_source"]
    ))
    if not go_source.is_absolute():
        go_source = (ROOT / go_source).resolve()

    atomic_json(artifact_dir / "corpus-manifest.json", {
        "schema_version": 1,
        "quality_manifest": {
            "path": str(MANIFEST_PATH.relative_to(ROOT)),
            "sha256": sha256(MANIFEST_PATH),
            "value": manifest,
        },
        "quality_schema": {
            "path": str(SCHEMA_PATH.relative_to(ROOT)),
            "sha256": sha256(SCHEMA_PATH),
        },
        "semantic_coverage": {
            "path": manifest["semantic_coverage"],
            "sha256": sha256(coverage_path),
            "value": coverage,
        },
        "focused_differential": {
            "path": manifest["focused_differential"],
            "sha256": sha256(focused_path),
            "value": focused,
        },
        "runner": {
            "path": str(Path(__file__).resolve().relative_to(ROOT.resolve())),
            "sha256": sha256(Path(__file__).resolve()),
        },
    })

    environment = {
        "schema_version": 1,
        "gate": BOOK_TAG,
        "captured_at": started_at,
        "target": manifest["target"],
        "profiles": profiles,
        "host": host_details(),
        "git": git_state(),
        "manifest": {
            "path": str(MANIFEST_PATH.relative_to(ROOT)),
            "sha256": sha256(MANIFEST_PATH),
        },
        "cmake_presets": {
            "path": str(PRESETS_PATH.relative_to(ROOT)),
            "sha256": sha256(PRESETS_PATH),
        },
        "build_configuration": book03_build_configuration(),
        "corpus_policy": manifest["corpus_policy"],
        "sanitizer_policy": {
            "instrumentation": ["address", "undefined"],
            "asan_options": SANITIZER_ENVIRONMENT["ASAN_OPTIONS"],
            "ubsan_options": SANITIZER_ENVIRONMENT["UBSAN_OPTIONS"],
            "leak_detection_required": False,
            "leak_detection_reason": "runner rejects the LSan ptrace probe",
        },
        "environment_whitelist": {
            name: os.environ.get(name)
            for name in (
                "LIONS_GO_SOURCE", "LIONS_LLVM_SOURCE", "LIONS_RUST_SOURCE",
                "LIONS_BUILD_JOBS", "TMPDIR",
            )
        },
        "llvm_install": str(llvm_install),
        "go_source": str(go_source),
        "tools": {
            "cmake": command_version(["cmake", "--version"]),
            "ninja": command_version(["ninja", "--version"]),
            "python": command_version([sys.executable, "--version"]),
            "cxx": command_version([llvm_install / "bin/clang++", "--version"]),
            "llvm_config": command_version([llvm_install / "bin/llvm-config", "--version"]),
            "linker": command_version([llvm_install / "bin/ld.lld", "--version"]),
            "go": command_version([go_source / "bin/go", "version"]),
        },
    }
    atomic_json(artifact_dir / "environment.json", environment)

    records = []
    baseline_report = artifact_dir / "baseline-report.json"
    baseline = run_record(
        "baseline",
        [
            sys.executable, ROOT / "utils/baseline/check.py", "--scope", "all",
            "--llvm-install", llvm_install, "--report", baseline_report,
        ],
        logs / "baseline.log",
    )
    records.append(baseline)
    profile_reports = []
    full_reports = []
    focused_reports = []
    for profile in profiles:
        preset = "book-03-" + profile
        build_dir = ROOT / ("out/book-03-" + profile)
        profile_records = []
        extra_environment = SANITIZER_ENVIRONMENT if profile == "sanitize" else None
        configure = run_record(
            profile + ".configure", ["cmake", "--fresh", "--preset", preset],
            logs / (profile + "-configure.log"), extra_environment,
        )
        profile_records.append(configure)
        if profile_records[-1]["ok"]:
            profile_records.append(run_record(
                profile + ".build", ["cmake", "--build", "--preset", preset],
                logs / (profile + "-build.log"), extra_environment,
            ))

        book03_junit = artifact_dir / ("ctest-book03-" + profile + ".xml")
        if profile_records[-1]["ok"]:
            profile_records.append(run_record(
                profile + ".book03",
                ["ctest", "--preset", preset, "--output-junit", book03_junit],
                logs / (profile + "-book03.log"), extra_environment,
            ))
        parsed_book03 = parse_junit(book03_junit)
        missing03, unexpected03 = compare_tests(parsed_book03, manifest["required_tests"])

        book02_junit = artifact_dir / ("ctest-book02-regression-" + profile + ".xml")
        if profile_records[-1]["ok"]:
            profile_records.append(run_record(
                profile + ".book02-regression",
                [
                    "ctest", "--test-dir", build_dir, "--output-on-failure",
                    "--output-junit", book02_junit, "-R", "^book02\\.",
                ],
                logs / (profile + "-book02-regression.log"), extra_environment,
            ))
        parsed_book02 = parse_junit(book02_junit)
        missing02, unexpected02 = compare_tests(parsed_book02, book02["required_tests"])

        book01_junit = artifact_dir / ("ctest-book01-regression-" + profile + ".xml")
        if profile_records[-1]["ok"]:
            profile_records.append(run_record(
                profile + ".book01-regression",
                [
                    "ctest", "--test-dir", build_dir, "--output-on-failure",
                    "--output-junit", book01_junit, "-R", "^book01\\.",
                ],
                logs / (profile + "-book01-regression.log"), extra_environment,
            ))
        parsed_book01 = parse_junit(book01_junit)
        missing01, unexpected01 = compare_tests(parsed_book01, book01["required_tests"])

        focused_source = build_dir / "book03-semantic-differential.json"
        focused_report = load_json(focused_source) if focused_source.is_file() else None
        focused_ok = focused_report_ok(focused_report, manifest["go_baseline"])
        focused_artifact = artifact_dir / ("focused-differential-" + profile + ".json")
        if focused_report is not None:
            atomic_json(focused_artifact, focused_report)
            focused_reports.append(focused_report)

        corpus_artifact = artifact_dir / ("semantic-corpus-" + profile + ".json")
        if profile_records[-1]["ok"]:
            policy = manifest["corpus_policy"]
            profile_records.append(run_record(
                profile + ".semantic-corpus",
                [
                    sys.executable, ROOT / "utils/semantics/run_semantic_corpus.py",
                    "--lions", build_dir / "lion", "--go-source", go_source,
                    "--report", corpus_artifact, "--jobs", policy["jobs"],
                    "--timeout", policy["timeout_seconds"],
                ],
                logs / (profile + "-semantic-corpus.log"), extra_environment,
            ))
        corpus_report = load_json(corpus_artifact) if corpus_artifact.is_file() else None
        corpus_ok = semantic_corpus_report_ok(
            corpus_report, manifest["go_baseline"], manifest["corpus_policy"]
        )
        if corpus_report is not None:
            full_reports.append(corpus_report)

        profile_ok = bool(
            all(record["ok"] for record in profile_records) and
            parsed_book03["ok"] and not missing03 and not unexpected03 and
            parsed_book02["ok"] and not missing02 and not unexpected02 and
            parsed_book01["ok"] and not missing01 and not unexpected01 and
            focused_ok and corpus_ok
        )
        profile_reports.append({
            "profile": profile,
            "ok": profile_ok,
            "commands": profile_records,
            "book03": {
                **parsed_book03, "missing": missing03, "unexpected": unexpected03,
            },
            "book02_regression": {
                **parsed_book02, "missing": missing02, "unexpected": unexpected02,
            },
            "book01_regression": {
                **parsed_book01, "missing": missing01, "unexpected": unexpected01,
            },
            "focused_differential": {
                "ok": focused_ok,
                "report": str(focused_artifact.relative_to(ROOT)),
            },
            "semantic_corpus": {
                "ok": corpus_ok,
                "report": str(corpus_artifact.relative_to(ROOT)),
            },
        })
        records.extend(profile_records)

    if full_reports:
        atomic_json(artifact_dir / "semantic-corpus.json", full_reports[0])
    if focused_reports:
        atomic_json(artifact_dir / "focused-differential.json", focused_reports[0])
    complete_profiles = set(profiles) == set(manifest["profiles"])
    inventory_digests = {
        (
            report.get("inventory", {}).get("types", {}).get("sha256"),
            report.get("inventory", {}).get("compile", {}).get("sha256"),
        )
        for report in full_reports
    }
    corpus_consistent = len(full_reports) == len(profiles) and len(inventory_digests) == 1
    focused_consistent = len(focused_reports) == len(profiles) and all(
        focused_report_ok(report, manifest["go_baseline"]) for report in focused_reports
    )
    ok = bool(
        baseline["ok"] and all(profile["ok"] for profile in profile_reports) and
        corpus_consistent and focused_consistent
    )

    environment["captured_finished_at"] = utc_now()
    environment["tools"]["lion"] = {
        profile: command_version(
            [ROOT / ("out/book-03-" + profile) / "lion", "--version"],
            SANITIZER_ENVIRONMENT if profile == "sanitize" else None,
        )
        for profile in profiles
    }
    environment["tool_versions_ok"] = all(
        tool["exit_code"] == 0
        for name, value in environment["tools"].items()
        for tool in (value.values() if name == "lion" else [value])
    )
    ok = ok and environment["tool_versions_ok"]
    final_ok = ok and complete_profiles
    atomic_json(artifact_dir / "environment.json", environment)
    atomic_json(artifact_dir / "test-report.json", {
        "schema_version": 1,
        "started_at": started_at,
        "finished_at": utc_now(),
        "ok": ok,
        "complete_profile_set": complete_profiles,
        "baseline": baseline,
        "profiles": profile_reports,
        "corpus_consistent": corpus_consistent,
        "focused_differential_consistent": focused_consistent,
    })
    atomic_json(artifact_dir / "book-03-final.json", {
        "schema_version": 1,
        "gate": BOOK_TAG,
        "status": "passed" if final_ok else ("partial" if ok else "failed"),
        "generated_at": utc_now(),
        "profiles": profiles,
        "required_profiles": manifest["profiles"],
        "required_book03_tests_per_profile": len(manifest["required_tests"]),
        "required_book02_regression_tests_per_profile": len(book02["required_tests"]),
        "required_book01_regression_tests_per_profile": len(book01["required_tests"]),
        "semantic_units_per_profile": (
            manifest["corpus_policy"]["types_units"] +
            manifest["corpus_policy"]["compile_selected_units"]
        ),
        "allowed_differences": manifest["corpus_policy"]["allowed_differences"],
        "allowed_crashes_or_timeouts": (
            manifest["corpus_policy"]["allowed_crashes_or_timeouts"]
        ),
        "semantic_corpus": "semantic-corpus.json",
        "focused_differential": "focused-differential.json",
        "environment": "environment.json",
        "corpus_manifest": "corpus-manifest.json",
        "test_report": "test-report.json",
    })
    if final_ok:
        print(
            "PASS book-03-final: 3 profiles, {} Book 3 tests + {} Book 2 + {} "
            "Book 1 regressions and 826 semantic units per profile".format(
                len(manifest["required_tests"]), len(book02["required_tests"]),
                len(book01["required_tests"]),
            )
        )
        return 0
    if ok:
        print("PARTIAL book-03-final: all required profiles were not selected", file=sys.stderr)
    else:
        print("FAIL book-03-final; inspect {}".format(artifact_dir), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
