#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run and record the complete Book 2 syntax gate and Book 1 regression."""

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
MANIFEST_PATH = ROOT / "config/quality/book-02-corpus.json"
BOOK01_MANIFEST_PATH = ROOT / "config/quality/book-01-corpus.json"
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts/quality/book-02"
DEFAULT_SDK = ROOT / "out/toolchains/llvm23"
PRESETS_PATH = ROOT / "CMakePresets.json"
BOOK_TAG = "v0.6-book-02-complete"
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
    return {"command": command, "exit_code": completed.returncode,
            "first_line": lines[0] if lines else ""}


def optional_text(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def proc_value(path, key):
    text = optional_text(path)
    if text is None:
        return None
    for line in text.splitlines():
        name, separator, value = line.partition(":")
        if separator and name.strip() == key:
            return value.strip()
    return None


def cpu_topology(path):
    text = optional_text(path)
    if text is None:
        return {"logical_cpus": None, "physical_cores": None, "sockets": None,
                "threads_per_core": None}
    records = []
    for block in text.split("\n\n"):
        record = {}
        for line in block.splitlines():
            name, separator, value = line.partition(":")
            if separator:
                record[name.strip()] = value.strip()
        if "processor" in record:
            records.append(record)
    sockets = {record.get("physical id") for record in records
               if record.get("physical id") is not None}
    cores = {(record.get("physical id"), record.get("core id")) for record in records
             if record.get("physical id") is not None and record.get("core id") is not None}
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
        "system": platform.system(), "release": platform.release(),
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


def book02_build_configuration():
    presets = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))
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
            merged.update({key: value for key, value in inherited.items()
                           if key != "cache_variables"})
            merged["cache_variables"].update(inherited["cache_variables"])
        if "generator" in preset:
            merged["generator"] = preset["generator"]
        if "binaryDir" in preset:
            merged["binary_dir"] = preset["binaryDir"]
        merged["cache_variables"].update(preset.get("cacheVariables", {}))
        return merged

    wanted = {"book-02-debug", "book-02-release", "book-02-sanitize"}
    result = {}
    for preset in presets.get("configurePresets", []):
        if preset.get("name") in wanted:
            profile = preset["name"][len("book-02-"):]
            result[profile] = resolve(preset["name"])
            result[profile]["preset"] = preset["name"]
    if set(result) != {"debug", "release", "sanitize"}:
        raise ValueError("CMakePresets.json does not define all Book 2 profiles")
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


def validate_manifest(manifest, evidence):
    required = {
        "schema_version", "id", "book", "target", "profiles", "grammar_coverage",
        "corpus_evidence", "full_fixture", "go_baseline", "fuzz", "required_tests",
        "coverage",
    }
    if set(manifest) != required:
        raise ValueError("Book 2 manifest fields do not match the version-1 contract")
    if (manifest["schema_version"], manifest["id"], manifest["book"]) != (
        1, "book-02-corpus-v1", 2
    ):
        raise ValueError("Book 2 manifest identity is invalid")
    if manifest["target"] != "x86_64-unknown-linux-gnu":
        raise ValueError("Book 2 target is not the pinned target")
    if manifest["profiles"] != ["debug", "release", "sanitize"]:
        raise ValueError("Book 2 profiles must be debug, release, sanitize in order")
    for field in ("grammar_coverage", "corpus_evidence", "full_fixture"):
        resolve_repo_file(manifest[field], field)
    tests = manifest["required_tests"]
    if (not isinstance(tests, list) or not tests or len(tests) != len(set(tests)) or
            any(not isinstance(test, str) or not test.startswith("book02.") for test in tests)):
        raise ValueError("Book 2 required_tests is invalid")
    if tests != evidence.get("required_tests"):
        raise ValueError("quality manifest and corpus evidence disagree on required tests")
    go = manifest["go_baseline"]
    expected_go_keys = {
        "version", "revision", "default_source", "production_files", "focused_files",
        "allowed_unclassified_differences",
    }
    if set(go) != expected_go_keys or go["version"] != "go1.24.6" or len(go["revision"]) != 40:
        raise ValueError("Book 2 Go baseline is invalid")
    if go["allowed_unclassified_differences"] != 0:
        raise ValueError("Book 2 cannot allow unclassified parser differences")
    fuzz = manifest["fuzz"]
    if set(fuzz) != {"seed", "deterministic_mutations", "max_input_bytes",
                     "max_parser_nesting", "diagnostic_error_limit", "structured_campaign"}:
        raise ValueError("Book 2 fuzz policy is invalid")
    expected_smoke = {
        "seed": "0x4c494f4e53594e54",
        "deterministic_mutations": 2048,
        "max_input_bytes": 4096,
        "max_parser_nesting": 64,
        "diagnostic_error_limit": 8,
    }
    if any(fuzz[name] != value for name, value in expected_smoke.items()):
        raise ValueError("Book 2 deterministic fuzz policy is not pinned")
    campaign = fuzz["structured_campaign"]
    if campaign != {"targets": ["lexer", "parser"], "seed_count": 8,
                    "cumulative_seconds_per_target": 3600, "parallel_jobs": 16}:
        raise ValueError("Book 2 structured fuzz campaign is invalid")
    coverage = manifest["coverage"]
    if set(coverage) != {"positive", "negative", "recovery", "regression"}:
        raise ValueError("Book 2 coverage classifications are incomplete")
    for name, cases in coverage.items():
        if not isinstance(cases, list) or not cases or len(cases) != len(set(cases)):
            raise ValueError("Book 2 " + name + " coverage is invalid")


def parse_junit(path):
    if not path.is_file():
        return {"ok": False, "tests": [], "failures": ["missing JUnit"], "skipped": [],
                "duplicates": []}
    try:
        root = ElementTree.parse(str(path)).getroot()
    except (OSError, ElementTree.ParseError) as error:
        return {"ok": False, "tests": [], "failures": [str(error)], "skipped": [],
                "duplicates": []}
    tests, failures, skipped = [], [], []
    for case in root.iter("testcase"):
        name = case.attrib.get("name", "<unnamed>")
        tests.append(name)
        if case.find("failure") is not None or case.find("error") is not None:
            failures.append(name)
        if case.find("skipped") is not None:
            skipped.append(name)
    duplicates = sorted({name for name in tests if tests.count(name) > 1})
    return {"ok": not failures and not skipped and not duplicates, "tests": tests,
            "failures": failures, "skipped": skipped, "duplicates": duplicates}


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
    print("{} {} ({:.2f}s)".format("PASS" if exit_code == 0 else "FAIL", name, duration),
          flush=True)
    return {"name": name, "command": [str(value) for value in command],
            "started_at": started_at,
            "duration_seconds": round(duration, 3), "exit_code": exit_code,
            "ok": exit_code == 0, "log": str(log_path.relative_to(ROOT))}


def compare_tests(parsed, required):
    observed = set(parsed["tests"])
    expected = set(required)
    return sorted(expected - observed), sorted(observed - expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", action="append",
                        choices=("debug", "release", "sanitize"))
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    parser.add_argument("--llvm-install", type=Path, default=DEFAULT_SDK)
    arguments = parser.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    evidence_path = ROOT / manifest["corpus_evidence"]
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    book01 = json.loads(BOOK01_MANIFEST_PATH.read_text(encoding="utf-8"))
    validate_manifest(manifest, evidence)
    profiles = arguments.profile or list(manifest["profiles"])
    if len(profiles) != len(set(profiles)):
        parser.error("a profile may only be selected once")
    artifact_dir = (arguments.artifact_dir if arguments.artifact_dir.is_absolute()
                    else ROOT / arguments.artifact_dir).resolve()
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
        "quality_manifest": {"path": str(MANIFEST_PATH.relative_to(ROOT)),
                             "sha256": sha256(MANIFEST_PATH), "value": manifest},
        "grammar_coverage": {"path": manifest["grammar_coverage"],
                             "sha256": sha256(ROOT / manifest["grammar_coverage"])},
        "corpus_evidence": {"path": manifest["corpus_evidence"],
                            "sha256": sha256(evidence_path), "value": evidence},
    })
    environment = {
        "schema_version": 1, "gate": "book-02-final", "captured_at": started_at,
        "book_tag": BOOK_TAG,
        "target": manifest["target"], "profiles": profiles,
        "host": host_details(), "git": git_state(),
        "manifest": {"path": str(MANIFEST_PATH.relative_to(ROOT)),
                     "sha256": sha256(MANIFEST_PATH)},
        "cmake_presets": {"path": str(PRESETS_PATH.relative_to(ROOT)),
                          "sha256": sha256(PRESETS_PATH)},
        "build_configuration": book02_build_configuration(),
        "corpus": {
            "go_version": manifest["go_baseline"]["version"],
            "go_revision": manifest["go_baseline"]["revision"],
            "production_files": manifest["go_baseline"]["production_files"],
            "focused_files": manifest["go_baseline"]["focused_files"],
            "sha256": None,
        },
        "fuzz_policy": manifest["fuzz"],
        "sanitizer_policy": {
            "instrumentation": ["address", "undefined"],
            "asan_options": SANITIZER_ENVIRONMENT["ASAN_OPTIONS"],
            "ubsan_options": SANITIZER_ENVIRONMENT["UBSAN_OPTIONS"],
            "leak_detection_required": False,
            "leak_detection_reason": "runner rejects the LSan ptrace probe",
        },
        "environment_whitelist": {
            name: os.environ.get(name)
            for name in ("LIONS_GO_SOURCE", "LIONS_LLVM_SOURCE", "LIONS_RUST_SOURCE",
                         "LIONS_BUILD_JOBS", "TMPDIR")
        },
        "llvm_install": str(llvm_install), "go_source": str(go_source),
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
        [sys.executable, ROOT / "utils/baseline/check.py", "--scope", "all",
         "--llvm-install", llvm_install, "--report", baseline_report],
        logs / "baseline.log",
    )
    records.append(baseline)
    profile_reports = []
    differential_reports = []
    sanitizer_environment = dict(SANITIZER_ENVIRONMENT)
    for profile in profiles:
        preset = "book-02-" + profile
        profile_records = []
        env = sanitizer_environment if profile == "sanitize" else None
        configure = run_record(profile + ".configure", ["cmake", "--fresh", "--preset", preset],
                               logs / (profile + "-configure.log"), env)
        profile_records.append(configure)
        if configure["ok"]:
            profile_records.append(run_record(
                profile + ".build", ["cmake", "--build", "--preset", preset],
                logs / (profile + "-build.log"), env))
        book02_junit = artifact_dir / ("ctest-book02-" + profile + ".xml")
        if profile_records[-1]["ok"]:
            profile_records.append(run_record(
                profile + ".book02", ["ctest", "--preset", preset, "--output-junit", book02_junit],
                logs / (profile + "-book02.log"), env))
        parsed_book02 = parse_junit(book02_junit)
        missing02, unexpected02 = compare_tests(parsed_book02, manifest["required_tests"])

        book01_junit = artifact_dir / ("ctest-book01-regression-" + profile + ".xml")
        if profile_records[-1]["ok"]:
            profile_records.append(run_record(
                profile + ".book01-regression",
                ["ctest", "--test-dir", ROOT / ("out/book-02-" + profile),
                 "--output-on-failure", "--output-junit", book01_junit,
                 "-R", "^book01\\."],
                logs / (profile + "-book01-regression.log"), env))
        parsed_book01 = parse_junit(book01_junit)
        missing01, unexpected01 = compare_tests(parsed_book01, book01["required_tests"])
        profile_differential_path = ROOT / ("out/book-02-" + profile) / "book02-differential.json"
        profile_differential = None
        if profile_differential_path.is_file():
            profile_differential = json.loads(
                profile_differential_path.read_text(encoding="utf-8")
            )
            differential_reports.append(profile_differential)
        profile_ok = (all(record["ok"] for record in profile_records) and parsed_book02["ok"]
                      and parsed_book01["ok"] and not missing02 and not unexpected02
                      and not missing01 and not unexpected01)
        profile_reports.append({
            "profile": profile, "ok": profile_ok, "commands": profile_records,
            "book02": {**parsed_book02, "missing": missing02, "unexpected": unexpected02},
            "book01_regression": {**parsed_book01, "missing": missing01,
                                  "unexpected": unexpected01},
            "differential_report": str(profile_differential_path.relative_to(ROOT)),
        })
        records.extend(profile_records)

    complete_profiles = set(profiles) == set(manifest["profiles"])
    fuzz_campaign_ok = None
    fuzz_campaign_records = []
    if complete_profiles and baseline["ok"] and all(profile["ok"] for profile in profile_reports):
        fuzz_campaign_records.append(run_record(
            "fuzz.configure",
            ["cmake", "--preset", "book-02-sanitize", "-DLIONS_BUILD_FUZZERS=ON"],
            logs / "fuzz-configure.log", sanitizer_environment))
        if fuzz_campaign_records[-1]["ok"]:
            fuzz_campaign_records.append(run_record(
                "fuzz.build",
                ["cmake", "--build", "--preset", "book-02-sanitize", "--target",
                 "lions-lexer-fuzzer", "lions-syntax-parser-fuzzer"],
                logs / "fuzz-build.log", sanitizer_environment))
        fuzz_report = artifact_dir / "fuzz-campaign.json"
        if fuzz_campaign_records[-1]["ok"]:
            policy = manifest["fuzz"]["structured_campaign"]
            fuzz_campaign_records.append(run_record(
                "fuzz.campaign",
                [sys.executable, ROOT / "utils/syntax/run_fuzz_campaign.py",
                 "--lexer", ROOT / "out/book-02-sanitize/lions-lexer-fuzzer",
                 "--parser", ROOT / "out/book-02-sanitize/lions-syntax-parser-fuzzer",
                 "--seconds-per-target", policy["cumulative_seconds_per_target"],
                 "--jobs", policy["parallel_jobs"], "--report", fuzz_report],
                logs / "fuzz-campaign.log", sanitizer_environment))
        fuzz_campaign_ok = all(record["ok"] for record in fuzz_campaign_records)
        if fuzz_report.is_file():
            fuzz_value = json.loads(fuzz_report.read_text(encoding="utf-8"))
            fuzz_campaign_ok = fuzz_campaign_ok and bool(fuzz_value.get("ok"))
        else:
            fuzz_campaign_ok = False
        records.extend(fuzz_campaign_records)

    differential_path = artifact_dir / "differential.json"
    differential = differential_reports[-1] if differential_reports else None
    if differential is not None:
        atomic_json(differential_path, differential)
    go_policy = manifest["go_baseline"]
    differential_ok = bool(
        len(differential_reports) == len(profiles)
        and differential
        and differential.get("baseline", {}).get("go_revision") == go_policy["revision"]
        and differential.get("corpus", {}).get("production_files") == go_policy["production_files"]
        and differential.get("corpus", {}).get("focused_files") == go_policy["focused_files"]
        and differential.get("results", {}).get("unclassified_differences") == 0
        and len({report.get("corpus", {}).get("sha256") for report in differential_reports}) == 1
    )
    ok = (baseline["ok"] and all(profile["ok"] for profile in profile_reports)
          and differential_ok and (fuzz_campaign_ok if complete_profiles else True))
    environment["captured_finished_at"] = utc_now()
    environment["tools"]["lion"] = {
        profile: command_version(
            [ROOT / ("out/book-02-" + profile) / "lion", "--version"],
            sanitizer_environment if profile == "sanitize" else None,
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
    if differential is not None:
        environment["corpus"]["sha256"] = differential.get("corpus", {}).get("sha256")
    fuzz_value = None
    fuzz_report = artifact_dir / "fuzz-campaign.json"
    if fuzz_report.is_file():
        fuzz_value = json.loads(fuzz_report.read_text(encoding="utf-8"))
    environment["fuzz_evidence"] = {
        "seeds": fuzz_value.get("seeds") if fuzz_value else None,
        "seconds_per_target": fuzz_value.get("seconds_per_target") if fuzz_value else None,
        "jobs": fuzz_value.get("jobs") if fuzz_value else None,
    }
    atomic_json(artifact_dir / "environment.json", environment)
    atomic_json(artifact_dir / "test-report.json", {
        "schema_version": 1, "started_at": started_at, "finished_at": utc_now(),
        "ok": ok, "complete_profile_set": complete_profiles, "profiles": profile_reports,
        "differential_ok": differential_ok,
        "fuzz_campaign_ok": fuzz_campaign_ok,
        "fuzz_campaign_commands": fuzz_campaign_records,
    })
    atomic_json(artifact_dir / "book-02-final.json", {
        "schema_version": 1, "gate": "book-02-final",
        "status": "passed" if final_ok else ("partial" if ok else "failed"),
        "generated_at": utc_now(), "profiles": profiles,
        "required_profiles": manifest["profiles"],
        "required_book02_tests_per_profile": len(manifest["required_tests"]),
        "required_book01_regression_tests_per_profile": len(book01["required_tests"]),
        "differential": "differential.json", "fuzz_campaign": "fuzz-campaign.json",
        "environment": "environment.json",
        "corpus_manifest": "corpus-manifest.json", "test_report": "test-report.json",
    })
    if final_ok:
        print("PASS book-02-final: 3 profiles, {} Book 2 tests + {} Book 1 regressions per profile".format(
            len(manifest["required_tests"]), len(book01["required_tests"])))
        return 0
    if ok:
        print("PARTIAL book-02-final: all required profiles were not selected", file=sys.stderr)
    else:
        print("FAIL book-02-final; inspect {}".format(artifact_dir), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
