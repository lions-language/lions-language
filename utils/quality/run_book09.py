#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Book 09 staged quality runner.

During implementation this runner executes only the manifest's active tests and
refuses to emit final evidence until every planned test is active. This prevents
placeholder registrations from turning an incomplete book green.
"""

import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from check_book09 import active_tests, expected_tests, load, validate
from schema_subset import validate_instance

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "config/quality/book-09-corpus-v2.json"
SCHEMA_PATH = ROOT / "config/quality/schemas/book-09-quality-v2.schema.json"
DEFAULT_ARTIFACTS = ROOT / "artifacts/quality/book-09"
SANITIZER_ENV = {
    "ASAN_OPTIONS": "detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
}


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat().replace("+00:00", "Z")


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


def run_command(values, log, environment=None, timeout=1800):
    merged = os.environ.copy()
    merged.update(environment or {})
    started = time.monotonic()
    completed = subprocess.run(
        [str(value) for value in values], cwd=ROOT, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, env=merged, timeout=timeout)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(completed.stdout, encoding="utf-8")
    return {
        "command": [str(value) for value in values],
        "exit_code": completed.returncode,
        "duration_seconds": round(time.monotonic() - started, 3),
        "log": str(log.relative_to(ROOT)),
        "sha256": sha256(log),
    }


def registered(build_directory):
    completed = subprocess.run(
        ["ctest", "--test-dir", str(build_directory), "--show-only=json-v1"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    if completed.returncode != 0:
        raise ValueError("cannot inspect CTest registrations: " + completed.stderr)
    return [item["name"] for item in json.loads(completed.stdout)["tests"]
            if item["name"].startswith("book09.")]


def run_profile(manifest, name, artifacts, jobs):
    preset = "book-09-" + name
    build_directory = ROOT / "out" / preset
    target = artifacts / name
    environment = SANITIZER_ENV if name == "sanitize" else {}
    commands = []
    for values, label, timeout in [
            (["cmake", "--preset", preset], "configure", 300),
            (["cmake", "--build", "--preset", preset, "--parallel", str(jobs)],
             "build", 1800),
            (["ctest", "--preset", preset, "--output-on-failure"], "test", 900)]:
        evidence = run_command(values, target / (label + ".log"), environment, timeout)
        commands.append(evidence)
        if evidence["exit_code"] != 0:
            return {"profile": name, "commands": commands, "passed": False}
    observed = registered(build_directory)
    if sorted(observed) != sorted(active_tests()):
        raise ValueError(name + " registered Book 9 test set differs from active_tests")
    reports = {}
    source_selection = build_directory / "book09.slice-01-source-selection.json"
    if "book09.slice-01-source-selection" in active_tests():
        if not source_selection.is_file():
            raise ValueError("missing source-selection report: " + str(source_selection))
        validate_instance(load(source_selection),
                          load(ROOT / manifest["report_schemas"]["source_selection"]))
        destination = target / "source-selection.json"
        shutil.copyfile(source_selection, destination)
        reports["source_selection"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    package_graph = build_directory / "book09.slice-02-package-graph.json"
    if "book09.slice-02-package-graph" in active_tests():
        if not package_graph.is_file():
            raise ValueError("missing package-graph report: " + str(package_graph))
        validate_instance(load(package_graph),
                          load(ROOT / manifest["report_schemas"]["package_graph"]))
        destination = target / "package-graph.json"
        shutil.copyfile(package_graph, destination)
        reports["package_graph"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    package_pipeline = build_directory / "book09.slice-03-package-pipeline.json"
    if "book09.slice-03-package-pipeline" in active_tests():
        if not package_pipeline.is_file():
            raise ValueError("missing package-pipeline report: " + str(package_pipeline))
        validate_instance(load(package_pipeline),
                          load(ROOT / manifest["report_schemas"]["package_pipeline"]))
        destination = target / "package-pipeline.json"
        shutil.copyfile(package_pipeline, destination)
        reports["package_pipeline"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    export_metadata = build_directory / "book09.slice-04-export-generics.json"
    if "book09.slice-04-export-generics" in active_tests():
        if not export_metadata.is_file():
            raise ValueError("missing export-metadata report: " + str(export_metadata))
        validate_instance(load(export_metadata),
                          load(ROOT / manifest["report_schemas"]["export_metadata"]))
        destination = target / "export-metadata.json"
        shutil.copyfile(export_metadata, destination)
        reports["export_metadata"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    archive_link = build_directory / "book09.slice-05-archive-link.json"
    if "book09.slice-05-archive-link" in active_tests():
        if not archive_link.is_file():
            raise ValueError("missing archive-link report: " + str(archive_link))
        validate_instance(load(archive_link),
                          load(ROOT / manifest["report_schemas"]["archive_link"]))
        destination = target / "archive-link.json"
        shutil.copyfile(archive_link, destination)
        reports["archive_link"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    cache_incremental = build_directory / "book09.slice-06-cache-parallel.json"
    if "book09.slice-06-cache-parallel" in active_tests():
        if not cache_incremental.is_file():
            raise ValueError("missing cache-incremental report: " + str(cache_incremental))
        validate_instance(load(cache_incremental),
                          load(ROOT / manifest["report_schemas"]["cache_incremental"]))
        destination = target / "cache-incremental.json"
        shutil.copyfile(cache_incremental, destination)
        reports["cache_incremental"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    module_manifest = build_directory / "book09.slice-07-module-manifest.json"
    if "book09.slice-07-module-manifest" in active_tests():
        if not module_manifest.is_file():
            raise ValueError("missing module-manifest report: " + str(module_manifest))
        validate_instance(load(module_manifest),
                          load(ROOT / manifest["report_schemas"]["module_manifest"]))
        destination = target / "module-manifest.json"
        shutil.copyfile(module_manifest, destination)
        reports["module_manifest"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    module_resolution = build_directory / "book09.slice-08-module-resolution.json"
    if "book09.slice-08-module-resolution" in active_tests():
        if not module_resolution.is_file():
            raise ValueError("missing module-resolution report: " + str(module_resolution))
        validate_instance(load(module_resolution),
                          load(ROOT / manifest["report_schemas"]["module_resolution"]))
        destination = target / "module-resolution.json"
        shutil.copyfile(module_resolution, destination)
        reports["module_resolution"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    build_cli = build_directory / "book09.slice-09a-build-cli.json"
    if "book09.slice-09a-build-cli" in active_tests():
        if not build_cli.is_file():
            raise ValueError("missing build CLI report: " + str(build_cli))
        validate_instance(load(build_cli),
                          load(ROOT / manifest["report_schemas"]["build_cli"]))
        destination = target / "build-cli.json"
        shutil.copyfile(build_cli, destination)
        reports["build_cli"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    test_generate = build_directory / "book09.slice-09b-test-generate.json"
    if "book09.slice-09b-test-generate" in active_tests():
        if not test_generate.is_file():
            raise ValueError("missing test/generate report: " + str(test_generate))
        validate_instance(load(test_generate),
                          load(ROOT / manifest["report_schemas"]["test_generate"]))
        destination = target / "test-generate.json"
        shutil.copyfile(test_generate, destination)
        reports["test_generate"] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    final_reports = [
        ("book09.slice-10-final-differential.json", "final_differential", "final-differential.json"),
        ("book09.conformance.json", "conformance", "conformance.json"),
        ("book09.module-differential.json", "module_differential_final", "module-differential.json"),
        ("book09.reproducibility.json", "reproducibility", "reproducibility.json"),
        ("book09.security.json", "security", "security.json"),
        ("book09.stage-smoke.json", "stage_stability", "stage-smoke.json"),
    ]
    for source_name, schema_name, destination_name in final_reports:
        source = build_directory / source_name
        test_name = source_name[:-5]
        if test_name not in active_tests():
            continue
        if not source.is_file():
            raise ValueError("missing final audit report: " + str(source))
        validate_instance(load(source), load(ROOT / manifest["report_schemas"][schema_name]))
        destination = target / destination_name
        shutil.copyfile(source, destination)
        reports[schema_name] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    local_reports = [
        ("book09.slice-11-local-production.json", "local_production",
         "local-production-build.json"),
        ("book09.local-build-differential.json", "local_differential",
         "local-build-differential.json"),
        ("book09.local-build-invalidation.json", "local_invalidation",
         "local-build-invalidation.json"),
        ("book09.consumer-v2-selftest.json", "consumer_selftest",
         "consumer-v2-selftest.json"),
    ]
    for source_name, schema_name, destination_name in local_reports:
        source = build_directory / source_name
        test_name = source_name[:-5]
        if test_name not in active_tests():
            continue
        if not source.is_file():
            raise ValueError("missing local production report: " + str(source))
        validate_instance(load(source), load(ROOT / manifest["report_schemas"][schema_name]))
        destination = target / destination_name
        shutil.copyfile(source, destination)
        reports[schema_name] = {
            "path": str(destination.relative_to(ROOT)), "sha256": sha256(destination)}
    return {"profile": name, "commands": commands, "tests": len(observed),
            "reports": reports, "passed": True}


def run_history(name, artifacts):
    build_directory = ROOT / "out" / ("book-09-" + name)
    target = artifacts / name
    environment = SANITIZER_ENV if name == "sanitize" else {}
    observed = registered_history(build_directory)
    if len(observed) != 195:
        raise ValueError(name + " historical Book 01-08 registration count differs from 195")
    evidence = run_command(
        ["ctest", "--test-dir", str(build_directory), "--output-on-failure",
         "-R", "^book0[1-8][.]"],
        target / "history-book01-08.log", environment, 1800)
    if evidence["exit_code"] != 0:
        raise ValueError(name + " historical Book 01-08 regression failed")
    return {"profile": name, "registered": len(observed), "passed": 195,
            "command": evidence}


def registered_history(build_directory):
    completed = subprocess.run(
        ["ctest", "--test-dir", str(build_directory), "--show-only=json-v1"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    if completed.returncode != 0:
        raise ValueError("cannot inspect historical CTest registrations: " + completed.stderr)
    prefixes = tuple("book{:02d}.".format(index) for index in range(1, 9))
    return [item["name"] for item in json.loads(completed.stdout)["tests"]
            if item["name"].startswith(prefixes)]


def run_stage_stability(manifest, artifacts):
    report = artifacts / "stage-stability.json"
    command = [
        sys.executable, ROOT / "utils" / "build" / "run_book09_final_audit.py",
        "--mode", "stage", "--duration", str(manifest["policy"]["stage_stability_seconds"]),
        "--lion", ROOT / "out" / "book-09-release" / "lion",
        "--helper", ROOT / "out" / "book-09-release" / "lions-book09-command-workflow-helper",
        "--go", ROOT.parent / "go-compiler-research" / "workspace" / "go" / "bin" / "go",
        "--fixture-root", ROOT / "tests" / "Build" / "Inputs" / "book09-cli",
        "--module-manifest-producer",
        ROOT / "out" / "book-09-release" / "lions-book09-module-manifest-tests",
        "--module-resolution-producer",
        ROOT / "out" / "book-09-release" / "lions-book09-module-resolution-tests",
        "--cache-producer",
        ROOT / "out" / "book-09-release" / "lions-book09-cache-parallel-tests",
        "--module-graphs", ROOT / "tests" / "Build" / "Inputs" / "book09-module-graphs",
        "--module-resolution-fixture",
        ROOT / "tests" / "Build" / "Inputs" / "book09-module-resolution",
        "--artifact-directory", artifacts / "stage-stability",
        "--report", report,
    ]
    evidence = run_command(command, artifacts / "stage-stability.log", {}, 420)
    if evidence["exit_code"] != 0:
        raise ValueError("300-second stage stability workload failed")
    value = load(report)
    validate_instance(value, load(ROOT / manifest["report_schemas"]["stage_stability"]))
    if value["requested_seconds"] != manifest["policy"]["stage_stability_seconds"]:
        raise ValueError("stage stability report does not cover the required duration")
    return {"path": str(report.relative_to(ROOT)), "sha256": sha256(report),
            "command": evidence, "iterations": value["iterations"],
            "elapsed_seconds": value["elapsed_seconds"]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest-only", action="store_true")
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--artifact-dir", default=str(DEFAULT_ARTIFACTS))
    arguments = parser.parse_args()
    try:
        manifest = load(MANIFEST_PATH)
        validate(manifest, load(SCHEMA_PATH), True)
        if arguments.manifest_only:
            print("PASS Book 9 manifest-only gate: 39 planned tests, 39 active S0-S11 tests")
            return 0
        artifacts = Path(arguments.artifact_dir).resolve()
        profiles = [run_profile(manifest, name, artifacts, arguments.jobs)
                    for name in manifest["profiles"]]
        if not all(profile["passed"] for profile in profiles):
            raise ValueError("one or more Book 9 development profiles failed")
        archive_reports = {
            profile["reports"]["archive_link"]["sha256"] for profile in profiles
            if "archive_link" in profile.get("reports", {})
        }
        if "book09.slice-05-archive-link" in active_tests() and len(archive_reports) != 1:
            raise ValueError("archive/link reports differ across Debug/Release/Sanitize")
        cache_reports = {
            profile["reports"]["cache_incremental"]["sha256"] for profile in profiles
            if "cache_incremental" in profile.get("reports", {})
        }
        if "book09.slice-06-cache-parallel" in active_tests() and len(cache_reports) != 1:
            raise ValueError("cache/incremental reports differ across Debug/Release/Sanitize")
        manifest_reports = {
            profile["reports"]["module_manifest"]["sha256"] for profile in profiles
            if "module_manifest" in profile.get("reports", {})
        }
        if "book09.slice-07-module-manifest" in active_tests() and len(manifest_reports) != 1:
            raise ValueError("module manifest reports differ across Debug/Release/Sanitize")
        resolution_reports = {
            profile["reports"]["module_resolution"]["sha256"] for profile in profiles
            if "module_resolution" in profile.get("reports", {})
        }
        if "book09.slice-08-module-resolution" in active_tests() and len(resolution_reports) != 1:
            raise ValueError("module resolution reports differ across Debug/Release/Sanitize")
        build_cli_reports = {
            profile["reports"]["build_cli"]["sha256"] for profile in profiles
            if "build_cli" in profile.get("reports", {})
        }
        if "book09.slice-09a-build-cli" in active_tests() and len(build_cli_reports) != 1:
            raise ValueError("build CLI reports differ across Debug/Release/Sanitize")
        test_generate_reports = {
            profile["reports"]["test_generate"]["sha256"] for profile in profiles
            if "test_generate" in profile.get("reports", {})
        }
        if "book09.slice-09b-test-generate" in active_tests() and len(test_generate_reports) != 1:
            raise ValueError("test/generate reports differ across Debug/Release/Sanitize")
        for report_name, test_name in [
                ("final_differential", "book09.slice-10-final-differential"),
                ("conformance", "book09.conformance"),
                ("module_differential_final", "book09.module-differential"),
                ("reproducibility", "book09.reproducibility"),
                ("security", "book09.security")]:
            digests = {
                profile["reports"][report_name]["sha256"] for profile in profiles
                if report_name in profile.get("reports", {})
            }
            if test_name in active_tests() and len(digests) != 1:
                raise ValueError(report_name + " reports differ across Debug/Release/Sanitize")
        for report_name, test_name in [
                ("local_production", "book09.slice-11-local-production"),
                ("local_differential", "book09.local-build-differential"),
                ("local_invalidation", "book09.local-build-invalidation"),
                ("consumer_selftest", "book09.consumer-v2-selftest")]:
            digests = {
                profile["reports"][report_name]["sha256"] for profile in profiles
                if report_name in profile.get("reports", {})
            }
            if test_name in active_tests() and len(digests) != 1:
                raise ValueError(report_name + " reports differ across Debug/Release/Sanitize")
        complete = manifest["active_tests"] == expected_tests()
        histories = []
        stage_stability = None
        consumer_manifest = None
        if complete:
            histories = [run_history(name, artifacts) for name in manifest["profiles"]]
            stage_stability = run_stage_stability(manifest, artifacts)
            consumer_path = ROOT / "config" / "quality" / "book-09-book-10-consumer-v2.json"
            consumer = load(consumer_path)
            required = consumer.get("required_before_book_10", [])
            integrated = consumer.get("production_integrated_capabilities", [])
            if (consumer.get("schema_version") != 2 or
                    consumer.get("gate_status") != "ready/book-10" or
                    len(required) != 5 or
                    not all(item in integrated for item in required)):
                raise ValueError("Book 10 consumer v2 is not production-ready")
            consumer_manifest = {
                "path": str(consumer_path.relative_to(ROOT)), "sha256": sha256(consumer_path)}
        report = {
            "schema_version": 2,
            "id": "book-09-final-report-v2" if complete else "book-09-development-report-v2",
            "generated_at": utc_now(),
            "manifest": {
                "path": str(MANIFEST_PATH.relative_to(ROOT)),
                "sha256": sha256(MANIFEST_PATH),
            },
            "profiles": profiles,
            "historical_regressions": histories,
            "stage_stability": stage_stability,
            "consumer_manifest": consumer_manifest,
            "planned_tests": len(manifest["planned_tests"]),
            "active_tests": len(manifest["active_tests"]),
            "production_integrated_capabilities": 7 if complete else 0,
            "book_tag": "book-09-final" if complete else None,
            "gating_passed": complete,
        }
        destination = artifacts / ("report.json" if complete else "development-report.json")
        if complete:
            validate_instance(report, load(ROOT / manifest["report_schemas"]["final_report"]))
        atomic_json(destination, report)
        if complete:
            print("PASS Book 9 final gate v2: all 39 tests active, local production integrated")
            return 0
        inactive = len(manifest["planned_tests"]) - len(manifest["active_tests"])
        print("DEVELOPMENT Book 9 gate: {} planned tests remain inactive".format(inactive),
              file=sys.stderr)
        return 2
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 9 gate: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
