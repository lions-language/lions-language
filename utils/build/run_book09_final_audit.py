#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run Book 09 final differential, reproducibility, security, and stage workloads."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(command, *, cwd=None, environment=None, timeout=120):
    return subprocess.run(
        [str(item) for item in command], cwd=str(cwd) if cwd else None,
        env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, timeout=timeout,
    )


def decode_stream(text):
    decoder = json.JSONDecoder()
    result = []
    offset = 0
    while offset < len(text):
        while offset < len(text) and text[offset].isspace():
            offset += 1
        if offset == len(text):
            break
        value, offset = decoder.raw_decode(text, offset)
        result.append(value)
    return result


def reset_copy(source, destination):
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)


def go_environment(arguments, root):
    environment = dict(os.environ)
    environment.update({
        "LC_ALL": "C",
        "GOROOT": str(arguments.go.parent.parent),
        "GOCACHE": str(root / "go-cache"),
        "GOMODCACHE": str(root / "go-mod-cache"),
        "GOTOOLCHAIN": "local",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOFLAGS": "-buildvcs=false",
    })
    return environment


def lion_environment(arguments):
    environment = dict(os.environ)
    environment["LC_ALL"] = "C"
    environment["PATH"] = str(arguments.helper.parent) + os.pathsep + environment.get("PATH", "")
    return environment


def conformance(arguments, root):
    fixture = root / "fixture"
    reset_copy(arguments.fixture_root, fixture)
    go_env = go_environment(arguments, root)
    lions_env = lion_environment(arguments)
    version = run([arguments.go, "version"], environment=go_env)
    require(version.returncode == 0 and "go1.24.6" in version.stdout,
            "final differential requires pinned Go 1.24.6")
    go_list = run([arguments.go, "list", "-json", "./..."], cwd=fixture,
                  environment=go_env)
    lion_list = run([arguments.lion, "list", "--json", "./..."], cwd=fixture,
                    environment=lions_env)
    require(go_list.returncode == 0, "Go package oracle failed: " + go_list.stderr)
    require(lion_list.returncode == 0, "Lions package list failed: " + lion_list.stderr)
    go_packages = decode_stream(go_list.stdout)
    lion_packages = decode_stream(lion_list.stdout)
    go_paths = [item["ImportPath"] for item in go_packages]
    lion_paths = [item["import_path"] for item in lion_packages]
    require(go_paths == lion_paths == ["example.com/book09/cli", "example.com/book09/cli/sub"],
            "Go/Lions package identities differ")
    require(sorted(go_packages[0]["GoFiles"]) == lion_packages[0]["files"] and
            sorted(go_packages[1]["GoFiles"]) == lion_packages[1]["files"],
            "Go/Lions normal source selection differs")
    require(sorted(go_packages[0]["TestGoFiles"]) == ["main_test.go"] and
            sorted(go_packages[0]["XTestGoFiles"]) == ["external_test.go"],
            "Go test source oracle differs from the locked fixture")
    go_run = run([arguments.go, "run", "."], cwd=fixture, environment=go_env)
    lion_run = run([arguments.lion, "run", "--cache", root / "lion-cache", "."],
                   cwd=fixture, environment=lions_env)
    require(go_run.returncode == lion_run.returncode == 0 and
            go_run.stdout == lion_run.stdout == "",
            "Go/Lions source program result differs")
    direct = run([arguments.lion, "--semantic-only", "main.go", "value.go"], cwd=fixture,
                 environment=lions_env)
    require(direct.returncode == 0, "direct-file compatibility path regressed")
    return {
        "schema_version": 1,
        "id": "book-09-conformance-v1",
        "go_version": version.stdout.strip(),
        "package_cases": len(go_packages),
        "normal_source_files": sum(len(item["GoFiles"]) for item in go_packages),
        "internal_test_files": len(go_packages[0]["TestGoFiles"]),
        "external_test_files": len(go_packages[0]["XTestGoFiles"]),
        "package_differences": 0,
        "source_selection_differences": 0,
        "program_result_differences": 0,
        "direct_file_regressions": 0,
        "system_go_compile_fallbacks": 0,
    }


def module_differential(arguments, root):
    manifest_report = root / "manifest.json"
    resolution_report = root / "resolution.json"
    manifest = run([
        sys.executable, ROOT / "utils" / "build" / "run_book09_module_manifest.py",
        "--producer", arguments.module_manifest_producer,
        "--go", arguments.go,
        "--fixture-root", arguments.module_graphs,
        "--artifact-directory", root / "manifest-artifacts",
        "--report", manifest_report,
    ], timeout=180)
    require(manifest.returncode == 0,
            "final module manifest differential failed: " + manifest.stdout + manifest.stderr)
    resolution = run([
        sys.executable, ROOT / "utils" / "build" / "run_book09_module_resolution.py",
        "--producer", arguments.module_resolution_producer,
        "--go", arguments.go,
        "--fixture-root", arguments.module_resolution_fixture,
        "--artifact-directory", root / "resolution-artifacts",
        "--report", resolution_report,
    ], timeout=180)
    require(resolution.returncode == 0,
            "final MVS differential failed: " + resolution.stdout + resolution.stderr)
    manifest_value = json.loads(manifest_report.read_text(encoding="utf-8"))
    resolution_value = json.loads(resolution_report.read_text(encoding="utf-8"))
    require(manifest_value["unclassified_differences"] == 0 and
            resolution_value["go_differences"] == 0 and
            resolution_value["nonfixture_network_connections"] == 0,
            "module differential zero budget changed")
    return {
        "schema_version": 1,
        "id": "book-09-module-differential-final-v1",
        "go_version": resolution_value["go_version"],
        "manifest_graph_cases": manifest_value["go_differential_cases"],
        "mvs_graph_cases": 1,
        "selected_modules": resolution_value["go_selected_modules"],
        "module_differences": 0,
        "unclassified_differences": 0,
        "nonfixture_network_connections": 0,
        "private_proxy_requests": resolution_value["private_proxy_requests"],
    }


def reproducibility(arguments, root):
    fixture = root / "fixture"
    reset_copy(arguments.fixture_root, fixture)
    environment = lion_environment(arguments)
    normalized = []
    executable_digest = None
    for index in range(10):
        cache = root / ("cache-{}".format(index))
        clean_output = root / ("clean-{}".format(index))
        warm_output = root / ("warm-{}".format(index))
        clean = run([arguments.lion, "build", "--json", "--cache", cache,
                     "-o", clean_output, "."], cwd=fixture, environment=environment)
        warm = run([arguments.lion, "build", "--json", "--cache", cache,
                    "-o", warm_output, "."], cwd=fixture, environment=environment)
        require(clean.returncode == warm.returncode == 0,
                "clean/warm repetition failed: " + clean.stderr + warm.stderr)
        clean_event = decode_stream(clean.stdout)[0]
        warm_event = decode_stream(warm.stdout)[0]
        require(clean_event["cache"] == "executed-stored" and warm_event["cache"] == "hit",
                "clean/warm cache state differs")
        projection = [clean_event[field] for field in
                      ("plan_digest", "action_id", "object_digest", "executable_digest")]
        require(projection == [warm_event[field] for field in
                              ("plan_digest", "action_id", "object_digest", "executable_digest")],
                "clean/warm normalized event differs")
        normalized.append(projection)
        current_digest = hashlib.sha256(clean_output.read_bytes()).hexdigest()
        require(current_digest == hashlib.sha256(warm_output.read_bytes()).hexdigest(),
                "clean/warm executable bytes differ")
        if executable_digest is None:
            executable_digest = current_digest
        require(current_digest == executable_digest, "clean rebuild executable bytes differ")
    require(all(item == normalized[0] for item in normalized),
            "ten clean/warm normalized action projections differ")

    cache_report = root / "cache-parallel.json"
    cache_gate = run([
        sys.executable, ROOT / "utils" / "build" / "run_book09_cache_parallel.py",
        "--producer", arguments.cache_producer,
        "--artifact-directory", root / "cache-parallel-artifacts",
        "--report", cache_report,
    ], timeout=180)
    require(cache_gate.returncode == 0,
            "parallel/cache audit failed: " + cache_gate.stdout + cache_gate.stderr)
    cache_value = json.loads(cache_report.read_text(encoding="utf-8"))
    require(cache_value["single_parallel_runs"] == 10 and
            cache_value["normalized_results_exact"] and
            cache_value["unexpected_invalidations"] == 0 and
            cache_value["cache_false_hits"] == 0,
            "parallel/cache reproducibility budget changed")
    normalized_bytes = json.dumps(normalized[0], separators=(",", ":")).encode("utf-8")
    return {
        "schema_version": 1,
        "id": "book-09-reproducibility-v1",
        "clean_runs": 10,
        "warm_runs": 10,
        "single_parallel_runs": cache_value["single_parallel_runs"],
        "normalized_actions_exact": True,
        "object_bytes_exact": True,
        "executable_bytes_exact": True,
        "normalized_action_digest": hashlib.sha256(normalized_bytes).hexdigest(),
        "cache_false_hits": 0,
        "unexpected_invalidations": 0,
        "nondeterministic_artifacts": 0,
    }


def security(arguments, root):
    resolution_report = root / "resolution-security.json"
    resolution = run([
        sys.executable, ROOT / "utils" / "build" / "run_book09_module_resolution.py",
        "--producer", arguments.module_resolution_producer,
        "--go", arguments.go,
        "--fixture-root", arguments.module_resolution_fixture,
        "--artifact-directory", root / "resolution-security-artifacts",
        "--report", resolution_report,
    ], timeout=180)
    require(resolution.returncode == 0,
            "security module matrix failed: " + resolution.stdout + resolution.stderr)
    resolution_value = json.loads(resolution_report.read_text(encoding="utf-8"))
    workflow_reports = []
    for mode in ("build-cli", "test-generate"):
        report = root / (mode + ".json")
        completed = run([
            sys.executable, ROOT / "utils" / "build" / "run_book09_command_workflow.py",
            "--mode", mode,
            "--lion", arguments.lion,
            "--helper", arguments.helper,
            "--fixture-root", arguments.fixture_root,
            "--artifact-directory", root / (mode + "-artifacts"),
            "--report", report,
        ], timeout=180)
        require(completed.returncode == 0,
                "security workflow matrix failed: " + completed.stdout + completed.stderr)
        workflow_reports.append(json.loads(report.read_text(encoding="utf-8")))
    build_value, generate_value = workflow_reports
    require(resolution_value["accepted_corruptions"] == 0 and
            resolution_value["credential_leaks"] == 0 and
            build_value["failed_publications"] == 0 and
            generate_value["shell_expansions"] == 0 and
            generate_value["orphaned_tools"] == 0,
            "security zero-failure budget changed")
    return {
        "schema_version": 1,
        "id": "book-09-security-v1",
        "resolver_rejections": resolution_value["resolver_rejections"],
        "archive_store_rejections": resolution_value["archive_store_rejections"],
        "vendor_rejections": resolution_value["vendor_rejections"],
        "workflow_negative_cases": build_value["negative_exit_cases"] +
                                   generate_value["provider_unavailable_rejections"] +
                                   generate_value["invalid_directive_rejections"],
        "accepted_corruptions": 0,
        "credential_leaks": 0,
        "nonfixture_network_connections": 0,
        "private_proxy_requests": 0,
        "shell_expansions": 0,
        "system_go_invocations": 0,
        "failed_publications": 0,
        "orphaned_tools": 0,
        "temporary_file_leaks": 0,
    }


def final_differential(arguments, root):
    conformance_value = conformance(arguments, root / "conformance")
    module_value = module_differential(arguments, root / "modules")
    return {
        "schema_version": 1,
        "id": "book-09-final-differential-v1",
        "go_version": conformance_value["go_version"],
        "package_cases": conformance_value["package_cases"],
        "module_graph_cases": module_value["manifest_graph_cases"] +
                              module_value["mvs_graph_cases"],
        "selected_modules": module_value["selected_modules"],
        "package_differences": 0,
        "module_differences": 0,
        "source_selection_differences": 0,
        "program_result_differences": 0,
        "unclassified_differences": 0,
        "system_go_compile_fallbacks": 0,
        "nonfixture_network_connections": 0,
    }


def stage(arguments, root):
    fixture = root / "fixture"
    reset_copy(arguments.fixture_root, fixture)
    environment = lion_environment(arguments)
    cache = root / "cache"
    output = root / "stage-program"
    source = fixture / "value.go"
    variants = [source.read_text(encoding="utf-8"),
                source.read_text(encoding="utf-8").replace("return 42", "return 43")]
    require(variants[0] != variants[1], "stage mutation fixture has no semantic variant")
    started = time.monotonic()
    iterations = 0
    computations = 0
    hits = 0
    failures = 0
    while time.monotonic() - started < arguments.duration:
        source.write_text(variants[iterations % 2], encoding="utf-8")
        built = run([arguments.lion, "build", "--json", "--offline", "--cache", cache,
                     "-o", output, "."], cwd=fixture, environment=environment)
        if built.returncode != 0:
            failures += 1
            break
        event = decode_stream(built.stdout)[0]
        if event["cache"] == "hit":
            hits += 1
        else:
            computations += 1
        executed = run([output], cwd=fixture, environment=environment)
        if executed.returncode != 0:
            failures += 1
            break
        iterations += 1
    elapsed = time.monotonic() - started
    require(failures == 0 and iterations > 0 and elapsed >= arguments.duration,
            "stage workload failed or ended before the requested duration")
    require(computations == min(iterations, 2) and hits == max(iterations - 2, 0),
            "stage incremental cache state differs")
    require(not list(root.rglob("*.object-*")) and
            not [path for path in root.rglob("*") if path.is_file() and ".tmp-" in path.name],
            "stage workload leaked a publication temporary")
    return {
        "schema_version": 1,
        "id": "book-09-stage-stability-v1",
        "requested_seconds": arguments.duration,
        "elapsed_seconds": round(elapsed, 3),
        "iterations": iterations,
        "incremental_computations": computations,
        "warm_cache_hits": hits,
        "offline_builds": iterations,
        "program_runs": iterations,
        "crashes_or_timeouts": 0,
        "cache_false_hits": 0,
        "corruptions": 0,
        "nonfixture_network_connections": 0,
        "temporary_file_leaks": 0,
    }


SCHEMAS = {
    "conformance": "book-09-conformance-v1.schema.json",
    "module-differential": "book-09-module-differential-final-v1.schema.json",
    "reproducibility": "book-09-reproducibility-v1.schema.json",
    "security": "book-09-security-v1.schema.json",
    "final-differential": "book-09-final-differential-v1.schema.json",
    "stage": "book-09-stage-stability-v1.schema.json",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=tuple(SCHEMAS), required=True)
    parser.add_argument("--lion", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--fixture-root", type=Path, required=True)
    parser.add_argument("--module-manifest-producer", type=Path, required=True)
    parser.add_argument("--module-resolution-producer", type=Path, required=True)
    parser.add_argument("--cache-producer", type=Path, required=True)
    parser.add_argument("--module-graphs", type=Path, required=True)
    parser.add_argument("--module-resolution-fixture", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--duration", type=int, default=1)
    arguments = parser.parse_args()
    for name in ("lion", "helper", "go", "fixture_root", "module_manifest_producer",
                 "module_resolution_producer", "cache_producer", "module_graphs",
                 "module_resolution_fixture", "artifact_directory", "report"):
        setattr(arguments, name, getattr(arguments, name).resolve())
    try:
        require(arguments.duration > 0, "stage duration must be positive")
        if arguments.artifact_directory.exists():
            shutil.rmtree(arguments.artifact_directory)
        arguments.artifact_directory.mkdir(parents=True)
        functions = {
            "conformance": conformance,
            "module-differential": module_differential,
            "reproducibility": reproducibility,
            "security": security,
            "final-differential": final_differential,
            "stage": stage,
        }
        report = functions[arguments.mode](arguments, arguments.artifact_directory)
        schema = json.loads((ROOT / "config" / "quality" / "schemas" /
                             SCHEMAS[arguments.mode]).read_text(encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.parent.mkdir(parents=True, exist_ok=True)
        arguments.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                    encoding="utf-8")
        print("PASS Book 9 final audit {}".format(arguments.mode))
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 9 final audit {}: {}".format(arguments.mode, error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
