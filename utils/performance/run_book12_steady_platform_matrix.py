#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run Book 12 MX08 long-steady, tail, counter, and platform rows."""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import resource
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, write_json
from run_book12_expanded_matrix import expand_family, validate_manifest
import run_book12_build_scale_matrix as build_scale


PLAN_ID = "book-12-expanded-matrix-v1"
FAMILY_IDS = (
    "steady-state-tail", "x86-perf-counters", "arm64-replay",
    "numa-local-remote",
)
RUNTIME_FAMILIES = ("scheduler", "channel", "map", "slice", "gc")
IMPLEMENTATIONS = ("lions", "go1.24.6")
PERF_EVENTS = (
    "cycles", "instructions", "branches", "cache-misses",
    "context-switches", "page-faults",
)
DEFAULT_MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"
ARTIFACT_ROOT = REPO_ROOT / "out/book-12-optimization/matrix-expansion-20260909"
BUILDER = REPO_ROOT / "utils/performance/build_book11_core.py"
FROZEN_SOURCE = REPO_ROOT / "tests/Stdlib/Inputs/book10_core_capsules.go"
HANDOFF = REPO_ROOT / "config/performance/book-11-core-input.json"
LIONS_ADAPTER = REPO_ROOT / "tests/Performance/Book11CoreBenchmarkDriver.cpp"
GO_ADAPTER = REPO_ROOT / "tests/Performance/Inputs/book11_core_benchmark_main.go.inc"
STRONG_HIGHER_TARGET = 1.30
STRONG_LOWER_TARGET = 1.0 / STRONG_HIGHER_TARGET
THROUGHPUT_DRIFT_LOW = 0.90
THROUGHPUT_DRIFT_HIGH = 1.10
RSS_DRIFT_LIMIT = 64 * 1024 * 1024
LIVE_HEAP_DRIFT_LIMIT = 16 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise HarnessError(message)


def repository_path(value, label):
    path = Path(value)
    if not path.is_absolute():
        path = REPO_ROOT / path
    resolved = path.resolve()
    try:
        resolved.relative_to(REPO_ROOT.resolve())
    except ValueError:
        raise HarnessError("{} escaped the repository: {}".format(label, resolved))
    return resolved


def reset_owned_directory(path):
    path = Path(path).resolve()
    root = ARTIFACT_ROOT.resolve()
    try:
        relative = path.relative_to(root)
    except ValueError:
        raise HarnessError("artifact directory escaped MX root: " + str(path))
    require(relative.parts, "refusing to replace the matrix artifact root")
    if path.exists():
        shutil.rmtree(str(path))
    path.mkdir(parents=True)


def percentile(values, fraction):
    require(values, "cannot calculate a percentile of no values")
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(math.floor(position))
    high = int(math.ceil(position))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def descriptive(values):
    return {
        "median": statistics.median(values),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
        "p99_9": percentile(values, 0.999),
        "max": max(values),
    }


def ratio_summary(case_id, metric, values):
    require(values and all(math.isfinite(value) and value >= 0 for value in values),
            "{} has invalid ratio samples".format(metric))
    seed = int.from_bytes(hashlib.sha256(
        (case_id + ":" + metric).encode("utf-8")).digest()[:8], "big")
    generator = random.Random(seed)
    bootstrap = [statistics.median(generator.choices(values, k=len(values)))
                 for _ in range(10000)]
    return {
        "median": statistics.median(values),
        "p95": percentile(values, 0.95),
        "ci95_low": percentile(bootstrap, 0.025),
        "ci95_high": percentile(bootstrap, 0.975),
        "bootstrap_resamples": 10000,
        "seed": seed,
    }


def execute(command, environment, cwd=REPO_ROOT, timeout=600):
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(cwd), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False,
    )
    if completed.returncode != 0:
        raise HarnessError("command failed ({}):\n{}{}".format(
            " ".join(str(item) for item in command), completed.stdout,
            completed.stderr))
    return completed


def process_environment(artifact, go):
    environment = os.environ.copy()
    environment.update({
        "LC_ALL": "C", "TZ": "UTC",
        "TMPDIR": str(artifact / "process-tmp"),
    })
    (artifact / "process-tmp").mkdir(exist_ok=True)
    go_environment = environment.copy()
    go_environment.update({
        "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local",
        "GOENV": "off", "GO111MODULE": "on", "CGO_ENABLED": "0",
        "GOPATH": str(artifact / "go-path"),
    })
    return environment, go_environment


def build_runtime_binaries(arguments, artifact, environment):
    binary_root = artifact / "bin"
    binary_root.mkdir()
    common = [
        sys.executable, "-B", BUILDER,
        "--source", FROZEN_SOURCE,
        "--book10-handoff", HANDOFF,
    ]
    lions = binary_root / "lions-production-o2.test"
    go_binary = binary_root / "official-go1.24.6.test"
    lions_command = common + [
        "--variant", "lions", "--output", lions,
        "--producer", arguments.producer,
        "--runtime-library", arguments.runtime_library,
        "--include-root", REPO_ROOT / "include",
        "--clang", arguments.clang,
        "--llvm-objcopy", arguments.llvm_objcopy,
        "--llvm-readobj", arguments.llvm_readobj,
    ]
    go_command = common + [
        "--variant", "go", "--output", go_binary, "--go", arguments.go,
    ]
    built = {}
    for implementation, command in (("lions", lions_command),
                                    ("go1.24.6", go_command)):
        completed = execute(command, environment, timeout=300)
        line = next((item[6:] for item in completed.stdout.splitlines()
                     if item.startswith("BUILT ")), "")
        require(line, implementation + " builder emitted no identity")
        built[implementation] = json.loads(line)
    for implementation, path in (("lions", lions), ("go1.24.6", go_binary)):
        completed = execute([path, "correctness"], environment, timeout=60)
        require(completed.stdout.strip() ==
                "CAPSULE 257923704 294155693 599423733 446496" and
                completed.stderr == "", implementation + " correctness changed")
    return {"lions": lions, "go1.24.6": go_binary}, built


RUNTIME_OBSERVATION_KEYS = {
    "schema_id", "implementation", "family", "duration_requested_seconds",
    "elapsed_ns", "minimum_windows", "window_count", "batch_size",
    "operations", "oracle_failures", "rolling_checksum", "cpu_ns",
    "window_elapsed_ns", "window_operations", "window_end_ns",
    "rss_samples_bytes", "live_heap_samples_bytes",
}


def validate_observation(observation, implementation, family, duration,
                         minimum_windows):
    require(isinstance(observation, dict) and
            RUNTIME_OBSERVATION_KEYS <= set(observation),
            implementation + " observation keys changed")
    require(observation["schema_id"] in (
        "lions.performance.book-12-steady-runtime-observation.v1",
        "lions.performance.book-12-steady-process-observation.v1",
    ), implementation + " observation schema changed")
    require(observation["implementation"] == implementation and
            observation["family"] == family,
            implementation + " observation identity changed")
    require(observation["duration_requested_seconds"] == duration and
            observation["minimum_windows"] == minimum_windows,
            implementation + " sampling request changed")
    count = observation["window_count"]
    require(isinstance(count, int) and count >= minimum_windows and
            count == len(observation["window_elapsed_ns"]) ==
            len(observation["window_operations"]) ==
            len(observation["window_end_ns"]),
            implementation + " window inventory changed")
    require(observation["elapsed_ns"] >= duration * 1000000000 and
            observation["operations"] == sum(observation["window_operations"]) and
            observation["oracle_failures"] == 0 and
            all(isinstance(value, int) and value > 0
                for value in observation["window_elapsed_ns"]) and
            all(isinstance(value, int) and value > 0
                for value in observation["window_operations"]),
            implementation + " failed duration/work/oracle requirements")
    require(len(observation["rss_samples_bytes"]) >= 2 and
            len(observation["live_heap_samples_bytes"]) >= 2,
            implementation + " drift samples are incomplete")
    return observation


def run_runtime_observation(binary, implementation, family, duration,
                            minimum_windows, environment):
    completed = execute(
        [binary, "steady", family, str(duration), str(minimum_windows)],
        environment, timeout=max(600, duration * 5),
    )
    require(completed.stderr == "", implementation + " emitted steady stderr")
    try:
        observation = json.loads(completed.stdout)
    except ValueError:
        raise HarnessError(implementation + " emitted non-JSON steady output")
    return validate_observation(
        observation, implementation, family, duration, minimum_windows)


def process_observation(implementation, family, duration, minimum_windows,
                        elapsed_ns, cpu_ns, windows, end_ns, rss_samples,
                        oracle_failures, checksum, scope, evidence):
    observation = {
        "schema_id": "lions.performance.book-12-steady-process-observation.v1",
        "implementation": implementation, "family": family,
        "duration_requested_seconds": duration, "elapsed_ns": elapsed_ns,
        "minimum_windows": minimum_windows, "window_count": len(windows),
        "batch_size": 1, "operations": len(windows),
        "oracle_failures": oracle_failures, "rolling_checksum": checksum,
        "cpu_ns": cpu_ns,
        "window_elapsed_ns": windows,
        "window_operations": [1] * len(windows),
        "window_end_ns": end_ns,
        "rss_samples_bytes": rss_samples,
        # Each compiler/application is a fresh process. At every process
        # boundary its live heap is gone, so the cross-window live set is zero.
        "live_heap_samples_bytes": [0, 0],
        "live_heap_scope": "fresh-process-boundary-reset",
        "process_scope": scope,
        "evidence": evidence,
    }
    return validate_observation(
        observation, implementation, family, duration, minimum_windows)


def run_build_observation(arguments, artifact, implementation, duration,
                          minimum_windows, base_environment, go_environment):
    root = artifact / "work" / "build" / implementation
    fixture = root / "fixture"
    build_scale.generate_graph(fixture, 50, "wide", False,
                               "mx08-steady-build-v1")
    source_digest = build_scale.tree_sha256(fixture)
    cache = root / "cache"
    output = root / "application"
    compiler_tmp = root / "compiler-tmp"
    compiler_tmp.mkdir(parents=True)
    environment = (base_environment if implementation == "lions"
                   else go_environment).copy()
    environment["TMPDIR"] = str(compiler_tmp)
    metrics_path = root / "resource.json"
    if implementation == "lions":
        record, _ = build_scale.lions_build(
            arguments.lion, fixture, cache, output, environment, metrics_path,
            50, linker=arguments.linker)
        build_scale.validate_lions_edit(record, "clean", 50)
        expected_digest = record["executable_digest"]
        require(expected_digest == file_sha256(output),
                "Lions warm build output digest changed")
    else:
        _, _ = build_scale.go_build(
            arguments.go, fixture, cache, output, environment, metrics_path)
        expected_digest = file_sha256(output)
    build_scale.run_executable(output, fixture, environment)

    windows = []
    end_ns = []
    rss_samples = []
    cpu_ns = 0
    oracle_failures = 0
    checksum = 0
    started = time.monotonic_ns()
    deadline = started + duration * 1000000000
    while time.monotonic_ns() < deadline or len(windows) < minimum_windows:
        if implementation == "lions":
            record, metrics = build_scale.lions_build(
                arguments.lion, fixture, cache, output, environment,
                metrics_path, 50, linker=arguments.linker)
            if (set(build_scale.action_vector(record).values()) != {"hit"} or
                    record.get("link_cache") != "hit" or
                    record.get("executable_digest") != expected_digest):
                oracle_failures += 1
            digest = record.get("executable_digest", "")
        else:
            _, metrics = build_scale.go_build(
                arguments.go, fixture, cache, output, environment, metrics_path)
            digest = file_sha256(output)
            if digest != expected_digest:
                oracle_failures += 1
        windows.append(metrics["wall_ns"])
        end_ns.append(time.monotonic_ns() - started)
        rss_samples.append(metrics["max_rss_bytes"])
        cpu_ns += metrics["cpu_ns"]
        checksum = (checksum * 1009 + int(digest[:16] or "0", 16)) % 1000000007
    elapsed_ns = time.monotonic_ns() - started
    build_scale.run_executable(output, fixture, environment)
    leaks = build_scale.temporary_cache_files(cache)
    require(not leaks, implementation + " steady build left cache temporary files")
    if metrics_path.exists():
        metrics_path.unlink()
    return process_observation(
        implementation, "build", duration, minimum_windows, elapsed_ns,
        cpu_ns, windows, end_ns, rss_samples, oracle_failures, checksum,
        "50-package-wide-nongeneric-exact-hit-fresh-compiler-process",
        {
            "source_tree_sha256": source_digest,
            "executable_sha256": expected_digest,
            "packages": 50, "topology": "wide", "edit": "exact",
            "cache_false_hits": 0, "temporary_cache_leaks": 0,
        },
    )


def wait4_process(command, environment):
    started = time.monotonic_ns()
    process = subprocess.Popen(
        [str(item) for item in command], cwd=str(REPO_ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
    )
    pid, status, usage = os.wait4(process.pid, 0)
    require(pid == process.pid, "wait4 returned an unexpected process")
    stdout = process.stdout.read()
    stderr = process.stderr.read()
    process.stdout.close()
    process.stderr.close()
    if os.WIFEXITED(status):
        returncode = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        returncode = -os.WTERMSIG(status)
    else:
        returncode = -255
    return {
        "returncode": returncode, "stdout": stdout, "stderr": stderr,
        "wall_ns": time.monotonic_ns() - started,
        "cpu_ns": int((usage.ru_utime + usage.ru_stime) * 1000000000),
        "max_rss_bytes": int(usage.ru_maxrss) * 1024,
    }


def run_startup_observation(binary, implementation, duration,
                            minimum_windows, environment):
    expected = "CAPSULE 257923704 294155693 599423733 446496\n"
    windows = []
    end_ns = []
    rss_samples = []
    cpu_ns = 0
    oracle_failures = 0
    checksum = 0
    started = time.monotonic_ns()
    deadline = started + duration * 1000000000
    while time.monotonic_ns() < deadline or len(windows) < minimum_windows:
        observed = wait4_process([binary, "correctness"], environment)
        if (observed["returncode"] != 0 or observed["stdout"] != expected or
                observed["stderr"] != ""):
            oracle_failures += 1
        windows.append(observed["wall_ns"])
        end_ns.append(time.monotonic_ns() - started)
        rss_samples.append(observed["max_rss_bytes"])
        cpu_ns += observed["cpu_ns"]
        checksum = (checksum * 1009 + 1092026) % 1000000007
    elapsed_ns = time.monotonic_ns() - started
    return process_observation(
        implementation, "startup", duration, minimum_windows, elapsed_ns,
        cpu_ns, windows, end_ns, rss_samples, oracle_failures, checksum,
        "fresh-process-exec-to-correctness-completion",
        {"expected_stdout": expected.strip(), "fresh_processes": len(windows)},
    )


def aggregate_windows(observation, groups):
    count = observation["window_count"]
    require(count >= groups, "raw windows cannot fill aggregate samples")
    aggregates = []
    prior_end = 0
    for group in range(groups):
        begin = group * count // groups
        end = (group + 1) * count // groups
        require(end > begin, "aggregate window is empty")
        values = [
            observation["window_elapsed_ns"][index] /
            observation["window_operations"][index]
            for index in range(begin, end)
        ]
        operations = sum(observation["window_operations"][begin:end])
        group_end = observation["window_end_ns"][end - 1]
        wall_ns = max(1, group_end - prior_end)
        prior_end = group_end
        aggregates.append({
            "raw_window_begin": begin, "raw_window_end": end,
            "operations": operations, "wall_ns": wall_ns,
            "throughput_op_s": operations * 1000000000.0 / wall_ns,
            "p99_9_ns": percentile(values, 0.999), "max_ns": max(values),
        })
    return aggregates


def implementation_metrics(observation, aggregates):
    per_operation = [
        elapsed / operations for elapsed, operations in zip(
            observation["window_elapsed_ns"], observation["window_operations"])
    ]
    midpoint = observation["elapsed_ns"] / 2.0
    half_operations = [0.0, 0.0]
    prior_end = 0.0
    for elapsed, operations, end in zip(
            observation["window_elapsed_ns"], observation["window_operations"],
            observation["window_end_ns"]):
        start = max(prior_end, end - elapsed)
        prior_end = end
        first_overlap = max(0.0, min(float(end), midpoint) - start)
        second_overlap = max(0.0, float(end) - max(start, midpoint))
        denominator = first_overlap + second_overlap
        if denominator > 0:
            half_operations[0] += operations * first_overlap / denominator
            half_operations[1] += operations * second_overlap / denominator
    first_throughput = half_operations[0] * 1000000000.0 / midpoint
    second_throughput = half_operations[1] * 1000000000.0 / midpoint
    rss = observation["rss_samples_bytes"]
    heap = observation["live_heap_samples_bytes"]
    return {
        "elapsed_ns": observation["elapsed_ns"],
        "raw_windows": observation["window_count"],
        "aggregate_windows": len(aggregates),
        "operations": observation["operations"],
        "throughput_op_s": observation["operations"] * 1000000000.0 /
                           observation["elapsed_ns"],
        "first_half_throughput_op_s": first_throughput,
        "second_half_throughput_op_s": second_throughput,
        "second_over_first_throughput": second_throughput / first_throughput,
        "window_ns_per_op": descriptive(per_operation),
        "p99_9_ns": percentile(per_operation, 0.999),
        "max_ns": max(per_operation),
        "cpu_ns": observation["cpu_ns"],
        "rss_start_bytes": rss[0], "rss_end_bytes": rss[-1],
        "rss_peak_bytes": max(rss), "rss_drift_bytes": rss[-1] - rss[0],
        "live_heap_start_bytes": heap[0], "live_heap_end_bytes": heap[-1],
        "live_heap_peak_bytes": max(heap),
        "live_heap_drift_bytes": heap[-1] - heap[0],
    }


def measured_result(case, observations, aggregate_groups, smoke):
    aggregates = {
        implementation: aggregate_windows(observations[implementation],
                                          aggregate_groups)
        for implementation in IMPLEMENTATIONS
    }
    metrics = {
        implementation: implementation_metrics(
            observations[implementation], aggregates[implementation])
        for implementation in IMPLEMENTATIONS
    }
    ratios = {}
    for metric in ("throughput_op_s", "p99_9_ns", "max_ns"):
        samples = [
            lions[metric] / go[metric]
            for lions, go in zip(aggregates["lions"], aggregates["go1.24.6"])
        ]
        ratios[metric] = ratio_summary(case["id"], metric, samples)
    stability = {
        implementation: {
            "throughput_within_ten_percent":
                THROUGHPUT_DRIFT_LOW <=
                metrics[implementation]["second_over_first_throughput"] <=
                THROUGHPUT_DRIFT_HIGH,
            "rss_drift_within_64_mib":
                abs(metrics[implementation]["rss_drift_bytes"]) <= RSS_DRIFT_LIMIT,
            "live_heap_drift_within_16_mib":
                abs(metrics[implementation]["live_heap_drift_bytes"]) <=
                LIVE_HEAP_DRIFT_LIMIT,
        }
        for implementation in IMPLEMENTATIONS
    }
    strong = {
        "throughput_ci95_low_at_least_1_30":
            ratios["throughput_op_s"]["ci95_low"] >= STRONG_HIGHER_TARGET,
        "p99_9_ci95_high_at_most_1_over_1_30":
            ratios["p99_9_ns"]["ci95_high"] <= STRONG_LOWER_TARGET,
        "max_ci95_high_at_most_1_over_1_30":
            ratios["max_ns"]["ci95_high"] <= STRONG_LOWER_TARGET,
    }
    failures = [name for name, passed in strong.items() if not passed]
    for implementation in IMPLEMENTATIONS:
        failures.extend(
            implementation + ":" + name
            for name, passed in stability[implementation].items() if not passed)
    if smoke:
        status = "diagnostic"
        reason = "non-contract short-duration runner validation"
    else:
        status = "pass" if not failures else "measured-fail"
        reason = "" if not failures else "failed: " + ",".join(failures)
    return {
        "schema_id": "lions.performance.book-12-steady-tail-case.v1",
        "schema_version": 1, "case_id": case["id"],
        "family": case["family"], "dimensions": case["dimensions"],
        "classification": "shared-host-trend",
        "status": status, "reason": reason,
        "sampling_contract": {
            "duration_seconds": observations["lions"]["duration_requested_seconds"],
            "minimum_raw_windows": observations["lions"]["minimum_windows"],
            "aggregate_windows": aggregate_groups,
            "duration_and_window_floor_both_required": True,
        },
        "metrics": metrics, "lions_over_go": ratios,
        "strong_target": {
            "higher_is_better": STRONG_HIGHER_TARGET,
            "lower_is_better": STRONG_LOWER_TARGET,
            "assessments": strong,
        },
        "stability_guards": stability,
        "failed_assessments": failures,
        "observations": observations,
        "performance_conclusion": False,
    }


def run_perf_probe(artifact, environment):
    perf = shutil.which("perf")
    output = artifact / "perf-capability.csv"
    require(perf, "perf executable is unavailable")
    command = [
        perf, "stat", "-x,", "-o", output, "-e", ",".join(PERF_EVENTS),
        "--", "/bin/true",
    ]
    completed = subprocess.run(
        command, cwd=str(REPO_ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=30, check=False,
    )
    require(output.is_file(), "perf produced no capability output")
    raw = output.read_text(encoding="utf-8")
    support = {event: False for event in PERF_EVENTS}
    observed = {}
    for line in raw.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(",")
        if len(fields) < 3:
            continue
        event = fields[2].strip().split(":", 1)[0]
        if event in support:
            value = fields[0].strip()
            support[event] = not value.startswith("<")
            observed[event] = value
    require(set(observed) == set(PERF_EVENTS),
            "perf capability output omitted requested events")
    return {
        "argv": [str(item) for item in command],
        "returncode": completed.returncode,
        "stdout": completed.stdout, "stderr": completed.stderr,
        "raw_path": str(output.relative_to(REPO_ROOT)),
        "raw_sha256": file_sha256(output),
        "events": {event: {"supported": support[event],
                           "observed": observed[event]}
                   for event in PERF_EVENTS},
        "complete_event_group": all(support.values()),
    }


def case_slug(case_id):
    return case_id.replace("/", "__").replace(",", "__").replace("=", "-")


def deferred_result(case, reason, evidence):
    return {
        "schema_id": "lions.performance.book-12-platform-replay-case.v1",
        "schema_version": 1, "case_id": case["id"],
        "family": case["family"], "dimensions": case["dimensions"],
        "classification": "capability-deferred",
        "status": "deferred", "reason": reason,
        "evidence": evidence, "performance_conclusion": False,
    }


def selected_cases(manifest, case_ids):
    families = [family for family in manifest["families"]
                if family["id"] in FAMILY_IDS]
    require([family["id"] for family in families] == list(FAMILY_IDS),
            "MX08 families are missing or reordered")
    cases = []
    for family in families:
        cases.extend(expand_family(family))
    if case_ids:
        wanted = set(case_ids)
        cases = [case for case in cases if case["id"] in wanted]
        require(len(cases) == len(wanted), "one or more selected cases are unknown")
    return cases


def record_result(artifact, case, result, ledger, summaries):
    path = artifact / "cases" / (case_slug(case["id"]) + ".json")
    write_json(path, result)
    ledger.append({
        "case_id": case["id"], "status": result["status"],
        "reason": result["reason"],
        "result_path": str(path.relative_to(REPO_ROOT)),
    })
    summary = {
        "case_id": case["id"], "family": case["family"],
        "status": result["status"], "reason": result["reason"],
    }
    if "lions_over_go" in result:
        for metric, values in result["lions_over_go"].items():
            summary[metric + "_ratio_median"] = values["median"]
            summary[metric + "_ratio_ci95_low"] = values["ci95_low"]
            summary[metric + "_ratio_ci95_high"] = values["ci95_high"]
    summaries.append(summary)


def replay_command(case_id, arguments):
    replay_root = ARTIFACT_ROOT / "MX08/replay" / case_slug(case_id)
    return [
        sys.executable, "-B", str(Path(__file__).resolve()),
        "--case-id", case_id,
        "--lion", str(arguments.lion), "--go", str(arguments.go),
        "--linker", str(arguments.linker),
        "--producer", str(arguments.producer),
        "--runtime-library", str(arguments.runtime_library),
        "--clang", str(arguments.clang),
        "--llvm-objcopy", str(arguments.llvm_objcopy),
        "--llvm-readobj", str(arguments.llvm_readobj),
        "--artifact-directory", str(replay_root),
        "--report", str(replay_root / "report.json"),
        "--results-ledger", str(replay_root / "results.json"),
    ]


def main_run(arguments):
    manifest_path = repository_path(arguments.manifest, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    cases = selected_cases(manifest, arguments.case_id)
    artifact = repository_path(arguments.artifact_directory, "artifact directory")
    reset_owned_directory(artifact)
    (artifact / "cases").mkdir()
    report_path = repository_path(arguments.report, "report")
    ledger_path = repository_path(arguments.results_ledger, "results ledger")
    require(report_path.parent == artifact and ledger_path.parent == artifact,
            "report/results ledger must be direct artifact children")
    arguments.go = Path(arguments.go).resolve()
    require(arguments.go.is_file(), "go is missing")
    for name in ("lion", "linker", "producer", "runtime_library",
                 "clang", "llvm_objcopy", "llvm_readobj"):
        path = repository_path(getattr(arguments, name), name)
        require(path.is_file(), name + " is missing")
        setattr(arguments, name, path)
    base_environment, go_environment = process_environment(artifact, arguments.go)
    version = execute([arguments.go, "version"], go_environment).stdout.strip()
    require("go1.24.6" in version, "unexpected Go baseline: " + version)
    binaries, build_identities = build_runtime_binaries(
        arguments, artifact, base_environment)

    duration = arguments.duration_seconds
    minimum_windows = arguments.minimum_windows
    smoke = arguments.allow_short_smoke
    require(duration >= 60 or smoke,
            "contract runs require at least 60 seconds")
    require(minimum_windows >= 1000 or smoke,
            "contract runs require at least 1000 raw windows")
    require(arguments.aggregate_windows >= 15,
            "at least 15 aggregate windows are required")
    ledger = []
    summaries = []
    observations_by_family = {}

    steady_cases = [case for case in cases
                    if case["family"] == "steady-state-tail"]
    for case in steady_cases:
        family = case["dimensions"]["family"]
        print("RUN MX08 steady family={} duration={}s windows>={}".format(
            family, duration, minimum_windows), flush=True)
        observations = {}
        order = list(IMPLEMENTATIONS)
        random.Random(0xB0120800 + sum(ord(value) for value in family)).shuffle(order)
        for implementation in order:
            environment = (base_environment if implementation == "lions"
                           else go_environment)
            if family in RUNTIME_FAMILIES:
                observation = run_runtime_observation(
                    binaries[implementation], implementation, family,
                    duration, minimum_windows, environment)
            elif family == "build":
                observation = run_build_observation(
                    arguments, artifact, implementation, duration,
                    minimum_windows, base_environment, go_environment)
            else:
                observation = run_startup_observation(
                    binaries[implementation], implementation, duration,
                    minimum_windows, environment)
            observations[implementation] = observation
            print("PASS MX08 {} {} elapsed={:.3f}s raw-windows={}".format(
                family, implementation, observation["elapsed_ns"] / 1.0e9,
                observation["window_count"]), flush=True)
        observations_by_family[family] = observations
        result = measured_result(
            case, observations, arguments.aggregate_windows, smoke)
        record_result(artifact, case, result, ledger, summaries)

    perf_probe = run_perf_probe(artifact, base_environment)
    perf_cases = [case for case in cases
                  if case["family"] == "x86-perf-counters"]
    for case in perf_cases:
        require(not perf_probe["complete_event_group"],
                "complete PMU support requires the measured counter replay path")
        result = deferred_result(
            case, "deferred-hardware-pmu-unavailable: the complete six-event "
                  "group is required; one or more hardware events are not supported",
            {
                "host_machine": platform.machine(),
                "perf_probe": perf_probe,
                "minimum_replay_samples": case["min_samples"],
                "replay_argv": replay_command(case["id"], arguments),
            })
        record_result(artifact, case, result, ledger, summaries)

    arm_cases = [case for case in cases if case["family"] == "arm64-replay"]
    for case in arm_cases:
        result = deferred_result(
            case, "current host is x86_64; native ARM64 reference runner required",
            {
                "observed_machine": platform.machine(),
                "required_machine": "aarch64-native-reference-runner",
                "minimum_replay_samples": case["min_samples"],
                "replay_argv": replay_command(case["id"], arguments),
                "simulation_accepted": False,
            })
        record_result(artifact, case, result, ledger, summaries)

    node_root = Path("/sys/devices/system/node")
    numa_nodes = sorted(path.name for path in node_root.glob("node*")
                        if path.name[4:].isdigit()) if node_root.is_dir() else []
    numa_cases = [case for case in cases
                  if case["family"] == "numa-local-remote"]
    for case in numa_cases:
        result = deferred_result(
            case, "registered multi-node NUMA reference runner and explicit "
                  "CPU/memory binding policy are required",
            {
                "observed_nodes": numa_nodes,
                "registered_reference_runner": False,
                "required_binding": {
                    "local": "CPU and memory on the same NUMA node",
                    "remote": "CPU and memory on different NUMA nodes",
                },
                "minimum_replay_samples": case["min_samples"],
                "replay_argv": replay_command(case["id"], arguments),
                "unbound_data_accepted": False,
            })
        record_result(artifact, case, result, ledger, summaries)

    replay_manifest = {
        "schema_id": "lions.performance.book-12-mx08-platform-replay.v1",
        "schema_version": 1, "plan_id": PLAN_ID,
        "manifest_sha256": file_sha256(manifest_path),
        "x86_perf": perf_probe,
        "arm64": {"required": "native aarch64 reference runner",
                  "simulation_accepted": False},
        "numa": {"required": "registered multi-node runner plus CPU/memory binding",
                 "unbound_data_accepted": False},
    }
    write_json(artifact / "platform-replay.json", replay_manifest)
    work = artifact / "work"
    if work.exists():
        shutil.rmtree(str(work))
    process_tmp = artifact / "process-tmp"
    if process_tmp.exists():
        shutil.rmtree(str(process_tmp))
    for intermediate in (artifact / "build-lions", artifact / "build-go",
                         artifact / "go-path"):
        if intermediate.exists():
            shutil.rmtree(str(intermediate))

    report = {
        "schema_id": "lions.performance.book-12-steady-platform-matrix.v1",
        "schema_version": 1, "plan_id": PLAN_ID,
        "manifest_sha256": file_sha256(manifest_path),
        "families": list(FAMILY_IDS),
        "classification": "shared-host-trend-with-platform-deferred-rows",
        "selected_case_count": len(cases), "completed_case_count": len(ledger),
        "sampling_contract": {
            "duration_seconds": duration,
            "minimum_raw_windows": minimum_windows,
            "aggregate_windows": arguments.aggregate_windows,
            "contract_run": not smoke,
        },
        "summaries": summaries,
        "environment": {
            "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(), "go_version": version,
            "go_sha256": file_sha256(arguments.go),
            "lion_sha256": file_sha256(arguments.lion),
            "linker_sha256": file_sha256(arguments.linker),
            "runtime_sha256": file_sha256(arguments.runtime_library),
            "producer_sha256": file_sha256(arguments.producer),
            "runner_sha256": file_sha256(Path(__file__).resolve()),
            "lions_adapter_sha256": file_sha256(LIONS_ADAPTER),
            "go_adapter_sha256": file_sha256(GO_ADAPTER),
            "binary_build_identities": build_identities,
        },
        "platform_replay_sha256": file_sha256(artifact / "platform-replay.json"),
        "correctness_mismatches": 0,
        "performance_conclusion": False,
    }
    write_json(report_path, report)
    write_json(ledger_path, {
        "schema_id": "lions.performance.book-12-expanded-results.v1",
        "schema_version": 1,
        "manifest_sha256": file_sha256(manifest_path),
        "results": ledger,
    })
    counts = {status: sum(item["status"] == status for item in summaries)
              for status in ("pass", "measured-fail", "diagnostic", "deferred")}
    print("PASS Book 12 MX08 matrix: selected={} completed={} pass={} "
          "measured-fail={} diagnostic={} deferred={}".format(
              len(cases), len(ledger), counts["pass"], counts["measured-fail"],
              counts["diagnostic"], counts["deferred"]))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--describe", action="store_true")
    parser.add_argument("--lion")
    parser.add_argument("--go")
    parser.add_argument("--linker")
    parser.add_argument("--producer")
    parser.add_argument("--runtime-library")
    parser.add_argument("--clang")
    parser.add_argument("--llvm-objcopy")
    parser.add_argument("--llvm-readobj")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--artifact-directory")
    parser.add_argument("--report")
    parser.add_argument("--results-ledger")
    parser.add_argument("--duration-seconds", type=int, default=60)
    parser.add_argument("--minimum-windows", type=int, default=1000)
    parser.add_argument("--aggregate-windows", type=int, default=15)
    parser.add_argument("--allow-short-smoke", action="store_true")
    parser.add_argument("--case-id", action="append")
    return parser.parse_args()


def main():
    arguments = parse_args()
    if arguments.describe:
        print(json.dumps({"plan_id": PLAN_ID, "families": list(FAMILY_IDS)},
                         sort_keys=True))
        return 0
    try:
        for name in ("lion", "go", "linker", "producer", "runtime_library",
                     "clang", "llvm_objcopy", "llvm_readobj",
                     "artifact_directory", "report", "results_ledger"):
            require(getattr(arguments, name) is not None,
                    "--{} is required".format(name.replace("_", "-")))
        require(arguments.duration_seconds > 0 and
                arguments.minimum_windows > 0,
                "duration/windows must be positive")
        main_run(arguments)
        return 0
    except (HarnessError, OSError, ValueError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as error:
        print("FAIL Book 12 MX08 steady/platform matrix: " + str(error),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
