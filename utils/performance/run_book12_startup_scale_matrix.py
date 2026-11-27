#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the Book 12 MX07 warm-startup scale matrix and cold replay inventory."""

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
import struct
import subprocess
import sys
import time
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, write_json
from run_book12_expanded_matrix import expand_family, validate_manifest


PLAN_ID = "book-12-expanded-matrix-v1"
FAMILY_IDS = ("startup-scale-warm", "startup-scale-cold-cache")
DEFAULT_MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"
ARTIFACT_ROOT = REPO_ROOT / "out/book-12-optimization/matrix-expansion-20260909"
DRIVER = REPO_ROOT / "tests/Performance/Book12StartupScaleDriver.cpp"
GO_SOURCE = REPO_ROOT / "tests/Performance/Inputs/book12_startup_scale.go"
METADATA_SITES = {"small": 8, "medium": 256, "large": 4096}
PHASE_KEYS = (
    "runtime-init-ns", "metadata-acquire-ns", "metadata-parse-ns",
    "metadata-correlate-ns", "address-patch-ns", "module-register-ns",
    "workload-ns", "cleanup-ns",
)
GO_NAME = "go1.24.6"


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


def reset_owned_directory(path, root):
    path = Path(path).resolve()
    root = Path(root).resolve()
    try:
        relative = path.relative_to(root)
    except ValueError:
        raise HarnessError("owned directory escaped {}: {}".format(root, path))
    require(relative.parts, "refusing to replace the artifact root")
    if path.exists():
        shutil.rmtree(str(path))
    path.mkdir(parents=True)


def percentile(values, fraction):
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
        "max": max(values),
    }


def ratio_summary(case_id, metric, values):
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


def align(value, alignment):
    return value + b"\0" * ((alignment - len(value) % alignment) % alignment)


def physical_metadata(sites):
    output = bytearray(struct.pack("<BBHIII", 3, 0, 0, 1, 0, sites))
    output.extend(struct.pack("<QQQ", 0x1000, 64, sites))
    for index in range(sites):
        patchpoint = 0x7000000000000001 + index
        output.extend(struct.pack("<QIHH", patchpoint, 0x24, 0, 3))
        output.extend(struct.pack("<BBHHHi", 1, 0, 8, 3, 0, 0))
        output.extend(struct.pack("<BBHHHi", 3, 0, 8, 6, 0, -16))
        output.extend(struct.pack("<BBHHHi", 2, 0, 8, 6, 0, -32))
        output[:] = align(bytes(output), 8)
        output.extend(struct.pack("<HHHBB", 0, 1, 3, 0, 8))
        output[:] = align(bytes(output), 8)
    require(len(output) == 40 + sites * 64,
            "generated physical metadata shape changed")
    return bytes(output)


def semantic_metadata(sites):
    output = bytearray(struct.pack(
        "<QIHHII", 0x4c494f4e53474337, 0, 24, 32, sites, sites * 2))
    for index in range(sites):
        output.extend(struct.pack(
            "<QQIIII", 0x7000000000000001 + index, 0x70000001 + index,
            index + 1, 2, index * 2, 0))
    for _ in range(sites):
        output.extend(struct.pack("<IIHHBBH", 1, 0, 0, 0xffff, 0, 0, 0))
        output.extend(struct.pack("<IIHHBBH", 2, 3, 1, 2, 1, 0, 0))
    require(len(output) == 24 + sites * 64,
            "generated semantic metadata shape changed")
    return bytes(output)


def resource_wrapper(arguments):
    separator = arguments.index("--")
    require(separator == 4 and len(arguments) > separator + 1,
            "invalid process resource wrapper invocation")
    metrics_path = Path(arguments[1])
    working_directory = Path(arguments[3])
    started = time.monotonic_ns()
    completed = subprocess.run(arguments[separator + 1:],
                               cwd=str(working_directory), check=False)
    wall_ns = time.monotonic_ns() - started
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    write_json(metrics_path, {
        "schema_id": "lions.performance.process-resource-usage.v1",
        "schema_version": 1,
        "wall_ns": wall_ns,
        "cpu_ns": int((usage.ru_utime + usage.ru_stime) * 1.0e9),
        "max_rss_bytes": int(usage.ru_maxrss) * 1024,
    })
    return completed.returncode


def execute(command, cwd, environment, timeout=300, metrics_path=None,
            expect_success=True):
    argv = [str(item) for item in command]
    if metrics_path is not None:
        metrics_path.parent.mkdir(parents=True, exist_ok=True)
        argv = [sys.executable, "-B", str(Path(__file__).resolve()),
                "--resource-wrapper", str(metrics_path), "--cwd", str(cwd),
                "--"] + argv
    completed = subprocess.run(
        argv, cwd=str(REPO_ROOT if metrics_path is not None else cwd),
        env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, timeout=timeout, check=False,
    )
    if expect_success and completed.returncode != 0:
        raise HarnessError("command failed ({}):\n{}{}".format(
            " ".join(argv), completed.stdout, completed.stderr))
    metrics = None
    if metrics_path is not None:
        metrics = load_json(metrics_path)
        require(metrics.get("schema_id") ==
                "lions.performance.process-resource-usage.v1",
                "startup process metrics are incomplete")
        metrics_path.unlink()
    return completed, metrics


def write_bytes(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)


def write_text(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def prepare_binaries(arguments, artifact, environment, go_environment):
    setup = artifact / "setup"
    setup.mkdir()
    result = {}
    for metadata, sites in METADATA_SITES.items():
        root = setup / metadata
        root.mkdir()
        physical = root / "physical.bin"
        semantic = root / "semantic.bin"
        write_bytes(physical, physical_metadata(sites))
        write_bytes(semantic, semantic_metadata(sites))
        assembly = root / "metadata.S"
        write_text(assembly,
                   ".section lions_llvm_stackmaps_v0,\"a\",@progbits\n"
                   ".balign 8\n.incbin \"{}\"\n"
                   ".section lions_semantic_stackmaps_v0,\"a\",@progbits\n"
                   ".balign 8\n.incbin \"{}\"\n".format(
                       physical.as_posix(), semantic.as_posix()))
        metadata_object = root / "metadata.o"
        execute([arguments.clang, "-c", assembly, "-o", metadata_object],
                REPO_ROOT, environment)
        lions_binary = root / "lions-startup"
        execute([
            arguments.clang, "-std=c++17", "-O2", "-DNDEBUG", "-fuse-ld=lld",
            "-Wl,--build-id=none", "-no-pie", "-fno-exceptions", "-fno-rtti",
            "-I", REPO_ROOT / "include", DRIVER, metadata_object,
            arguments.runtime_library, "-lstdc++", "-lm", "-pthread",
            "-o", lions_binary,
        ], REPO_ROOT, environment)
        go_root = root / "go"
        go_root.mkdir()
        shutil.copy2(str(GO_SOURCE), str(go_root / "main.go"))
        shutil.copy2(str(physical), str(go_root / "physical.bin"))
        shutil.copy2(str(semantic), str(go_root / "semantic.bin"))
        go_binary = root / "go-startup"
        build_environment = go_environment.copy()
        build_environment["GOCACHE"] = str(setup / "go-cache")
        execute([arguments.go, "build", "-buildvcs=false", "-trimpath",
                 "-o", go_binary, "main.go"], go_root, build_environment)
        result[metadata] = {
            "sites": sites,
            "physical": physical,
            "semantic": semantic,
            "physical_sha256": file_sha256(physical),
            "semantic_sha256": file_sha256(semantic),
            "physical_bytes": physical.stat().st_size,
            "semantic_bytes": semantic.stat().st_size,
            "lions_binary": lions_binary,
            "lions_binary_sha256": file_sha256(lions_binary),
            "go_binary": go_binary,
            "go_binary_sha256": file_sha256(go_binary),
        }
        shutil.rmtree(str(go_root))
        metadata_object.unlink()
        assembly.unlink()
    cache = setup / "go-cache"
    if cache.exists():
        shutil.rmtree(str(cache))
    return result


def parse_output(completed, expected, implementation):
    lines = completed.stdout.splitlines()
    require(len(lines) == 2 and lines[0].startswith("MX07 ") and
            lines[1].startswith("STARTUP_PHASE ") and not completed.stderr,
            implementation + " startup output inventory changed")
    values = {}
    for item in lines[0][len("MX07 "):].split():
        key, separator, value = item.partition("=")
        require(separator == "=" and key not in values,
                implementation + " startup oracle is malformed")
        values[key] = value
    require(values == expected, implementation + " startup oracle changed")
    phases = {}
    for item in lines[1][len("STARTUP_PHASE "):].split():
        key, separator, value = item.partition("=")
        require(separator == "=" and key in PHASE_KEYS and key not in phases,
                implementation + " startup phase is malformed")
        phases[key] = int(value)
    require(tuple(phases) == PHASE_KEYS and all(value >= 0 for value in phases.values()),
            implementation + " startup phase inventory changed")
    return lines[0], phases


def command_for(shape, implementation, mode, workload, modules):
    binary = shape["lions_binary" if implementation == "lions" else "go_binary"]
    if mode == "embedded":
        return [binary, "startup-phases", workload, modules]
    return [binary, shape["physical"], shape["semantic"],
            "startup-phases", workload, modules]


def expected_oracle(shape, mode, workload, modules):
    checksum = (shape["sites"] * 131 + int(modules) * 17 +
                shape["physical_bytes"] + shape["semantic_bytes"])
    return {
        "checksum": str(checksum), "sites": str(shape["sites"]),
        "modules": modules, "workload": workload, "mode": mode,
        "physical-bytes": str(shape["physical_bytes"]),
        "semantic-bytes": str(shape["semantic_bytes"]),
    }


def case_slug(case_id):
    return case_id.replace("/", "__").replace(",", "__").replace("=", "-")


def run_warm_case(arguments, artifact, base_environment, go_environment,
                  shapes, case):
    dimensions = case["dimensions"]
    metadata = dimensions["metadata"]
    mode = dimensions["mode"]
    modules = dimensions["modules"]
    workload = dimensions["workload"]
    shape = shapes[metadata]
    expected = expected_oracle(shape, mode, workload, modules)
    case_root = artifact / "work" / case_slug(case["id"])
    case_root.mkdir(parents=True)
    commands = {
        implementation: command_for(shape, implementation, mode, workload, modules)
        for implementation in ("lions", GO_NAME)
    }
    environments = {
        "lions": base_environment.copy(), GO_NAME: go_environment.copy(),
    }
    for implementation in ("lions", GO_NAME):
        warm_tmp = case_root / ("warm-" + implementation)
        warm_tmp.mkdir()
        environments[implementation]["TMPDIR"] = str(warm_tmp)
        completed, _ = execute(commands[implementation], REPO_ROOT,
                               environments[implementation])
        parse_output(completed, expected, implementation)
        shutil.rmtree(str(warm_tmp))
    pairs = []
    phase_samples = {"lions": [], GO_NAME: []}
    for sample_index in range(arguments.samples):
        order = ["lions", GO_NAME]
        random.Random(int.from_bytes(hashlib.sha256(
            (case["id"] + ":" + str(sample_index)).encode("utf-8")).digest()[:8],
                                     "big")).shuffle(order)
        observations = {}
        oracle_line = None
        for implementation in order:
            sample_tmp = case_root / ("sample-{:02d}-{}".format(
                sample_index, implementation))
            sample_tmp.mkdir()
            environment = environments[implementation].copy()
            environment["TMPDIR"] = str(sample_tmp)
            metrics_path = case_root / ("sample-{:02d}-{}.metrics".format(
                sample_index, implementation))
            completed, metrics = execute(
                commands[implementation], REPO_ROOT, environment,
                metrics_path=metrics_path)
            observed_line, phases = parse_output(completed, expected, implementation)
            if oracle_line is None:
                oracle_line = observed_line
            else:
                require(observed_line == oracle_line,
                        "Lions/Go startup correctness output differs")
            observations[implementation] = metrics
            phase_samples[implementation].append(phases)
            shutil.rmtree(str(sample_tmp))
        pairs.append({
            "sample": sample_index, "pair_order": order,
            "oracle_sha256": hashlib.sha256(
                oracle_line.encode("utf-8")).hexdigest(),
            "lions": observations["lions"],
            GO_NAME: observations[GO_NAME],
        })
    metrics = {}
    ratios = {}
    for implementation in ("lions", GO_NAME):
        metrics[implementation] = {
            metric: descriptive([pair[implementation][metric] for pair in pairs])
            for metric in ("wall_ns", "cpu_ns", "max_rss_bytes")
        }
    for metric in ("wall_ns", "cpu_ns", "max_rss_bytes"):
        ratios[metric] = ratio_summary(
            case["id"], metric,
            [pair["lions"][metric] / pair[GO_NAME][metric] for pair in pairs])
    phase_summary = {
        implementation: {
            phase: descriptive([sample[phase] for sample in phase_samples[implementation]])
            for phase in PHASE_KEYS
        }
        for implementation in ("lions", GO_NAME)
    }
    shutil.rmtree(str(case_root))
    return {
        "schema_id": "lions.performance.book-12-startup-scale-case.v1",
        "schema_version": 1,
        "case_id": case["id"], "family": case["family"],
        "dimensions": dimensions,
        "classification": "diagnostic-mechanism-boundary",
        "status": "diagnostic",
        "reason": "Go 1.24.6 has no public runtime API equivalent to Lions "
                  "LLVM/semantic stack-map parsing and module registration",
        "samples_per_implementation": arguments.samples,
        "metrics": metrics,
        "lions_over_go_observed": ratios,
        "phase_summary": phase_summary,
        "metadata": {
            key: shape[key] for key in (
                "sites", "physical_sha256", "semantic_sha256",
                "physical_bytes", "semantic_bytes", "lions_binary_sha256",
                "go_binary_sha256")
        },
        "correctness_mismatches": 0,
        "raw_pairs": pairs,
        "performance_conclusion": False,
    }


def cold_result(case, shapes):
    dimensions = case["dimensions"]
    shape = shapes[dimensions["metadata"]]
    return {
        "schema_id": "lions.performance.book-12-startup-scale-case.v1",
        "schema_version": 1,
        "case_id": case["id"], "family": case["family"],
        "dimensions": dimensions,
        "classification": "capability-deferred",
        "status": "deferred",
        "reason": "deferred-exclusive-page-cache-control: requires an exclusive "
                  "root runner with a controlled kernel page-cache reset",
        "replay": {
            "requires": ["exclusive-host", "root", "linux-drop-caches"],
            "samples": 20,
            "mode": dimensions["mode"],
            "workload": dimensions["workload"],
            "metadata": dimensions["metadata"],
            "representative_modules": "1",
            "physical_sha256": shape["physical_sha256"],
            "semantic_sha256": shape["semantic_sha256"],
            "metrics": ["wall-ns", "major-faults", "phase-breakdown"],
            "page_cache_reset_executed": False,
        },
        "performance_conclusion": False,
    }


def selected_cases(manifest, case_ids):
    families = [family for family in manifest["families"]
                if family["id"] in FAMILY_IDS]
    require([family["id"] for family in families] == list(FAMILY_IDS),
            "MX07 startup families are missing or reordered")
    cases = []
    for family in families:
        cases.extend(expand_family(family))
    if case_ids:
        selected = set(case_ids)
        cases = [case for case in cases if case["id"] in selected]
        require(len(cases) == len(selected), "one or more selected cases are unknown")
    return cases


def record_result(artifact, case, result, ledger, summaries):
    path = artifact / "cases" / (case_slug(case["id"]) + ".json")
    write_json(path, result)
    ledger.append({
        "case_id": case["id"], "status": result["status"],
        "reason": result["reason"],
        "result_path": str(path.relative_to(REPO_ROOT)),
    })
    summary = {"case_id": case["id"], "family": case["family"],
               "status": result["status"], "reason": result["reason"]}
    if "lions_over_go_observed" in result:
        for metric, value in result["lions_over_go_observed"].items():
            summary[metric + "_ratio_median"] = value["median"]
            summary[metric + "_ratio_ci95_high"] = value["ci95_high"]
    summaries.append(summary)


def main_run(arguments):
    manifest_path = repository_path(arguments.manifest, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    cases = selected_cases(manifest, arguments.case_id)
    artifact = repository_path(arguments.artifact_directory, "artifact directory")
    reset_owned_directory(artifact, ARTIFACT_ROOT)
    (artifact / "cases").mkdir()
    arguments.go = Path(arguments.go).resolve()
    require(arguments.go.is_file(), "go is missing")
    for name in ("clang", "runtime_library"):
        path = repository_path(getattr(arguments, name), name)
        require(path.is_file(), name + " is missing")
        setattr(arguments, name, path)
    report_path = repository_path(arguments.report, "report")
    ledger_path = repository_path(arguments.results_ledger, "results ledger")
    require(report_path.parent == artifact and ledger_path.parent == artifact,
            "report/results ledger must be direct children of the artifact directory")
    base_environment = os.environ.copy()
    base_environment.update({"LC_ALL": "C", "TZ": "UTC",
                             "TMPDIR": str(artifact / "setup-tmp")})
    (artifact / "setup-tmp").mkdir()
    go_environment = base_environment.copy()
    go_environment.update({
        "GOROOT": str(arguments.go.parents[1]), "GOTOOLCHAIN": "local",
        "GOENV": "off", "GO111MODULE": "off", "CGO_ENABLED": "0",
        "GOPATH": str(artifact / "go-path"),
    })
    version, _ = execute([arguments.go, "version"], REPO_ROOT, go_environment)
    require("go1.24.6" in version.stdout, "unexpected Go baseline")
    shapes = prepare_binaries(arguments, artifact, base_environment, go_environment)
    shutil.rmtree(str(artifact / "setup-tmp"))
    ledger = []
    summaries = []
    for case in cases:
        if case["family"] == "startup-scale-warm":
            print("RUN MX07 warm metadata={} modules={} mode={} workload={} samples={}".format(
                case["dimensions"]["metadata"], case["dimensions"]["modules"],
                case["dimensions"]["mode"], case["dimensions"]["workload"],
                arguments.samples), flush=True)
            result = run_warm_case(arguments, artifact, base_environment,
                                   go_environment, shapes, case)
        else:
            result = cold_result(case, shapes)
        record_result(artifact, case, result, ledger, summaries)
    work = artifact / "work"
    if work.exists():
        shutil.rmtree(str(work))
    report = {
        "schema_id": "lions.performance.book-12-startup-scale-matrix.v1",
        "schema_version": 1, "plan_id": PLAN_ID,
        "manifest_sha256": file_sha256(manifest_path),
        "families": list(FAMILY_IDS),
        "classification": "diagnostic-mechanism-boundary-with-cold-replay",
        "samples_per_implementation": arguments.samples,
        "selected_case_count": len(cases), "completed_case_count": len(ledger),
        "summaries": summaries,
        "environment": {
            "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(),
            "go_version": version.stdout.strip(),
            "go_sha256": file_sha256(arguments.go),
            "clang_sha256": file_sha256(arguments.clang),
            "runtime_sha256": file_sha256(arguments.runtime_library),
            "driver_sha256": file_sha256(DRIVER),
            "go_source_sha256": file_sha256(GO_SOURCE),
            "runner_sha256": file_sha256(Path(__file__).resolve()),
        },
        "shapes": {
            name: {key: shape[key] for key in (
                "sites", "physical_sha256", "semantic_sha256",
                "physical_bytes", "semantic_bytes", "lions_binary_sha256",
                "go_binary_sha256")}
            for name, shape in shapes.items()
        },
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
              for status in ("diagnostic", "deferred")}
    print("PASS Book 12 MX07 startup matrix: selected={} completed={} "
          "diagnostic={} deferred={}".format(
              len(cases), len(ledger), counts["diagnostic"], counts["deferred"]))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--describe", action="store_true")
    parser.add_argument("--go")
    parser.add_argument("--clang")
    parser.add_argument("--runtime-library")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--artifact-directory")
    parser.add_argument("--report")
    parser.add_argument("--results-ledger")
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--case-id", action="append")
    return parser.parse_args()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--resource-wrapper":
        try:
            return resource_wrapper(sys.argv[1:])
        except (HarnessError, OSError, ValueError) as error:
            print("FAIL Book 12 MX07 process resource wrapper: " + str(error),
                  file=sys.stderr)
            return 1
    arguments = parse_args()
    if arguments.describe:
        print(json.dumps({"plan_id": PLAN_ID, "families": list(FAMILY_IDS)},
                         sort_keys=True))
        return 0
    try:
        for name in ("go", "clang", "runtime_library", "artifact_directory",
                     "report", "results_ledger"):
            require(getattr(arguments, name) is not None,
                    "--{} is required".format(name.replace("_", "-")))
        require(arguments.samples >= 20,
                "MX07 warm startup rows require at least 20 samples")
        main_run(arguments)
        return 0
    except (HarnessError, OSError, ValueError, json.JSONDecodeError,
            subprocess.TimeoutExpired, struct.error) as error:
        print("FAIL Book 12 MX07 startup-scale matrix: " + str(error),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
