#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the Book 12 M02/M04 expanded provider-level Lions/Go matrix."""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = re.compile(r"^checksum=([0-9]+) allocations=([0-9]+)$")
SCENARIOS = (
    {"id": "map-int-1", "family": "M02-map", "weight": 2,
     "coverage": "regular int, one-entry table, assign+hit"},
    {"id": "map-int-8", "family": "M02-map", "weight": 16,
     "coverage": "regular int, small-table boundary, assign+hit"},
    {"id": "map-int-64", "family": "M02-map", "weight": 128,
     "coverage": "regular int, repeated grow, assign+hit"},
    {"id": "map-int-1024", "family": "M02-map", "weight": 2048,
     "coverage": "regular int, larger table, assign+hit"},
    {"id": "map-miss-64", "family": "M02-map", "weight": 128,
     "coverage": "regular int, all lookup misses"},
    {"id": "map-churn-64", "family": "M02-map", "weight": 256,
     "coverage": "regular int, delete+reinsert tombstone churn"},
    {"id": "map-pair-64", "family": "M02-map", "weight": 128,
     "coverage": "padding-free 16-byte aggregate key"},
    {"id": "map-interface-int-64", "family": "M02-map", "weight": 128,
     "coverage": "direct int through empty-interface key"},
    {"id": "map-string-64", "family": "M02-map", "weight": 128,
     "coverage": "string key descriptor fallback"},
    {"id": "slice-prealloc-64", "family": "M04-slice", "weight": 64,
     "coverage": "pointer-free, capacity available, one append call"},
    {"id": "slice-grow-64", "family": "M04-slice", "weight": 64,
     "coverage": "pointer-free, nil start, repeated append growth"},
    {"id": "slice-copy-overlap-64", "family": "M04-slice", "weight": 64,
     "coverage": "pointer-free backward-overlap copy"},
    {"id": "slice-clear-64", "family": "M04-slice", "weight": 64,
     "coverage": "pointer-free clear provider"},
)


class MatrixError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise MatrixError(message)


def repository_file(value, label):
    path = Path(value).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError:
        raise MatrixError("{} escaped the repository: {}".format(label, path))
    require(path.is_file(), "{} is missing: {}".format(label, path))
    return path


def existing_file(value, label):
    path = Path(value).resolve()
    require(path.is_file(), "{} is missing: {}".format(label, path))
    return path


def repository_directory(value, label):
    path = Path(value).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError:
        raise MatrixError("{} escaped the repository: {}".format(label, path))
    path.mkdir(parents=True, exist_ok=True)
    return path


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def run(command, environment):
    started = time.perf_counter_ns()
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=120, check=False,
    )
    elapsed = time.perf_counter_ns() - started
    if completed.returncode != 0:
        raise MatrixError("command failed ({}):\n{}{}".format(
            " ".join(str(item) for item in command), completed.stdout, completed.stderr))
    match = OUTPUT.fullmatch(completed.stdout.strip())
    require(match is not None, "output protocol mismatch: " + completed.stdout)
    return {
        "elapsed_ns": elapsed,
        "checksum": int(match.group(1)),
        "allocation_count": int(match.group(2)),
    }


def bootstrap_ratio(scenario_id, ratios):
    seed = 0xB012C0DE ^ sum(ord(character) for character in scenario_id)
    rng = random.Random(seed)
    medians = [statistics.median(rng.choices(ratios, k=len(ratios)))
               for _ in range(10000)]
    return {
        "median": statistics.median(ratios),
        "ci95_low": percentile(medians, 0.025),
        "ci95_high": percentile(medians, 0.975),
        "bootstrap_resamples": 10000,
        "seed": seed,
    }


def write_markdown(path, report):
    lines = [
        "# Book 12 M02/M04 Expanded Coverage Matrix",
        "",
        "> Classification: shared-host diagnostic; provider-level, same-semantics adapters; "
        "not a replacement for the frozen production-CodeGen gate.",
        "",
        "| Scenario | Coverage | Iterations | Lions median ns/outer | Go median ns/outer | "
        "Lions / Go | Paired 95% CI |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in report["results"]:
        lines.append(
            "| {id} | {coverage} | {iterations} | {lions:.1f} | {go:.1f} | "
            "{ratio:.4f} | [{low:.4f}, {high:.4f}] |".format(
                id=item["id"], coverage=item["coverage"],
                iterations=item["iterations"],
                lions=item["lions_median_ns_per_outer"],
                go=item["go_median_ns_per_outer"],
                ratio=item["paired_ratio"]["median"],
                low=item["paired_ratio"]["ci95_low"],
                high=item["paired_ratio"]["ci95_high"],
            )
        )
    lines.extend([
        "",
        "Elapsed time includes fresh-process startup. The work-unit floor makes each sample "
        "long enough to reduce, but not mathematically remove, startup influence.",
        "Lions allocation counts cover managed Runtime allocations; Go counts runtime mallocs. "
        "They are implementation-specific diagnostics and are not compared as equivalent totals.",
        "String and pointer-bearing map storage uses the descriptor/root-aware fallback. "
        "The known interface-pointer GC failure is excluded from timing and remains a correctness blocker.",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lions", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--go-source", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--work-units", type=int, default=262144)
    arguments = parser.parse_args()
    try:
        require(arguments.samples >= 5, "samples must be at least five")
        require(arguments.work_units >= 4096, "work units must be at least 4096")
        lions = repository_file(arguments.lions, "Lions benchmark")
        # The frozen Go 1.24.6 checkout is a read-only sibling research tree.
        # Outputs remain constrained to this repository below.
        go = existing_file(arguments.go, "Go tool")
        go_source = repository_file(arguments.go_source, "Go source")
        work = repository_directory(arguments.work_dir, "work directory")
        report_path = Path(arguments.report).resolve()
        try:
            report_path.relative_to(ROOT.resolve())
        except ValueError:
            raise MatrixError("report escaped the repository: {}".format(report_path))
        report_path.parent.mkdir(parents=True, exist_ok=True)
        go_binary = work / "book12-coverage-go"
        go_cache = work / "go-build-cache"
        go_path = work / "go-path"
        compiler_tmp = work / "compiler-tmp"
        for directory in (go_cache, go_path, compiler_tmp):
            directory.mkdir(exist_ok=True)
        go_environment = os.environ.copy()
        go_environment.update({
            "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
            "GO111MODULE": "off", "CGO_ENABLED": "0", "GOMAXPROCS": "1",
            "GOCACHE": str(go_cache), "GOPATH": str(go_path), "TMPDIR": str(compiler_tmp),
        })
        built = subprocess.run(
            [str(go), "build", "-trimpath", "-o", str(go_binary), str(go_source)],
            cwd=str(ROOT), env=go_environment, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, universal_newlines=True, timeout=120, check=False,
        )
        require(built.returncode == 0, "Go benchmark build failed:\n" +
                built.stdout + built.stderr)
        version = subprocess.run(
            [str(go), "version"], env=go_environment, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, universal_newlines=True, timeout=30, check=False,
        )
        require(version.returncode == 0 and "go1.24.6" in version.stdout,
                "unexpected Go baseline: " + version.stdout.strip())
        lions_environment = os.environ.copy()
        lions_environment["TMPDIR"] = str(compiler_tmp)
        raw = []
        results = []
        rng = random.Random(0xB012C0DE)
        for scenario in SCENARIOS:
            iterations = max(1, arguments.work_units // scenario["weight"])
            commands = (
                ("lions", [lions, scenario["id"], str(iterations)], lions_environment),
                ("go1.24.6", [go_binary, scenario["id"], str(iterations)], go_environment),
            )
            warm = {implementation: run(command, environment)
                    for implementation, command, environment in commands}
            require(len({item["checksum"] for item in warm.values()}) == 1,
                    "warmup checksum mismatch for " + scenario["id"])
            scenario_samples = []
            for sample in range(arguments.samples):
                order = list(commands)
                rng.shuffle(order)
                paired = {"sample": sample}
                for implementation, command, environment in order:
                    observed = run(command, environment)
                    paired[implementation] = observed
                    raw.append({
                        "id": scenario["id"], "family": scenario["family"],
                        "implementation": implementation, "sample": sample,
                        "iterations": iterations, **observed,
                    })
                require(paired["lions"]["checksum"] == paired["go1.24.6"]["checksum"],
                        "checksum mismatch for " + scenario["id"])
                scenario_samples.append(paired)
            lions_values = [item["lions"]["elapsed_ns"] / iterations
                             for item in scenario_samples]
            go_values = [item["go1.24.6"]["elapsed_ns"] / iterations
                         for item in scenario_samples]
            ratios = [item["lions"]["elapsed_ns"] / item["go1.24.6"]["elapsed_ns"]
                      for item in scenario_samples]
            results.append({
                **scenario, "iterations": iterations,
                "checksum": scenario_samples[0]["lions"]["checksum"],
                "lions_median_ns_per_outer": statistics.median(lions_values),
                "go_median_ns_per_outer": statistics.median(go_values),
                "lions_allocation_count_range": [
                    min(item["lions"]["allocation_count"] for item in scenario_samples),
                    max(item["lions"]["allocation_count"] for item in scenario_samples),
                ],
                "go_allocation_count_range": [
                    min(item["go1.24.6"]["allocation_count"] for item in scenario_samples),
                    max(item["go1.24.6"]["allocation_count"] for item in scenario_samples),
                ],
                "paired_ratio": bootstrap_ratio(scenario["id"], ratios),
            })
        report = {
            "schema_id": "lions.performance.book-12-coverage-matrix.v1",
            "schema_version": 1,
            "classification": "shared-host-diagnostic",
            "performance_conclusion": False,
            "scope": "M02/M04 provider-level same-semantics expanded matrix",
            "known_blockers": ["M02 direct pointer inside interface key is not retained by GC"],
            "samples_per_implementation": arguments.samples,
            "warmups_per_implementation": 1,
            "work_units_floor": arguments.work_units,
            "checksum_mismatches": 0,
            "results": results,
            "raw_samples": raw,
            "environment": {
                "platform": platform.platform(), "machine": platform.machine(),
                "python": platform.python_version(), "go_version": version.stdout.strip(),
                "lions_binary": str(lions), "lions_binary_sha256": sha256(lions),
                "go_binary_sha256": sha256(go_binary), "go_source_sha256": sha256(go_source),
            },
            "protocol": {
                "order": "randomized paired", "random_seed": 0xB012C0DE,
                "ratio": "paired median", "ci": "percentile bootstrap of paired median",
                "bootstrap_resamples": 10000,
                "time_scope": "fresh process wall time divided by scenario outer iterations",
            },
        }
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        write_markdown(report_path.with_suffix(".md"), report)
        print("PASS Book 12 coverage matrix: {} scenarios, checksums equal, diagnostic-only".format(
            len(SCENARIOS)))
        return 0
    except (MatrixError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL Book 12 coverage matrix: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
