#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the expanded Book 12 M01 scheduler/channel/select Lions/Go matrix."""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCENARIOS = (
    {"id": "spawn", "weight": 16, "coverage": "create and complete independent goroutines"},
    {"id": "yield", "weight": 16, "coverage": "four yields per goroutine"},
    {"id": "channel0", "weight": 1, "coverage": "unbuffered rendezvous and park/wake"},
    {"id": "channel1", "weight": 1, "coverage": "capacity-one producer/consumer"},
    {"id": "channel16", "weight": 1, "coverage": "small buffered producer/consumer"},
    {"id": "channel64", "weight": 1, "coverage": "larger buffered producer/consumer"},
    {"id": "mutex", "weight": 16, "coverage": "16 goroutines contending on one mutex"},
    {"id": "select", "weight": 1, "coverage": "two cases with exactly one ready"},
    {"id": "select-both", "weight": 1, "coverage": "two simultaneously ready cases plus loser drain"},
    {"id": "timer", "weight": 16, "coverage": "park, timer poll, wake and completion"},
)


class MatrixError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise MatrixError(message)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def execute(command, environment, timed=False):
    started = time.perf_counter_ns()
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=180, check=False,
    )
    elapsed = time.perf_counter_ns() - started
    if completed.returncode != 0:
        raise MatrixError("command failed ({}):\n{}{}".format(
            " ".join(str(item) for item in command), completed.stdout, completed.stderr))
    return completed, elapsed if timed else None


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(math.floor(position))
    high = int(math.ceil(position))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def ratio_summary(identifier, values):
    seed = 0xB0125101 ^ sum(ord(character) for character in identifier)
    rng = random.Random(seed)
    medians = [statistics.median(rng.choices(values, k=len(values)))
               for _ in range(10000)]
    return {"median": statistics.median(values),
            "ci95_low": percentile(medians, 0.025),
            "ci95_high": percentile(medians, 0.975),
            "bootstrap_resamples": 10000, "seed": seed}


def sample(binary, scenario, iterations, environment):
    completed, elapsed = execute([binary, scenario, iterations], environment, True)
    try:
        checksum = int(completed.stdout.strip())
    except ValueError:
        raise MatrixError("scheduler result protocol mismatch: " + completed.stdout)
    return {"elapsed_ns": elapsed, "checksum": checksum,
            "ns_per_operation": elapsed / iterations}


def write_markdown(path, report):
    lines = [
        "# Book 12 M01 Expanded Scheduler Matrix",
        "",
        "> Shared-host, same-semantics runtime delta. Each elapsed sample includes fresh-process "
        "startup; workloads are enlarged to reduce but not remove that cost.",
        "",
        "| Scenario | Coverage | Iterations | Lions ns/op | Go ns/op | Lions / Go | 95% CI |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in report["results"]:
        lines.append("| {id} | {coverage} | {iterations} | {lions:.1f} | {go:.1f} | "
                     "{ratio:.4f} | [{low:.4f}, {high:.4f}] |".format(
                         id=item["id"], coverage=item["coverage"],
                         iterations=item["iterations"],
                         lions=item["lions_median_ns_per_operation"],
                         go=item["go_median_ns_per_operation"],
                         ratio=item["ratio"]["median"], low=item["ratio"]["ci95_low"],
                         high=item["ratio"]["ci95_high"]))
    lines.extend([
        "",
        "The Lions adapter uses one acquired machine/processor. Existing 4-P/128-G tests remain "
        "correctness stress, not a multi-P performance result. Payload width is uint64 in this matrix.",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lions", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--go-source", required=True)
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--work-units", type=int, default=65536)
    arguments = parser.parse_args()
    try:
        require(arguments.samples >= 5 and arguments.work_units >= 4096,
                "samples/work units are below the diagnostic floor")
        lions = Path(arguments.lions).resolve()
        go = Path(arguments.go).resolve()
        source = Path(arguments.go_source).resolve()
        require(lions.is_file() and go.is_file() and source.is_file(),
                "benchmark input is missing")
        artifact = Path(arguments.artifact_directory).resolve()
        allowed = (ROOT / "out" / "book-12-optimization").resolve()
        try:
            relative = artifact.relative_to(allowed)
        except ValueError:
            raise MatrixError("artifact directory escaped Book 12 output")
        require(relative.parts, "artifact directory cannot be the Book 12 output root")
        artifact.mkdir(parents=True, exist_ok=True)
        report_path = Path(arguments.report).resolve()
        try:
            report_path.relative_to(artifact)
        except ValueError:
            raise MatrixError("report must be inside artifact directory")
        go_cache = artifact / "go-build-cache"
        go_path = artifact / "go-path"
        compiler_tmp = artifact / "compiler-tmp"
        for directory in (go_cache, go_path, compiler_tmp):
            directory.mkdir(exist_ok=True)
        go_environment = os.environ.copy()
        go_environment.update({
            "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
            "GO111MODULE": "off", "CGO_ENABLED": "0", "GOMAXPROCS": "1",
            "GOCACHE": str(go_cache), "GOPATH": str(go_path), "TMPDIR": str(compiler_tmp),
        })
        go_binary = artifact / "book12-scheduler-go"
        execute([go, "build", "-trimpath", "-o", go_binary, source], go_environment)
        version, _ = execute([go, "version"], go_environment)
        require("go1.24.6" in version.stdout, "unexpected Go baseline: " + version.stdout)
        lions_environment = os.environ.copy()
        lions_environment["TMPDIR"] = str(compiler_tmp)
        implementations = (("lions", lions, lions_environment),
                           ("go1.24.6", go_binary, go_environment))
        rng = random.Random(0xB0125101)
        raw = []
        results = []
        for scenario in SCENARIOS:
            iterations = max(1, arguments.work_units // scenario["weight"])
            warm = {name: sample(binary, scenario["id"], iterations, environment)
                    for name, binary, environment in implementations}
            require(warm["lions"]["checksum"] == warm["go1.24.6"]["checksum"],
                    "warmup checksum mismatch for " + scenario["id"])
            pairs = []
            for index in range(arguments.samples):
                order = list(implementations)
                rng.shuffle(order)
                pair = {"sample": index}
                for name, binary, environment in order:
                    observed = sample(binary, scenario["id"], iterations, environment)
                    pair[name] = observed
                    raw.append({"id": scenario["id"], "sample": index,
                                "implementation": name, "iterations": iterations, **observed})
                require(pair["lions"]["checksum"] == pair["go1.24.6"]["checksum"],
                        "checksum mismatch for " + scenario["id"])
                pairs.append(pair)
            ratios = [pair["lions"]["elapsed_ns"] / pair["go1.24.6"]["elapsed_ns"]
                      for pair in pairs]
            results.append({
                **scenario, "iterations": iterations,
                "checksum": pairs[0]["lions"]["checksum"],
                "lions_median_ns_per_operation": statistics.median(
                    pair["lions"]["ns_per_operation"] for pair in pairs),
                "go_median_ns_per_operation": statistics.median(
                    pair["go1.24.6"]["ns_per_operation"] for pair in pairs),
                "ratio": ratio_summary(scenario["id"], ratios),
            })
        report = {
            "schema_id": "lions.performance.book-12-scheduler-coverage-matrix.v1",
            "schema_version": 1, "classification": "shared-host-diagnostic",
            "performance_conclusion": False,
            "scope": "M01 scheduler/channel/select expanded same-semantics runtime delta",
            "samples_per_implementation": arguments.samples,
            "warmups_per_implementation": 1, "work_units": arguments.work_units,
            "checksum_mismatches": 0, "results": results, "raw_samples": raw,
            "environment": {"platform": platform.platform(), "machine": platform.machine(),
                            "python": platform.python_version(),
                            "go_version": version.stdout.strip(),
                            "lions_binary_sha256": sha256(lions),
                            "go_binary_sha256": sha256(go_binary),
                            "go_source_sha256": sha256(source)},
            "protocol": {"time_scope": "fresh process wall time", "order": "randomized paired",
                         "random_seed": 0xB0125101, "ratio": "paired median",
                         "ci": "percentile bootstrap of paired median",
                         "bootstrap_resamples": 10000},
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        write_markdown(report_path.with_suffix(".md"), report)
        print("PASS Book 12 scheduler matrix: 10 scenarios, checksums equal, diagnostic-only")
        return 0
    except (MatrixError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 12 scheduler matrix: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
