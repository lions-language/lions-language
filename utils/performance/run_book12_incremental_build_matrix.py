#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Measure M03 exact-hit, partial invalidation, ABI-change, and clean builds."""

import argparse
import hashlib
import json
import math
import os
import platform
import resource
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_PACKAGES = (
    "example.com/book09/local/base",
    "example.com/book09/local/left",
    "example.com/book09/local/right",
    "example.com/book09/local/cmd/app",
)
SCENARIOS = ("clean", "exact-hit", "leaf-source", "dependency-stable-abi", "abi-breaking")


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


def cpu_ns(usage):
    return (usage.ru_utime + usage.ru_stime) * 1.0e9


def execute(command, cwd, environment, timed=False):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic_ns()
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(cwd), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=180, check=False,
    )
    elapsed = time.monotonic_ns() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if completed.returncode != 0:
        raise MatrixError("command failed ({}):\n{}{}".format(
            " ".join(str(item) for item in command), completed.stdout, completed.stderr))
    metrics = None
    if timed:
        metrics = {"wall_ns": elapsed, "cpu_ns": cpu_ns(after) - cpu_ns(before)}
    return completed, metrics


def build(lion, fixture, cache, output, environment, timed):
    completed, metrics = execute(
        [lion, "build", "--json", "--cache", cache, "-O2", "-o", output, "."],
        fixture / "cmd" / "app", environment, timed)
    records = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
    require(len(records) == 1 and records[0].get("event") == "build",
            "lion build emitted an invalid event stream")
    record = records[0]
    actions = record.get("package_actions", [])
    require(tuple(item.get("package") for item in actions) == EXPECTED_PACKAGES,
            "package order/closure changed")
    return record, metrics


def action_vector(record):
    return {item["package"]: item["cache"] for item in record["package_actions"]}


def prepare_branch(fixture_root, directory):
    fixture = directory / "fixture"
    shutil.copytree(str(fixture_root), str(fixture))
    cache = directory / "cache"
    compiler_tmp = directory / "compiler-tmp"
    compiler_tmp.mkdir(parents=True)
    return fixture, cache, compiler_tmp


def verify_executable(path, fixture, environment):
    completed, _ = execute([path], fixture, environment)
    require(completed.stdout == "" and completed.stderr == "",
            "built fixture observable output changed")


def mutate_leaf(fixture):
    path = fixture / "cmd" / "app" / "main.go"
    text = path.read_text(encoding="utf-8")
    old = "func main() { Sink = left.Value() + right.Value() }"
    require(text.count(old) == 1, "leaf fixture source changed")
    path.write_text(text.replace(old,
                                 "func main() { Sink = left.Value() + right.Value() + 0 }"),
                    encoding="utf-8")


def mutate_stable_dependency(fixture):
    path = fixture / "base" / "base.go"
    text = path.read_text(encoding="utf-8")
    old = "func Value() int { return State }"
    require(text.count(old) == 1, "base fixture source changed")
    path.write_text(text.replace(old, "func Value() int { return State + 0 }"), encoding="utf-8")


def mutate_breaking_dependency(fixture, sample):
    path = fixture / "base" / "base.go"
    with path.open("a", encoding="utf-8") as stream:
        stream.write("\nfunc MatrixABIRevision{}() int {{ return {} }}\n".format(sample, sample))


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(math.floor(position))
    high = int(math.ceil(position))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def summarize(values):
    return {
        "median": statistics.median(values), "min": min(values), "max": max(values),
        "p95": percentile(values, 0.95),
    }


def write_markdown(path, report):
    lines = [
        "# Book 12 M03 Incremental Build Matrix",
        "",
        "> Shared-host diagnostic. This report measures Lions production `lion build`; "
        "it does not compare these edit shapes against Go.",
        "",
        "| Scenario | Median wall ms | p95 wall ms | Median CPU ms | Packages executed | Link |",
        "| --- | ---: | ---: | ---: | --- | --- |",
    ]
    for item in report["summaries"]:
        lines.append("| {} | {:.3f} | {:.3f} | {:.3f} | {} | {} |".format(
            item["scenario"], item["wall_ns"]["median"] / 1.0e6,
            item["wall_ns"]["p95"] / 1.0e6, item["cpu_ns"]["median"] / 1.0e6,
            ", ".join(item["executed_packages"]) or "none", item["link_cache_state"]))
    lines.extend([
        "",
        "Each scenario starts from its own clean four-package diamond and cache. Exact hit "
        "therefore means all four archive actions and the executable link action hit. "
        "Stable-ABI and ABI-breaking mutations are validated against their exact rebuild closures.",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lion", required=True)
    parser.add_argument("--fixture-root", required=True)
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--samples", type=int, default=7)
    arguments = parser.parse_args()
    try:
        require(arguments.samples >= 5, "samples must be at least five")
        lion = Path(arguments.lion).resolve()
        fixture_root = Path(arguments.fixture_root).resolve()
        require(lion.is_file() and fixture_root.is_dir(), "lion/fixture input is missing")
        artifact = Path(arguments.artifact_directory).resolve()
        allowed = (ROOT / "out" / "book-12-optimization").resolve()
        try:
            relative = artifact.relative_to(allowed)
        except ValueError:
            raise MatrixError("artifact directory escaped Book 12 output: {}".format(artifact))
        require(relative.parts, "artifact directory cannot be the Book 12 output root")
        report_path = Path(arguments.report).resolve()
        try:
            report_path.relative_to(artifact)
        except ValueError:
            raise MatrixError("report must be inside the artifact directory")
        if artifact.exists():
            shutil.rmtree(str(artifact))
        artifact.mkdir(parents=True)
        base_environment = os.environ.copy()
        base_environment.update({"LC_ALL": "C", "TZ": "UTC"})
        raw = []
        identities = []
        for sample in range(arguments.samples):
            for scenario in SCENARIOS:
                branch = artifact / "samples" / ("sample-{:02d}".format(sample)) / scenario
                fixture, cache, compiler_tmp = prepare_branch(fixture_root, branch)
                environment = base_environment.copy()
                environment["TMPDIR"] = str(compiler_tmp)
                baseline_output = branch / "baseline"
                baseline, clean_metrics = build(
                    lion, fixture, cache, baseline_output, environment, scenario == "clean")
                require(set(action_vector(baseline).values()) == {"executed-stored"} and
                        baseline.get("link_cache") == "executed-stored",
                        "baseline build did not execute/store complete closure")
                identities.append(baseline.get("executable_digest"))
                if scenario == "clean":
                    record = baseline
                    metrics = clean_metrics
                    output = baseline_output
                else:
                    if scenario == "leaf-source":
                        mutate_leaf(fixture)
                    elif scenario == "dependency-stable-abi":
                        mutate_stable_dependency(fixture)
                    elif scenario == "abi-breaking":
                        mutate_breaking_dependency(fixture, sample)
                    output = branch / "candidate"
                    record, metrics = build(lion, fixture, cache, output, environment, True)
                vector = action_vector(record)
                executed = sorted(package for package, state in vector.items()
                                  if state != "hit")
                if scenario == "exact-hit":
                    require(set(vector.values()) == {"hit"} and record.get("link_cache") == "hit",
                            "exact hit rebuilt an action")
                elif scenario == "leaf-source":
                    require(executed == [EXPECTED_PACKAGES[3]],
                            "leaf edit rebuild closure changed")
                elif scenario == "dependency-stable-abi":
                    require(executed == [EXPECTED_PACKAGES[0]],
                            "stable-ABI edit rebuilt a reverse dependency")
                elif scenario == "abi-breaking":
                    require(executed == sorted(EXPECTED_PACKAGES),
                            "ABI edit did not rebuild complete reverse closure")
                verify_executable(output, fixture, environment)
                raw.append({
                    "sample": sample, "scenario": scenario, **metrics,
                    "package_cache": vector, "executed_packages": executed,
                    "link_cache": record.get("link_cache"),
                    "executable_digest": record.get("executable_digest"),
                })
        summaries = []
        for scenario in SCENARIOS:
            values = [item for item in raw if item["scenario"] == scenario]
            executed_shapes = {tuple(item["executed_packages"]) for item in values}
            link_states = {item["link_cache"] for item in values}
            require(len(executed_shapes) == 1 and len(link_states) == 1,
                    "scenario rebuild classification was not stable: " + scenario)
            summaries.append({
                "scenario": scenario,
                "wall_ns": summarize([item["wall_ns"] for item in values]),
                "cpu_ns": summarize([item["cpu_ns"] for item in values]),
                "executed_packages": list(next(iter(executed_shapes))),
                "link_cache_state": next(iter(link_states)),
            })
        report = {
            "schema_id": "lions.performance.book-12-incremental-build-matrix.v1",
            "schema_version": 1, "classification": "shared-host-diagnostic",
            "performance_conclusion": False,
            "scope": "M03 production exact-hit and edit invalidation shapes",
            "samples_per_scenario": arguments.samples, "packages": list(EXPECTED_PACKAGES),
            "unexpected_invalidations": 0, "cache_false_hits": 0,
            "summaries": summaries, "raw_samples": raw,
            "environment": {
                "platform": platform.platform(), "machine": platform.machine(),
                "python": platform.python_version(), "lion_sha256": sha256(lion),
                "fixture_files_sha256": {
                    str(path.relative_to(fixture_root)): sha256(path)
                    for path in sorted(fixture_root.rglob("*")) if path.is_file()
                },
                "clean_executable_digests": sorted(set(identities)),
            },
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        write_markdown(report_path.with_suffix(".md"), report)
        print("PASS Book 12 incremental build matrix: 5 scenarios, invalidation closures exact")
        return 0
    except (MatrixError, OSError, ValueError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as error:
        print("FAIL Book 12 incremental build matrix: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
