#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Compare Lions and Go on identical local incremental-build edit shapes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_book12_incremental_build_matrix as lions_matrix  # noqa: E402


EXPECTED_PACKAGES = lions_matrix.EXPECTED_PACKAGES
SCENARIOS = lions_matrix.SCENARIOS
STRONG_TARGET_RATIO = 1.0 / 1.3


def require(condition, message):
    if not condition:
        raise lions_matrix.MatrixError(message)


def seed_fixture(fixture, sample, scenario):
    marker = "\n// Book12 paired seed {} {}\n".format(sample, scenario)
    for path in sorted(fixture.rglob("*.go")):
        with path.open("a", encoding="utf-8") as stream:
            stream.write(marker)


def prepare_fixture(source, directory, sample, scenario):
    fixture = directory / "fixture"
    shutil.copytree(str(source), str(fixture))
    seed_fixture(fixture, sample, scenario)
    compiler_tmp = directory / "compiler-tmp"
    compiler_tmp.mkdir(parents=True)
    return fixture, compiler_tmp


def lion_build(lion, fixture, cache, output, environment, timed):
    completed, metrics = lions_matrix.execute(
        [lion, "build", "--json", "--cache", cache, "-O2", "-o", output, "."],
        fixture / "cmd" / "app", environment, timed)
    records = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
    require(len(records) == 1 and records[0].get("event") == "build",
            "lion build emitted an invalid event stream")
    record = records[0]
    actions = record.get("package_actions", [])
    require(tuple(item.get("package") for item in actions) == EXPECTED_PACKAGES,
            "Lions package order/closure changed")
    return record, metrics


def go_build(go, fixture, output, environment, timed):
    return lions_matrix.execute(
        [go, "build", "-buildvcs=false", "-o", output, "."],
        fixture / "cmd" / "app", environment, timed)


def mutate(fixture, scenario, sample):
    if scenario == "leaf-source":
        lions_matrix.mutate_leaf(fixture)
    elif scenario == "dependency-stable-abi":
        lions_matrix.mutate_stable_dependency(fixture)
    elif scenario == "abi-breaking":
        lions_matrix.mutate_breaking_dependency(fixture, sample)


def executed_packages(record):
    return sorted(item["package"] for item in record["package_actions"]
                  if item["cache"] != "hit")


def validate_lions_scenario(record, scenario):
    vector = lions_matrix.action_vector(record)
    executed = executed_packages(record)
    if scenario == "clean":
        require(set(vector.values()) == {"executed-stored"} and
                record.get("link_cache") == "executed-stored",
                "Lions clean build did not execute/store complete closure")
    elif scenario == "exact-hit":
        require(set(vector.values()) == {"hit"} and record.get("link_cache") == "hit",
                "Lions exact hit rebuilt an action")
    elif scenario == "leaf-source":
        require(executed == [EXPECTED_PACKAGES[3]],
                "Lions leaf edit rebuild closure changed")
    elif scenario == "dependency-stable-abi":
        require(executed == [EXPECTED_PACKAGES[0]],
                "Lions stable-ABI edit rebuilt a reverse dependency")
    elif scenario == "abi-breaking":
        require(executed == sorted(EXPECTED_PACKAGES),
                "Lions ABI edit did not rebuild complete reverse closure")
    return executed


def bootstrap_ratio(scenario, metric, values):
    ratios = [item["lions"][metric] / item["go"][metric] for item in values]
    seed_bytes = hashlib.sha256((scenario + ":" + metric).encode("utf-8")).digest()
    generator = random.Random(int.from_bytes(seed_bytes[:8], "big"))
    bootstrapped = [statistics.median(generator.choices(ratios, k=len(ratios)))
                    for _ in range(10000)]
    return {
        "median": statistics.median(ratios),
        "ci95_low": lions_matrix.percentile(bootstrapped, 0.025),
        "ci95_high": lions_matrix.percentile(bootstrapped, 0.975),
        "bootstrap_resamples": 10000,
        "samples": ratios,
    }


def summarize_implementation(values, implementation):
    return {
        "wall_ns": lions_matrix.summarize(
            [item[implementation]["wall_ns"] for item in values]),
        "cpu_ns": lions_matrix.summarize(
            [item[implementation]["cpu_ns"] for item in values]),
    }


def write_markdown(path, report):
    lines = [
        "# Book 12 M03 Paired Incremental Build Matrix",
        "",
        "> Shared-host diagnostic; paired order is randomized and every local source set is unique.",
        "",
        "| Scenario | Lions wall ms | Go wall ms | wall ratio (95% CI) | "
        "Lions CPU ms | Go CPU ms | CPU ratio (95% CI) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in report["summaries"]:
        wall = item["paired_ratio"]["wall_ns"]
        cpu = item["paired_ratio"]["cpu_ns"]
        lines.append(
            "| {} | {:.3f} | {:.3f} | {:.4f} [{:.4f}, {:.4f}] | "
            "{:.3f} | {:.3f} | {:.4f} [{:.4f}, {:.4f}] |".format(
                item["scenario"], item["lions"]["wall_ns"]["median"] / 1.0e6,
                item["go"]["wall_ns"]["median"] / 1.0e6, wall["median"],
                wall["ci95_low"], wall["ci95_high"],
                item["lions"]["cpu_ns"]["median"] / 1.0e6,
                item["go"]["cpu_ns"]["median"] / 1.0e6, cpu["median"],
                cpu["ci95_low"], cpu["ci95_high"]))
    lines.extend([
        "",
        "Lions rebuild closures are checked exactly. Both implementations receive byte-identical "
        "seeded fixtures and mutations, isolated local outputs, repository-local temporary roots, "
        "and a shared prewarmed Go standard-library cache; unique source markers prevent local "
        "package cache reuse across pairs.",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lion", type=Path, required=True)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--fixture-root", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=15)
    arguments = parser.parse_args()
    try:
        require(arguments.samples >= 5, "samples must be at least five")
        lion = arguments.lion.resolve()
        go = arguments.go.resolve()
        fixture_root = arguments.fixture_root.resolve()
        require(lion.is_file() and go.is_file() and fixture_root.is_dir(),
                "compiler or fixture input is missing")
        artifact = arguments.artifact_directory.resolve()
        allowed = (ROOT / "out" / "book-12-optimization").resolve()
        try:
            relative = artifact.relative_to(allowed)
        except ValueError:
            raise lions_matrix.MatrixError(
                "artifact directory escaped Book 12 output: {}".format(artifact))
        require(relative.parts, "artifact directory cannot be the Book 12 output root")
        report_path = arguments.report.resolve()
        try:
            report_path.relative_to(artifact)
        except ValueError:
            raise lions_matrix.MatrixError("report must be inside the artifact directory")
        if artifact.exists():
            shutil.rmtree(str(artifact))
        artifact.mkdir(parents=True)

        base_environment = os.environ.copy()
        base_environment.update({"LC_ALL": "C", "TZ": "UTC"})
        go_root = go.parent.parent
        go_environment = base_environment.copy()
        go_environment.update({
            "GOROOT": str(go_root),
            "GOCACHE": str(artifact / "go-cache"),
            "GOPATH": str(artifact / "go-path"),
            "GOENV": "off",
            "GOTOOLCHAIN": "local",
        })
        version, _ = lions_matrix.execute([go, "version"], ROOT, go_environment)
        require("go1.24.6" in version.stdout,
                "paired matrix requires pinned Go 1.24.6")

        prime = artifact / "go-prime"
        (prime / "tmp").mkdir(parents=True)
        (prime / "go.mod").write_text("module example.com/book12/prime\n\ngo 1.24\n",
                                     encoding="utf-8")
        (prime / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
        prime_environment = go_environment.copy()
        prime_environment["TMPDIR"] = str(prime / "tmp")
        lions_matrix.execute(
            [go, "build", "-buildvcs=false", "-o", prime / "prime", "."],
            prime, prime_environment)

        order_generator = random.Random(0xB1203)
        raw = []
        for sample in range(arguments.samples):
            for scenario in SCENARIOS:
                branch = artifact / "samples" / "sample-{:02d}".format(sample) / scenario
                lion_fixture, lion_tmp = prepare_fixture(
                    fixture_root, branch / "lions", sample, scenario)
                go_fixture, go_tmp = prepare_fixture(
                    fixture_root, branch / "go", sample, scenario)
                lion_environment = base_environment.copy()
                lion_environment["TMPDIR"] = str(lion_tmp)
                sample_go_environment = go_environment.copy()
                sample_go_environment["TMPDIR"] = str(go_tmp)
                lion_cache = branch / "lions" / "cache"

                if scenario != "clean":
                    baseline_lions, _ = lion_build(
                        lion, lion_fixture, lion_cache, branch / "lions" / "baseline",
                        lion_environment, False)
                    require(set(lions_matrix.action_vector(baseline_lions).values()) ==
                            {"executed-stored"} and
                            baseline_lions.get("link_cache") == "executed-stored",
                            "Lions baseline did not execute/store complete closure")
                    go_build(go, go_fixture, branch / "go" / "baseline",
                             sample_go_environment, False)
                    mutate(lion_fixture, scenario, sample)
                    mutate(go_fixture, scenario, sample)

                pair_order = ["lions", "go"]
                order_generator.shuffle(pair_order)
                measurements = {}
                lion_record = None
                for implementation in pair_order:
                    if implementation == "lions":
                        lion_record, measurements["lions"] = lion_build(
                            lion, lion_fixture, lion_cache, branch / "lions" / "candidate",
                            lion_environment, True)
                    else:
                        _, measurements["go"] = go_build(
                            go, go_fixture, branch / "go" / "candidate",
                            sample_go_environment, True)
                executed = validate_lions_scenario(lion_record, scenario)
                lions_matrix.verify_executable(
                    branch / "lions" / "candidate", lion_fixture, lion_environment)
                lions_matrix.verify_executable(
                    branch / "go" / "candidate", go_fixture, sample_go_environment)
                raw.append({
                    "sample": sample,
                    "scenario": scenario,
                    "pair_order": pair_order,
                    "lions": measurements["lions"],
                    "go": measurements["go"],
                    "lions_package_cache": lions_matrix.action_vector(lion_record),
                    "lions_executed_packages": executed,
                    "lions_link_cache": lion_record.get("link_cache"),
                    "lions_executable_digest": lion_record.get("executable_digest"),
                })

        summaries = []
        for scenario in SCENARIOS:
            values = [item for item in raw if item["scenario"] == scenario]
            wall_ratio = bootstrap_ratio(scenario, "wall_ns", values)
            cpu_ratio = bootstrap_ratio(scenario, "cpu_ns", values)
            summaries.append({
                "scenario": scenario,
                "lions": summarize_implementation(values, "lions"),
                "go": summarize_implementation(values, "go"),
                "paired_ratio": {"wall_ns": wall_ratio, "cpu_ns": cpu_ratio},
                "strong_target_wall_pass": wall_ratio["ci95_high"] <= STRONG_TARGET_RATIO,
            })
        report = {
            "schema_id": "lions.performance.book-12-incremental-build-paired.v1",
            "schema_version": 1,
            "classification": "shared-host-diagnostic",
            "performance_conclusion": False,
            "scope": "M03 identical clean/exact-hit/local-edit shapes, Lions versus Go 1.24.6",
            "strong_target_ratio": STRONG_TARGET_RATIO,
            "samples_per_scenario": arguments.samples,
            "packages": list(EXPECTED_PACKAGES),
            "unexpected_lions_invalidations": 0,
            "cache_false_hits": 0,
            "observable_result_mismatches": 0,
            "summaries": summaries,
            "raw_samples": raw,
            "environment": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "python": platform.python_version(),
                "lion_sha256": lions_matrix.sha256(lion),
                "go_sha256": lions_matrix.sha256(go),
                "go_version": version.stdout.strip(),
                "fixture_files_sha256": {
                    str(path.relative_to(fixture_root)): lions_matrix.sha256(path)
                    for path in sorted(fixture_root.rglob("*")) if path.is_file()
                },
            },
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        write_markdown(report_path.with_suffix(".md"), report)
        print("PASS Book 12 paired incremental build matrix: 5 scenarios, 0 mismatches")
        return 0
    except (lions_matrix.MatrixError, OSError, ValueError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as error:
        print("FAIL Book 12 paired incremental build matrix: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
