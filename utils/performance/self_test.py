#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""End-to-end and negative self-tests for the Book 1 performance harness."""

import argparse
import copy
import tempfile
import sys
from pathlib import Path

from analyze import analyze
from common import (
    REPO_ROOT,
    HarnessError,
    object_sha256,
    parse_go_benchmark_output,
    schedule_variants,
    summarize_values,
    write_json,
    load_json,
)
from runner import capture, collect_base_environment


SELF_TEST_SCRATCH_ROOT = REPO_ROOT / "out/tmp/performance/self-test"


def expect_failure(callable_value, description):
    try:
        callable_value()
    except HarnessError:
        return
    raise HarnessError("negative self-test did not fail: {}".format(description))


def unit_self_tests():
    parsed = parse_go_benchmark_output(
        "goos: linux\n"
        "goarch: amd64\n"
        "BenchmarkIntegerMix-1       12345       12.34 ns/op       0 B/op       0 allocs/op\n"
        "PASS\n",
        "BenchmarkIntegerMix",
    )
    if parsed["iterations"] != 12345 or parsed["metrics"]["ns/op"] != 12.34:
        raise HarnessError("Go benchmark parser self-test failed")
    expect_failure(
        lambda: parse_go_benchmark_output(
            "BenchmarkIntegerMix-1 1 10 ns/op\nBenchmarkIntegerMix-1 1 11 ns/op\n",
            "BenchmarkIntegerMix",
        ),
        "duplicate benchmark result",
    )
    expect_failure(
        lambda: collect_base_environment(
            Path("/unused-go-root"),
            REPO_ROOT / "out/tmp/performance/environment-negative",
            {"TMPDIR": "/outside-repository"},
        ),
        "variant TMPDIR override",
    )

    first = schedule_variants(["a", "b"], 30, 20260821)
    second = schedule_variants(["a", "b"], 30, 20260821)
    changed = schedule_variants(["a", "b"], 30, 20260822)
    if first != second or first == changed:
        raise HarnessError("A/B schedule reproducibility self-test failed")
    pair_orders = {
        tuple(item["variant_id"] for item in first if item["pair_index"] == pair)
        for pair in range(30)
    }
    if pair_orders != {("a", "b"), ("b", "a")}:
        raise HarnessError("A/B schedule did not exercise both orders")

    golden_statistics = summarize_values([10.0, 11.0, 9.0, 13.0, 12.0], 0.95, 1000, 0x12345678)
    golden_digest = object_sha256(golden_statistics)
    expected_digest = "a674371c27ef15abde98a8691c530fb41ed13a2fd32b4495a84a2eb430ff9c11"
    if golden_digest != expected_digest:
        raise HarnessError(
            "statistics golden mismatch: expected {}, actual {}".format(expected_digest, golden_digest)
        )


def integration_self_test(plan, output):
    series_root = capture(plan, output)
    analysis = analyze(series_root, check=False)
    checked = analyze(series_root, check=True)
    if analysis != checked:
        raise HarnessError("analysis replay is not identical")
    if analysis["result_classification"] != "trend-only":
        raise HarnessError("shared Book 1 host was not classified trend-only")
    if analysis["performance_conclusion_allowed"] is not False:
        raise HarnessError("Book 1 capture accidentally permits a performance claim")
    sampling = analysis["summary"]["sampling"]
    if sampling["valid_count"] != 30 or sampling["invalid_count"] != 0 or sampling["excluded_count"] != 0:
        raise HarnessError("unexpected sample accounting: {}".format(sampling))

    correctness = load_json(series_root / "correctness.json")
    latest_correctness = max(entry["execution"]["completed_at_utc"] for entry in correctness["entries"])
    raw_paths = sorted((series_root / "raw").glob("*/*.json"))
    earliest_sample = min(load_json(path)["execution"]["started_at_utc"] for path in raw_paths)
    if latest_correctness > earliest_sample:
        raise HarnessError("benchmark sample started before correctness completed")

    analysis_path = series_root / "analysis.json"
    original_analysis = load_json(analysis_path)
    tampered_analysis = copy.deepcopy(original_analysis)
    variant_id = next(iter(tampered_analysis["summary"]["variants"]))
    metric = tampered_analysis["summary"]["workload"]["primary_metric"]
    tampered_analysis["summary"]["variants"][variant_id]["metrics"][metric]["median"] += 1.0
    write_json(analysis_path, tampered_analysis)
    expect_failure(lambda: analyze(series_root, check=True), "tampered analysis")
    write_json(analysis_path, original_analysis)

    environment_path = series_root / "environment.json"
    original_environment = load_json(environment_path)
    subprocess_scratch = Path(original_environment["process_environment"]["TMPDIR"]).resolve()
    try:
        subprocess_scratch.relative_to(REPO_ROOT.resolve())
    except ValueError:
        raise HarnessError(
            "performance subprocess scratch escaped the repository: {}".format(
                subprocess_scratch
            )
        )
    tampered_environment = copy.deepcopy(original_environment)
    tampered_environment["noise_probe"]["proc_loadavg"] = "tampered"
    write_json(environment_path, tampered_environment)
    expect_failure(lambda: analyze(series_root, check=True), "tampered environment")
    write_json(environment_path, original_environment)

    measurement_path = sorted((series_root / "raw/measurement").glob("*.json"))[0]
    original_sample = load_json(measurement_path)
    tampered_sample = copy.deepcopy(original_sample)
    tampered_sample["benchmark_result"]["metrics"][metric] += 1.0
    write_json(measurement_path, tampered_sample)
    expect_failure(lambda: analyze(series_root, check=True), "tampered raw sample")
    write_json(measurement_path, original_sample)
    analyze(series_root, check=True)
    return analysis


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="keep evidence in this absent/empty directory")
    arguments = parser.parse_args()
    try:
        unit_self_tests()
        if arguments.output:
            analysis = integration_self_test(arguments.plan.resolve(), arguments.output.resolve())
            output_text = str(arguments.output.resolve())
        else:
            SELF_TEST_SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(
                prefix="run-", dir=str(SELF_TEST_SCRATCH_ROOT)
            ) as temporary:
                series_root = Path(temporary) / "series"
                analysis = integration_self_test(arguments.plan.resolve(), series_root)
                output_text = "repository-local scratch evidence removed after validation"
        print("PASS performance harness self-test")
        print("SUMMARY {}".format(analysis["summary_sha256"]))
        print("OUTPUT {}".format(output_text))
        return 0
    except HarnessError as error:
        print("FAIL {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
