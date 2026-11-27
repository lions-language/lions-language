#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Recompute a Lions performance summary exclusively from preserved evidence."""

import argparse
import copy
import shlex
import subprocess
import sys
from pathlib import Path

from common import (
    HARNESS_VERSION,
    REPO_ROOT,
    SCHEMA_VERSION,
    STATISTICS_VERSION,
    HarnessError,
    derived_seed,
    file_sha256,
    load_json,
    object_sha256,
    schedule_variants,
    summarize_values,
    validate_analysis_record,
    validate_command_manifest,
    validate_environment_record,
    validate_plan,
    validate_raw_sample,
    validate_series_record,
    write_json,
)


def raw_records(series_root):
    records = []
    digest_entries = []
    for path in sorted((series_root / "raw").glob("*/*.json")):
        relative = str(path.relative_to(series_root))
        value = load_json(path)
        validate_raw_sample(value)
        records.append((relative, value))
        digest_entries.append({"path": relative, "sha256": file_sha256(path)})
    if not records:
        raise HarnessError("series contains no raw samples")
    return records, digest_entries, object_sha256(digest_entries)


def verify_correctness(series_root, records, commands):
    correctness = load_json(series_root / "correctness.json")
    if correctness.get("all_ok") is not True:
        raise HarnessError("correctness record is not successful")
    stored_digest = correctness.get("record_sha256")
    digest_input = copy.deepcopy(correctness)
    digest_input.pop("record_sha256", None)
    actual_digest = object_sha256(digest_input)
    if stored_digest != actual_digest:
        raise HarnessError("correctness record digest mismatch")
    seen_variants = set()
    for entry in correctness.get("entries", []):
        command = commands.get(entry.get("command_id"))
        if command is None or command["phase"] != "correctness":
            raise HarnessError("correctness record references an invalid command")
        if entry.get("command_sha256") != command["command_sha256"]:
            raise HarnessError("correctness command digest mismatch")
        if entry.get("variant_id") != command["variant_id"] or entry.get("ok") is not True:
            raise HarnessError("correctness variant/result mismatch")
        seen_variants.add(entry["variant_id"])
    if seen_variants != {command["variant_id"] for command in commands.values() if command["phase"] == "correctness"}:
        raise HarnessError("correctness record does not cover every variant")
    for relative, sample in records:
        if sample["correctness_sha256"] != actual_digest:
            raise HarnessError("{} is not bound to the correctness record".format(relative))
    latest_correctness = max(entry["execution"]["completed_at_utc"] for entry in correctness["entries"])
    earliest_sample = min(sample["execution"]["started_at_utc"] for _, sample in records)
    if latest_correctness > earliest_sample:
        raise HarnessError("a benchmark sample started before correctness completed")
    return actual_digest


def verify_commands(series_root, records):
    manifest = load_json(series_root / "commands.json")
    validate_command_manifest(manifest)
    commands = {command["command_id"]: command for command in manifest["commands"]}
    if len(commands) != len(manifest["commands"]):
        raise HarnessError("duplicate command id")
    for command in manifest["commands"]:
        digest_input = dict(command)
        digest_input.pop("command_sha256", None)
        if command.get("command_sha256") != object_sha256(digest_input):
            raise HarnessError("materialized command digest mismatch: {}".format(command["command_id"]))
    for relative, sample in records:
        command = commands.get(sample["command_id"])
        if command is None:
            raise HarnessError("{} references an unknown command".format(relative))
        if sample.get("command_sha256") != command.get("command_sha256"):
            raise HarnessError("{} command digest mismatch".format(relative))
        if command["phase"] != "benchmark" or command["variant_id"] != sample["variant_id"]:
            raise HarnessError("{} does not reference its variant benchmark command".format(relative))
    return manifest, commands


def verify_schedule(series_root, plan, records):
    schedule = load_json(series_root / "schedule.json")
    variant_order = [variant["id"] for variant in plan["variants"]]
    expected_warmup = schedule_variants(
        variant_order,
        plan["sampling"]["warmups_per_variant"],
        plan["sampling"]["seed"] ^ 0xA5A5A5A5A5A5A5A5,
    )
    expected_measurement = schedule_variants(
        variant_order,
        plan["sampling"]["valid_samples_per_variant"],
        plan["sampling"]["seed"],
    )
    if schedule.get("algorithm") != "xorshift64star-fisher-yates-per-pair-v1":
        raise HarnessError("schedule algorithm is unknown")
    if schedule.get("seed") != plan["sampling"]["seed"]:
        raise HarnessError("schedule seed differs from the frozen plan")
    if schedule.get("warmup") != expected_warmup or schedule.get("measurement") != expected_measurement:
        raise HarnessError("stored schedule cannot be reproduced from the plan seed")
    actual = {"warmup": [], "measurement": []}
    for _, sample in records:
        if sample["plan_id"] != plan["plan_id"]:
            raise HarnessError("raw sample plan id mismatch")
        should_include = sample["phase"] == "measurement" and sample["valid"]
        if sample["included_in_analysis"] != should_include:
            raise HarnessError("raw sample inclusion policy mismatch")
        actual[sample["phase"]].append(
            {
                "pair_index": sample["pair_index"],
                "order_index": sample["order_index"],
                "variant_id": sample["variant_id"],
            }
        )
    for phase in actual:
        actual[phase].sort(key=lambda item: (item["pair_index"], item["order_index"]))
        expected = sorted(
            schedule[phase], key=lambda item: (item["pair_index"], item["order_index"])
        )
        if actual[phase] != expected:
            raise HarnessError("{} raw samples do not match the frozen schedule".format(phase))
        ordered_samples = sorted(
            (sample for _, sample in records if sample["phase"] == phase),
            key=lambda item: (item["pair_index"], item["order_index"]),
        )
        starts = [sample["execution"]["started_at_utc"] for sample in ordered_samples]
        if starts != sorted(starts):
            raise HarnessError("{} execution time order differs from its schedule".format(phase))

    warmup_completions = [
        sample["execution"]["completed_at_utc"] for _, sample in records if sample["phase"] == "warmup"
    ]
    measurement_starts = [
        sample["execution"]["started_at_utc"] for _, sample in records if sample["phase"] == "measurement"
    ]
    if warmup_completions and measurement_starts and max(warmup_completions) > min(measurement_starts):
        raise HarnessError("measurement started before warmup completed")

    variant_ids = {variant["id"] for variant in plan["variants"]}
    expected_count = plan["sampling"]["valid_samples_per_variant"]
    for variant_id in variant_ids:
        count = sum(
            1
            for _, sample in records
            if sample["phase"] == "measurement" and sample["variant_id"] == variant_id
        )
        if count != expected_count:
            raise HarnessError(
                "variant {} has {} measurements, expected {}".format(variant_id, count, expected_count)
            )
    for phase, expected_pairs in (
        ("warmup", plan["sampling"]["warmups_per_variant"]),
        ("measurement", expected_count),
    ):
        for pair_index in range(expected_pairs):
            pair = [
                sample
                for _, sample in records
                if sample["phase"] == phase and sample["pair_index"] == pair_index
            ]
            if {sample["variant_id"] for sample in pair} != variant_ids or len(pair) != len(variant_ids):
                raise HarnessError("{} pair {} is incomplete".format(phase, pair_index))
            if sorted(sample["order_index"] for sample in pair) != list(range(len(variant_ids))):
                raise HarnessError("{} pair {} has invalid order indexes".format(phase, pair_index))
    return schedule


def verify_binaries(series_root, commands):
    build = load_json(series_root / "build.json")
    binary_digests = {}
    for entry in build.get("entries", []):
        command = commands.get(entry.get("command_id"))
        if command is None or command["phase"] != "build":
            raise HarnessError("build record references an invalid command")
        if entry.get("command_sha256") != command["command_sha256"]:
            raise HarnessError("build command digest mismatch")
        if entry.get("variant_id") != command["variant_id"]:
            raise HarnessError("build variant/command mismatch")
        execution = entry["execution"]
        if execution["exit_code"] != 0 or execution["timed_out"]:
            raise HarnessError("build record contains a failed variant")
        binary = Path(entry["binary"])
        if not binary.is_file():
            raise HarnessError("captured benchmark binary is missing: {}".format(binary))
        actual = file_sha256(binary)
        if actual != entry["binary_sha256"]:
            raise HarnessError("benchmark binary digest mismatch: {}".format(binary))
        binary_digests[entry["variant_id"]] = actual
    expected_variants = {command["variant_id"] for command in commands.values() if command["phase"] == "build"}
    if set(binary_digests) != expected_variants:
        raise HarnessError("build record does not cover every variant")
    return binary_digests


def verify_build_before_correctness(series_root):
    build = load_json(series_root / "build.json")
    correctness = load_json(series_root / "correctness.json")
    build_completions = [entry["execution"]["completed_at_utc"] for entry in build.get("entries", [])]
    correctness_starts = [entry["execution"]["started_at_utc"] for entry in correctness.get("entries", [])]
    if not build_completions or not correctness_starts:
        raise HarnessError("build/correctness phase evidence is incomplete")
    if max(build_completions) > min(correctness_starts):
        raise HarnessError("correctness started before every build completed")


def verify_workload_source(series_root):
    recorded = load_json(series_root / "workload-source.json")
    root = Path(recorded["root"])
    if not root.is_dir():
        raise HarnessError("workload source root is missing")
    digest_input = []
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        digest_input.append({"path": str(path.relative_to(root)), "sha256": file_sha256(path)})
    actual_tree = object_sha256(digest_input)
    if digest_input != recorded.get("files") or actual_tree != recorded.get("tree_sha256"):
        raise HarnessError("workload source differs from the captured source ledger")
    return actual_tree


def verify_environment_identity(environment):
    go = environment["software"]["go"]
    paths = {"go": {"path": go["binary"], "sha256": go["binary_sha256"]}}
    paths.update(go["tool_binaries"])
    for name, record in paths.items():
        path = Path(record["path"])
        if not path.is_file() or file_sha256(path) != record["sha256"]:
            raise HarnessError("recorded Go {} binary identity changed".format(name))
    source_root = Path(go["source_root"])
    try:
        revision = subprocess.check_output(
            ["git", "-C", str(source_root), "rev-parse", "HEAD"],
            universal_newlines=True,
            stderr=subprocess.STDOUT,
        ).strip()
        status = subprocess.check_output(
            ["git", "-C", str(source_root), "status", "--porcelain"],
            universal_newlines=True,
            stderr=subprocess.STDOUT,
        ).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise HarnessError("cannot revalidate pinned Go source: {}".format(error))
    if revision != go["source_revision"] or status:
        raise HarnessError("pinned Go source revision/clean status changed")


def measurements_by_variant(plan, records):
    expected_name = plan["workload"]["benchmark_name"]
    values = {}
    by_pair = {}
    metric_units = None
    for relative, sample in records:
        if not sample["valid"]:
            raise HarnessError("invalid sample is preserved in series: {}".format(relative))
        if sample["phase"] != "measurement":
            continue
        result = sample["benchmark_result"]
        name = result["benchmark_name"]
        if name != expected_name and not name.startswith(expected_name + "-"):
            raise HarnessError("unexpected benchmark name in {}".format(relative))
        units = set(result["metrics"])
        if metric_units is None:
            metric_units = units
        elif units != metric_units:
            raise HarnessError("metric set changed between raw samples: {}".format(relative))
        variant_id = sample["variant_id"]
        values.setdefault(variant_id, {})
        by_pair.setdefault(variant_id, {})[sample["pair_index"]] = result["metrics"]
        for unit, value in result["metrics"].items():
            values[variant_id].setdefault(unit, []).append(value)
    primary_metric = plan["workload"]["primary_metric"]
    if metric_units is None or primary_metric not in metric_units:
        raise HarnessError("primary metric is not present in every measurement")
    return values, by_pair


def compute_analysis(series_root):
    series_root = Path(series_root).resolve()
    series = load_json(series_root / "series.json")
    validate_series_record(series)
    if series.get("status") not in ("captured", "analyzed"):
        raise HarnessError("series status is not analyzable: {}".format(series.get("status")))
    plan_path = series_root / "plan.json"
    plan = validate_plan(load_json(plan_path))
    if plan["plan_id"] != series["plan_id"]:
        raise HarnessError("series/plan id mismatch")
    if file_sha256(plan_path) != series["plan_sha256"]:
        raise HarnessError("frozen plan digest mismatch")

    environment = load_json(series_root / "environment.json")
    validate_environment_record(environment)
    verify_environment_identity(environment)
    if environment["classification"] != series["result_classification"]:
        raise HarnessError("series/environment classification mismatch")
    expected_claim_permission = (
        plan["claims"]["performance_conclusion"]
        and environment["classification"] == "authoritative"
    )
    if series["performance_conclusion_allowed"] != expected_claim_permission:
        raise HarnessError("series/plan claim policy mismatch")
    if (
        plan["claims"]["required_classification"] == "authoritative"
        and environment["classification"] != "authoritative"
    ):
        raise HarnessError("environment does not meet the plan classification")

    records, raw_digest_entries, raw_digest = raw_records(series_root)
    _, commands = verify_commands(series_root, records)
    correctness_digest = verify_correctness(series_root, records, commands)
    schedule = verify_schedule(series_root, plan, records)
    binary_digests = verify_binaries(series_root, commands)
    verify_build_before_correctness(series_root)
    workload_source_sha256 = verify_workload_source(series_root)
    values, by_pair = measurements_by_variant(plan, records)

    sampling = plan["sampling"]
    primary_metric = plan["workload"]["primary_metric"]
    variant_summaries = {}
    for variant in plan["variants"]:
        variant_id = variant["id"]
        metrics = {}
        for unit, metric_values in sorted(values[variant_id].items()):
            metrics[unit] = summarize_values(
                metric_values,
                0.95,
                sampling["bootstrap_resamples"],
                derived_seed(sampling["seed"], "variant\0{}\0{}".format(variant_id, unit)),
            )
        variant_summaries[variant_id] = {
            "role": variant["role"],
            "binary_sha256": binary_digests[variant_id],
            "primary_metric": primary_metric,
            "primary_metric_direction": plan["workload"]["metric_direction"],
            "metrics": metrics,
        }

    comparison_summaries = {}
    for comparison in plan.get("comparisons", []):
        numerator = comparison["numerator_variant"]
        denominator = comparison["denominator_variant"]
        metric = comparison["metric"]
        pair_indexes = sorted(set(by_pair[numerator]) & set(by_pair[denominator]))
        ratios = []
        for pair_index in pair_indexes:
            try:
                numerator_value = by_pair[numerator][pair_index][metric]
                denominator_value = by_pair[denominator][pair_index][metric]
            except KeyError:
                raise HarnessError("comparison metric {} is missing".format(metric))
            if denominator_value == 0:
                raise HarnessError("comparison denominator is zero")
            ratios.append(numerator_value / denominator_value)
        if len(ratios) != sampling["valid_samples_per_variant"]:
            raise HarnessError("comparison {} has incomplete pairs".format(comparison["id"]))
        comparison_summaries[comparison["id"]] = {
            "numerator_variant": numerator,
            "denominator_variant": denominator,
            "metric": metric,
            "ratio": "numerator-over-denominator",
            "paired": True,
            "statistics": summarize_values(
                ratios,
                0.95,
                sampling["bootstrap_resamples"],
                derived_seed(sampling["seed"], "comparison\0" + comparison["id"]),
            ),
        }

    measurement_records = [sample for _, sample in records if sample["phase"] == "measurement"]
    warmup_records = [sample for _, sample in records if sample["phase"] == "warmup"]
    summary = {
        "workload": {
            "id": plan["workload"]["id"],
            "benchmark_name": plan["workload"]["benchmark_name"],
            "primary_metric": primary_metric,
        },
        "sampling": {
            "measurement_count": len(measurement_records),
            "warmup_count": len(warmup_records),
            "valid_count": sum(1 for sample in measurement_records if sample["valid"]),
            "invalid_count": sum(1 for sample in measurement_records if not sample["valid"]),
            "excluded_count": sum(1 for sample in measurement_records if not sample["included_in_analysis"]),
            "seed": sampling["seed"],
            "schedule_algorithm": schedule["algorithm"],
        },
        "correctness": {"all_ok": True, "record_sha256": correctness_digest},
        "workload_source_sha256": workload_source_sha256,
        "variants": variant_summaries,
        "comparisons": comparison_summaries,
        "claim": {
            "allowed": series["performance_conclusion_allowed"],
            "classification": environment["classification"],
            "statement": (
                "Authoritative comparison evidence; apply the frozen performance charter before making a release claim."
                if series["performance_conclusion_allowed"]
                else "Performance conclusion is disabled for this series; preserve ratios as non-authoritative evidence."
            ),
        },
    }
    analysis = {
        "schema_id": "lions.performance.analysis.v1",
        "schema_version": SCHEMA_VERSION,
        "analysis_version": STATISTICS_VERSION,
        "harness_version": HARNESS_VERSION,
        "plan_id": plan["plan_id"],
        "series_id": series["series_id"],
        "result_classification": environment["classification"],
        "performance_conclusion_allowed": series["performance_conclusion_allowed"],
        "evidence_digests": {
            "plan_sha256": file_sha256(series_root / "plan.json"),
            "environment_sha256": file_sha256(series_root / "environment.json"),
            "commands_sha256": file_sha256(series_root / "commands.json"),
            "build_sha256": file_sha256(series_root / "build.json"),
            "correctness_sha256": file_sha256(series_root / "correctness.json"),
            "schedule_sha256": file_sha256(series_root / "schedule.json"),
            "workload_source_sha256": file_sha256(series_root / "workload-source.json"),
        },
        "raw_sample_digests": raw_digest_entries,
        "raw_sample_set_sha256": raw_digest,
        "summary": summary,
        "summary_sha256": object_sha256(summary),
    }
    validate_analysis_record(analysis)
    return analysis


def command_text(argv):
    return " ".join(shlex.quote(item) for item in argv)


def render_report(series_root, analysis):
    plan = load_json(series_root / "plan.json")
    environment = load_json(series_root / "environment.json")
    commands = load_json(series_root / "commands.json")
    lines = [
        "# Performance Capture Report: `{}`".format(plan["plan_id"]),
        "",
        "> 结论边界：`{}`；{}".format(
            analysis["result_classification"], analysis["summary"]["claim"]["statement"]
        ),
        "",
        "## Evidence identity",
        "",
        "- series: `{}`".format(analysis["series_id"]),
        "- plan: `{}`".format(analysis["plan_id"]),
        "- Go: `{}` / `{}`".format(
            environment["software"]["go"]["version"],
            environment["software"]["go"]["source_revision"],
        ),
        "- Go binary SHA-256: `{}`".format(environment["software"]["go"]["binary_sha256"]),
        "- raw sample set SHA-256: `{}`".format(analysis["raw_sample_set_sha256"]),
        "- summary SHA-256: `{}`".format(analysis["summary_sha256"]),
        "",
        "## Correctness and sampling",
        "",
        "Correctness 在 warmup 与 measurement 之前通过；无效样本和排除样本均为 0。warmup 不进入统计。",
        "",
        "| Variant | Samples | Median | Mean | p95 | Median 95% CI |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    primary_metric = plan["workload"]["primary_metric"]
    for variant in plan["variants"]:
        variant_id = variant["id"]
        stats = analysis["summary"]["variants"][variant_id]["metrics"][primary_metric]
        interval = stats["median_confidence_interval"]
        lines.append(
            "| `{}` | {} | {:.6g} {} | {:.6g} {} | {:.6g} {} | [{:.6g}, {:.6g}] {} |".format(
                variant_id,
                stats["count"],
                stats["median"],
                primary_metric,
                stats["mean"],
                primary_metric,
                stats["p95"],
                primary_metric,
                interval["lower"],
                interval["upper"],
                primary_metric,
            )
        )
    if plan.get("comparisons"):
        lines.extend(
            [
                "",
                "## Paired comparisons",
                "",
                "Ratio 方向由 frozen plan 固定为 numerator/denominator；不能在看到结果后倒置。",
                "",
                "| Comparison | Ratio metric | Median | p95 | Median 95% CI |",
                "| --- | --- | ---: | ---: | ---: |",
            ]
        )
        for comparison in plan["comparisons"]:
            comparison_id = comparison["id"]
            result = analysis["summary"]["comparisons"][comparison_id]
            stats = result["statistics"]
            interval = stats["median_confidence_interval"]
            lines.append(
                "| `{}` | `{}/{}` {} | {:.6g} | {:.6g} | [{:.6g}, {:.6g}] |".format(
                    comparison_id,
                    result["numerator_variant"],
                    result["denominator_variant"],
                    result["metric"],
                    stats["median"],
                    stats["p95"],
                    interval["lower"],
                    interval["upper"],
                )
            )
    lines.extend(
        [
            "",
            "统计定义：R-7 linear percentile；sample standard deviation；MAD；确定性 "
            "percentile bootstrap median CI。完整结果见 `analysis.json`。",
            "",
            "## Materialized commands",
            "",
        ]
    )
    for command in commands["commands"]:
        lines.extend(
            [
                "### `{}`".format(command["command_id"]),
                "",
                "- cwd: `{}`".format(command["cwd"]),
                "- argv: `{}`".format(command_text(command["argv"])),
                "- command SHA-256: `{}`".format(command["command_sha256"]),
                "",
            ]
        )
    analyzer = REPO_ROOT / "utils/performance/analyze.py"
    lines.extend(
        [
            "## Recompute",
            "",
            "```bash",
            "cd {}".format(shlex.quote(str(REPO_ROOT))),
            "{} {} --series {} --check".format(
                shlex.quote(sys.executable), shlex.quote(str(analyzer)), shlex.quote(str(series_root))
            ),
            "```",
            "",
            "期望 `summary SHA-256` 为 `{}`。任何 raw sample、command、correctness 或 binary 漂移都会使检查失败。".format(
                analysis["summary_sha256"]
            ),
            "",
            "## Limitations",
            "",
            (
                "该 series 为 trend-only；共享主机噪声会影响数值，不能据此签发正式性能结论。"
                if analysis["result_classification"] == "trend-only"
                else "该 series 已通过登记机器的 authority preflight；结论仍受 frozen charter 和 workload 范围约束。"
            ),
            "",
        ]
    )
    return "\n".join(lines)


def analyze(series_root, check):
    series_root = Path(series_root).resolve()
    computed = compute_analysis(series_root)
    analysis_path = series_root / "analysis.json"
    if check:
        if not analysis_path.is_file():
            raise HarnessError("analysis.json is missing")
        stored = load_json(analysis_path)
        validate_analysis_record(stored)
        if stored != computed:
            raise HarnessError(
                "stored analysis differs from raw-data recomputation (stored {}, computed {})".format(
                    stored.get("summary_sha256"), computed["summary_sha256"]
                )
            )
    else:
        write_json(analysis_path, computed)
        (series_root / "report.md").write_text(render_report(series_root, computed), encoding="utf-8")
        series = load_json(series_root / "series.json")
        series["status"] = "analyzed"
        series["analysis_sha256"] = file_sha256(analysis_path)
        write_json(series_root / "series.json", series)
    return computed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--series", required=True, type=Path)
    parser.add_argument("--check", action="store_true", help="do not write; compare against stored analysis")
    arguments = parser.parse_args()
    try:
        result = analyze(arguments.series, arguments.check)
        print("SUMMARY {}".format(result["summary_sha256"]))
        print("RAW {}".format(result["raw_sample_set_sha256"]))
        print("CLASSIFICATION {}".format(result["result_classification"]))
        return 0
    except HarnessError as error:
        print("ERROR {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
