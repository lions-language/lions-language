#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Shared primitives for the Lions performance evidence harness.

The module intentionally uses only the Python 3.7 standard library.  Book 1
must be runnable before Lions has a package manager or a Python dependency
bootstrap of its own.
"""

import datetime
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_ROOT = REPO_ROOT / "config/performance/schemas"
SCHEMA_VERSION = 1
HARNESS_VERSION = "book01-v1"
STATISTICS_VERSION = "lions-descriptive-bootstrap-v1"
GO_BENCHMARK_LINE = re.compile(r"^(Benchmark\S+)\s+(\d+)\s+(.+)$")
NUMBER = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")


class HarnessError(RuntimeError):
    """A user-visible contract or execution failure."""


def load_json(path):
    with Path(path).open("r", encoding="utf-8") as stream:
        return json.load(stream)


def canonical_json_bytes(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def object_sha256(value):
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-{}".format(os.getpid()))
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write("\n")
    os.replace(str(temporary), str(path))


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def require(condition, message):
    if not condition:
        raise HarnessError(message)


def require_keys(value, keys, context):
    require(isinstance(value, dict), "{} must be an object".format(context))
    missing = [key for key in keys if key not in value]
    require(not missing, "{} missing keys: {}".format(context, ", ".join(missing)))


def require_string(value, context):
    require(isinstance(value, str) and value != "", "{} must be a non-empty string".format(context))


def validate_command_template(command, context):
    require_keys(command, ("argv", "cwd", "timeout_seconds"), context)
    require(isinstance(command["argv"], list) and command["argv"], "{}.argv must be non-empty".format(context))
    for index, argument in enumerate(command["argv"]):
        require_string(argument, "{}.argv[{}]".format(context, index))
    require_string(command["cwd"], context + ".cwd")
    require(
        isinstance(command["timeout_seconds"], int) and command["timeout_seconds"] > 0,
        "{}.timeout_seconds must be a positive integer".format(context),
    )


def validate_plan(plan):
    require_keys(
        plan,
        (
            "schema_version",
            "schema_id",
            "plan_id",
            "purpose",
            "target",
            "claims",
            "go_baseline",
            "workload",
            "commands",
            "sampling",
            "variants",
        ),
        "plan",
    )
    require(plan["schema_version"] == SCHEMA_VERSION, "unsupported plan schema_version")
    require(plan["schema_id"] == "lions.performance.benchmark-plan.v1", "unsupported plan schema_id")
    require_string(plan["plan_id"], "plan.plan_id")
    require_string(plan["purpose"], "plan.purpose")
    require(plan["target"] == "x86_64-unknown-linux-gnu", "Book 1 plan target must be x86_64-unknown-linux-gnu")

    claims = plan["claims"]
    require_keys(claims, ("performance_conclusion", "required_classification"), "plan.claims")
    require(isinstance(claims["performance_conclusion"], bool), "performance_conclusion must be boolean")
    require(
        claims["required_classification"] in ("trend-only", "authoritative"),
        "invalid required classification",
    )

    baseline = plan["go_baseline"]
    require_keys(baseline, ("version", "revision", "source_id"), "plan.go_baseline")
    require(baseline["version"] == "go1.24.6", "Book 1 baseline must be go1.24.6")
    require(
        re.match(r"^[0-9a-f]{40}$", baseline["revision"]) is not None,
        "plan.go_baseline.revision must be a full 40-hex commit",
    )

    workload = plan["workload"]
    require_keys(workload, ("id", "root", "benchmark_name", "primary_metric", "metric_direction"), "plan.workload")
    require_string(workload["benchmark_name"], "plan.workload.benchmark_name")
    require(workload["benchmark_name"].startswith("Benchmark"), "benchmark_name must start with Benchmark")
    require(workload["metric_direction"] in ("lower-is-better", "higher-is-better"), "invalid metric direction")

    commands = plan["commands"]
    require_keys(commands, ("build", "correctness", "benchmark"), "plan.commands")
    for phase in ("build", "correctness", "benchmark"):
        validate_command_template(commands[phase], "plan.commands." + phase)

    sampling = plan["sampling"]
    require_keys(sampling, ("warmups_per_variant", "valid_samples_per_variant", "seed", "bootstrap_resamples"), "plan.sampling")
    require(isinstance(sampling["warmups_per_variant"], int) and sampling["warmups_per_variant"] >= 0, "warmups must be >= 0")
    require(
        isinstance(sampling["valid_samples_per_variant"], int)
        and sampling["valid_samples_per_variant"] >= 1,
        "valid_samples_per_variant must be >= 1",
    )
    require(isinstance(sampling["seed"], int) and sampling["seed"] >= 0, "seed must be a non-negative integer")
    require(
        isinstance(sampling["bootstrap_resamples"], int) and sampling["bootstrap_resamples"] >= 100,
        "bootstrap_resamples must be >= 100",
    )

    variants = plan["variants"]
    require(isinstance(variants, list) and variants, "plan.variants must be non-empty")
    ids = []
    for index, variant in enumerate(variants):
        context = "plan.variants[{}]".format(index)
        require_keys(variant, ("id", "role", "environment"), context)
        require_string(variant["id"], context + ".id")
        require(variant["role"] in ("baseline", "candidate", "control"), context + ".role is invalid")
        require(isinstance(variant["environment"], dict), context + ".environment must be an object")
        for name, value in variant["environment"].items():
            require_string(name, context + ".environment key")
            require(isinstance(value, str), context + ".environment values must be strings")
        variables = variant.get("variables", {})
        require(isinstance(variables, dict), context + ".variables must be an object")
        for name, value in variables.items():
            require_string(name, context + ".variables key")
            require(isinstance(value, str), context + ".variables values must be strings")
        overrides = variant.get("commands", {})
        require(isinstance(overrides, dict), context + ".commands must be an object")
        require(
            not (set(overrides) - {"build", "correctness", "benchmark"}),
            context + ".commands has an unknown phase",
        )
        for phase, template in overrides.items():
            validate_command_template(template, context + ".commands." + phase)
        ids.append(variant["id"])
    require(len(ids) == len(set(ids)), "variant ids must be unique")

    comparisons = plan.get("comparisons", [])
    require(isinstance(comparisons, list), "plan.comparisons must be an array")
    comparison_ids = []
    for index, comparison in enumerate(comparisons):
        context = "plan.comparisons[{}]".format(index)
        require_keys(comparison, ("id", "numerator_variant", "denominator_variant", "metric"), context)
        require_string(comparison["id"], context + ".id")
        require(comparison["numerator_variant"] in ids, context + " numerator is unknown")
        require(comparison["denominator_variant"] in ids, context + " denominator is unknown")
        require(comparison["numerator_variant"] != comparison["denominator_variant"], context + " variants must differ")
        comparison_ids.append(comparison["id"])
    require(len(comparison_ids) == len(set(comparison_ids)), "comparison ids must be unique")
    if claims["performance_conclusion"]:
        require(claims["required_classification"] == "authoritative", "performance conclusions require authoritative classification")
        require(bool(comparisons), "performance conclusions require at least one declared comparison")
    return plan


def expand_string(value, variables):
    try:
        return value.format(**variables)
    except KeyError as error:
        raise HarnessError("unknown command placeholder: {}".format(error.args[0]))


def materialize_command(template, variables):
    return {
        "argv": [expand_string(argument, variables) for argument in template["argv"]],
        "cwd": expand_string(template["cwd"], variables),
        "timeout_seconds": template["timeout_seconds"],
    }


def execute(command, environment):
    started_at = utc_now()
    monotonic_start = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(
            command["argv"],
            cwd=command["cwd"],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=command["timeout_seconds"],
        )
        exit_code = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
    except subprocess.TimeoutExpired as error:
        timed_out = True
        exit_code = 124
        stdout = error.stdout or ""
        stderr = error.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
    except OSError as error:
        exit_code = 127
        stdout = ""
        stderr = str(error)
    duration = time.monotonic() - monotonic_start
    return {
        "started_at_utc": started_at,
        "completed_at_utc": utc_now(),
        "duration_seconds": duration,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout": stdout,
        "stderr": stderr,
    }


class XorShift64Star:
    """Versioned PRNG so bootstrap output is independent of Python random."""

    MASK = (1 << 64) - 1

    def __init__(self, seed):
        self.state = seed & self.MASK
        if self.state == 0:
            self.state = 0x9E3779B97F4A7C15

    def next_u64(self):
        value = self.state
        value ^= value >> 12
        value ^= (value << 25) & self.MASK
        value ^= value >> 27
        self.state = value & self.MASK
        return (self.state * 0x2545F4914F6CDD1D) & self.MASK

    def randbelow(self, upper):
        require(upper > 0, "randbelow upper bound must be positive")
        return self.next_u64() % upper


def schedule_variants(variant_ids, pair_count, seed):
    require(variant_ids, "cannot schedule zero variants")
    generator = XorShift64Star(seed)
    schedule = []
    for pair_index in range(pair_count):
        order = list(variant_ids)
        for index in range(len(order) - 1, 0, -1):
            swap = generator.randbelow(index + 1)
            order[index], order[swap] = order[swap], order[index]
        for order_index, variant_id in enumerate(order):
            schedule.append(
                {
                    "pair_index": pair_index,
                    "order_index": order_index,
                    "variant_id": variant_id,
                }
            )
    return schedule


def parse_go_benchmark_output(stdout, expected_name):
    matches = []
    for line in stdout.splitlines():
        match = GO_BENCHMARK_LINE.match(line.strip())
        if not match:
            continue
        name = match.group(1)
        if name != expected_name and re.match(r"^{}-\d+$".format(re.escape(expected_name)), name) is None:
            continue
        tokens = match.group(3).split()
        require(len(tokens) >= 2 and len(tokens) % 2 == 0, "malformed benchmark metrics: " + line)
        metrics = {}
        for index in range(0, len(tokens), 2):
            number, unit = tokens[index], tokens[index + 1]
            require(NUMBER.match(number) is not None, "invalid metric number {}".format(number))
            require(unit not in metrics, "duplicate metric unit {}".format(unit))
            value = float(number)
            require(math.isfinite(value), "non-finite metric {}".format(number))
            metrics[unit] = value
        matches.append(
            {
                "benchmark_name": name,
                "iterations": int(match.group(2)),
                "metrics": metrics,
                "source_line": line,
            }
        )
    require(len(matches) == 1, "expected exactly one {} result, found {}".format(expected_name, len(matches)))
    return matches[0]


def percentile(values, probability):
    """R-7/NumPy-linear quantile over a finite, non-empty sample."""

    require(values, "percentile requires at least one value")
    require(0.0 <= probability <= 1.0, "percentile probability is out of range")
    ordered = sorted(float(value) for value in values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * probability
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def median_absolute_deviation(values):
    center = statistics.median(values)
    return statistics.median([abs(value - center) for value in values])


def bootstrap_median_ci(values, confidence_level, resamples, seed):
    require(values, "bootstrap requires at least one value")
    require(0.0 < confidence_level < 1.0, "invalid confidence level")
    generator = XorShift64Star(seed)
    medians = []
    count = len(values)
    for _ in range(resamples):
        sample = [values[generator.randbelow(count)] for _ in range(count)]
        medians.append(float(statistics.median(sample)))
    tail = (1.0 - confidence_level) / 2.0
    return {
        "level": confidence_level,
        "lower": percentile(medians, tail),
        "upper": percentile(medians, 1.0 - tail),
        "method": "percentile-bootstrap-of-median",
        "resamples": resamples,
        "prng": "xorshift64star-v1",
        "seed": seed,
    }


def derived_seed(base_seed, label):
    digest = hashlib.sha256((str(base_seed) + "\0" + label).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=False)


def summarize_values(values, confidence_level, resamples, seed):
    require(values, "cannot summarize an empty value list")
    finite_values = [float(value) for value in values]
    require(all(math.isfinite(value) for value in finite_values), "statistics input contains non-finite values")
    count = len(finite_values)
    return {
        "count": count,
        "minimum": min(finite_values),
        "maximum": max(finite_values),
        "mean": statistics.mean(finite_values),
        "median": statistics.median(finite_values),
        "sample_standard_deviation": statistics.stdev(finite_values) if count > 1 else 0.0,
        "median_absolute_deviation": median_absolute_deviation(finite_values),
        "p50": percentile(finite_values, 0.50),
        "p95": percentile(finite_values, 0.95),
        "p99": percentile(finite_values, 0.99),
        "median_confidence_interval": bootstrap_median_ci(
            finite_values, confidence_level, resamples, seed
        ),
    }


def validate_environment_record(value):
    require_keys(
        value,
        (
            "schema_version",
            "schema_id",
            "captured_at_utc",
            "classification",
            "authority",
            "host",
            "cpu",
            "memory",
            "numa",
            "software",
            "process_environment",
            "noise_probe",
        ),
        "environment",
    )
    require(value["schema_version"] == SCHEMA_VERSION, "unsupported environment schema")
    require(value["schema_id"] == "lions.performance.environment.v1", "unsupported environment schema id")
    require(value["classification"] in ("trend-only", "authoritative"), "invalid environment classification")
    authority = value["authority"]
    require_keys(authority, ("registered", "machine_id", "registry_file", "qualification_reasons"), "environment.authority")
    require(isinstance(authority["registered"], bool), "authority.registered must be boolean")
    require(isinstance(authority["qualification_reasons"], list), "qualification_reasons must be an array")
    require(all(isinstance(reason, str) and reason for reason in authority["qualification_reasons"]), "invalid qualification reason")
    host = value["host"]
    require_keys(host, ("system", "kernel_release", "architecture", "hostname", "container_image_digest"), "environment.host")
    require(host["system"] == "Linux" and host["architecture"] == "x86_64", "environment host target mismatch")
    cpu = value["cpu"]
    require_keys(
        cpu,
        ("model", "microcode", "process_affinity_cpu_list", "process_affinity_count", "governors_by_cpu", "turbo_enabled"),
        "environment.cpu",
    )
    require(isinstance(cpu["process_affinity_count"], int) and cpu["process_affinity_count"] > 0, "invalid CPU affinity count")
    require(isinstance(cpu["governors_by_cpu"], dict), "governors_by_cpu must be an object")
    software = value["software"]
    require_keys(software, ("libc", "python", "go", "harness_version", "lions_checkout"), "environment.software")
    go = software["go"]
    require_keys(
        go,
        ("source_root", "source_revision", "source_clean", "version", "binary", "binary_sha256", "go_env", "tool_binaries"),
        "environment.software.go",
    )
    require(re.match(r"^[0-9a-f]{40}$", go["source_revision"]) is not None, "invalid Go source revision")
    require(re.match(r"^[0-9a-f]{64}$", go["binary_sha256"]) is not None, "invalid Go binary digest")
    require(go["source_clean"] is True, "Go source identity is not clean")
    require(isinstance(go["tool_binaries"], dict) and set(("compile", "link")) <= set(go["tool_binaries"]), "Go tool binary ledger is incomplete")
    require(isinstance(value["process_environment"], dict), "process_environment must be an object")
    require(all(isinstance(item, str) for item in value["process_environment"].values()), "process environment values must be strings")
    if value["classification"] == "authoritative":
        require(authority["registered"] is True and not authority["qualification_reasons"], "authoritative environment is not qualified")
        require(value["numa"].get("fixed_policy_proven") is True, "authoritative NUMA policy is unproven")
        require(host["container_image_digest"] is not None, "authoritative container digest is missing")


def validate_command_manifest(value):
    require_keys(value, ("schema_id", "schema_version", "plan_id", "commands", "environment_policy"), "commands")
    require(value["schema_version"] == SCHEMA_VERSION, "unsupported command schema")
    require(value["schema_id"] == "lions.performance.command-manifest.v1", "unsupported command schema id")
    require(isinstance(value["commands"], list) and value["commands"], "command manifest is empty")
    for index, command in enumerate(value["commands"]):
        require_keys(
            command,
            ("command_id", "phase", "variant_id", "argv", "cwd", "timeout_seconds", "environment"),
            "commands[{}]".format(index),
        )
        require(isinstance(command["argv"], list) and command["argv"], "materialized argv is empty")


def validate_raw_sample(value):
    require_keys(
        value,
        (
            "schema_version",
            "schema_id",
            "sample_id",
            "plan_id",
            "variant_id",
            "phase",
            "included_in_analysis",
            "valid",
            "failure",
            "pair_index",
            "order_index",
            "command_id",
            "execution",
            "benchmark_result",
            "correctness_sha256",
        ),
        "raw sample",
    )
    require(value["schema_version"] == SCHEMA_VERSION, "unsupported raw sample schema")
    require(value["schema_id"] == "lions.performance.raw-sample.v1", "unsupported raw sample schema id")
    require(value["phase"] in ("warmup", "measurement"), "invalid sample phase")
    execution = value["execution"]
    require_keys(
        execution,
        ("started_at_utc", "completed_at_utc", "duration_seconds", "exit_code", "timed_out", "stdout", "stderr"),
        "raw sample execution",
    )
    result = value["benchmark_result"]
    if value["valid"]:
        require(execution["exit_code"] == 0 and not execution["timed_out"], "valid raw sample execution failed")
        require_keys(result, ("benchmark_name", "iterations", "metrics", "source_line"), "benchmark result")
        require(isinstance(result["metrics"], dict) and result["metrics"], "benchmark metrics are empty")
    else:
        require(value["included_in_analysis"] is False, "invalid sample cannot be included in analysis")
        require(isinstance(value["failure"], str) and value["failure"], "invalid sample needs a failure reason")


def validate_analysis_record(value):
    require_keys(
        value,
        (
            "schema_version",
            "schema_id",
            "analysis_version",
            "plan_id",
            "series_id",
            "result_classification",
            "performance_conclusion_allowed",
            "evidence_digests",
            "raw_sample_set_sha256",
            "summary",
            "summary_sha256",
        ),
        "analysis",
    )
    require(value["schema_version"] == SCHEMA_VERSION, "unsupported analysis schema")
    require(value["schema_id"] == "lions.performance.analysis.v1", "unsupported analysis schema id")
    require(isinstance(value["evidence_digests"], dict), "analysis evidence_digests must be an object")
    require(
        all(re.match(r"^[0-9a-f]{64}$", digest) is not None for digest in value["evidence_digests"].values()),
        "analysis contains an invalid evidence digest",
    )
    require(value["summary_sha256"] == object_sha256(value["summary"]), "analysis summary digest mismatch")


def validate_series_record(value):
    require_keys(
        value,
        (
            "schema_id",
            "schema_version",
            "series_id",
            "plan_id",
            "plan_path",
            "source_plan_sha256",
            "plan_sha256",
            "started_at_utc",
            "completed_at_utc",
            "status",
            "result_classification",
            "performance_conclusion_allowed",
            "phase_order",
            "failure",
        ),
        "series",
    )
    require(value["schema_id"] == "lions.performance.series.v1", "unsupported series schema id")
    require(value["schema_version"] == SCHEMA_VERSION, "unsupported series schema")
    require(value["status"] in ("running", "captured", "analyzed", "failed"), "invalid series status")
