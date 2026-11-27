#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Capture paired embedded/external Lions startup phase diagnostics."""

import argparse
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_CAPSULE = "CAPSULE 257923704 294155693 599423733 446496"
PHASE_KEYS = (
    "runtime-init-ns",
    "metadata-acquire-ns",
    "metadata-parse-ns",
    "address-patch-ns",
    "module-register-ns",
    "slice-ns",
    "map-ns",
    "gc-ns",
    "scheduler-init-ns",
    "scheduler-work-ns",
    "cleanup-ns",
)


class ProfileError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ProfileError(message)


def repository_path(path, label, require_file=False):
    resolved = Path(path).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise ProfileError("{} escaped the repository: {}".format(label, resolved))
    if require_file:
        require(resolved.is_file(), "{} is missing: {}".format(label, resolved))
    return resolved


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run_sample(command, environment):
    started = time.monotonic_ns()
    completed = subprocess.run(
        [str(item) for item in command],
        cwd=str(ROOT),
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=120,
    )
    wall_ns = time.monotonic_ns() - started
    require(completed.returncode == 0,
            "startup phase command failed: {}".format(completed.stderr.strip()))
    lines = completed.stdout.splitlines()
    require(lines.count(EXPECTED_CAPSULE) == 1, "startup correctness output changed")
    phases = [line for line in lines if line.startswith("STARTUP_PHASE ")]
    require(len(phases) == 1, "startup phase record is missing or duplicated")
    values = {}
    for entry in phases[0][len("STARTUP_PHASE "):].split():
        key, separator, raw = entry.partition("=")
        require(separator == "=" and key in PHASE_KEYS and key not in values,
                "startup phase field is malformed: " + entry)
        values[key] = int(raw)
    require(tuple(values) == PHASE_KEYS and all(value >= 0 for value in values.values()),
            "startup phase field inventory/order changed")
    return {"wall-ns": wall_ns, "phases": values}


def median_summary(samples):
    result = {"wall-ns": statistics.median(item["wall-ns"] for item in samples)}
    for key in PHASE_KEYS:
        result[key] = statistics.median(item["phases"][key] for item in samples)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--physical-stackmap", type=Path, required=True)
    parser.add_argument("--semantic-stackmap", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--seed", type=int, default=2026091205)
    arguments = parser.parse_args()
    try:
        require(arguments.samples >= 3, "startup phase profile requires at least three samples")
        binary = repository_path(arguments.binary, "startup binary", require_file=True)
        physical = repository_path(arguments.physical_stackmap, "physical stack map",
                                   require_file=True)
        semantic = repository_path(arguments.semantic_stackmap, "semantic stack map",
                                   require_file=True)
        artifact = repository_path(arguments.artifact_directory, "artifact directory")
        report_path = repository_path(arguments.report, "phase report")
        artifact.mkdir(parents=True, exist_ok=True)
        tool_tmp = artifact / "tool-tmp"
        tool_tmp.mkdir(exist_ok=True)
        environment = os.environ.copy()
        environment["TMPDIR"] = str(tool_tmp)
        commands = {
            "embedded": [binary, "startup-phases"],
            "external": [binary, physical, semantic, "startup-phases"],
        }
        randomizer = random.Random(arguments.seed)
        raw = {"embedded": [], "external": []}
        orders = []
        for sample in range(arguments.samples):
            order = ["embedded", "external"]
            randomizer.shuffle(order)
            orders.append(order)
            for mode in order:
                record = run_sample(commands[mode], environment)
                record["sample"] = sample
                raw[mode].append(record)
        summary = {mode: median_summary(values) for mode, values in raw.items()}
        summary["metadata-acquire-saved-ns"] = (
            summary["external"]["metadata-acquire-ns"] -
            summary["embedded"]["metadata-acquire-ns"]
        )
        report = {
            "schema_id": "lions.performance.book-12-startup-phase-profile.v1",
            "samples_per_mode": arguments.samples,
            "seed": arguments.seed,
            "binary_sha256": sha256(binary),
            "physical_stackmap_sha256": sha256(physical),
            "semantic_stackmap_sha256": sha256(semantic),
            "orders": orders,
            "summary": summary,
            "raw": raw,
            "correctness_mismatches": 0,
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        print("PASS Book 12 startup phases: embedded metadata acquire median {} ns, "
              "external {} ns, saved {} ns".format(
                  summary["embedded"]["metadata-acquire-ns"],
                  summary["external"]["metadata-acquire-ns"],
                  summary["metadata-acquire-saved-ns"],
              ))
        return 0
    except (ProfileError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL Book 12 startup phases: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
