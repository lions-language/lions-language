#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate Book 09 ActionID, local cache, and bounded parallel execution."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def run(command):
    return subprocess.run(
        [str(item) for item in command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def reset(path):
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def lines(path):
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8").splitlines()


def temporary_files(path):
    return [item for item in path.rglob("*") if item.is_file() and ".tmp-" in item.name]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    arguments.producer = arguments.producer.resolve()
    arguments.artifact_directory = arguments.artifact_directory.resolve()
    arguments.report = arguments.report.resolve()
    try:
        arguments.artifact_directory.mkdir(parents=True, exist_ok=True)
        candidate_report = arguments.artifact_directory / "candidate-report.json"
        candidate = run([
            arguments.producer,
            "--artifact-directory", arguments.artifact_directory,
            "--report", candidate_report,
        ])
        require(candidate.returncode == 0,
                "cache/parallel candidate failed: " + candidate.stdout + candidate.stderr)
        require("PASS Book 9 cache/parallel candidate" in candidate.stdout,
                "cache/parallel candidate omitted its stable success marker")
        report = json.loads(candidate_report.read_text(encoding="utf-8"))
        require(report.get("cache_false_hits") == 0 and
                report.get("accepted_corruptions") == 0 and
                report.get("unexpected_invalidations") == 0 and
                report.get("warm_dependency_source_reads") == 0,
                "cache zero-failure policy changed")

        cross_root = arguments.artifact_directory / "cross-process"
        reset(cross_root)
        cross_cache = cross_root / "cache"
        cross_counter = cross_root / "counter.txt"
        command = [arguments.producer, "--worker-cache", cross_cache,
                   "--counter", cross_counter]
        first = subprocess.Popen(
            [str(item) for item in command], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, universal_newlines=True)
        second = subprocess.Popen(
            [str(item) for item in command], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, universal_newlines=True)
        first_stdout, first_stderr = first.communicate(timeout=30)
        second_stdout, second_stderr = second.communicate(timeout=30)
        require(first.returncode == 0 and second.returncode == 0,
                "cross-process cache workers failed: " + first_stderr + second_stderr)
        require(len(lines(cross_counter)) == 1,
                "cross-process per-action lease executed more than one producer")
        first_digest = first_stdout.strip().split()[-1]
        second_digest = second_stdout.strip().split()[-1]
        require(first_digest == second_digest ==
                "78a6f29334ffecfafb29ef019591d7dbc7df238097c828891544dacd091d1ef8",
                "cross-process waiters observed different content")

        crash_root = arguments.artifact_directory / "killed-producer"
        reset(crash_root)
        crash_cache = crash_root / "cache"
        crash_counter = crash_root / "counter.txt"
        crashed = run([
            arguments.producer, "--worker-cache", crash_cache,
            "--counter", crash_counter, "--crash",
        ])
        partial_indexes = len(list(crash_cache.rglob("*.entry")))
        recovered = run([
            arguments.producer, "--worker-cache", crash_cache,
            "--counter", crash_counter,
        ])
        require(crashed.returncode == 86 and recovered.returncode == 0,
                "killed producer lease was not recoverable: " + recovered.stderr)
        require(partial_indexes == 0 and len(lines(crash_counter)) == 2,
                "killed producer published an index or blocked recomputation")
        require(recovered.stdout.strip().startswith("executed "),
                "post-crash worker did not execute recovery producer")

        cross_temporary_leaks = (len(temporary_files(cross_root)) +
                                 len(temporary_files(crash_root)))
        require(cross_temporary_leaks == 0,
                "cross-process cache left a temporary file")
        report.update({
            "cross_process_waiters": 2,
            "cross_process_producer_calls": 1,
            "cross_process_outputs_exact": True,
            "killed_producer_exit": 86,
            "killed_producer_partial_indexes": partial_indexes,
            "killed_producer_recovery_calls": 2,
            "killed_producer_recovered": True,
            "cross_process_temporary_leaks": cross_temporary_leaks,
        })
        schema = json.loads((ROOT / "config" / "quality" / "schemas" /
                             "book-09-cache-incremental-v1.schema.json").read_text(
                                 encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 9 cache/parallel: ActionID exact, cache fail-closed, bounded DAG")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 9 cache/parallel: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
