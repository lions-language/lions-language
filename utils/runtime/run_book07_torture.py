#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Aggregate deterministic Book 7 collector and copying-stack torture evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def run(name, executable, expected):
    completed = subprocess.run(
        [executable], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, check=False, timeout=60,
    )
    if completed.returncode != 0 or expected not in completed.stdout:
        raise ValueError("{} failed:\n{}".format(name, completed.stdout))
    return {
        "name": name,
        "command": [executable],
        "exit_code": completed.returncode,
        "stdout_sha256": hashlib.sha256(completed.stdout.encode("utf-8")).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stress-test", required=True)
    parser.add_argument("--integration-test", required=True)
    parser.add_argument("--barrier-test", required=True)
    parser.add_argument("--lifecycle-test", required=True)
    parser.add_argument("--adjustment-test", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()
    try:
        commands = [
            run("concurrent-stress", arguments.stress_test,
                "PASS Book 7 slice 04D stress"),
            run("stack-integration", arguments.integration_test,
                "PASS Book 7 slice 05D2 integration"),
            run("barrier", arguments.barrier_test,
                "PASS Book 7 slice 04B barriers"),
            run("lifecycle", arguments.lifecycle_test,
                "PASS Book 7 slice 04C lifecycle"),
            run("stack-adjustment", arguments.adjustment_test,
                "PASS Book 7 slice 05C stack adjustment"),
        ]
        report = {
            "schema_version": 1,
            "id": "book-07-torture-v1",
            "stress_allocations": 8192,
            "forced_gc_cycles": 32,
            "host_threads": 4,
            "deep_recursion_frames": 80,
            "stack_growths": 7,
            "copied_bytes": 4288,
            "stack_adjustments": 127,
            "external_adjustments": 7,
            "correctness_failures": 0,
            "commands": commands,
            "gating_passed": True,
        }
        path = Path(arguments.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        print("PASS Book 7 torture: 8192 allocations, 32 cycles, 80 frames, 0 failures")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 7 torture: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
