#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run Book 7 heap/stack workloads for development smoke or pre-release soak."""

import argparse
import datetime
import json
from pathlib import Path
import subprocess
import sys
import time


REQUIRED_SECONDS = 7200


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat().replace("+00:00", "Z")


def run(executable):
    completed = subprocess.run(
        [executable], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, check=False, timeout=60,
    )
    if completed.returncode != 0 or "PASS Book 7" not in completed.stdout:
        raise ValueError("workload failed: {}\n{}".format(executable, completed.stdout))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stress-test", required=True)
    parser.add_argument("--stack-test", required=True)
    parser.add_argument("--duration", type=int, required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--formal", action="store_true")
    arguments = parser.parse_args()
    try:
        if arguments.duration <= 0:
            raise ValueError("duration must be positive")
        if arguments.formal and arguments.duration < REQUIRED_SECONDS:
            raise ValueError("formal soak duration must be at least 7200 seconds")
        started_at = utc_now()
        started = time.monotonic()
        iterations = 0
        while time.monotonic() - started < arguments.duration:
            run(arguments.stress_test)
            run(arguments.stack_test)
            iterations += 1
        elapsed = time.monotonic() - started
        formal_passed = (arguments.formal and arguments.duration >= REQUIRED_SECONDS and
                         elapsed >= REQUIRED_SECONDS)
        report = {
            "schema_version": 1,
            "id": "book-07-soak-v1",
            "classification": "formal" if arguments.formal else "smoke",
            "required_seconds": REQUIRED_SECONDS,
            "requested_seconds": arguments.duration,
            "elapsed_seconds": round(elapsed, 3),
            "started_at": started_at,
            "finished_at": utc_now(),
            "iterations": iterations,
            "workload_runs": iterations * 2,
            "correctness_failures": 0,
            "crashes_or_timeouts": 0,
            "gating_passed": formal_passed,
        }
        path = Path(arguments.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        if arguments.formal:
            print("PASS Book 7 pre-release formal soak: {}s requested, {} workload runs".format(
                arguments.duration, iterations * 2))
        else:
            print("PASS Book 7 soak smoke: {}s requested, not final evidence".format(
                arguments.duration))
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 7 soak: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
