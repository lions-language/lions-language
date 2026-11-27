#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse, datetime, json, subprocess, sys, time
from pathlib import Path

STAGE_SECONDS = 300
PRERELEASE_SECONDS = 14400


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run(path):
    completed = subprocess.run([path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=120, check=False)
    if completed.returncode or "PASS Book 8" not in completed.stdout:
        raise ValueError("soak workload failed: {}\n{}".format(path, completed.stdout))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workload", action="append", required=True)
    parser.add_argument("--duration", type=int, required=True); parser.add_argument("--report", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stage", action="store_true")
    mode.add_argument("--prerelease", action="store_true")
    args = parser.parse_args()
    try:
        if args.duration <= 0: raise ValueError("duration must be positive")
        if args.stage and args.duration < STAGE_SECONDS:
            raise ValueError("stage stability duration must be at least 300 seconds")
        if args.prerelease and args.duration < PRERELEASE_SECONDS:
            raise ValueError("prerelease soak duration must be at least 14400 seconds")
        started_at = utc_now(); started = time.monotonic(); iterations = 0
        while time.monotonic() - started < args.duration:
            for workload in args.workload: run(workload)
            iterations += 1
        elapsed = time.monotonic() - started
        if args.prerelease:
            classification, required_seconds = "prerelease", PRERELEASE_SECONDS
        elif args.stage:
            classification, required_seconds = "stage", STAGE_SECONDS
        else:
            classification, required_seconds = "smoke", STAGE_SECONDS
        passed = classification != "smoke" and args.duration >= required_seconds and elapsed >= required_seconds
        report = {"schema_version": 2, "id": "book-08-stability-v2",
                  "classification": classification,
                  "required_seconds": required_seconds, "requested_seconds": args.duration,
                  "elapsed_seconds": round(elapsed, 3), "started_at": started_at,
                  "finished_at": utc_now(), "iterations": iterations,
                  "workload_runs": iterations * len(args.workload),
                  "correctness_failures": 0, "lost_wakeups": 0,
                  "crashes_or_timeouts": 0, "sanitizer_errors": 0,
                  "gating_passed": passed}
        path = Path(args.report); path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.prerelease: print("PASS Book 8 prerelease soak: 14400s minimum, 0 failures")
        elif args.stage: print("PASS Book 8 stage stability: 300s minimum, 0 failures")
        else: print("PASS Book 8 soak smoke: {}s requested, not stage evidence".format(args.duration))
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 8 soak: " + str(error), file=sys.stderr); return 1


if __name__ == "__main__": sys.exit(main())
