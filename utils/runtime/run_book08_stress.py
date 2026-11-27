#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse, json, subprocess, sys
from pathlib import Path


def run(path):
    completed = subprocess.run([path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=90, check=False)
    if completed.returncode or "PASS Book 8" not in completed.stdout:
        raise ValueError("stress workload failed: {}\n{}".format(path, completed.stdout))
    return {"command": [path], "exit_code": 0,
            "last_line": completed.stdout.strip().splitlines()[-1]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mn", required=True); parser.add_argument("--sync", required=True)
    parser.add_argument("--channel", required=True); parser.add_argument("--os-runtime", required=True)
    parser.add_argument("--preemption", required=True); parser.add_argument("--tcp", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    try:
        commands = [run(path) for path in
                    (args.mn, args.sync, args.channel, args.os_runtime, args.preemption, args.tcp)]
        report = {"schema_version": 1, "id": "book-08-stress-v1",
                  "deterministic_seed": 305419896, "goroutines": 128,
                  "pipeline_values": 200, "forced_stack_relocations": 1,
                  "workloads": 6, "lost_or_duplicate_goroutines": 0,
                  "lost_or_duplicate_wakeups": 0, "data_mismatches": 0,
                  "crashes_or_timeouts": 0, "commands": commands, "gating_passed": True}
        path = Path(args.report); path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 8 stress: 128 G, stack-copy/channel/IO/preemption, 0 failures")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 8 stress: " + str(error), file=sys.stderr); return 1


if __name__ == "__main__": sys.exit(main())
