#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse, json, subprocess, sys
from pathlib import Path


def run(path, marker):
    completed = subprocess.run([path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=90, check=False)
    if completed.returncode or marker not in completed.stdout:
        raise ValueError("conformance workload failed: {}\n{}".format(path, completed.stdout))
    return {"command": [path], "exit_code": completed.returncode,
            "pass_marker": marker}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--abi", required=True); parser.add_argument("--mn", required=True)
    parser.add_argument("--sync", required=True); parser.add_argument("--channel", required=True)
    parser.add_argument("--os-runtime", required=True); parser.add_argument("--preemption", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    workloads = [
        (args.abi, "PASS Book 8 slice 01A"), (args.mn, "PASS Book 8 slice 02D"),
        (args.sync, "PASS Book 8 slice 03"), (args.channel, "PASS Book 8 slice 04"),
        (args.os_runtime, "PASS Book 8 slice 05"),
        (args.preemption, "PASS Book 8 slice 06"),
    ]
    try:
        commands = [run(path, marker) for path, marker in workloads]
        report = {"schema_version": 1, "id": "book-08-conformance-v1",
                  "scheduler_abi_version": 0, "workloads": len(commands),
                  "invalid_or_duplicate_events": 0, "correctness_failures": 0,
                  "commands": commands, "gating_passed": True}
        path = Path(args.report); path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 8 conformance: 6 workloads, scheduler ABI v0, 0 failures")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 8 conformance: " + str(error), file=sys.stderr); return 1


if __name__ == "__main__": sys.exit(main())
