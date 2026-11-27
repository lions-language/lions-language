#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Verify representative MX01 workloads in Debug, Release, and Sanitize."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, write_json


CASES = (
    ("scheduler-scaling", "8", "4096", "cross-p-ready"),
    ("channel-topology", "8x8", "0", "pointer"),
    ("channel-blocked-queues", "sender", "8", "close"),
    ("channel-close-race", "send-receive-close", "0"),
    ("select-width-readiness", "16", "all-ready"),
    ("timer-lifecycle", "4", "reset"),
)


def require(condition, message):
    if not condition:
        raise HarnessError(message)


def repository_path(value, label):
    path = Path(value)
    if not path.is_absolute():
        path = REPO_ROOT / path
    resolved = path.resolve()
    try:
        resolved.relative_to(REPO_ROOT.resolve())
    except ValueError:
        raise HarnessError("{} escaped the repository: {}".format(label, resolved))
    return resolved


def verify_profile(profile, binary, artifact, repetitions):
    binary = repository_path(binary, profile + " binary")
    require(binary.is_file(), profile + " binary is missing")
    environment = os.environ.copy()
    environment["TMPDIR"] = str(artifact / "compiler-tmp")
    sanitizer_policy = "default"
    if profile == "sanitize":
        environment["ASAN_OPTIONS"] = "detect_leaks=0"
        sanitizer_policy = "ASan/UBSan enabled; LeakSanitizer disabled under ptrace host"
    records = []
    for repetition in range(1, repetitions + 1):
        for case in CASES:
            completed = subprocess.run(
                [str(binary)] + list(case), cwd=str(REPO_ROOT), env=environment,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                timeout=90, check=False,
            )
            require(completed.returncode == 0,
                    "{} repetition {} failed {}: {}{}".format(
                        profile, repetition, case[0], completed.stdout, completed.stderr))
            try:
                payload = json.loads(completed.stdout)
            except ValueError:
                raise HarnessError(profile + " emitted a non-JSON result for " + case[0])
            require(isinstance(payload.get("checksum"), int) and
                    isinstance(payload.get("completed"), int) and
                    payload["completed"] > 0,
                    profile + " emitted an invalid result for " + case[0])
            records.append({
                "repetition": repetition,
                "family": case[0], "argv": list(case), "checksum": payload["checksum"],
                "completed": payload["completed"],
            })
    return {
        "profile": profile,
        "binary": str(binary.relative_to(REPO_ROOT)),
        "binary_sha256": file_sha256(binary),
        "sanitizer_policy": sanitizer_policy,
        "repetitions": repetitions,
        "tests": len(records),
        "failures": 0,
        "records": records,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--sanitize", required=True)
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--repetitions", type=int, default=1)
    arguments = parser.parse_args()
    try:
        artifact = repository_path(arguments.artifact_directory, "artifact directory")
        required_root = (REPO_ROOT / "out/book-12-optimization/matrix-expansion-20260909").resolve()
        try:
            relative = artifact.relative_to(required_root)
        except ValueError:
            raise HarnessError("artifact directory escaped the expanded matrix root")
        require(relative.parts, "artifact directory cannot equal the expanded matrix root")
        artifact.mkdir(parents=True, exist_ok=True)
        (artifact / "compiler-tmp").mkdir(exist_ok=True)
        output = repository_path(arguments.output, "output")
        try:
            output.relative_to(artifact)
        except ValueError:
            raise HarnessError("output must be inside artifact directory")
        require(1 <= arguments.repetitions <= 100,
                "repetitions must be between 1 and 100")
        profiles = [
            verify_profile("debug", arguments.debug, artifact, arguments.repetitions),
            verify_profile("release", arguments.release, artifact, arguments.repetitions),
            verify_profile("sanitize", arguments.sanitize, artifact, arguments.repetitions),
        ]
        total_tests = sum(profile["tests"] for profile in profiles)
        report = {
            "schema_id": "lions.performance.book-12-mx01-verification.v1",
            "schema_version": 1,
            "profiles": profiles,
            "summary": {"profiles": 3, "repetitions": arguments.repetitions,
                        "tests": total_tests, "failures": 0},
        }
        write_json(output, report)
        print("PASS Book 12 MX01 verification: Debug/Release/Sanitize {0}/{0}"
              .format(total_tests))
        return 0
    except (HarnessError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 12 MX01 verification: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
