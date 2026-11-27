#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Compare deterministic MIR O0/optimized execution with pinned Go 1.24.6."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GO_SOURCE = ROOT.parent / "go-compiler-research/workspace/go"
SOURCE = ROOT / "tests/MIR/Inputs/differential.go"


def command_output(command, environment=None):
    completed = subprocess.run(
        [str(value) for value in command], cwd=str(ROOT), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=environment,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "command failed ({}): {}".format(completed.returncode, completed.stderr.strip())
        )
    values = {}
    for line in completed.stdout.splitlines():
        name, separator, value = line.partition("=")
        if not separator or not name or name in values:
            raise RuntimeError("malformed or duplicate differential result: " + line)
        values[name] = value
    return values


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lions", required=True)
    go_source = Path(os.environ.get("LIONS_GO_SOURCE") or DEFAULT_GO_SOURCE)
    parser.add_argument("--go", default=str(go_source / "bin/go"))
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()
    try:
        go_version = subprocess.run(
            [arguments.go, "version"], cwd=str(ROOT), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, universal_newlines=True, timeout=10,
        )
        if go_version.returncode != 0 or "go1.24.6" not in go_version.stdout:
            raise RuntimeError("Book 4 differential requires pinned go1.24.6")
        go_root = Path(arguments.go).resolve().parents[1]
        go_environment = dict(os.environ)
        go_environment.update({
            "GOROOT": str(go_root),
            "GO111MODULE": "off",
            "GOTOOLCHAIN": "local",
            "GOCACHE": str(Path(arguments.report).resolve().parent / "book04-go-cache"),
        })
        reference = command_output([arguments.go, "run", SOURCE], go_environment)
        unoptimized = command_output([arguments.lions, "--differential"])
        optimized = command_output([arguments.lions, "--differential", "--optimized"])
        expected_cases = [
            "arithmetic", "swap", "branch-true", "branch-false", "generic-identity",
        ]
        if (list(reference) != expected_cases or set(unoptimized) != set(reference) or
                set(optimized) != set(reference)):
            raise RuntimeError("differential case set is missing, extra, or reordered")
        differences = []
        for case in expected_cases:
            if reference[case] != unoptimized[case] or reference[case] != optimized[case]:
                differences.append({
                    "case": case, "go": reference[case], "o0": unoptimized[case],
                    "optimized": optimized[case],
                })
        report = {
            "schema_version": 1,
            "id": "book-04-mir-differential-v1",
            "go_version": go_version.stdout.strip(),
            "source": str(SOURCE.relative_to(ROOT)),
            "cases": expected_cases,
            "reference": reference,
            "unoptimized": unoptimized,
            "optimized": optimized,
            "differences": differences,
            "unclassified_differences": len(differences),
            "crashes_or_timeouts": 0,
        }
        atomic_json(Path(arguments.report), report)
        if differences:
            print("FAIL MIR differential: {} differences".format(len(differences)))
            return 1
        print("PASS MIR differential: 5 deterministic cases, O0/optimized, 0 differences")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print("FAIL MIR differential: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
