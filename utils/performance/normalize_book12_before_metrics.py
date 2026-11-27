#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Pad unavailable diagnostics emitted by a preserved Book 11 benchmark binary."""

import argparse
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--missing-metric", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    arguments = parser.parse_args()
    command = arguments.command[1:] if arguments.command[:1] == ["--"] else arguments.command
    if not command or not arguments.missing_metric:
        parser.error("a command and at least one --missing-metric are required")

    completed = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=120,
    )
    sys.stderr.write(completed.stderr)
    if completed.returncode != 0:
        sys.stdout.write(completed.stdout)
        return completed.returncode

    lines = completed.stdout.splitlines()
    benchmark_indexes = [
        index for index, line in enumerate(lines) if line.startswith("BenchmarkBook11")
    ]
    if len(benchmark_indexes) != 1:
        print(
            "expected exactly one Book 11 benchmark result, found {}".format(
                len(benchmark_indexes)
            ),
            file=sys.stderr,
        )
        return 2
    index = benchmark_indexes[0]
    suffix = "".join(" -1.000000000 {}".format(metric) for metric in arguments.missing_metric)
    lines[index] += suffix
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
