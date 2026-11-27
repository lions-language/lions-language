#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Compare the complete Book 1 vertical-slice dump with its reviewed golden."""

import argparse
import difflib
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lion", required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--expected", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()

    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    if arguments.output.exists():
        arguments.output.unlink()

    command = [
        arguments.lion,
        "-O0",
        "--dump=tokens,ast,hir,mir,llvm",
        "-o",
        str(arguments.output),
        str(arguments.input),
    ]
    completed = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    expected = arguments.expected.read_text(encoding="utf-8")

    try:
        if completed.returncode != 0:
            print("golden command failed with exit {}".format(completed.returncode), file=sys.stderr)
            print(completed.stderr, file=sys.stderr, end="")
            return 1
        if completed.stderr:
            print("successful golden command wrote stderr:", file=sys.stderr)
            print(completed.stderr, file=sys.stderr, end="")
            return 1
        if not arguments.output.is_file() or arguments.output.read_bytes()[:4] != b"\x7fELF":
            print("golden command did not publish an ELF object", file=sys.stderr)
            return 1
        if completed.stdout != expected:
            difference = difflib.unified_diff(
                expected.splitlines(True),
                completed.stdout.splitlines(True),
                fromfile=str(arguments.expected),
                tofile="actual vertical dump",
            )
            print("".join(difference), file=sys.stderr, end="")
            return 1
    finally:
        if arguments.output.exists():
            arguments.output.unlink()

    print("PASS Book 1 vertical golden")
    return 0


if __name__ == "__main__":
    sys.exit(main())
