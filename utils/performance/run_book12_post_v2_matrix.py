#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Replay the Book 12 post-v2 runtime matrix with the frozen v1 workloads."""

import argparse
from collections import Counter
import os
from pathlib import Path
import shutil
import subprocess
import sys

from common import REPO_ROOT, HarnessError, file_sha256, load_json, write_json
from run_book12_expanded_matrix import (
    DEFAULT_MANIFEST, expand_family, load_results, require, validate_manifest,
)


GROUPS = {
    # Group: runner suffix, Lions target suffix, Go source suffix, manifest packages.
    "scheduler": ("scheduler_scaling", "scheduler-scaling", "scheduler_scaling", ("scheduler-scaling",)),
    "channel": ("channel_topology", "scheduler-scaling", "scheduler_scaling", ("channel-topology",)),
    "select": ("select_width", "scheduler-scaling", "scheduler_scaling", ("select-width-readiness",)),
    "blocked": ("channel_blocked", "scheduler-scaling", "scheduler_scaling", ("channel-blocked-queues",)),
    "close": ("channel_close_race", "scheduler-scaling", "scheduler_scaling", ("channel-close-race",)),
    "timer": ("timer_lifecycle", "scheduler-scaling", "scheduler_scaling", ("timer-lifecycle",)),
    "pointer-gc": ("gc_shape", "gc-shape", "gc_shape", ("MX02",)),
    "map": ("map_slice_shape", "map-shape", "map_shape", ("MX04",)),
    "slice": ("map_slice_shape", "slice-shape", "slice_shape", ("MX05",)),
    "steady": ("steady_platform", None, None, ("steady-state-tail",)),
}
DEFAULT_GROUPS = ("scheduler", "channel", "select", "pointer-gc", "map", "slice", "steady")
CACHE = REPO_ROOT / "out/book-11-release"
RUNTIME = CACHE / "components/Runtime/liblionsRuntime.a"
TOOLS = REPO_ROOT / "out/toolchains/llvm23/bin"
DEFAULT_GO_SOURCE = REPO_ROOT.parent / "go-compiler-research/workspace/go"
GO = Path(os.environ.get("LIONS_GO_SOURCE") or DEFAULT_GO_SOURCE).resolve() / "bin/go"


def run(command, log, environment):
    with log.open("w", encoding="utf-8") as stream:
        result = subprocess.run([str(arg) for arg in command], cwd=str(REPO_ROOT),
                                env=environment, stdout=stream, stderr=subprocess.STDOUT)
    require(result.returncode == 0, "command failed, see " + str(log))


def expected_cases(manifest, selectors, group):
    return {case["id"] for family in manifest["families"]
            if family["id"] in selectors or family["work_package"] in selectors
            for case in expand_family(family)
            if group != "steady" or case["dimensions"]["family"] == "scheduler"}


def replay(arguments):
    manifest = load_json(DEFAULT_MANIFEST)
    validate_manifest(manifest)
    manifest_sha = file_sha256(DEFAULT_MANIFEST)
    require(arguments.label.isascii() and arguments.label.replace("-", "").isalnum(),
            "label must contain letters, digits or dashes")
    groups = tuple(dict.fromkeys(arguments.group or DEFAULT_GROUPS))
    root = (REPO_ROOT / manifest["artifact_root"] / "post-v2-20261127").resolve()
    artifact = root / arguments.label
    require(artifact.resolve() == artifact, "artifact path must be inside the replay root")
    require(not artifact.exists(), "use a new label to retain prior replay evidence")
    artifact.mkdir(parents=True)
    compiler_tmp = artifact / "compiler-tmp"
    compiler_tmp.mkdir()
    environment = dict(os.environ, TMPDIR=str(compiler_tmp), LC_ALL="C", TZ="UTC")
    targets = {"lions-book12-" + GROUPS[group][1] for group in groups if group != "steady"}
    if "steady" in groups:
        targets.update(("lion", "lions-book10-core-capsule-producer"))
    entries = {}
    try:
        run(["cmake", "--build", CACHE, "--target", *sorted(targets), "-j2"],
            artifact / "build.log", environment)
        runtime_sha = file_sha256(RUNTIME)
        for group in groups:
            suffix, target, source, selectors = GROUPS[group]
            destination = artifact / group
            report_path = destination / "report.json"
            ledger_path = destination / "results.json"
            runner = REPO_ROOT / "utils/performance" / ("run_book12_" + suffix + "_matrix.py")
            command = [sys.executable, "-B", runner, "--go", GO, "--manifest", DEFAULT_MANIFEST,
                       "--artifact-directory", destination, "--report", report_path,
                       "--results-ledger", ledger_path]
            expected = expected_cases(manifest, selectors, group)
            if group == "steady":
                command += ["--lion", CACHE / "lion", "--linker", TOOLS / "ld.lld",
                            "--producer", CACHE / "lions-book10-core-capsule-producer",
                            "--runtime-library", RUNTIME, "--clang", TOOLS / "clang++",
                            "--llvm-objcopy", TOOLS / "llvm-objcopy",
                            "--llvm-readobj", TOOLS / "llvm-readobj",
                            "--case-id", next(iter(expected))]
            else:
                binary = CACHE / ("lions-book12-" + target)
                go_source = REPO_ROOT / "tests/Performance/Inputs" / ("book12_" + source + ".go")
                command += ["--lions", binary, "--go-source", go_source,
                            "--samples", arguments.samples]
            if group in ("map", "slice"):
                command += ["--work-package", selectors[0]]
            if arguments.case_id:
                require(len(groups) == 1 and group != "steady",
                        "case selection needs one non-steady group")
                require(set(arguments.case_id) <= expected, "unknown case for selected group")
                expected = set(arguments.case_id)
                for case_id in arguments.case_id:
                    command += ["--case-id", case_id]
            print("RUN", group, len(expected), "cases", flush=True)
            run(command, artifact / (group + ".log"), environment)
            report = load_json(report_path)
            ledger = load_results([ledger_path], manifest_sha)
            summaries = {row["case_id"]: row for row in report["summaries"]}
            require(set(ledger) == set(summaries) == expected and
                    len(report["summaries"]) == len(expected), group + " case inventory changed")
            require(all(row["status"] == ledger[case_id]["status"]
                        for case_id, row in summaries.items()), group + " status mismatch")
            require(report.get("checksum_mismatches", report.get("correctness_mismatches")) == 0 and
                    report["performance_conclusion"] is False and
                    report["manifest_sha256"] == manifest_sha, group + " report contract changed")
            if group == "steady":
                require(report["environment"]["runtime_sha256"] == runtime_sha,
                        "steady runtime identity changed")
            else:
                require(report["environment"]["lions_binary_sha256"] == file_sha256(binary),
                        group + " binary changed during replay")
            counts = Counter(row["status"] for row in ledger.values())
            require(not counts.get("invalid"), group + " contains invalid observations")
            entries[group] = {"statuses": dict(counts), "result_count": len(ledger),
                              "runner_sha256": file_sha256(runner),
                              "report": str(report_path.relative_to(REPO_ROOT)),
                              "report_sha256": file_sha256(report_path),
                              "ledger_sha256": file_sha256(ledger_path),
                              "case_sha256": {case_id: row["result_sha256"]
                                              for case_id, row in ledger.items()}}
            print("PASS", group, dict(counts), flush=True)
        require(file_sha256(RUNTIME) == runtime_sha, "runtime changed during replay")
        counts = Counter()
        for entry in entries.values():
            counts.update(entry["statuses"])
        write_json(artifact / "replay.json", {
            "manifest_sha256": manifest_sha, "runtime_sha256": runtime_sha,
            "replay_runner_sha256": file_sha256(Path(__file__)),
            "performance_conclusion": False, "statuses": dict(counts), "groups": entries,
        })
        print("REPORT", artifact / "replay.json")
    finally:
        shutil.rmtree(str(compiler_tmp))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("label")
    parser.add_argument("--group", choices=tuple(GROUPS), action="append")
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--case-id", action="append")
    try:
        replay(parser.parse_args())
    except (HarnessError, OSError, ValueError) as error:
        print("FAIL Book 12 post-v2 replay:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
