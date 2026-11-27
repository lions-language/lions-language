#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the pinned eight-seed Book 2 lexer/parser libFuzzer campaign."""

import argparse
import datetime
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
SEEDS = [
    0x4C494F4E, 0x53594E54, 0x474F3132, 0x34555446,
    0x4C455845, 0x50415253, 0x54524956, 0x49414655,
]


def utc_stamp():
    return datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def validate_under(path, root, name):
    resolved = path.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise ValueError(name + " must remain below " + str(root))
    return resolved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lexer", type=Path, required=True)
    parser.add_argument("--parser", type=Path, required=True)
    parser.add_argument("--seconds-per-target", type=int, default=3600)
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--report", type=Path,
                        default=ROOT / "artifacts/quality/book-02/fuzz-campaign.json")
    parser.add_argument("--scratch-root", type=Path,
                        default=ROOT / "out/tmp/syntax/fuzz-campaign")
    args = parser.parse_args()
    if args.seconds_per_target < len(SEEDS):
        parser.error("--seconds-per-target must allow at least one second per seed")
    if args.jobs < 1 or args.jobs > len(SEEDS) * 2:
        parser.error("--jobs must be between 1 and 16")
    for binary in (args.lexer, args.parser):
        if not binary.resolve().is_file():
            parser.error("missing fuzzer binary: " + str(binary))
    try:
        report = validate_under(args.report, ROOT / "artifacts", "--report")
        scratch_root = validate_under(args.scratch_root, ROOT / "out", "--scratch-root")
    except ValueError as error:
        parser.error(str(error))

    run_root = scratch_root / utc_stamp()
    run_root.mkdir(parents=True, exist_ok=False)
    per_seed = int(math.ceil(float(args.seconds_per_target) / len(SEEDS)))
    tasks = []
    for target, binary in (("lexer", args.lexer.resolve()), ("parser", args.parser.resolve())):
        for ordinal, seed in enumerate(SEEDS):
            work = run_root / (target + "-seed-{:02d}".format(ordinal))
            corpus = work / "corpus"
            artifacts = work / "artifacts"
            corpus.mkdir(parents=True)
            artifacts.mkdir()
            shutil.copyfile(ROOT / "tests/Syntax/Inputs/full.go", corpus / "full.go")
            command = [str(binary), "--seed", str(seed), "--seconds", str(per_seed),
                       "--max-input-bytes", "4096", "--artifact-dir", str(artifacts),
                       str(corpus / "full.go")]
            tasks.append({"target": target, "seed": seed, "command": command,
                          "work": work, "artifacts": artifacts})

    environment = os.environ.copy()
    environment["ASAN_OPTIONS"] = (
        "detect_leaks=0:strict_string_checks=1:check_initialization_order=1"
    )
    environment["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    pending = list(tasks)
    running = []
    completed = []
    print("START Book 2 fuzz campaign: 2 targets x 8 seeds x {} seconds".format(per_seed),
          flush=True)
    while pending or running:
        while pending and len(running) < args.jobs:
            task = pending.pop(0)
            log = (task["work"] / "fuzzer.log").open("w", encoding="utf-8")
            process = subprocess.Popen(task["command"], cwd=str(ROOT), env=environment,
                                       stdout=log, stderr=subprocess.STDOUT,
                                       universal_newlines=True)
            task.update({"process": process, "log_stream": log, "started": time.monotonic()})
            running.append(task)
            print("START {} seed={}".format(task["target"], task["seed"]), flush=True)
        time.sleep(0.2)
        for task in list(running):
            exit_code = task["process"].poll()
            if exit_code is None:
                continue
            task["log_stream"].close()
            duration = time.monotonic() - task["started"]
            artifact_files = sorted(str(path.relative_to(ROOT))
                                    for path in task["artifacts"].iterdir())
            record = {"target": task["target"], "seed": task["seed"],
                      "duration_seconds": round(duration, 3), "exit_code": exit_code,
                      "ok": exit_code == 0 and not artifact_files,
                      "log": str((task["work"] / "fuzzer.log").relative_to(ROOT)),
                      "artifacts": artifact_files}
            completed.append(record)
            running.remove(task)
            print("{} {} seed={} ({:.1f}s)".format(
                "PASS" if record["ok"] else "FAIL", record["target"], record["seed"], duration),
                flush=True)

    by_target = {}
    for target in ("lexer", "parser"):
        records = [record for record in completed if record["target"] == target]
        by_target[target] = {
            "ok": len(records) == len(SEEDS) and all(record["ok"] for record in records),
            "seed_count": len(records),
            "cumulative_seconds": round(sum(record["duration_seconds"] for record in records), 3),
            "runs": sorted(records, key=lambda record: record["seed"]),
        }
    ok = all(value["ok"] and value["cumulative_seconds"] >= args.seconds_per_target
             for value in by_target.values())
    result = {"schema_version": 1, "gate": "book-02-structured-fuzz",
              "seconds_per_target": args.seconds_per_target, "seconds_per_seed": per_seed,
              "seeds": SEEDS, "jobs": args.jobs, "run_root": str(run_root.relative_to(ROOT)),
              "targets": by_target, "ok": ok}
    atomic_json(report, result)
    if ok:
        print("PASS Book 2 fuzz campaign: lexer/parser each >= {} cumulative seconds, 8 seeds".format(
            args.seconds_per_target), flush=True)
        return 0
    print("FAIL Book 2 fuzz campaign; inspect " + str(report), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
