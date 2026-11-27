#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the independent Book 6 object/helper ABI conformance check."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


EXPECTED_SYMBOLS = [
    "lions.rt.v0.allocate", "lions.rt.v0.typed_copy",
    "lions.rt.v0.map_lookup", "lions.rt.v0.map_insert", "lions.rt.v0.map_iter",
    "lions.rt.v0.interface_box", "lions.rt.v0.interface_assert",
    "lions.rt.v0.make_closure", "lions.rt.v0.indirect_call",
    "lions.rt.v0.register_defer", "lions.rt.v0.run_defers",
    "lions.rt.v0.begin_panic", "lions.rt.v0.recover", "lions.rt.v0.spawn",
    "lions.rt.v0.channel_send", "lions.rt.v0.channel_receive",
    "lions.rt.v0.channel_close", "lions.rt.v0.select",
    "lions.rt.v0.safepoint_poll", "lions.rt.v0.foreign_call",
    "lions.rt.v0.range_next",
    "lions.rt.v0.hash_string", "lions.rt.v0.equal_string",
    "lions.rt.v0.hash_aggregate", "lions.rt.v0.equal_aggregate",
    "lions.rt.v0.hash_interface", "lions.rt.v0.equal_interface",
]
EXPECTED_ABI_MEASUREMENTS = 230
EXPECTED_INVALID_FRAME_REJECTIONS = 5


def run(command):
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, check=False)
    if completed.returncode != 0:
        raise ValueError("command failed: {}\n{}{}".format(
            " ".join(command), completed.stdout, completed.stderr))
    return completed.stdout


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def defined_symbols(nm_output):
    symbols = set()
    for line in nm_output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and not fields[-1].endswith(":"):
            symbols.add(fields[-1])
    return symbols


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime-test", required=True)
    parser.add_argument("--inspector", required=True)
    parser.add_argument("--nm", required=True)
    parser.add_argument("--runtime-library", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()
    try:
        work = Path(arguments.work_dir)
        work.mkdir(parents=True, exist_ok=True)
        producer = work / "book06-runtime-abi.json"
        consumer = work / "book06-reference-abi.json"
        output = run([arguments.runtime_test, "17", str(work)])
        if ("PASS Book 6 object/runtime chapter 17 invalid-frame-rejections=5"
                not in output):
            raise ValueError("runtime producer did not report chapter 17 success")
        run([arguments.inspector, str(consumer)])
        producer_data = json.loads(producer.read_text(encoding="utf-8"))
        consumer_data = json.loads(consumer.read_text(encoding="utf-8"))
        if producer_data != consumer_data:
            raise ValueError("compiler/runtime ABI producer and independent consumer disagree")
        if len(producer_data) != EXPECTED_ABI_MEASUREMENTS:
            raise ValueError("ABI evidence does not contain exactly {} measurements".format(
                EXPECTED_ABI_MEASUREMENTS))
        symbol_output = run([arguments.nm, "-g", "--defined-only",
                             arguments.runtime_library])
        parsed = defined_symbols(symbol_output)
        if "lions.rt.v0.allocate" in defined_symbols(
                "00000000 T lions.rt.v0.allocate.extra"):
            raise ValueError("internal exact-symbol parser self-test failed")
        observed = {symbol for symbol in parsed if symbol.startswith("lions.rt.v0.")}
        expected = set(EXPECTED_SYMBOLS)
        if observed != expected:
            missing = sorted(expected - observed)
            unexpected = sorted(observed - expected)
            raise ValueError("runtime symbol set differs; missing=[{}], unexpected=[{}]".format(
                ", ".join(missing), ", ".join(unexpected)))
        report = {
            "schema_version": 1,
            "id": "book-06-conformance-v1",
            "object_abi_version": 0,
            "helper_abi_version": 0,
            "layout_differences": 0,
            "abi_measurements": len(producer_data),
            "runtime_symbols": len(observed),
            "invalid_frame_rejections": EXPECTED_INVALID_FRAME_REJECTIONS,
            "producer": {"path": str(producer), "sha256": digest(producer)},
            "consumer": {"path": str(consumer), "sha256": digest(consumer)},
            "gating_passed": True,
        }
        report_path = Path(arguments.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        print("PASS Book 6 conformance: 230 ABI measurements, 27 exact symbols, "
              "5 invalid-frame rejections")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 6 conformance: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
