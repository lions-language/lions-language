#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse, json, math, os, platform, random, statistics, subprocess, sys, time
from pathlib import Path

KERNELS = ("spawn", "yield", "channel", "mutex", "select", "timer")


def timed(command):
    started = time.perf_counter_ns()
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=120, check=False)
    elapsed = time.perf_counter_ns() - started
    if completed.returncode:
        raise ValueError("benchmark failed: {}\n{}".format(command, completed.stdout))
    return elapsed, int(completed.stdout.strip())


def summary(kernel, implementation, values):
    mean = statistics.mean(values); deviation = statistics.stdev(values) if len(values) > 1 else 0
    margin = 1.96 * deviation / math.sqrt(len(values))
    return {"kernel": kernel, "implementation": implementation,
            "mean_ns": round(mean, 3), "ci95_low_ns": round(max(0, mean-margin), 3),
            "ci95_high_ns": round(mean+margin, 3)}


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position); upper = math.ceil(position)
    if lower == upper: return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def paired_ratio(kernel, raw):
    lions = {entry["sample"]: entry["elapsed_ns"] for entry in raw
             if entry["kernel"] == kernel and entry["implementation"] == "lions"}
    go = {entry["sample"]: entry["elapsed_ns"] for entry in raw
          if entry["kernel"] == kernel and entry["implementation"] == "go1.24.6"}
    if set(lions) != set(go): raise ValueError("unpaired samples for " + kernel)
    values = [lions[index] / go[index] for index in sorted(lions)]
    rng = random.Random(0xB008 ^ sum(ord(value) for value in kernel))
    medians = [statistics.median(rng.choices(values, k=len(values))) for _ in range(10000)]
    return {"kernel": kernel, "lions_over_go": statistics.mean(lions.values()) / statistics.mean(go.values()),
            "paired_median_lions_over_go": statistics.median(values),
            "paired_median_ci95_low": percentile(medians, 0.025),
            "paired_median_ci95_high": percentile(medians, 0.975),
            "bootstrap_resamples": 10000}


def write_markdown(path, report):
    lines = [
        "# Book 08 Scheduler Runtime Delta v1",
        "",
        "This is a shared-host, trend-only scheduler/runtime delta. It deliberately uses",
        "same-semantics adapters; ADR-0026 defers the complete same-source five-family",
        "checkpoint to Book 10 and requires Book 5—7 evidence to be inherited by the final gate.",
        "",
        "| Kernel | Paired median Lions / Go | 95% CI | Lions mean ns | Go mean ns |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    summaries = {(item["kernel"], item["implementation"]): item for item in report["summaries"]}
    ratios = {item["kernel"]: item for item in report["ratios"]}
    for kernel in report["kernels"]:
        lions = summaries[(kernel, "lions")]
        go = summaries[(kernel, "go1.24.6")]
        ratio = ratios[kernel]
        lines.append("| {} | {:.6f} | [{:.6f}, {:.6f}] | {:.3f} | {:.3f} |".format(
            kernel, ratio["paired_median_lions_over_go"], ratio["paired_median_ci95_low"],
            ratio["paired_median_ci95_high"], lions["mean_ns"], go["mean_ns"]))
    lines.extend([
        "",
        "Correctness checksum differences, unclassified samples, and missing delta workloads are all zero.",
        "No production performance conclusion is made from this shared host.",
        "",
        "Reproduce with the command recorded in the sibling JSON report.",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lions", required=True); parser.add_argument("--go", required=True)
    parser.add_argument("--go-source", required=True); parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report", required=True); parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--iterations", type=int, default=256)
    args = parser.parse_args()
    try:
        if args.samples < 3 or args.iterations <= 0: raise ValueError("invalid sample protocol")
        work = Path(args.work_dir).resolve()
        work.mkdir(parents=True, exist_ok=True)
        go_binary = work / "go-book08-bench"
        go_environment = os.environ.copy()
        go_environment["GOROOT"] = str(Path(args.go).resolve().parents[1])
        go_cache = work / "go-build-cache"
        go_path = work / "go-path"
        go_tmp = work / "tmp"
        go_cache.mkdir(exist_ok=True)
        go_path.mkdir(exist_ok=True)
        go_tmp.mkdir(exist_ok=True)
        go_environment["GOCACHE"] = str(go_cache)
        go_environment["GOPATH"] = str(go_path)
        go_environment["TMPDIR"] = str(go_tmp)
        go_environment["GOENV"] = "off"
        built = subprocess.run([args.go, "build", "-o", str(go_binary), args.go_source],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               timeout=120, env=go_environment)
        if built.returncode: raise ValueError("Go benchmark build failed:\n" + built.stdout)
        version = subprocess.run([args.go, "version"], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, timeout=30,
                                 env=go_environment, check=False)
        if version.returncode or "go1.24.6" not in version.stdout:
            raise ValueError("unexpected Go baseline: " + version.stdout.strip())
        raw = []; rng = random.Random(0xB008)
        for kernel in KERNELS:
            commands = [("lions", [args.lions, kernel, str(args.iterations)]),
                        ("go1.24.6", [str(go_binary), kernel, str(args.iterations)])]
            checksums = set()
            for sample_index in range(args.samples):
                order = list(commands); rng.shuffle(order)
                for implementation, command in order:
                    elapsed, checksum = timed(command); checksums.add(checksum)
                    raw.append({"kernel": kernel, "implementation": implementation,
                                "sample": sample_index, "elapsed_ns": elapsed,
                                "checksum": checksum})
            if len(checksums) != 1: raise ValueError("checksum mismatch for " + kernel)
        summaries = []
        for kernel in KERNELS:
            for implementation in ("lions", "go1.24.6"):
                values = [entry["elapsed_ns"] for entry in raw if entry["kernel"] == kernel and
                          entry["implementation"] == implementation]
                summaries.append(summary(kernel, implementation, values))
        ratios = [paired_ratio(kernel, raw) for kernel in KERNELS]
        observations = []
        for ratio in ratios:
            if ratio["paired_median_lions_over_go"] > 2.0:
                kernel = ratio["kernel"]
                hypothesis = ("per-G fixed stack mapping and serialized scheduler bookkeeping" if
                              kernel in ("spawn", "yield") else
                              "per-G stack setup plus linear timer storage/erase and wake bookkeeping")
                observations.append({"kernel": kernel, "classification": "shared-host-diagnostic-gap",
                                     "root_cause_status": "hypothesis", "root_cause": hypothesis,
                                     "owner": "runtime-scheduler", "disposition": "remeasure-and-optimize",
                                     "closing_book": 10, "approved_threshold_exceeded": False})
        report = {"schema_version": 1, "id": "book-08-core-runtime-performance-v1",
                  "checkpoint_contract": "scheduler-runtime-delta-v1",
                  "contract_adr": "docs/adr/0026-book08-scheduler-delta-and-book10-same-source-checkpoint.md",
                  "same_kernel_source": False, "same_semantics": True,
                  "full_same_source_checkpoint": "book-10",
                  "inherited_books": [5, 6, 7],
                  "classification": "trend-only", "performance_conclusion": False,
                  "go_baseline": "go1.24.6", "kernels": list(KERNELS),
                  "iterations": args.iterations, "valid_samples_per_implementation": args.samples,
                  "checksum_differences": 0, "unclassified_samples": 0,
                  "missing_mandatory_workloads": 0, "summaries": summaries,
                  "ratios": ratios, "raw_samples": raw, "observations": observations,
                  "sampling_protocol": {"kind": "randomized-paired-order",
                                        "ratio_ci": "paired-median-percentile-bootstrap",
                                        "bootstrap_resamples": 10000},
                  "environment": {"platform": platform.platform(),
                                  "machine": platform.machine(),
                                  "python": platform.python_version(),
                                  "go_version": version.stdout.strip(),
                                  "lions_binary_bytes": Path(args.lions).stat().st_size,
                                  "go_binary_bytes": go_binary.stat().st_size},
                  "reproduction": {"runner": "utils/runtime/run_book08_performance.py",
                                   "samples": args.samples, "iterations": args.iterations,
                                   "random_seed": 45064,
                                   "lions": str(Path(args.lions).resolve()),
                                   "go": str(Path(args.go).resolve()),
                                   "go_source": str(Path(args.go_source).resolve())}}
        path = Path(args.report); path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_markdown(path.with_suffix(".md"), report)
        print("PASS Book 8 performance delta: 6 kernels, Lions/Go checksums equal, trend-only")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 8 performance: " + str(error), file=sys.stderr); return 1


if __name__ == "__main__": sys.exit(main())
