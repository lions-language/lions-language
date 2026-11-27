#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and run the Book 12 M02/M04 production-CodeGen coverage matrix."""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import statistics
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RESULT = re.compile(
    r"^RESULT ([a-z0-9-]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) "
    r"([0-9]+) ([0-9]+(?:\.[0-9]+)?)$")
SCENARIOS = (
    {"id": "map-int-0", "kernel": "map-int", "size": 0, "weight": 1,
     "family": "M02-map", "coverage": "production non-escaping map fixed cost, zero entries"},
    {"id": "map-int-1", "kernel": "map-int", "size": 1, "weight": 2,
     "family": "M02-map", "coverage": "production v4 regular int, one entry"},
    {"id": "map-int-8", "kernel": "map-int", "size": 8, "weight": 16,
     "family": "M02-map", "coverage": "production v4 regular int, small table"},
    {"id": "map-int-64", "kernel": "map-int", "size": 64, "weight": 128,
     "family": "M02-map", "coverage": "production v4 regular int, repeated grow"},
    {"id": "map-int-1024", "kernel": "map-int", "size": 1024, "weight": 2048,
     "family": "M02-map", "coverage": "production v4 regular int, larger table"},
    {"id": "map-miss-64", "kernel": "map-miss", "size": 64, "weight": 128,
     "family": "M02-map", "coverage": "production v4 regular int, all misses"},
    {"id": "map-churn-64", "kernel": "map-churn", "size": 64, "weight": 256,
     "family": "M02-map", "coverage": "production delete/reinsert tombstone churn"},
    {"id": "map-pair-64", "kernel": "map-pair", "size": 64, "weight": 128,
     "family": "M02-map", "coverage": "production v4 padding-free 16-byte key"},
    {"id": "map-interface-int-64", "kernel": "map-interface-int", "size": 64,
     "weight": 128, "family": "M02-map",
     "coverage": "production v4 direct int interface key"},
    {"id": "map-string-small-64", "kernel": "map-string-small", "size": 64,
     "weight": 512, "family": "M02-map",
     "coverage": "production root-aware faststr v5 / trusted stack v6, four keys"},
    {"id": "slice-prealloc-16", "kernel": "slice-prealloc", "size": 16, "weight": 16,
     "family": "M04-slice", "coverage": "production stack-eligible preallocated append"},
    {"id": "slice-prealloc-512", "kernel": "slice-prealloc", "size": 512, "weight": 512,
     "family": "M04-slice", "coverage": "production 4096-byte stack guard boundary"},
    {"id": "slice-prealloc-513", "kernel": "slice-prealloc", "size": 513, "weight": 513,
     "family": "M04-slice", "coverage": "production 4104-byte managed fallback"},
    {"id": "slice-grow-64", "kernel": "slice-grow", "size": 64, "weight": 64,
     "maximum_iterations": 2048, "family": "M04-slice",
     "coverage": "production nil slice repeated growth; capped below allocation abort threshold"},
    {"id": "slice-copy-64", "kernel": "slice-copy", "size": 64, "weight": 64,
     "family": "M04-slice", "coverage": "production stack-eligible overlap copy"},
    {"id": "slice-copy-513", "kernel": "slice-copy", "size": 513, "weight": 513,
     "family": "M04-slice", "coverage": "production managed overlap-copy fallback"},
    {"id": "slice-clear-64", "kernel": "slice-clear", "size": 64, "weight": 64,
     "family": "M04-slice", "coverage": "production stack-eligible bulk clear"},
    {"id": "slice-clear-513", "kernel": "slice-clear", "size": 513, "weight": 513,
     "family": "M04-slice", "coverage": "production managed bulk-clear fallback"},
)


class MatrixError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise MatrixError(message)


def file(path, label):
    result = Path(path).resolve()
    require(result.is_file(), "{} is missing: {}".format(label, result))
    return result


def repository_output(path, label):
    result = Path(path).resolve()
    try:
        result.relative_to(ROOT.resolve())
    except ValueError:
        raise MatrixError("{} escaped the repository: {}".format(label, result))
    return result


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def execute(command, environment, timeout=180):
    completed = subprocess.run(
        [str(value) for value in command], cwd=str(ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False,
    )
    if completed.returncode != 0:
        raise MatrixError("command failed ({}):\n{}{}".format(
            " ".join(str(value) for value in command), completed.stdout, completed.stderr))
    return completed


def run_sample(binary, prefix, scenario, iterations, environment):
    completed = execute(
        [binary] + list(prefix) + [scenario["kernel"], scenario["size"], iterations],
        environment, 120)
    match = RESULT.fullmatch(completed.stdout.strip())
    require(match is not None, "result protocol mismatch: " + completed.stdout)
    require(match.group(1) == scenario["kernel"] and
            int(match.group(2)) == scenario["size"] and
            int(match.group(3)) == iterations,
            "result identity mismatch for " + scenario["id"])
    return {
        "checksum": int(match.group(4)), "allocation_count": int(match.group(5)),
        "elapsed_ns": int(match.group(6)), "ns_per_outer": float(match.group(7)),
    }


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def ratio_summary(identifier, values):
    seed = 0xB012F00D ^ sum(ord(character) for character in identifier)
    rng = random.Random(seed)
    bootstrapped = [statistics.median(rng.choices(values, k=len(values)))
                    for _ in range(10000)]
    return {
        "median": statistics.median(values),
        "ci95_low": percentile(bootstrapped, 0.025),
        "ci95_high": percentile(bootstrapped, 0.975),
        "bootstrap_resamples": 10000, "seed": seed,
    }


def write_markdown(path, report):
    lines = [
        "# Book 12 M02/M04 Production-CodeGen Coverage Matrix",
        "",
        "> Shared-host diagnostic. Timings are measured inside each process after runtime "
        "initialization; this is not a replacement for the frozen Book 11 protocol.",
        "",
        "| Scenario | Coverage | Lions ns/outer | Go ns/outer | Lions / Go | 95% CI |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for item in report["results"]:
        lines.append(
            "| {id} | {coverage} | {lions:.1f} | {go:.1f} | {ratio:.4f} | "
            "[{low:.4f}, {high:.4f}] |".format(
                id=item["id"], coverage=item["coverage"],
                lions=item["lions_median_ns_per_outer"],
                go=item["go_median_ns_per_outer"], ratio=item["ratio"]["median"],
                low=item["ratio"]["ci95_low"], high=item["ratio"]["ci95_high"],
            )
        )
    lines.extend([
        "",
        "Pointer-inside-interface GC retention is covered by the separate M02 correctness gate; "
        "it is excluded here because this timing loop does not force collection. Allocation "
        "counters are implementation-specific diagnostics.",
        "Provider symbols and compiler/runtime/source identities are recorded in the JSON report.",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--driver", required=True)
    parser.add_argument("--go-adapter", required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--basic", required=True)
    parser.add_argument("--include-root", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-objcopy", required=True)
    parser.add_argument("--llvm-readobj", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--work-units", type=int, default=1048576)
    arguments = parser.parse_args()
    try:
        require(arguments.samples >= 5 and arguments.work_units >= 65536,
                "samples/work units are below the diagnostic floor")
        producer = file(arguments.producer, "producer")
        source = file(arguments.source, "coverage source")
        driver = file(arguments.driver, "Lions driver")
        go_adapter = file(arguments.go_adapter, "Go adapter")
        runtime = file(arguments.runtime, "Runtime archive")
        basic = file(arguments.basic, "Basic archive")
        include_root = Path(arguments.include_root).resolve()
        require(include_root.is_dir(), "include root is missing")
        clang = file(arguments.clang, "clang++")
        objcopy = file(arguments.llvm_objcopy, "llvm-objcopy")
        readobj = file(arguments.llvm_readobj, "llvm-readobj")
        go = file(arguments.go, "Go tool")
        artifact = repository_output(arguments.artifact_directory, "artifact directory")
        report_path = repository_output(arguments.report, "report")
        artifact.mkdir(parents=True, exist_ok=True)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        compiler_tmp = artifact / "compiler-tmp"
        compiler_tmp.mkdir(exist_ok=True)
        environment = os.environ.copy()
        environment["TMPDIR"] = str(compiler_tmp)

        object_path = artifact / "coverage.o"
        produced = execute([producer, source, object_path], environment)
        body_lines = [line for line in produced.stdout.splitlines() if line.startswith("BODY ")]
        require(len(body_lines) == 10, "coverage producer did not emit ten bodies")
        physical = artifact / "llvm-stackmaps.bin"
        semantic = artifact / "lions-stackmaps.bin"
        execute([objcopy, "--dump-section=.llvm_stackmaps={}".format(physical), object_path],
                environment)
        execute([objcopy, "--dump-section=.lions.stackmaps={}".format(semantic), object_path],
                environment)
        inspected = execute([readobj, "--symbols", "--relocations", object_path], environment)
        required_symbols = (
            "lions.rt.v2.map_make_stack", "lions.rt.v1.map_destroy_stack",
            "lions.rt.v2.map_length",
            "lions.rt.v7.map_lookup_fast64x64_trusted",
            "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range",
            "lions.rt.v6.map_delete_fast64_trusted",
            "lions.rt.v6.map_lookup_faststr_trusted",
            "lions.rt.v6.map_assign_faststr_trusted",
            "lions.rt.v4.map_lookup_regular", "lions.rt.v4.map_assign_regular",
            "lions.rt.v4.map_lookup_interface", "lions.rt.v4.map_assign_interface",
            "lions.rt.v2.slice_make_pointer_free",
        )
        missing_providers = [symbol for symbol in required_symbols if symbol not in inspected.stdout]
        require(not missing_providers,
                "coverage object lost expected fast/fallback providers: " + repr(missing_providers))
        require(re.search(r"lions\.rt\.v2\.map_make(?![A-Za-z0-9_.])",
                          inspected.stdout) is None,
                "non-escaping coverage maps unexpectedly retained managed handle allocation")
        lions_binary = artifact / "book12-coverage-lions"
        execute([
            clang, "-std=c++17", "-O2", "-DNDEBUG", "-fuse-ld=lld",
            "-Wl,--build-id=none", "-no-pie", "-fno-exceptions", "-fno-rtti",
            "-I", include_root, driver, object_path, runtime, basic,
            "-lstdc++", "-lm", "-pthread",
            "-o", lions_binary,
        ], environment)

        source_text = source.read_text(encoding="utf-8")
        require(source_text.count("package coveragematrix") == 1,
                "coverage package declaration is not exact")
        adapter_text = go_adapter.read_text(encoding="utf-8")
        import_start = adapter_text.find("import (")
        import_end = adapter_text.find("\n)\n", import_start)
        require(import_start == 0 and import_end >= 0,
                "Go adapter import block is malformed")
        imports = adapter_text[:import_end + 3]
        adapter_body = adapter_text[import_end + 3:]
        generated_go = artifact / "book12_coverage_go.go"
        generated_go.write_text(
            source_text.replace("package coveragematrix", "package main\n\n" + imports, 1) +
            adapter_body, encoding="utf-8")
        go_binary = artifact / "book12-coverage-go"
        go_cache = artifact / "go-build-cache"
        go_path = artifact / "go-path"
        go_tmp = artifact / "go-tmp"
        for directory in (go_cache, go_path, go_tmp):
            directory.mkdir(exist_ok=True)
        go_environment = environment.copy()
        go_environment.update({
            "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
            "GO111MODULE": "off", "CGO_ENABLED": "0", "GOMAXPROCS": "1",
            "GOCACHE": str(go_cache), "GOPATH": str(go_path), "GOTMPDIR": str(go_tmp),
        })
        execute([go, "build", "-trimpath", "-ldflags=-buildid=", "-o", go_binary,
                 generated_go], go_environment)
        version = execute([go, "version"], go_environment)
        require("go1.24.6" in version.stdout, "unexpected Go baseline: " + version.stdout)

        raw = []
        results = []
        rng = random.Random(0xB012F00D)
        implementations = (
            ("lions", lions_binary, (physical, semantic), environment),
            ("go1.24.6", go_binary, (), go_environment),
        )
        for scenario in SCENARIOS:
            iterations = max(1, arguments.work_units // scenario["weight"])
            iterations = min(iterations, scenario.get("maximum_iterations", iterations))
            warm = {
                name: run_sample(binary, prefix, scenario, iterations, sample_environment)
                for name, binary, prefix, sample_environment in implementations
            }
            require(warm["lions"]["checksum"] == warm["go1.24.6"]["checksum"],
                    "warmup checksum mismatch for " + scenario["id"])
            pairs = []
            for sample in range(arguments.samples):
                order = list(implementations)
                rng.shuffle(order)
                pair = {"sample": sample}
                for name, binary, prefix, sample_environment in order:
                    observed = run_sample(binary, prefix, scenario, iterations,
                                          sample_environment)
                    pair[name] = observed
                    raw.append({"id": scenario["id"], "implementation": name,
                                "sample": sample, "size": scenario["size"],
                                "iterations": iterations, **observed})
                require(pair["lions"]["checksum"] == pair["go1.24.6"]["checksum"],
                        "checksum mismatch for " + scenario["id"])
                pairs.append(pair)
            ratios = [pair["lions"]["ns_per_outer"] /
                      pair["go1.24.6"]["ns_per_outer"] for pair in pairs]
            results.append({
                **scenario, "iterations": iterations,
                "checksum": pairs[0]["lions"]["checksum"],
                "lions_median_ns_per_outer": statistics.median(
                    pair["lions"]["ns_per_outer"] for pair in pairs),
                "go_median_ns_per_outer": statistics.median(
                    pair["go1.24.6"]["ns_per_outer"] for pair in pairs),
                "lions_allocation_count_range": [
                    min(pair["lions"]["allocation_count"] for pair in pairs),
                    max(pair["lions"]["allocation_count"] for pair in pairs)],
                "go_allocation_count_range": [
                    min(pair["go1.24.6"]["allocation_count"] for pair in pairs),
                    max(pair["go1.24.6"]["allocation_count"] for pair in pairs)],
                "ratio": ratio_summary(scenario["id"], ratios),
            })
        report = {
            "schema_id": "lions.performance.book-12-production-coverage-matrix.v1",
            "schema_version": 1, "classification": "shared-host-diagnostic",
            "performance_conclusion": False,
            "scope": "M02/M04 production CodeGen fast/fallback matrix",
            "known_blockers": [],
            "coverage_boundaries": [
                "pointer-inside-interface GC retention is owned by "
                "book12.m02-interface-pointer-production, not this timing loop"
            ],
            "samples_per_implementation": arguments.samples,
            "warmups_per_implementation": 1, "work_units_floor": arguments.work_units,
            "checksum_mismatches": 0, "results": results, "raw_samples": raw,
            "compiler_inventory": {"bodies": body_lines,
                                   "required_provider_symbols": list(required_symbols)},
            "environment": {
                "platform": platform.platform(), "machine": platform.machine(),
                "python": platform.python_version(), "go_version": version.stdout.strip(),
                "source_sha256": sha256(source), "producer_sha256": sha256(producer),
                "runtime_sha256": sha256(runtime), "basic_sha256": sha256(basic),
                "object_sha256": sha256(object_path),
                "lions_binary_sha256": sha256(lions_binary),
                "go_binary_sha256": sha256(go_binary),
            },
            "protocol": {
                "time_scope": "in-process kernel loop after initialization",
                "order": "randomized paired", "random_seed": 0xB012F00D,
                "ratio": "paired median", "ci": "percentile bootstrap of paired median",
                "bootstrap_resamples": 10000,
            },
        }
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        write_markdown(report_path.with_suffix(".md"), report)
        print("PASS Book 12 production matrix: {} scenarios, checksums equal, diagnostic-only".format(
            len(SCENARIOS)))
        return 0
    except (MatrixError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL Book 12 production matrix: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
