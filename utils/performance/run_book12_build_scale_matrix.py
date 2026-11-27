#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the Book 12 MX06 generated build-scale and cache-safety matrix."""

import argparse
import hashlib
import itertools
import json
import math
import os
import platform
import random
import resource
import shlex
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, write_json
from run_book12_expanded_matrix import expand_family, validate_manifest


PLAN_ID = "book-12-expanded-matrix-v1"
FAMILY_IDS = (
    "build-graph-scale", "build-concurrent-processes", "build-cache-safety",
)
DEFAULT_MANIFEST = REPO_ROOT / "config/performance/book-12-expanded-matrix-v1.json"
ARTIFACT_ROOT = (
    REPO_ROOT / "out/book-12-optimization/matrix-expansion-20260909"
)
GO_NAME = "go1.24.6"
MODULE_PATH = "example.com/book12/mx06"
STRONG_TARGET = 1.0 / 1.30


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


def reset_owned_directory(path, root):
    path = Path(path).resolve()
    root = Path(root).resolve()
    try:
        relative = path.relative_to(root)
    except ValueError:
        raise HarnessError("owned directory escaped {}: {}".format(root, path))
    require(relative.parts, "refusing to replace the artifact root")
    if path.exists():
        shutil.rmtree(str(path))
    path.mkdir(parents=True)


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def tree_sha256(root):
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        contents = path.read_bytes()
        digest.update(len(contents).to_bytes(8, "big"))
        digest.update(contents)
    return digest.hexdigest()


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(math.floor(position))
    high = int(math.ceil(position))
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def descriptive(values):
    return {
        "median": statistics.median(values),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
        "max": max(values),
    }


def ratio_summary(case_id, metric, values):
    seed_material = (case_id + ":" + metric).encode("utf-8")
    seed = int.from_bytes(hashlib.sha256(seed_material).digest()[:8], "big")
    generator = random.Random(seed)
    bootstrapped = [statistics.median(generator.choices(values, k=len(values)))
                    for _ in range(10000)]
    return {
        "median": statistics.median(values),
        "p95": percentile(values, 0.95),
        "ci95_low": percentile(bootstrapped, 0.025),
        "ci95_high": percentile(bootstrapped, 0.975),
        "bootstrap_resamples": 10000,
        "seed": seed,
    }


def write_text(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def package_name(index):
    return "p{:03d}".format(index)


def identity_function(generic):
    if generic:
        return "func Identity[T any](value T) T { return value }\n"
    return "func Identity(value int) int { return value }\n"


def identity_call(prefix, expression, generic):
    if generic:
        return "{}.Identity[int]({})".format(prefix, expression)
    return "{}.Identity({})".format(prefix, expression)


def local_identity_call(expression, generic):
    if generic:
        return "Identity[int]({})".format(expression)
    return "Identity({})".format(expression)


def generate_graph(directory, packages, topology, generic, seed):
    require(packages in (50, 500), "generated graph package count changed")
    require(topology in ("wide", "deep"), "generated graph topology changed")
    reset_owned_directory(directory, directory.parent)
    write_text(directory / "go.mod",
               "module {}\n\ngo 1.24.6\n".format(MODULE_PATH))
    library_count = packages - 1
    for index in range(library_count):
        name = package_name(index)
        lines = [
            "// generated Book 12 MX06 source seed={} package={}\n".format(
                seed, name),
            "package {}\n\n".format(name),
        ]
        if index != 0:
            dependency = package_name(0 if topology == "wide" else index - 1)
            lines.append("import \"{}/{}\"\n\n".format(MODULE_PATH, dependency))
        lines.append(identity_function(generic))
        if index == 0:
            body = local_identity_call("0", generic)
            lines.append("func Value() int {{ return {} }}\n".format(body))
        else:
            dependency = package_name(0 if topology == "wide" else index - 1)
            imported = identity_call(dependency, str(index), generic)
            lines.append("func Value() int {{ return {} }}\n".format(
                local_identity_call(imported, generic)))
        write_text(directory / name / (name + ".go"), "".join(lines))
    # Source-selection variants belong in separate files so both Go and Lions
    # consume the same tag semantics without modifying the main graph source.
    write_text(directory / "p000" / "tag_default.go",
               "//go:build !mx06tag\n\npackage p000\n\n"
               "func TaggedValue() int { return 0 }\n")
    write_text(directory / "p000" / "tag_enabled.go",
               "//go:build mx06tag\n\npackage p000\n\n"
               "func TaggedValue() int { return 1 }\n")

    last = package_name(library_count - 1)
    main_lines = [
        "// generated Book 12 MX06 root seed={}\n".format(seed),
        "package main\n\n",
        "import (\n",
    ]
    if topology == "wide":
        for index in range(1, library_count):
            name = package_name(index)
            if name == last:
                main_lines.append("\t{} \"{}/{}\"\n".format(
                    name, MODULE_PATH, name))
            else:
                main_lines.append("\t_ \"{}/{}\"\n".format(
                    MODULE_PATH, name))
    else:
        main_lines.append("\t{} \"{}/{}\"\n".format(last, MODULE_PATH, last))
    main_lines.extend([
        ")\n\n",
        "var Sink int\n\n",
        "func main() {{ Sink = {}.Value() }}\n".format(last),
    ])
    write_text(directory / "cmd" / "app" / "main.go", "".join(main_lines))
    write_text(directory / "cmd" / "app" / "main_test.go",
               "package main\n\nimport \"testing\"\n\n"
               "func TestMX06(t *testing.T) { _ = Sink }\n")
    write_text(directory / "cmd" / "app" / "external_test.go",
               "package main_test\n\nimport \"testing\"\n\n"
               "func TestMX06External(t *testing.T) {}\n")


def mutate_graph(fixture, edit, sample):
    if edit == "exact":
        return lambda: None
    if edit == "leaf":
        path = fixture / "cmd" / "app" / "main.go"
        old = path.read_text(encoding="utf-8")
        require(".Value() }\n" in old, "generated leaf source changed")
        new = old.replace(".Value() }\n", ".Value() + 0 }\n", 1)
    elif edit == "stable-abi":
        path = fixture / "p000" / "p000.go"
        old = path.read_text(encoding="utf-8")
        call = "Identity[int](0)" if "func Identity[T any]" in old else "Identity(0)"
        before = "func Value() int {{ return {} }}\n".format(call)
        after = "func Value() int {{ return {} + 0 }}\n".format(call)
        require(old.count(before) == 1, "generated base source changed")
        new = old.replace(before, after)
    elif edit == "abi-breaking":
        path = fixture / "p000" / "p000.go"
        old = path.read_text(encoding="utf-8")
        new = old + "\nfunc ABIRevision{}() int {{ return {} }}\n".format(sample, sample)
    else:
        raise HarnessError("unknown graph edit: " + edit)
    write_text(path, new)

    def restore():
        write_text(path, old)

    return restore


def parse_time_metrics(path):
    values = load_json(path)
    require(values.get("schema_id") ==
            "lions.performance.process-resource-usage.v1" and
            isinstance(values.get("wall_ns"), int) and
            isinstance(values.get("cpu_ns"), int) and
            isinstance(values.get("max_rss_bytes"), int),
            "process resource metrics are incomplete")
    return {
        "wall_ns": values["wall_ns"],
        "cpu_ns": values["cpu_ns"],
        "max_rss_bytes": values["max_rss_bytes"],
    }


def resource_wrapper(arguments):
    separator = arguments.index("--")
    require(separator == 4 and len(arguments) > separator + 1,
            "invalid process resource wrapper invocation")
    metrics_path = Path(arguments[1])
    working_directory = Path(arguments[3])
    command = arguments[separator + 1:]
    started = time.monotonic_ns()
    completed = subprocess.run(command, cwd=str(working_directory),
                               check=False)
    wall_ns = time.monotonic_ns() - started
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    write_json(metrics_path, {
        "schema_id": "lions.performance.process-resource-usage.v1",
        "schema_version": 1,
        "wall_ns": wall_ns,
        "cpu_ns": int((usage.ru_utime + usage.ru_stime) * 1.0e9),
        # Linux reports ru_maxrss in KiB. The Book 12 runner is Linux-only,
        # matching the frozen shared-host performance environment.
        "max_rss_bytes": int(usage.ru_maxrss) * 1024,
    })
    return completed.returncode


def execute(command, cwd, environment, timeout=300, timed_path=None,
            expect_success=True):
    argv = [str(item) for item in command]
    if timed_path is not None:
        timed_path.parent.mkdir(parents=True, exist_ok=True)
        argv = [sys.executable, "-B", str(Path(__file__).resolve()),
                "--resource-wrapper", str(timed_path), "--cwd", str(cwd),
                "--"] + argv
    completed = subprocess.run(
        argv, cwd=str(cwd), env=environment, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout,
        check=False,
    )
    if expect_success and completed.returncode != 0:
        raise HarnessError("command failed ({}):\n{}{}".format(
            " ".join(argv), completed.stdout, completed.stderr))
    metrics = parse_time_metrics(timed_path) if timed_path is not None else None
    return completed, metrics


def parse_lions_record(completed, expected_packages):
    records = [json.loads(line) for line in completed.stdout.splitlines()
               if line.strip()]
    require(len(records) == 1 and records[0].get("event") == "build",
            "lion build emitted an invalid JSON event")
    record = records[0]
    actions = record.get("package_actions", [])
    require(record.get("packages") == expected_packages and
            len(actions) == expected_packages,
            "Lions build closure package count changed")
    imports = [item.get("package") for item in actions]
    require(len(set(imports)) == expected_packages and
            "{}/cmd/app".format(MODULE_PATH) in imports and
            "{}/p000".format(MODULE_PATH) in imports,
            "Lions build closure identity changed")
    return record


def action_vector(record):
    return {item["package"]: item["cache"]
            for item in record["package_actions"]}


def executed_packages(record):
    return sorted(package for package, state in action_vector(record).items()
                  if state != "hit")


def validate_lions_edit(record, edit, packages):
    vector = action_vector(record)
    executed = executed_packages(record)
    root = "{}/cmd/app".format(MODULE_PATH)
    base = "{}/p000".format(MODULE_PATH)
    if edit == "clean":
        require(set(vector.values()) == {"executed-stored"} and
                record.get("link_cache") == "executed-stored",
                "clean build did not execute/store the complete closure")
    elif edit == "exact":
        require(set(vector.values()) == {"hit"} and
                record.get("link_cache") == "hit",
                "exact build unexpectedly rebuilt an action")
    elif edit == "leaf":
        require(executed == [root], "leaf edit rebuild closure changed")
    elif edit == "stable-abi":
        require(executed == [base], "stable ABI edit rebuilt a reverse dependency")
    elif edit == "abi-breaking":
        require(len(executed) == packages,
                "ABI-breaking edit did not rebuild the complete reverse closure")
    return executed


def run_executable(path, cwd, environment):
    completed, _ = execute([path], cwd, environment, timeout=30)
    require(completed.stdout == "" and completed.stderr == "",
            "generated executable changed observable output")


def lions_build(lion, fixture, cache, output, environment, metrics_path,
                packages, tags=None, target=None, linker=None):
    command = [lion, "build", "--json", "--cache", cache, "-O2"]
    if tags:
        command.extend(["--tags", tags])
    if target:
        command.extend(["--target", target])
    if linker:
        command.extend(["--linker", linker])
    command.extend(["-o", output, "."])
    completed, metrics = execute(command, fixture / "cmd" / "app",
                                 environment, timed_path=metrics_path)
    return parse_lions_record(completed, packages), metrics


def go_build(go, fixture, cache, output, environment, metrics_path, tags=None):
    command = [go, "build", "-p=1", "-buildvcs=false", "-trimpath",
               "-o", output]
    if tags:
        command.extend(["-tags", tags])
    command.append(".")
    sample_environment = environment.copy()
    sample_environment["GOCACHE"] = str(cache)
    completed, metrics = execute(command, fixture / "cmd" / "app",
                                 sample_environment, timed_path=metrics_path)
    return completed, metrics


def copy_fixture(source, destination):
    if destination.exists():
        shutil.rmtree(str(destination))
    shutil.copytree(str(source), str(destination))


def metrics_ratio(case_id, pairs):
    result = {}
    for metric in ("wall_ns", "cpu_ns", "max_rss_bytes"):
        ratios = [pair["lions"][metric] / pair[GO_NAME][metric]
                  for pair in pairs]
        result[metric] = ratio_summary(case_id, metric, ratios)
    return result


def implementation_summary(pairs, implementation):
    return {
        metric: descriptive([pair[implementation][metric] for pair in pairs])
        for metric in ("wall_ns", "cpu_ns", "max_rss_bytes")
    }


def case_slug(case_id):
    return case_id.replace("/", "__").replace(",", "__").replace("=", "-")


def make_case_result(case, pairs, closures, output_digests):
    ratios = metrics_ratio(case["id"], pairs)
    passed = all(ratios[metric]["ci95_high"] <= STRONG_TARGET
                 for metric in ("wall_ns", "cpu_ns", "max_rss_bytes"))
    status = "pass" if passed else "measured-fail"
    reason = "" if passed else (
        "one or more paired wall/CPU/max-RSS CI upper bounds did not pass")
    return {
        "schema_id": "lions.performance.book-12-build-scale-case.v1",
        "schema_version": 1,
        "case_id": case["id"], "family": case["family"],
        "dimensions": case["dimensions"],
        "classification": "shared-host-trend",
        "status": status, "reason": reason,
        "samples_per_implementation": len(pairs),
        "strong_target_ratio": STRONG_TARGET,
        "metrics": {
            "lions": implementation_summary(pairs, "lions"),
            GO_NAME: implementation_summary(pairs, GO_NAME),
        },
        "lions_over_go": ratios,
        "lions_rebuild_closures": closures,
        "output_digests": output_digests,
        "cache_false_hits": 0,
        "observable_result_mismatches": 0,
        "raw_pairs": pairs,
        "performance_conclusion": False,
    }


def deferred_result(case, reason):
    return {
        "schema_id": "lions.performance.book-12-build-scale-case.v1",
        "schema_version": 1,
        "case_id": case["id"], "family": case["family"],
        "dimensions": case["dimensions"],
        "classification": "capability-deferred",
        "status": "deferred", "reason": reason,
        "performance_conclusion": False,
    }


def record_result(artifact, case, result, ledger, summaries):
    result_path = artifact / "cases" / (case_slug(case["id"]) + ".json")
    write_json(result_path, result)
    ledger.append({
        "case_id": case["id"], "status": result["status"],
        "reason": result["reason"],
        "result_path": str(result_path.relative_to(REPO_ROOT)),
    })
    summary = {
        "case_id": case["id"], "family": case["family"],
        "status": result["status"], "reason": result["reason"],
    }
    if "lions_over_go" in result:
        for metric in ("wall_ns", "cpu_ns", "max_rss_bytes"):
            summary[metric + "_ratio_median"] = result["lions_over_go"][metric]["median"]
            summary[metric + "_ratio_ci95_high"] = result["lions_over_go"][metric]["ci95_high"]
    summaries.append(summary)


def selected_cases(manifest, case_ids):
    families = [family for family in manifest["families"]
                if family["id"] in FAMILY_IDS]
    require([family["id"] for family in families] == list(FAMILY_IDS),
            "MX06 build families are missing or reordered")
    cases = []
    for family in families:
        cases.extend(expand_family(family))
    if case_ids:
        selected = set(case_ids)
        cases = [case for case in cases if case["id"] in selected]
        require(len(cases) == len(selected),
                "one or more selected case ids are unknown")
    return cases


def make_environments(artifact, go):
    base = os.environ.copy()
    base.update({"LC_ALL": "C", "TZ": "UTC"})
    go_environment = base.copy()
    go_environment.update({
        "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local", "GOENV": "off",
        "GO111MODULE": "on", "CGO_ENABLED": "0",
        "GOPATH": str(artifact / "go-path"),
    })
    return base, go_environment


def run_graph_group(arguments, artifact, lion, go, base_environment,
                    go_environment, group_cases):
    dimensions = group_cases[0]["dimensions"]
    packages = int(dimensions["packages"])
    topology = dimensions["topology"]
    generic = dimensions["generic"] == "yes"
    case_by_edit = {case["dimensions"]["edit"]: case for case in group_cases}
    raw_by_edit = {edit: [] for edit in case_by_edit}
    closures_by_edit = {edit: [] for edit in case_by_edit}
    digests_by_edit = {edit: {"lions": [], GO_NAME: []}
                       for edit in case_by_edit}
    group_name = "packages-{}-{}-generic-{}".format(
        packages, topology, "yes" if generic else "no")
    for sample_index in range(arguments.samples):
        sample_root = artifact / "work" / group_name / "sample-{:02d}".format(sample_index)
        generated = sample_root / "generated"
        generate_graph(generated, packages, topology, generic,
                       "{}-{}".format(group_name, sample_index))
        source_digest = tree_sha256(generated)
        pair_order = ["lions", GO_NAME]
        random.Random(0xB012D600 + sample_index + packages).shuffle(pair_order)
        observations = {}
        for implementation in pair_order:
            branch = sample_root / implementation
            fixture = branch / "fixture"
            copy_fixture(generated, fixture)
            compiler_tmp = branch / "compiler-tmp"
            compiler_tmp.mkdir(parents=True)
            environment = (base_environment if implementation == "lions"
                           else go_environment).copy()
            environment["TMPDIR"] = str(compiler_tmp)
            cache = branch / "cache"
            implementation_observations = {}

            # Clean is the shared baseline for the four edit branches.
            output = branch / "clean-output"
            metrics_path = branch / "clean.time"
            if implementation == "lions":
                record, metrics = lions_build(
                    lion, fixture, cache, output, environment, metrics_path,
                    packages, linker=arguments.linker)
                closure = validate_lions_edit(record, "clean", packages)
                executable_digest = record["executable_digest"]
                require(executable_digest == file_sha256(output),
                        "Lions clean output digest evidence changed")
            else:
                _, metrics = go_build(go, fixture, cache, output, environment,
                                      metrics_path)
                closure = None
                executable_digest = file_sha256(output)
            run_executable(output, fixture, environment)
            implementation_observations["clean"] = {
                **metrics, "closure": closure,
                "output_digest": executable_digest,
            }

            remaining = [edit for edit in case_by_edit if edit != "clean"]
            random.Random(0xD6000000 + sample_index + packages +
                          (1 if implementation == "lions" else 2)).shuffle(remaining)
            for edit in remaining:
                restore = mutate_graph(fixture, edit, sample_index)
                output = branch / (edit + "-output")
                metrics_path = branch / (edit + ".time")
                if implementation == "lions":
                    record, metrics = lions_build(
                        lion, fixture, cache, output, environment, metrics_path,
                        packages, linker=arguments.linker)
                    closure = validate_lions_edit(record, edit, packages)
                    executable_digest = record["executable_digest"]
                    require(executable_digest == file_sha256(output),
                            "Lions {} output digest evidence changed".format(edit))
                else:
                    _, metrics = go_build(go, fixture, cache, output, environment,
                                          metrics_path)
                    closure = None
                    executable_digest = file_sha256(output)
                run_executable(output, fixture, environment)
                implementation_observations[edit] = {
                    **metrics, "closure": closure,
                    "output_digest": executable_digest,
                }
                if edit == "exact":
                    require(executable_digest ==
                            implementation_observations["clean"]["output_digest"],
                            "exact rebuild output was not byte-identical")
                restore()
            observations[implementation] = implementation_observations

        for edit in case_by_edit:
            pair = {"sample": sample_index, "pair_order": pair_order,
                    "source_tree_sha256": source_digest}
            for implementation in ("lions", GO_NAME):
                observed = observations[implementation][edit]
                pair[implementation] = {
                    key: observed[key]
                    for key in ("wall_ns", "cpu_ns", "max_rss_bytes")
                }
                digests_by_edit[edit][implementation].append(
                    observed["output_digest"])
            raw_by_edit[edit].append(pair)
            closures_by_edit[edit].append(
                observations["lions"][edit]["closure"])
        shutil.rmtree(str(sample_root))
    return {
        edit: make_case_result(case_by_edit[edit], raw_by_edit[edit],
                               closures_by_edit[edit], digests_by_edit[edit])
        for edit in case_by_edit
    }


def timed_wrapper_command(command, cwd, metrics_path):
    return [
        sys.executable, "-B", str(Path(__file__).resolve()),
        "--resource-wrapper", str(metrics_path), "--cwd", str(cwd), "--",
    ] + [str(item) for item in command]


def parallel_commands(commands, environments, cwd, metrics_paths, timeout=300):
    require(len(commands) == len(environments) == len(metrics_paths) == 2,
            "MX06 concurrent process count changed")
    processes = []
    started = time.monotonic_ns()
    for command, environment, metrics_path in zip(
            commands, environments, metrics_paths):
        metrics_path.parent.mkdir(parents=True, exist_ok=True)
        processes.append(subprocess.Popen(
            timed_wrapper_command(command, cwd, metrics_path), cwd=str(REPO_ROOT),
            env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True,
        ))
    completed = []
    try:
        for process in processes:
            stdout, stderr = process.communicate(timeout=timeout)
            completed.append(subprocess.CompletedProcess(
                process.args, process.returncode, stdout, stderr))
    except subprocess.TimeoutExpired:
        for process in processes:
            process.kill()
        for process in processes:
            process.communicate()
        raise
    wall_ns = time.monotonic_ns() - started
    for result in completed:
        require(result.returncode == 0,
                "concurrent command failed:\n" + result.stdout + result.stderr)
    return completed, [parse_time_metrics(path) for path in metrics_paths], wall_ns


def temporary_cache_files(cache):
    if not cache.exists():
        return []
    return sorted(str(path.relative_to(cache)) for path in cache.rglob("*")
                  if path.is_file() and ".tmp-" in path.name)


def run_concurrent_case(arguments, artifact, lion, go, base_environment,
                        go_environment, case):
    packages = int(case["dimensions"]["packages"])
    topology = case["dimensions"]["topology"]
    pairs = []
    closures = []
    digests = {"lions": [], GO_NAME: []}
    case_root = artifact / "work" / "concurrent" / case_slug(case["id"])
    for sample_index in range(arguments.samples):
        sample_root = case_root / "sample-{:02d}".format(sample_index)
        generated = sample_root / "generated"
        generate_graph(generated, packages, topology, False,
                       "concurrent-{}-{}-{}".format(
                           packages, topology, sample_index))
        source_digest = tree_sha256(generated)
        implementation_order = ["lions", GO_NAME]
        random.Random(0xC012D600 + packages + sample_index).shuffle(
            implementation_order)
        observations = {}
        for implementation in implementation_order:
            branch = sample_root / implementation
            fixture = branch / "fixture"
            copy_fixture(generated, fixture)
            cache = branch / "cache"
            commands = []
            environments = []
            outputs = []
            metrics_paths = []
            for process_index in range(2):
                compiler_tmp = branch / "compiler-tmp-{}".format(process_index)
                compiler_tmp.mkdir(parents=True)
                environment = (base_environment if implementation == "lions"
                               else go_environment).copy()
                environment["TMPDIR"] = str(compiler_tmp)
                if implementation == GO_NAME:
                    environment["GOCACHE"] = str(cache)
                output = branch / "output-{}".format(process_index)
                if implementation == "lions":
                    command = [lion, "build", "--json", "--cache", cache,
                               "-O2", "--linker", arguments.linker,
                               "-o", output, "."]
                else:
                    command = [go, "build", "-p=1", "-buildvcs=false",
                               "-trimpath", "-o", output, "."]
                commands.append(command)
                environments.append(environment)
                outputs.append(output)
                metrics_paths.append(
                    branch / "process-{}.time".format(process_index))
            completed, process_metrics, wall_ns = parallel_commands(
                commands, environments, fixture / "cmd" / "app", metrics_paths)
            output_digests = [file_sha256(output) for output in outputs]
            require(len(set(output_digests)) == 1,
                    "concurrent outputs were not byte-identical")
            for output, environment in zip(outputs, environments):
                run_executable(output, fixture, environment)
            closure = None
            if implementation == "lions":
                records = [parse_lions_record(result, packages)
                           for result in completed]
                for package in action_vector(records[0]):
                    states = sorted(action_vector(record)[package]
                                    for record in records)
                    require(states == ["executed-stored", "hit"],
                            "concurrent Lions package cache lease changed")
                require(sorted(record["link_cache"] for record in records) ==
                        ["executed-stored", "hit"],
                        "concurrent Lions link cache lease changed")
                require(all(record["executable_digest"] == output_digests[0]
                            for record in records),
                        "concurrent Lions digest evidence changed")
                closure = [action_vector(record) for record in records]
            leaks = temporary_cache_files(cache)
            require(not leaks, "concurrent cache left temporary files: " +
                    ",".join(leaks))
            observations[implementation] = {
                "wall_ns": wall_ns,
                "cpu_ns": sum(item["cpu_ns"] for item in process_metrics),
                # Sum of per-process peaks is a conservative concurrent-group
                # RSS bound and is applied identically to Lions and Go.
                "max_rss_bytes": sum(item["max_rss_bytes"]
                                     for item in process_metrics),
                "process_metrics": process_metrics,
                "output_digests": output_digests,
                "closure": closure,
                "temporary_cache_files": leaks,
            }
        pair = {"sample": sample_index,
                "pair_order": implementation_order,
                "source_tree_sha256": source_digest}
        for implementation in ("lions", GO_NAME):
            observation = observations[implementation]
            pair[implementation] = {
                key: observation[key]
                for key in ("wall_ns", "cpu_ns", "max_rss_bytes")
            }
            pair[implementation]["process_metrics"] = \
                observation["process_metrics"]
            digests[implementation].append(observation["output_digests"])
        pairs.append(pair)
        closures.append(observations["lions"]["closure"])
        shutil.rmtree(str(sample_root))
    result = make_case_result(case, pairs, closures, digests)
    result["cache_integrity"] = {
        "processes": 2,
        "one_producer_per_action": True,
        "byte_identical_outputs": True,
        "temporary_cache_leaks": 0,
    }
    return result


def cache_payload(cache, action_id):
    entry = cache / "v0" / "index" / action_id[:2] / (action_id + ".entry")
    encoded = entry.read_bytes()
    require(len(encoded) == 87 and encoded.startswith(b"LIONCACHE\0"),
            "cache action entry is absent or malformed")
    content_digest = encoded[47:79].hex()
    payload = (cache / "v0" / "objects" / content_digest[:2] /
               (content_digest + ".data"))
    require(payload.is_file(), "cache action payload is absent")
    return payload


def require_cache_vector(record, expected, message):
    vector = action_vector(record)
    for package, state in vector.items():
        wanted = expected.get(package, "hit")
        require(state == wanted, message + ": " + package + "=" + state)


def correctness_result(case, evidence):
    return {
        "schema_id": "lions.performance.book-12-build-scale-case.v1",
        "schema_version": 1,
        "case_id": case["id"], "family": case["family"],
        "dimensions": case["dimensions"],
        "classification": "correctness-guard",
        "status": "pass", "reason": "",
        "evidence": evidence,
        "cache_false_hits": 0,
        "observable_result_mismatches": 0,
        "performance_conclusion": False,
    }


def run_safety_case(arguments, artifact, lion, base_environment, case):
    event = case["dimensions"]["event"]
    root = artifact / "work" / "safety" / event
    fixture = root / "fixture"
    generate_graph(fixture, 50, "wide", False, "safety-" + event)
    compiler_tmp = root / "compiler-tmp"
    compiler_tmp.mkdir(parents=True)
    environment = base_environment.copy()
    environment["TMPDIR"] = str(compiler_tmp)
    cache = root / "cache"
    source_digest = tree_sha256(fixture)

    if event == "test-mode":
        command = [lion, "test", "--json", "--cache", cache, "."]
        completed, _ = execute(command, fixture / "cmd" / "app", environment,
                               timeout=60, expect_success=False)
        records = [json.loads(line) for line in completed.stdout.splitlines()
                   if line.strip()]
        require(completed.returncode != 0 and
                "provider-unavailable/book-10" in completed.stderr and
                len(records) == 1 and records[0].get("event") == "test-plan" and
                records[0].get("variants") ==
                ["external-test", "internal-test", "normal", "test-main"],
                "production test provider boundary changed")
        result = deferred_result(
            case, "deferred-provider-capability: production lion test emits the "
                  "four-variant test plan but Book 10 testing provider was not supplied")
        result["capability_evidence"] = {
            "returncode": completed.returncode,
            "stderr": completed.stderr.strip(),
            "test_plan": records[0],
            "source_tree_sha256": source_digest,
        }
        shutil.rmtree(str(root))
        return result

    linker = Path(arguments.linker)
    if event in ("tool-metadata-change", "tool-content-change"):
        tool_root = root / "tool"
        tool_root.mkdir(parents=True)
        wrapper = tool_root / "clang++"
        write_text(wrapper, "#!/bin/sh\nexec {} \"$@\"\n".format(
            shlex.quote(str(linker))))
        wrapper.chmod(0o755)
        native_linker = linker.parent / "ld.lld"
        require(native_linker.is_file(), "native linker is missing")
        os.symlink(str(native_linker), str(tool_root / "ld.lld"))
        active_linker = wrapper
    else:
        active_linker = linker

    def build(label, tags=None, target=None):
        output = root / (label + "-output")
        record, metrics = lions_build(
            lion, fixture, cache, output, environment, root / (label + ".time"),
            50, tags=tags, target=target, linker=str(active_linker))
        require(record["executable_digest"] == file_sha256(output),
                label + " digest evidence changed")
        run_executable(output, fixture, environment)
        return record, output, metrics

    baseline, baseline_output, baseline_metrics = build("baseline")
    validate_lions_edit(baseline, "clean", 50)
    base = MODULE_PATH + "/p000"
    evidence = {
        "event": event,
        "source_tree_sha256": source_digest,
        "baseline_executable_sha256": file_sha256(baseline_output),
        "baseline_action_ids": {
            item["package"]: item["action_id"]
            for item in baseline["package_actions"]
        },
        "baseline_link_action_id": baseline["link_action_id"],
        "baseline_metrics": baseline_metrics,
    }

    if event == "eviction":
        base_action = next(item for item in baseline["package_actions"]
                           if item["package"] == base)
        entry = (cache / "v0" / "index" / base_action["action_id"][:2] /
                 (base_action["action_id"] + ".entry"))
        evicted_digest = file_sha256(entry)
        entry.unlink()
        changed, output, _ = build("after-eviction")
        require_cache_vector(changed, {base: "executed-stored"},
                             "eviction rebuild closure changed")
        require(changed["link_cache"] == "hit" and
                file_sha256(output) == evidence["baseline_executable_sha256"],
                "eviction recovery changed the linked output")
        evidence.update({"evicted_entry_sha256": evicted_digest,
                         "rebuild_vector": action_vector(changed),
                         "link_cache": changed["link_cache"]})
    elif event == "tool-metadata-change":
        before = active_linker.stat()
        os.utime(str(active_linker), ns=(before.st_atime_ns,
                                        before.st_mtime_ns + 1000000000))
        changed, output, _ = build("after-metadata-change")
        require_cache_vector(changed, {}, "tool metadata change rebuilt a package")
        require(changed["link_cache"] == "hit" and
                changed["link_action_id"] == baseline["link_action_id"] and
                file_sha256(output) == evidence["baseline_executable_sha256"],
                "tool metadata change was trusted as a content change")
        evidence.update({"metadata_changed": True,
                         "link_cache": changed["link_cache"],
                         "link_action_id": changed["link_action_id"]})
    elif event == "tool-content-change":
        original = active_linker.read_text(encoding="utf-8")
        write_text(active_linker, original + "# MX06 content identity revision\n")
        active_linker.chmod(0o755)
        changed, output, _ = build("after-content-change")
        require_cache_vector(changed, {}, "tool content change rebuilt a package")
        require(changed["link_cache"] == "executed-stored" and
                changed["link_action_id"] != baseline["link_action_id"] and
                file_sha256(output) == evidence["baseline_executable_sha256"],
                "tool content change did not invalidate only the link action")
        evidence.update({"link_cache": changed["link_cache"],
                         "changed_link_action_id": changed["link_action_id"],
                         "output_sha256": file_sha256(output)})
    elif event == "cache-corruption":
        base_action = next(item for item in baseline["package_actions"]
                           if item["package"] == base)
        package_payload = cache_payload(cache, base_action["action_id"])
        corrupted = bytearray(package_payload.read_bytes())
        require(corrupted, "package cache payload is empty")
        corrupted[len(corrupted) // 2] ^= 1
        package_payload.write_bytes(bytes(corrupted))
        package_recovered, _, _ = build("package-recovered")
        require_cache_vector(package_recovered, {base: "recovered-corruption"},
                             "package corruption recovery closure changed")
        require(package_recovered["link_cache"] == "hit",
                "package corruption recovery rebuilt the link action")
        link_payload = cache_payload(cache, package_recovered["link_action_id"])
        corrupted = bytearray(link_payload.read_bytes())
        require(corrupted, "link cache payload is empty")
        corrupted[len(corrupted) // 2] ^= 1
        link_payload.write_bytes(bytes(corrupted))
        link_recovered, output, _ = build("link-recovered")
        require_cache_vector(link_recovered, {},
                             "link corruption recovery rebuilt a package")
        require(link_recovered["link_cache"] == "recovered-corruption" and
                file_sha256(output) == evidence["baseline_executable_sha256"],
                "link corruption recovery did not fail closed")
        quarantine = sorted(str(path.relative_to(cache))
                            for path in (cache / "v0" / "quarantine").iterdir())
        require(len(quarantine) >= 4,
                "corruption recovery did not retain quarantine evidence")
        evidence.update({
            "package_rebuild_vector": action_vector(package_recovered),
            "package_link_cache": package_recovered["link_cache"],
            "link_rebuild_vector": action_vector(link_recovered),
            "link_cache": link_recovered["link_cache"],
            "quarantine": quarantine,
        })
    elif event == "tag-change":
        changed, output, _ = build("tag-enabled", tags="mx06tag")
        require_cache_vector(changed, {base: "executed-stored"},
                             "tag change rebuild closure changed")
        require(changed["link_cache"] == "executed-stored" and
                changed["link_action_id"] != baseline["link_action_id"],
                "tag change did not invalidate the link action")
        evidence.update({"rebuild_vector": action_vector(changed),
                         "link_cache": changed["link_cache"],
                         "output_sha256": file_sha256(output)})
    elif event == "target-change":
        changed, output, _ = build("target-changed",
                                   target="x86_64-pc-linux-gnu")
        require(set(action_vector(changed).values()) == {"executed-stored"} and
                changed["link_cache"] == "executed-stored" and
                all(changed_item["action_id"] != baseline_item["action_id"]
                    for changed_item, baseline_item in zip(
                        changed["package_actions"], baseline["package_actions"])),
                "target change reused a baseline action")
        evidence.update({"changed_target": "x86_64-pc-linux-gnu",
                         "rebuild_vector": action_vector(changed),
                         "link_cache": changed["link_cache"],
                         "output_sha256": file_sha256(output)})
    else:
        raise HarnessError("unknown build cache safety event: " + event)

    leaks = temporary_cache_files(cache)
    require(not leaks, "cache safety event left temporary files: " +
            ",".join(leaks))
    evidence["temporary_cache_leaks"] = 0
    result = correctness_result(case, evidence)
    shutil.rmtree(str(root))
    return result


def run_probe(arguments, artifact, lion, go, base_environment, go_environment):
    probe_root = artifact / "probe"
    reset_owned_directory(probe_root, artifact)
    results = []
    for packages in arguments.probe_packages:
        for topology in ("wide", "deep"):
            for generic in (False, True):
                name = "{}-{}-{}".format(packages, topology,
                                         "generic" if generic else "plain")
                fixture = probe_root / name / "fixture"
                generate_graph(fixture, packages, topology, generic, "probe-" + name)
                row = {"packages": packages, "topology": topology,
                       "generic": generic}
                for implementation in ("lions", GO_NAME):
                    branch = probe_root / name / implementation
                    compiler_tmp = branch / "compiler-tmp"
                    compiler_tmp.mkdir(parents=True)
                    environment = (base_environment if implementation == "lions"
                                   else go_environment).copy()
                    environment["TMPDIR"] = str(compiler_tmp)
                    output = branch / "output"
                    metrics_path = branch / "build.time"
                    if implementation == "lions":
                        try:
                            record, metrics = lions_build(
                                lion, fixture, branch / "cache", output, environment,
                                metrics_path, packages, linker=arguments.linker)
                            validate_lions_edit(record, "clean", packages)
                        except HarnessError as error:
                            if not generic:
                                raise
                            message = str(error)
                            require("executable HIR cannot resolve identifier Identity in Value"
                                    in message,
                                    "generic graph failed for an unexpected reason: " + message)
                            row[implementation] = {
                                "status": "deferred-language-capability",
                                "reason": message,
                                "metrics_path": str(metrics_path.relative_to(REPO_ROOT)),
                            }
                            print("DEFER MX06 probe {} Lions generic production "
                                  "capability".format(name), flush=True)
                            continue
                    else:
                        _, metrics = go_build(
                            go, fixture, branch / "cache", output, environment,
                            metrics_path)
                    run_executable(output, fixture, environment)
                    row[implementation] = {"status": "supported", **metrics}
                results.append(row)
                if row["lions"]["status"] == "supported":
                    print("PASS MX06 probe {} Lions={:.3f}s Go={:.3f}s".format(
                        name, row["lions"]["wall_ns"] / 1.0e9,
                        row[GO_NAME]["wall_ns"] / 1.0e9), flush=True)
    write_json(probe_root / "report.json", {
        "schema_id": "lions.performance.book-12-build-scale-probe.v1",
        "schema_version": 1, "performance_conclusion": False,
        "results": results,
    })


def main_run(arguments):
    manifest_path = repository_path(arguments.manifest, "manifest")
    manifest = load_json(manifest_path)
    validate_manifest(manifest)
    cases = selected_cases(manifest, arguments.case_id)
    artifact = repository_path(arguments.artifact_directory, "artifact directory")
    reset_owned_directory(artifact, ARTIFACT_ROOT)
    (artifact / "cases").mkdir()
    lion = Path(arguments.lion).resolve()
    go = Path(arguments.go).resolve()
    require(lion.is_file() and go.is_file(), "lion/Go compiler is missing")
    linker = Path(arguments.linker).resolve()
    require(linker.is_file(), "configured linker is missing")
    arguments.linker = str(linker)
    base_environment, go_environment = make_environments(artifact, go)
    version, _ = execute([go, "version"], REPO_ROOT, go_environment)
    require("go1.24.6" in version.stdout,
            "unexpected Go baseline: " + version.stdout)
    if arguments.probe:
        run_probe(arguments, artifact, lion, go, base_environment,
                  go_environment)
        return

    report_path = repository_path(arguments.report, "report")
    ledger_path = repository_path(arguments.results_ledger, "results ledger")
    for label, path in (("report", report_path), ("results ledger", ledger_path)):
        try:
            path.relative_to(artifact)
        except ValueError:
            raise HarnessError(label + " must be inside the artifact directory")

    ledger = []
    summaries = []
    graph_cases = [case for case in cases if case["family"] == "build-graph-scale"]
    for case in graph_cases:
        if case["dimensions"]["generic"] == "yes":
            result = deferred_result(
                case, "deferred-language-capability: production executable HIR "
                      "cannot resolve the instantiated Identity body; reproduced "
                      "at both 50/500 packages and wide/deep topologies")
            record_result(artifact, case, result, ledger, summaries)
        elif case["dimensions"]["jobs"] == "host":
            result = deferred_result(
                case, "deferred-build-parallelism-capability: production lion build "
                      "has no worker/jobs option and executes the package topology serially")
            record_result(artifact, case, result, ledger, summaries)
    supported_graph = [case for case in graph_cases
                       if case["dimensions"]["jobs"] == "1" and
                       case["dimensions"]["generic"] == "no"]
    groups = {}
    for case in supported_graph:
        dimensions = case["dimensions"]
        key = (dimensions["packages"], dimensions["topology"],
               dimensions["generic"])
        groups.setdefault(key, []).append(case)
    for key in sorted(groups):
        print("RUN MX06 graph packages={} topology={} generic={} samples={}".format(
            key[0], key[1], key[2], arguments.samples), flush=True)
        results = run_graph_group(
            arguments, artifact, lion, go, base_environment, go_environment,
            groups[key])
        for case in groups[key]:
            record_result(artifact, case,
                          results[case["dimensions"]["edit"]], ledger, summaries)

    concurrent_cases = [case for case in cases
                        if case["family"] == "build-concurrent-processes"]
    for case in concurrent_cases:
        print("RUN MX06 concurrent packages={} topology={} samples={}".format(
            case["dimensions"]["packages"], case["dimensions"]["topology"],
            arguments.samples), flush=True)
        result = run_concurrent_case(
            arguments, artifact, lion, go, base_environment, go_environment,
            case)
        record_result(artifact, case, result, ledger, summaries)

    safety_cases = [case for case in cases
                    if case["family"] == "build-cache-safety"]
    for case in safety_cases:
        print("RUN MX06 safety event={}".format(
            case["dimensions"]["event"]), flush=True)
        result = run_safety_case(
            arguments, artifact, lion, base_environment, case)
        record_result(artifact, case, result, ledger, summaries)

    aggregate = {
        "schema_id": "lions.performance.book-12-build-scale-matrix.v1",
        "schema_version": 1, "plan_id": PLAN_ID,
        "manifest_sha256": file_sha256(manifest_path),
        "families": list(FAMILY_IDS),
        "classification": "shared-host-trend-with-capability-deferred-rows",
        "performance_conclusion": False,
        "samples_per_implementation": arguments.samples,
        "selected_case_count": len(cases), "completed_case_count": len(ledger),
        "summaries": summaries,
        "environment": {
            "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(),
            "go_version": version.stdout.strip(),
            "lion_sha256": file_sha256(lion),
            "go_sha256": file_sha256(go),
            "linker_sha256": file_sha256(linker),
            "runner_sha256": file_sha256(Path(__file__).resolve()),
        },
    }
    write_json(report_path, aggregate)
    write_json(ledger_path, {
        "schema_id": "lions.performance.book-12-expanded-results.v1",
        "schema_version": 1,
        "manifest_sha256": file_sha256(manifest_path),
        "results": ledger,
    })
    counts = {status: sum(item["status"] == status for item in summaries)
              for status in ("pass", "measured-fail", "deferred")}
    print("PASS Book 12 MX06 build matrix: selected={} completed={} pass={} measured-fail={} deferred={}".format(
        len(cases), len(ledger), counts["pass"], counts["measured-fail"],
        counts["deferred"]))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--describe", action="store_true")
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--probe-packages", type=int, action="append",
                        default=[])
    parser.add_argument("--lion")
    parser.add_argument("--go")
    parser.add_argument("--linker")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--artifact-directory")
    parser.add_argument("--report")
    parser.add_argument("--results-ledger")
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--case-id", action="append")
    arguments = parser.parse_args()
    if not arguments.probe_packages:
        arguments.probe_packages = [50, 500]
    return arguments


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--resource-wrapper":
        try:
            return resource_wrapper(sys.argv[1:])
        except (HarnessError, OSError, ValueError) as error:
            print("FAIL Book 12 process resource wrapper: " + str(error),
                  file=sys.stderr)
            return 1
    arguments = parse_args()
    if arguments.describe:
        print(json.dumps({"plan_id": PLAN_ID, "families": list(FAMILY_IDS)},
                         sort_keys=True))
        return 0
    try:
        for name in ("lion", "go", "linker", "artifact_directory"):
            require(getattr(arguments, name) is not None,
                    "--{} is required".format(name.replace("_", "-")))
        if not arguments.probe:
            require(arguments.report is not None and
                    arguments.results_ledger is not None,
                    "--report and --results-ledger are required")
            require(arguments.samples >= 20,
                    "MX06 measured rows require at least 20 samples")
        require(set(arguments.probe_packages) <= {50, 500},
                "probe packages must be 50 or 500")
        main_run(arguments)
        return 0
    except (HarnessError, OSError, ValueError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as error:
        print("FAIL Book 12 MX06 build-scale matrix: " + str(error),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
