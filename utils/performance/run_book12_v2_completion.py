#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Close Book 12 v2 MX11-MX15 with live probes and immutable evidence bindings."""

import argparse
import itertools
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from common import REPO_ROOT, HarnessError, file_sha256, load_json, write_json


ALLOWED_STATUSES = {"pass", "measured-fail", "diagnostic", "deferred"}
EXPECTED_ASYMMETRIC_CHECKSUM = 65536 * 65537 // 2
MODULE_PATH = "book12.local/v2graph"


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
    path = path.resolve()
    root = root.resolve()
    try:
        relative = path.relative_to(root)
    except ValueError:
        raise HarnessError("artifact escaped the v2 root: " + str(path))
    require(relative.parts, "refusing to replace the v2 artifact root")
    if path.exists():
        shutil.rmtree(str(path))
    path.mkdir(parents=True)


def execute(command, environment, cwd=REPO_ROOT, timeout=180, expect_success=True):
    completed = subprocess.run(
        [str(item) for item in command], cwd=str(cwd), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout, check=False)
    if expect_success and completed.returncode != 0:
        raise HarnessError("command failed ({}):\n{}{}".format(
            " ".join(str(item) for item in command), completed.stdout,
            completed.stderr))
    return completed


def write_text(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def append_case(cases, case_id, work_package, status="pass",
                classification="correctness", reason="", evidence=None):
    require(status in ALLOWED_STATUSES, "invalid v2 status: " + status)
    case = {
        "case_id": case_id,
        "work_package": work_package,
        "status": status,
        "classification": classification,
        "reason": reason,
    }
    if evidence is not None:
        case["evidence"] = evidence
    cases.append(case)


def validate_evidence(contract):
    bindings = []
    referenced_rows = 0
    for binding in contract["evidence_bindings"]:
        path = repository_path(binding["path"], binding["id"])
        require(path.is_file(), "missing immutable evidence: " + str(path))
        digest = file_sha256(path)
        require(digest == binding["sha256"],
                "immutable evidence digest changed: " + binding["id"])
        payload = load_json(path)
        summaries = payload.get("summaries", [])
        require(isinstance(summaries, list),
                "evidence summaries changed: " + binding["id"])
        for summary in summaries:
            require(summary.get("status") in ALLOWED_STATUSES,
                    "evidence retained a planned/invalid row: " + binding["id"])
        referenced_rows += len(summaries)
        bindings.append({
            "id": binding["id"], "work_package": binding["work_package"],
            "sha256": digest, "referenced_rows": len(summaries),
        })
    return bindings, referenced_rows


def base_environment(artifact, go):
    environment = os.environ.copy()
    environment.update({"LC_ALL": "C", "TZ": "UTC"})
    if "sanitize" in str(artifact):
        environment["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
        environment["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    go_environment = environment.copy()
    go_environment.update({
        "GOROOT": str(go.parents[1]), "GOTOOLCHAIN": "local",
        "GOENV": "off", "GO111MODULE": "on", "CGO_ENABLED": "0",
        "GOCACHE": str(artifact / "go-build-cache"),
        "GOPATH": str(artifact / "go-path"),
    })
    return environment, go_environment


def run_regressions(contract, binary_directory, environment, cases):
    observed = []
    for regression in contract["live_regressions"]:
        binary = binary_directory / regression["binary"]
        require(binary.is_file(), "missing regression binary: " + str(binary))
        completed = execute([binary], environment, timeout=120)
        require(completed.stderr == "" and
                completed.stdout.strip() == regression["expected_stdout"],
                "regression output changed: " + regression["id"])
        digest = file_sha256(binary)
        append_case(cases, regression["id"], regression["work_package"],
                    evidence={"binary_sha256": digest,
                              "stdout": completed.stdout.strip()})
        observed.append({"id": regression["id"], "binary_sha256": digest})
    return observed


def run_asymmetric_channel(contract, scheduler, scheduler_source, go,
                           artifact, environment, go_environment, cases):
    root = artifact / "asymmetric-channel"
    root.mkdir(parents=True)
    go_environment = go_environment.copy()
    go_environment["GO111MODULE"] = "off"
    go_environment["TMPDIR"] = str(root / "go-tmp")
    environment = environment.copy()
    environment["TMPDIR"] = str(root / "lions-tmp")
    Path(go_environment["TMPDIR"]).mkdir(parents=True)
    Path(environment["TMPDIR"]).mkdir(parents=True)
    go_binary = root / "book12-v2-scheduler-go"
    execute([go, "build", "-trimpath", "-o", go_binary, scheduler_source],
            go_environment, timeout=180)
    version = execute([go, "version"], go_environment)
    require("go1.24.6" in version.stdout, "unexpected Go baseline")
    matrix = contract["new_axes"]["asymmetric_channel"]
    selected = list(itertools.product(
        matrix["topology"], matrix["capacity"], matrix["payload"]))
    require(len(selected) == matrix["expected_cases"],
            "asymmetric channel contract count changed")
    observations = []
    for topology, capacity, payload in selected:
        argv = ["channel-topology", topology, capacity, payload]
        pair = {}
        for name, binary, selected_environment in (
                ("lions", scheduler, environment),
                ("go1.24.6", go_binary, go_environment)):
            completed = execute([binary] + argv, selected_environment, timeout=120)
            require(completed.stderr == "", name + " asymmetric channel emitted stderr")
            try:
                pair[name] = json.loads(completed.stdout)
            except ValueError:
                raise HarnessError(name + " asymmetric channel emitted non-JSON")
        producers, consumers = (1, 8) if topology == "1x8" else (8, 1)
        for name in ("lions", "go1.24.6"):
            require(pair[name].get("checksum") == EXPECTED_ASYMMETRIC_CHECKSUM and
                    pair[name].get("completed") == producers + consumers,
                    name + " asymmetric channel oracle failed")
        require(pair["lions"]["checksum"] == pair["go1.24.6"]["checksum"],
                "asymmetric channel checksum mismatch")
        case_id = "asymmetric-channel/topology={},capacity={},payload={}".format(
            topology, capacity, payload)
        append_case(cases, case_id, "V2-MX11", evidence={
            "checksum": EXPECTED_ASYMMETRIC_CHECKSUM,
            "completed": producers + consumers,
        })
        observations.append({
            "case_id": case_id, "checksum": EXPECTED_ASYMMETRIC_CHECKSUM,
            "completed": producers + consumers,
        })
    return {
        "cases": observations,
        "lions_binary_sha256": file_sha256(scheduler),
        "go_binary_sha256": file_sha256(go_binary),
        "go_source_sha256": file_sha256(scheduler_source),
        "go_version": version.stdout.strip(),
    }


def graph_dependencies(topology):
    if topology == "diamond":
        return {0: [], 1: [0], 2: [0], 3: [1, 2], 4: [2], 5: [3, 4]}
    require(topology == "mixed", "unknown v2 graph topology")
    return {0: [], 1: [0], 2: [0], 3: [1], 4: [1, 2], 5: [3, 4]}


def package_name(index):
    return "p{:03d}".format(index)


def package_source(index, dependencies, complexity="simple", package=None):
    name = package_name(index) if package is None else package
    lines = ["package {}\n\n".format(name)]
    if dependencies:
        lines.append("import (\n")
        for dependency in dependencies:
            dep = package_name(dependency)
            lines.append('\t{} "{}/{}"\n'.format(dep, MODULE_PATH, dep))
        lines.append(")\n\n")
    lines.append("var Global{} int = {}\n\n".format(index, index + 1))
    terms = ["Global{}".format(index)] + [
        "{}.Value()".format(package_name(dependency))
        for dependency in dependencies]
    lines.append("func Value() int {{ return {} }}\n".format(" + ".join(terms)))
    if complexity == "large":
        for function in range(32):
            lines.append("func Work{}(value int) int {{ return value + {} }}\n".format(
                function, function))
    return "".join(lines)


def generate_graph(root, topology, files_per_package, complexity):
    if root.exists():
        shutil.rmtree(str(root))
    root.mkdir(parents=True)
    write_text(root / "go.mod", "module {}\n\ngo 1.24.6\n".format(MODULE_PATH))
    dependencies = graph_dependencies(topology)
    for index in sorted(dependencies):
        name = package_name(index)
        write_text(root / name / (name + ".go"), package_source(
            index, dependencies[index], complexity))
        for extra in range(1, files_per_package):
            write_text(root / name / "extra_{:02d}.go".format(extra),
                       "package {}\n\nfunc Extra{}(value int) int {{ return value + {} }}\n".format(
                           name, extra, extra))
    write_text(root / "cmd" / "app" / "main.go",
               "package main\n\nimport p005 \"{}/p005\"\n\n"
               "var Sink int\n\nfunc main() {{ Sink = p005.Value() }}\n".format(MODULE_PATH))
    return len(dependencies) + 1


def lion_build(lion, linker, fixture, cache, output, environment,
               expected_packages, expect_success=True, extra=None):
    command = [lion, "build", "--json", "--cache", cache, "-O2"]
    if extra:
        command.extend(extra)
    if linker is not None:
        command.extend(["--linker", linker])
    command.extend(["-o", output, "."])
    completed = execute(command, environment, cwd=fixture / "cmd" / "app",
                        timeout=240, expect_success=expect_success)
    if not expect_success and completed.returncode != 0:
        return completed, None
    require(completed.returncode == 0, "Lions graph build failed")
    records = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
    require(len(records) == 1 and records[0].get("event") == "build",
            "Lions graph build record changed")
    record = records[0]
    require(record.get("packages") == expected_packages and
            len(record.get("package_actions", [])) == expected_packages,
            "Lions graph closure count changed")
    require(output.is_file() and record.get("executable_digest") == file_sha256(output),
            "Lions graph output identity changed")
    return completed, record


def go_build(go, fixture, cache, output, environment):
    selected = environment.copy()
    selected["GOCACHE"] = str(cache)
    completed = execute(
        [go, "build", "-p=1", "-buildvcs=false", "-trimpath", "-o", output, "."],
        selected, cwd=fixture / "cmd" / "app", timeout=240)
    require(completed.stdout == "" and completed.stderr == "" and output.is_file(),
            "Go graph build output changed")


def run_binary(path, environment):
    completed = execute([path], environment, timeout=60)
    require(completed.stdout == "" and completed.stderr == "",
            "generated graph executable changed observable output")


def build_pair(lion, linker, go, fixture, case_root, environment,
               go_environment, expected_packages, suffix):
    case_root.mkdir(parents=True, exist_ok=True)
    lions_tmp = case_root / "lions-tmp"
    go_tmp = case_root / "go-tmp"
    lions_tmp.mkdir(exist_ok=True)
    go_tmp.mkdir(exist_ok=True)
    lions_environment = environment.copy()
    lions_environment["TMPDIR"] = str(lions_tmp)
    selected_go = go_environment.copy()
    selected_go["TMPDIR"] = str(go_tmp)
    lions_output = case_root / ("lions-" + suffix)
    go_output = case_root / ("go-" + suffix)
    _, record = lion_build(
        lion, linker, fixture, case_root / "lions-cache", lions_output,
        lions_environment, expected_packages)
    go_build(go, fixture, case_root / "go-cache", go_output, selected_go)
    run_binary(lions_output, lions_environment)
    run_binary(go_output, selected_go)
    return {
        "lions_output_sha256": file_sha256(lions_output),
        "go_output_sha256": file_sha256(go_output),
        "lions_actions": {item["package"]: item["cache"]
                          for item in record["package_actions"]},
    }


def run_build_pairwise(contract, lion, linker, go, artifact, environment,
                       go_environment, cases):
    results = []
    for dimensions in contract["new_axes"]["build_source_pairwise"]:
        slug = "{}-{}-{}".format(dimensions["topology"],
                                 dimensions["files_per_package"],
                                 dimensions["source_complexity"])
        case_root = artifact / "build-pairwise" / slug
        fixture = case_root / "fixture"
        package_count = generate_graph(
            fixture, dimensions["topology"], dimensions["files_per_package"],
            dimensions["source_complexity"])
        observed = build_pair(lion, linker, go, fixture, case_root, environment,
                              go_environment, package_count, "app")
        case_id = "build-source/topology={},files={},complexity={}".format(
            dimensions["topology"], dimensions["files_per_package"],
            dimensions["source_complexity"])
        append_case(cases, case_id, "V2-MX13", evidence=observed)
        results.append({"case_id": case_id, **observed})
    return results


def rewrite_package(fixture, index, dependencies, complexity="simple"):
    name = package_name(index)
    write_text(fixture / name / (name + ".go"),
               package_source(index, dependencies, complexity))


def run_build_mutations(contract, lion, linker, go, artifact, environment,
                        go_environment, cases):
    results = []
    for mutation in contract["new_axes"]["build_mutations"]:
        case_root = artifact / "build-mutations" / mutation
        fixture = case_root / "fixture"
        package_count = generate_graph(fixture, "mixed", 1, "simple")
        baseline = build_pair(lion, linker, go, fixture, case_root, environment,
                              go_environment, package_count, "baseline")
        expected_rebuilt = []
        if mutation == "dependency-add":
            rewrite_package(fixture, 3, [1, 2])
            expected_rebuilt = [MODULE_PATH + "/p003", MODULE_PATH + "/p005",
                                MODULE_PATH + "/cmd/app"]
            mutated_package_count = package_count
        elif mutation == "dependency-remove":
            rewrite_package(fixture, 4, [1])
            expected_rebuilt = [MODULE_PATH + "/p004", MODULE_PATH + "/p005",
                                MODULE_PATH + "/cmd/app"]
            # p002 becomes unreachable after removing the only remaining
            # dependency edge.  A correct planner must shrink the closure.
            mutated_package_count = package_count - 1
        else:
            require(mutation == "package-rename", "unknown build mutation")
            old = fixture / "p005"
            new = fixture / "p006"
            old.rename(new)
            source = new / "p005.go"
            source.rename(new / "p006.go")
            write_text(new / "p006.go", package_source(5, [3, 4], package="p006"))
            write_text(fixture / "cmd" / "app" / "main.go",
                       "package main\n\nimport p006 \"{}/p006\"\n\n"
                       "var Sink int\n\nfunc main() {{ Sink = p006.Value() }}\n".format(
                           MODULE_PATH))
            expected_rebuilt = [MODULE_PATH + "/p006", MODULE_PATH + "/cmd/app"]
            mutated_package_count = package_count
        observed = build_pair(lion, linker, go, fixture, case_root, environment,
                              go_environment, mutated_package_count, "mutated")
        executed = sorted(package for package, state in observed["lions_actions"].items()
                          if state != "hit")
        require(all(package in executed for package in expected_rebuilt),
                mutation + " did not rebuild its affected closure")
        evidence = {
            "baseline_lions_output_sha256": baseline["lions_output_sha256"],
            "mutated_lions_output_sha256": observed["lions_output_sha256"],
            "executed_packages": executed,
        }
        append_case(cases, "build-mutation/" + mutation, "V2-MX13",
                    evidence=evidence)
        results.append({"case_id": "build-mutation/" + mutation, **evidence})
    return results


def run_concurrent_builds(contract, lion, linker, artifact, environment, cases):
    results = []
    for count in contract["new_axes"]["build_concurrent_processes"]:
        case_root = artifact / "build-concurrent" / str(count)
        fixture = case_root / "fixture"
        package_count = generate_graph(fixture, "mixed", 1, "simple")
        shared_cache = case_root / "shared-cache"
        warm_tmp = case_root / "warm-tmp"
        warm_tmp.mkdir(parents=True)
        warm_environment = environment.copy()
        warm_environment["TMPDIR"] = str(warm_tmp)
        lion_build(lion, linker, fixture, shared_cache, case_root / "warm-output",
                   warm_environment, package_count)
        processes = []
        for index in range(count):
            process_tmp = case_root / "process-{:02d}-tmp".format(index)
            process_tmp.mkdir(parents=True)
            selected = environment.copy()
            selected["TMPDIR"] = str(process_tmp)
            command = [lion, "build", "--json", "--cache", shared_cache, "-O2"]
            if linker is not None:
                command.extend(["--linker", linker])
            command.extend(["-o", case_root / "output-{:02d}".format(index), "."])
            processes.append((subprocess.Popen(
                [str(item) for item in command], cwd=str(fixture / "cmd" / "app"),
                env=selected, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True), selected,
                case_root / "output-{:02d}".format(index)))
        output_digests = []
        for process, selected, output in processes:
            stdout, stderr = process.communicate(timeout=240)
            require(process.returncode == 0 and stderr == "", "concurrent build failed")
            records = [json.loads(line) for line in stdout.splitlines() if line.strip()]
            require(len(records) == 1 and records[0].get("packages") == package_count,
                    "concurrent build record changed")
            run_binary(output, selected)
            output_digests.append(file_sha256(output))
        require(len(set(output_digests)) == 1,
                "concurrent builds produced different executable bytes")
        evidence = {"processes": count, "output_sha256": output_digests[0]}
        append_case(cases, "build-concurrent/processes={}".format(count),
                    "V2-MX13", evidence=evidence)
        results.append(evidence)
    return results


def generate_startup_fixture(root, shape):
    if root.exists():
        shutil.rmtree(str(root))
    root.mkdir(parents=True)
    write_text(root / "go.mod", "module {}\n\ngo 1.24.6\n".format(MODULE_PATH))
    lines = ["package main\n\n", "var Sink int\n"]
    for index in range(shape["globals"]):
        lines.append("var Global{} int = {}\n".format(index, index + 1))
    lines.append("\n")
    for index in range(shape["text_functions"]):
        lines.append("func Text{}(value int) int {{ return value + {} }}\n".format(
            index, index + 1))
    if shape["init"] == "work":
        lines.append("func init() { Sink = Global0 + Text0(1) }\n")
    else:
        lines.append("func init() {}\n")
    last = shape["text_functions"] - 1
    lines.append("func main() {{ Sink += Global{} + Text{}(1) }}\n".format(
        shape["globals"] - 1, last))
    write_text(root / "cmd" / "app" / "main.go", "".join(lines))
    return 1


def run_startup_shapes(contract, lion, linker, go, artifact, environment,
                       go_environment, cases):
    results = []
    for shape in contract["new_axes"]["startup_source_shapes"]:
        case_root = artifact / "startup-source" / shape["id"]
        fixture = case_root / "fixture"
        generate_startup_fixture(fixture, shape)
        observed = build_pair(lion, linker, go, fixture, case_root, environment,
                              go_environment, 1, "app")
        case_id = "startup-source/" + shape["id"]
        evidence = {
            "globals": shape["globals"],
            "text_functions": shape["text_functions"], "init": shape["init"],
            "lions_output_sha256": observed["lions_output_sha256"],
            "go_output_sha256": observed["go_output_sha256"],
        }
        append_case(cases, case_id, "V2-MX13", status="diagnostic",
                    classification="correctness-and-scale-shape",
                    reason="startup timing remains bound to the immutable MX07 paired evidence",
                    evidence=evidence)
        results.append({"case_id": case_id, **evidence})
    return results


def run_capability_probes(contract, lion, linker, artifact, environment, cases):
    root = artifact / "capability-probes"
    generic = root / "generic" / "fixture"
    generic.mkdir(parents=True)
    write_text(generic / "go.mod", "module {}\n\ngo 1.24.6\n".format(MODULE_PATH))
    write_text(generic / "cmd" / "app" / "main.go",
               "package main\n\nfunc Identity[T any](value T) T { return value }\n"
               "var Sink int\n\nfunc main() { Sink = Identity[int](7) }\n")
    generic_tmp = root / "generic" / "process-tmp"
    generic_tmp.mkdir(parents=True)
    selected = environment.copy()
    selected["TMPDIR"] = str(generic_tmp)
    completed, record = lion_build(
        lion, linker, generic, root / "generic" / "cache",
        root / "generic" / "output", selected, 1, expect_success=False)
    if completed.returncode == 0:
        run_binary(root / "generic" / "output", selected)
        append_case(cases, "build-capability/generic-source", "V2-MX13")
    else:
        diagnostic = completed.stdout + completed.stderr
        require("Identity" in diagnostic and
                ("cannot resolve" in diagnostic or "unsupported" in diagnostic),
                "generic capability failed with an unexpected diagnostic")
        append_case(
            cases, "build-capability/generic-source", "V2-MX13",
            status="deferred", classification="language-capability",
            reason="production executable HIR cannot lower the generic Identity fixture",
            evidence={"diagnostic": diagnostic.strip()})

    simple = root / "jobs" / "fixture"
    package_count = generate_graph(simple, "diamond", 1, "simple")
    for jobs in (2, 4, 8):
        case_root = root / "jobs" / str(jobs)
        process_tmp = case_root / "process-tmp"
        process_tmp.mkdir(parents=True)
        selected = environment.copy()
        selected["TMPDIR"] = str(process_tmp)
        completed, record = lion_build(
            lion, linker, simple, case_root / "cache", case_root / "output",
            selected, package_count, expect_success=False,
            extra=["--jobs", str(jobs)])
        if completed.returncode == 0:
            run_binary(case_root / "output", selected)
            append_case(cases, "build-capability/intra-action-jobs={}".format(jobs),
                        "V2-MX13")
        else:
            diagnostic = (completed.stdout + completed.stderr).strip()
            require("jobs" in diagnostic.lower() or "option" in diagnostic.lower(),
                    "jobs capability failed with an unexpected diagnostic")
            append_case(
                cases, "build-capability/intra-action-jobs={}".format(jobs),
                "V2-MX13", status="deferred", classification="build-capability",
                reason="production lion build has no intra-action jobs option",
                evidence={"diagnostic": diagnostic})

    for capability in contract["capability_rows"]:
        if capability["status"] == "probe-required":
            continue
        replay = repository_path(capability["replay"], capability["id"] + " replay")
        require(replay.is_file(), "missing capability replay: " + str(replay))
        append_case(cases, "capability/" + capability["id"],
                    capability["work_package"], status="deferred",
                    classification=capability["status"], reason=capability["reason"],
                    evidence={"replay": str(replay.relative_to(REPO_ROOT)),
                              "replay_sha256": file_sha256(replay)})


def run(arguments):
    contract_path = repository_path(arguments.contract, "contract")
    contract = load_json(contract_path)
    require(contract.get("schema_id") ==
            "lions.performance.book-12-expanded-matrix-v2-contract.v1" and
            contract.get("status") == "frozen",
            "v2 contract identity/status changed")
    artifact_root = repository_path(contract["artifact_root"], "v2 artifact root")
    artifact = repository_path(arguments.artifact_directory, "artifact directory")
    reset_owned_directory(artifact, artifact_root)
    report_path = repository_path(arguments.report, "report")
    try:
        report_path.relative_to(artifact)
    except ValueError:
        raise HarnessError("report must be inside the artifact directory")

    scheduler = Path(arguments.scheduler).resolve()
    binary_directory = Path(arguments.binary_directory).resolve()
    scheduler_source = repository_path(arguments.scheduler_source, "scheduler source")
    lion = Path(arguments.lion).resolve()
    go = Path(arguments.go).resolve()
    linker = Path(arguments.linker).resolve() if arguments.linker else None
    require(scheduler.is_file() and binary_directory.is_dir() and
            scheduler_source.is_file() and lion.is_file() and go.is_file() and
            (linker is None or linker.is_file()), "one or more v2 inputs are missing")
    environment, go_environment = base_environment(artifact, go)

    bindings, referenced_rows = validate_evidence(contract)
    cases = []
    regressions = run_regressions(contract, binary_directory, environment, cases)
    asymmetric = run_asymmetric_channel(
        contract, scheduler, scheduler_source, go, artifact, environment,
        go_environment, cases)
    build_pairwise = run_build_pairwise(
        contract, lion, linker, go, artifact, environment, go_environment, cases)
    build_mutations = run_build_mutations(
        contract, lion, linker, go, artifact, environment, go_environment, cases)
    concurrent = run_concurrent_builds(
        contract, lion, linker, artifact, environment, cases)
    startup = run_startup_shapes(
        contract, lion, linker, go, artifact, environment, go_environment, cases)
    run_capability_probes(contract, lion, linker, artifact, environment, cases)

    ids = [case["case_id"] for case in cases]
    require(len(ids) == len(set(ids)), "v2 completion contains duplicate cases")
    counts = {status: sum(case["status"] == status for case in cases)
              for status in sorted(ALLOWED_STATUSES)}
    counts.update({"planned": 0, "invalid": 0})
    require(counts["planned"] == contract["completion_requirements"]["planned"] and
            counts["invalid"] == contract["completion_requirements"]["invalid"],
            "v2 completion retained planned/invalid cases")
    report = {
        "schema_id": "lions.performance.book-12-expanded-matrix-v2-completion.v1",
        "schema_version": 1, "plan_id": contract["plan_id"],
        "status": "completed", "contract_sha256": file_sha256(contract_path),
        "performance_conclusion": False,
        "summary": {"new_case_count": len(cases),
                    "immutable_evidence_bindings": len(bindings),
                    "referenced_v1_rows": referenced_rows,
                    "missing_runner": 0, **counts},
        "evidence_bindings": bindings, "cases": cases,
        "live_evidence": {
            "regressions": regressions, "asymmetric_channel": asymmetric,
            "build_source_pairwise": build_pairwise,
            "build_mutations": build_mutations,
            "build_concurrent_processes": concurrent,
            "startup_source_shapes": startup,
            "lion_sha256": file_sha256(lion),
            "linker_sha256": file_sha256(linker) if linker is not None else "",
            "runner_sha256": file_sha256(Path(__file__).resolve()),
        },
    }
    write_json(report_path, report)
    print("PASS Book 12 v2 completion: new={} pass={} diagnostic={} deferred={} "
          "planned=0 invalid=0 missing-runner=0 referenced-v1={} "
          "performance_conclusion=false".format(
              len(cases), counts["pass"], counts["diagnostic"], counts["deferred"],
              referenced_rows))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", required=True)
    parser.add_argument("--scheduler", required=True)
    parser.add_argument("--scheduler-source", required=True)
    parser.add_argument("--binary-directory", required=True)
    parser.add_argument("--lion", required=True)
    parser.add_argument("--linker")
    parser.add_argument("--go", required=True)
    parser.add_argument("--artifact-directory", required=True)
    parser.add_argument("--report", required=True)
    return parser.parse_args()


def main():
    try:
        run(parse_args())
        return 0
    except (HarnessError, OSError, ValueError, subprocess.TimeoutExpired,
            json.JSONDecodeError) as error:
        print("FAIL Book 12 v2 completion: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
