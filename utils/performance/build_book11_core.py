#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build one Book 11 same-source core benchmark executable."""

import argparse
import fcntl
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FROZEN_SOURCE = ROOT / "tests/Stdlib/Inputs/book10_core_capsules.go"
GO_ADAPTER = ROOT / "tests/Performance/Inputs/book11_core_benchmark_main.go.inc"
LIONS_ADAPTER = ROOT / "tests/Performance/Book11CoreBenchmarkDriver.cpp"
FROZEN_SOURCE_SHA256 = "6f7dd50d4b8220c2fec04c309e68274285d5c7d0125959a8a6e6fe6ab65efd65"
FROZEN_CHECKSUMS = [257923704, 294155693, 599423733, 446496]
WARM_STATE_SCHEMA = "lions.performance.book-12-verified-warm-build.v1"
WARM_ENVIRONMENT = (
    "CGO_ENABLED",
    "GOAMD64",
    "GOARM64",
    "LIONS_RUNTIME_MODE",
    "SOURCE_DATE_EPOCH",
)


class BuildError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise BuildError(message)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha256(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def file_identity(path):
    resolved = Path(path).resolve()
    return {"bytes": resolved.stat().st_size, "sha256": sha256(resolved)}


def fsync_directory(path):
    descriptor = os.open(str(Path(path).resolve()), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def tree_identity(root):
    resolved = Path(root).resolve()
    files = []
    for path in sorted(item for item in resolved.rglob("*") if item.is_file()):
        files.append({
            "path": path.relative_to(resolved).as_posix(),
            **file_identity(path),
        })
    return {
        "files": len(files),
        "sha256": canonical_sha256(files),
    }


def warm_state_inputs(arguments, source, handoff):
    clang = Path(arguments.clang).resolve()
    linker = clang.parent / "ld.lld"
    require(linker.is_file(), "pinned ld.lld is missing")
    return {
        "schema_id": WARM_STATE_SCHEMA,
        "variant": "lions-production-o2",
        "target": "x86_64-unknown-linux-gnu",
        "profile": "O2-NDEBUG",
        "source": file_identity(source),
        "book10_handoff": file_identity(handoff),
        "producer": file_identity(arguments.producer),
        "runtime": file_identity(arguments.runtime_library),
        "adapter": file_identity(LIONS_ADAPTER),
        "orchestrator": file_identity(Path(__file__)),
        "include_tree": tree_identity(arguments.include_root),
        "tools": {
            "clang": file_identity(clang),
            "ld.lld": file_identity(linker),
            "llvm-objcopy": file_identity(arguments.llvm_objcopy),
            "llvm-readobj": file_identity(arguments.llvm_readobj),
            "python": file_identity(sys.executable),
        },
        "options": {
            "sanitize_runtime": arguments.sanitize_runtime,
            "python_implementation": sys.implementation.name,
            "python_version": "{}.{}.{}".format(*sys.version_info[:3]),
            "link": [
                "-std=c++17", "-O2", "-DNDEBUG", "-fuse-ld=lld",
                "-Wl,--build-id=none", "-no-pie", "-fno-exceptions", "-fno-rtti",
                "-lstdc++", "-lm", "-pthread",
            ],
        },
        "environment": {
            name: os.environ[name] for name in WARM_ENVIRONMENT if name in os.environ
        },
    }


def warm_state_paths(output, build_root):
    stem = output.name.replace("/", "_")
    state = build_root / ("book12-warm-state-" + stem + ".json")
    return state, build_root / (state.name + ".lock")


@contextmanager
def warm_state_lease(lock_path):
    with lock_path.open("a+b") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def warm_outputs(output, build_root):
    return {
        "binary": output,
        "object": build_root / "book10-core-capsules.o",
        "embedded_object": build_root / "book10-core-capsules-embedded.o",
        "physical_stackmap": build_root / "llvm-stackmaps.bin",
        "semantic_stackmap": build_root / "lions-stackmaps.bin",
    }


def quarantine_warm_state(state, raw):
    quarantine = state.parent / "book12-warm-quarantine"
    quarantine.mkdir(exist_ok=True)
    suffix = hashlib.sha256(raw).hexdigest()[:16]
    destination = quarantine / (state.name + "." + suffix + ".corrupt")
    attempt = 0
    while destination.exists():
        attempt += 1
        destination = quarantine / (
            state.name + "." + suffix + "." + str(attempt) + ".corrupt"
        )
    os.replace(str(state), str(destination))
    fsync_directory(state.parent)


def load_warm_state(state, inputs, outputs):
    if not state.is_file():
        return None
    raw = state.read_bytes()
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        quarantine_warm_state(state, raw)
        return None
    expected_input_digest = canonical_sha256(inputs)
    if (record.get("schema_id") != WARM_STATE_SCHEMA or
            record.get("input_digest") != expected_input_digest or
            record.get("inputs") != inputs):
        return None
    recorded_outputs = record.get("outputs")
    identity = record.get("identity")
    if not isinstance(recorded_outputs, dict) or not isinstance(identity, dict):
        quarantine_warm_state(state, raw)
        return None
    for name, path in outputs.items():
        if not path.is_file():
            return None
        observed = file_identity(path)
        if recorded_outputs.get(name) != observed:
            quarantine_warm_state(state, raw)
            return None
    result = dict(identity)
    result["warm_cache_state"] = "hit"
    result["warm_cache_input_digest"] = expected_input_digest
    return result


def publish_warm_state(state, inputs, outputs, identity):
    record = {
        "schema_id": WARM_STATE_SCHEMA,
        "input_digest": canonical_sha256(inputs),
        "inputs": inputs,
        "outputs": {name: file_identity(path) for name, path in outputs.items()},
        "identity": identity,
    }
    encoded = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    with tempfile.NamedTemporaryFile(
            mode="wb", prefix=state.name + ".tmp-", dir=str(state.parent), delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.replace(str(temporary), str(state))
        fsync_directory(state.parent)
    finally:
        if temporary.exists():
            temporary.unlink()


def load_json(path):
    with Path(path).open("r", encoding="utf-8") as stream:
        return json.load(stream)


def cpu_ns(usage):
    return int((usage.ru_utime + usage.ru_stime) * 1.0e9)


def run(command, environment, phase=None, phase_records=None):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic_ns()
    completed = subprocess.run(
        [str(item) for item in command],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=180,
    )
    elapsed = time.monotonic_ns() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if phase_records is not None:
        phase_records.append({
            "phase": phase or "subprocess",
            "wall_ns": elapsed,
            "child_cpu_ns": cpu_ns(after) - cpu_ns(before),
            "exit_code": completed.returncode,
        })
    if completed.returncode != 0:
        raise BuildError(
            "command failed ({}):\n{}{}".format(
                " ".join(str(item) for item in command), completed.stdout, completed.stderr
            )
        )
    return completed


def repository_path(path, context):
    resolved = Path(path).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise BuildError("{} must stay inside the repository: {}".format(context, resolved))
    return resolved


def validate_handoff(handoff_path, source):
    handoff = load_json(handoff_path)
    require(handoff.get("schema_version") == 1, "Book 11 input schema is not v1")
    require(handoff.get("schema_id") == "lions.performance.book-11-core-input.v1",
            "Book 11 input schema id is not exact")
    require(handoff.get("id") == "book-11-core-input-v1", "Book 11 input id is not exact")
    prerequisite = handoff.get("prerequisite", {})
    require(prerequisite == {
        "book_tag": "book-10-final",
        "report_id": "book-10-final-report-v2",
        "report_schema_version": 2,
    }, "Book 10 prerequisite identity is not exact")
    require(handoff.get("target") == "x86_64-unknown-linux-gnu",
            "Book 11 input target changed")
    require(handoff.get("go_baseline") == {
        "version": "go1.24.6",
        "revision": "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
    }, "Book 11 Go baseline changed")
    require(handoff.get("source") == {
        "path": "tests/Stdlib/Inputs/book10_core_capsules.go",
        "sha256": FROZEN_SOURCE_SHA256,
    }, "Book 11 source ledger changed")
    require(handoff.get("operation_contract") == "book10-core-operations-v2",
            "Book 11 operation contract changed")
    workloads = handoff.get("workloads", [])
    expected = [
        ("B10-W001", "B11-W001", "slice", FROZEN_CHECKSUMS[0], "BenchmarkBook11Slice"),
        ("B10-W002", "B11-W002", "map", FROZEN_CHECKSUMS[1], "BenchmarkBook11Map"),
        ("B10-W003", "B11-W003", "gc", FROZEN_CHECKSUMS[2], "BenchmarkBook11GC"),
        ("B10-W004", "B11-W004", "scheduler", FROZEN_CHECKSUMS[3], "BenchmarkBook11Scheduler"),
    ]
    observed = [(item.get("book10_id"), item.get("book11_id"), item.get("family"),
                 item.get("checksum"), item.get("benchmark_name")) for item in workloads]
    require(observed == expected, "Book 10 frozen workload ledger differs from Book 11 input")
    require(handoff.get("performance_conclusion") is False and
            handoff.get("status") == "frozen-input",
            "Book 11 handoff cannot contain a performance conclusion")
    require(source.resolve() == FROZEN_SOURCE.resolve(), "Book 11 source is not the frozen repository file")
    require(sha256(source) == FROZEN_SOURCE_SHA256, "Book 11 source digest differs from Book 10")


def build_go(arguments, output, build_root, environment):
    go = Path(arguments.go).resolve()
    require(go.is_file(), "pinned Go executable is missing")
    require(GO_ADAPTER.is_file(), "Go benchmark adapter is missing")
    source_text = FROZEN_SOURCE.read_text(encoding="utf-8")
    require(source_text.count("package corecapsules") == 1,
            "frozen source package declaration is not exact")
    adapter_text = GO_ADAPTER.read_text(encoding="utf-8")
    import_start = adapter_text.find("import (")
    import_end = adapter_text.find("\n)\n", import_start)
    require(import_start >= 0 and import_end >= 0,
            "Go benchmark adapter import block is malformed")
    imports = adapter_text[import_start:import_end + 3]
    adapter_body = adapter_text[import_end + 3:]
    generated = build_root / "book11_core_benchmark.go"
    generated.write_text(
        source_text.replace("package corecapsules", "package main\n\n" + imports, 1) +
        adapter_body,
        encoding="utf-8",
    )
    go_tmp = build_root / "go-tmp"
    go_cache = build_root / "go-cache"
    go_mod_cache = build_root / "go-mod-cache"
    go_tmp.mkdir(exist_ok=True)
    go_cache.mkdir(exist_ok=True)
    go_mod_cache.mkdir(exist_ok=True)
    go_environment = dict(environment)
    go_environment.update({
        "GO111MODULE": "off",
        "GOENV": "off",
        "GOTOOLCHAIN": "local",
        "GOTMPDIR": str(go_tmp),
        "GOCACHE": str(go_cache),
        "GOMODCACHE": str(go_mod_cache),
        "GOROOT": str(go.parent.parent),
    })
    completed = run(
        [go, "build", "-trimpath", "-ldflags=-buildid=", "-o", output, generated],
        go_environment,
        "go-build",
        arguments.phase_records,
    )
    return {
        "variant": "official-go1.24.6",
        "generated_source_sha256": sha256(generated),
        "build_stdout": completed.stdout,
    }


def require_file(path, label):
    resolved = Path(path).resolve()
    require(resolved.is_file(), "{} is missing: {}".format(label, resolved))
    return resolved


def build_lions(arguments, output, build_root, environment):
    producer = require_file(arguments.producer, "Lions production capsule compiler")
    runtime = require_file(arguments.runtime_library, "Lions Runtime archive")
    clang = require_file(arguments.clang, "pinned clang++")
    objcopy = require_file(arguments.llvm_objcopy, "pinned llvm-objcopy")
    readobj = require_file(arguments.llvm_readobj, "pinned llvm-readobj")
    include_root = Path(arguments.include_root).resolve()
    require(include_root.is_dir(), "Lions include root is missing")
    require(LIONS_ADAPTER.is_file(), "Lions benchmark adapter is missing")

    produced = run(
        [producer, FROZEN_SOURCE, build_root], environment,
        "frontend-object-stackmap-emission", arguments.phase_records,
    )
    require("PRODUCED Book 10 core capsules: bodies=11" in produced.stdout,
            "production compiler did not emit the frozen 11-body capsule")
    object_path = build_root / "book10-core-capsules.o"
    require(object_path.is_file(), "production compiler did not emit the capsule object")
    inspected = run(
        [readobj, "--symbols", "--relocations", "--sections", object_path], environment,
        "object-provider-inspection", arguments.phase_records,
    )
    for provider in (
        "lions.rt.v0.allocate",
        "lions.rt.v2.map_make_stack",
        "lions.rt.v1.map_destroy_stack",
        "lions.rt.v3.map_range_next",
        "lions.rt.v3.channel_make",
        "lions.rt.v2.channel_send",
        "lions.rt.v2.channel_select",
    ):
        require(provider in inspected.stdout, "capsule object lost provider " + provider)

    physical = build_root / "llvm-stackmaps.bin"
    semantic = build_root / "lions-stackmaps.bin"
    for section, destination in ((".llvm_stackmaps", physical), (".lions.stackmaps", semantic)):
        if destination.exists():
            destination.unlink()
        run(
            [objcopy, "--dump-section={}={}".format(section, destination), object_path],
            environment, "extract-" + section.lstrip("."), arguments.phase_records,
        )
        require(destination.is_file() and destination.stat().st_size > 0,
                "capsule object lost stack-map section " + section)
    embedded_object = build_root / "book10-core-capsules-embedded.o"
    if embedded_object.exists():
        embedded_object.unlink()
    run(
        [
            objcopy,
            "--rename-section=.llvm_stackmaps="
            "lions_llvm_stackmaps_v0,alloc,load,readonly,data,contents",
            "--rename-section=.lions.stackmaps="
            "lions_semantic_stackmaps_v0,alloc,load,readonly,data,contents",
            object_path,
            embedded_object,
        ],
        environment,
        "prepare-embedded-stackmaps",
        arguments.phase_records,
    )
    require(embedded_object.is_file() and embedded_object.stat().st_size > 0,
            "capsule embedded stack-map object is missing")
    link = [
            clang,
            "-std=c++17",
            "-O2",
            "-DNDEBUG",
            "-fuse-ld=lld",
            "-Wl,--build-id=none",
            "-no-pie",
            "-fno-exceptions",
            "-fno-rtti",
            "-I",
            include_root,
            LIONS_ADAPTER,
            embedded_object,
            runtime,
            "-lstdc++",
            "-lm",
            "-pthread",
            "-o",
            output,
        ]
    if arguments.sanitize_runtime:
        link[1:1] = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        environment["ASAN_OPTIONS"] = "detect_leaks=0:strict_string_checks=1"
        environment["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    linked = run(link, environment, "native-link", arguments.phase_records)
    return {
        "variant": "lions-production-o2",
        "object_sha256": sha256(object_path),
        "embedded_object_sha256": sha256(embedded_object),
        "physical_stackmap_sha256": sha256(physical),
        "semantic_stackmap_sha256": sha256(semantic),
        "runtime_sha256": sha256(runtime),
        "build_stdout": produced.stdout + linked.stdout,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=("go", "lions"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--book10-handoff", type=Path, required=True)
    parser.add_argument("--go", type=Path)
    parser.add_argument("--producer", type=Path)
    parser.add_argument("--runtime-library", type=Path)
    parser.add_argument("--include-root", type=Path)
    parser.add_argument("--clang", type=Path)
    parser.add_argument("--llvm-objcopy", type=Path)
    parser.add_argument("--llvm-readobj", type=Path)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--reuse-build-root", action="store_true",
                        help="preserve the repository-local compiler cache for warm-build measurement")
    parser.add_argument(
        "--verified-warm-cache", action="store_true",
        help="reuse a content-verified complete Lions build when every semantic input is unchanged",
    )
    parser.add_argument("--phase-report", type=Path)
    arguments = parser.parse_args()
    arguments.phase_records = []
    total_started = time.monotonic_ns()
    process_cpu_started = time.process_time_ns()
    children_started = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        source = require_file(arguments.source, "frozen capsule source")
        handoff = require_file(arguments.book10_handoff, "Book 10 to Book 11 handoff")
        validate_handoff(handoff, source)
        output = repository_path(arguments.output, "benchmark output")
        output.parent.mkdir(parents=True, exist_ok=True)
        build_root = output.parent.parent / ("build-" + arguments.variant)
        build_root = repository_path(build_root, "benchmark build directory")
        if build_root.exists() and not arguments.reuse_build_root:
            shutil.rmtree(str(build_root))
        build_root.mkdir(parents=True, exist_ok=True)
        environment = os.environ.copy()
        environment["TMPDIR"] = str(build_root / "tool-tmp")
        (build_root / "tool-tmp").mkdir(exist_ok=True)
        if arguments.variant == "go":
            require(arguments.go is not None, "--go is required for the Go variant")
            identity = build_go(arguments, output, build_root, environment)
        else:
            required = (
                arguments.producer,
                arguments.runtime_library,
                arguments.include_root,
                arguments.clang,
                arguments.llvm_objcopy,
                arguments.llvm_readobj,
            )
            require(all(item is not None for item in required),
                    "Lions build tool arguments are incomplete")
            if arguments.verified_warm_cache:
                state, lock = warm_state_paths(output, build_root)
                inputs = warm_state_inputs(arguments, source, handoff)
                outputs = warm_outputs(output, build_root)
                with warm_state_lease(lock):
                    identity = load_warm_state(state, inputs, outputs)
                    if identity is None:
                        identity = build_lions(arguments, output, build_root, environment)
                        identity["warm_cache_state"] = "executed-stored"
                        identity["warm_cache_input_digest"] = canonical_sha256(inputs)
                        publish_warm_state(state, inputs, outputs, identity)
            else:
                identity = build_lions(arguments, output, build_root, environment)
        require(output.is_file(), "build did not produce the requested binary")
        identity.update({
            "binary_sha256": sha256(output),
            "book10_handoff_sha256": sha256(handoff),
            "source_sha256": sha256(source),
        })
        if arguments.phase_report is not None:
            phase_report = repository_path(arguments.phase_report, "phase report")
            phase_report.parent.mkdir(parents=True, exist_ok=True)
            children_finished = resource.getrusage(resource.RUSAGE_CHILDREN)
            report = {
                "schema_id": "lions.performance.book-12-build-phase-profile.v1",
                "variant": arguments.variant,
                "warm_cache_state": identity.get("warm_cache_state", "disabled"),
                "total_wall_ns": time.monotonic_ns() - total_started,
                "process_cpu_ns": time.process_time_ns() - process_cpu_started,
                "child_cpu_ns": cpu_ns(children_finished) - cpu_ns(children_started),
                "phases": arguments.phase_records,
            }
            phase_report.write_text(
                json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )
        print("BUILT " + json.dumps(identity, sort_keys=True, separators=(",", ":")))
        return 0
    except (BuildError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print("ERROR " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
