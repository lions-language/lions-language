#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the Book 12 verified warm-build hit and invalidation matrix."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "utils/performance/build_book11_core.py"
EXPECTED_CAPSULE = "CAPSULE 257923704 294155693 599423733 446496"


class CheckError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise CheckError(message)


def repository_file(path, label):
    resolved = Path(path).resolve()
    require(resolved.is_file(), "{} is missing: {}".format(label, resolved))
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise CheckError("{} escaped the repository: {}".format(label, resolved))
    return resolved


def task_directory(path):
    resolved = Path(path).resolve()
    expected = (ROOT / "out/book-12-optimization").resolve()
    try:
        relative = resolved.relative_to(expected)
    except ValueError:
        raise CheckError("artifact directory must stay under out/book-12-optimization")
    require(relative.parts, "artifact directory cannot be the Book 12 output root")
    return resolved


def builder_command(arguments, output, producer, runtime, reuse=True, include_root=None):
    command = [
        sys.executable,
        "-B",
        str(BUILDER),
        "--variant", "lions",
        "--source", str(arguments.source),
        "--book10-handoff", str(arguments.book10_handoff),
        "--producer", str(producer),
        "--runtime-library", str(runtime),
        "--include-root", str(include_root or arguments.include_root),
        "--clang", str(arguments.clang),
        "--llvm-objcopy", str(arguments.llvm_objcopy),
        "--llvm-readobj", str(arguments.llvm_readobj),
        "--verified-warm-cache",
        "--output", str(output),
    ]
    if arguments.sanitize_runtime:
        command.append("--sanitize-runtime")
    if reuse:
        command.append("--reuse-build-root")
    return command


def run_build(arguments, output, producer, runtime, environment, reuse=True,
              include_root=None):
    completed = subprocess.run(
        builder_command(arguments, output, producer, runtime, reuse, include_root),
        cwd=str(ROOT),
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=300,
    )
    require(
        completed.returncode == 0,
        "warm build failed:\n{}{}".format(completed.stdout, completed.stderr),
    )
    require(completed.stdout.startswith("BUILT "), "warm build identity is missing")
    try:
        return json.loads(completed.stdout[len("BUILT "):])
    except json.JSONDecodeError as error:
        raise CheckError("warm build identity is invalid: {}".format(error))


def output_mtimes(output):
    root = output.parent.parent / "build-lions"
    paths = [
        output,
        root / "book10-core-capsules.o",
        root / "llvm-stackmaps.bin",
        root / "lions-stackmaps.bin",
    ]
    require(all(path.is_file() for path in paths), "warm build output set is incomplete")
    return {path.name: path.stat().st_mtime_ns for path in paths}


def run_correctness(arguments, output):
    root = output.parent.parent / "build-lions"
    environment = os.environ.copy()
    if arguments.sanitize_runtime:
        environment["ASAN_OPTIONS"] = "detect_leaks=0:strict_string_checks=1"
        environment["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    completed = subprocess.run(
        [str(output), str(root / "llvm-stackmaps.bin"),
         str(root / "lions-stackmaps.bin"), "correctness"],
        cwd=str(ROOT),
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=120,
    )
    require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_CAPSULE,
            "rebuilt warm artifact failed frozen correctness")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--book10-handoff", type=Path, required=True)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--runtime-library", type=Path, required=True)
    parser.add_argument("--include-root", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-objcopy", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    arguments = parser.parse_args()
    try:
        directory = task_directory(arguments.artifact_directory)
        for name in ("source", "book10_handoff", "producer", "runtime_library"):
            setattr(arguments, name, repository_file(getattr(arguments, name), name))
        for name in ("clang", "llvm_objcopy", "llvm_readobj"):
            setattr(arguments, name, getattr(arguments, name).resolve())
        arguments.include_root = Path(arguments.include_root).resolve()
        require(arguments.include_root.is_dir(), "include root is missing")
        if directory.exists():
            shutil.rmtree(str(directory))
        (directory / "bin").mkdir(parents=True)
        output = directory / "bin/lions-cache.test"
        environment = os.environ.copy()

        events = []
        clean = run_build(arguments, output, arguments.producer, arguments.runtime_library,
                          environment, reuse=False)
        require(clean.get("warm_cache_state") == "executed-stored",
                "clean verified build did not publish state")
        events.append("clean=executed-stored")
        clean_mtimes = output_mtimes(output)
        clean_input_digest = clean.get("warm_cache_input_digest")
        require(isinstance(clean_input_digest, str) and len(clean_input_digest) == 64,
                "clean verified build did not expose its input digest")

        exact = run_build(arguments, output, arguments.producer, arguments.runtime_library,
                          environment)
        require(exact.get("warm_cache_state") == "hit" and
                output_mtimes(output) == clean_mtimes,
                "exact hit rewrote an output or missed cache")
        events.append("exact=hit-no-rewrite")

        relocated = directory / "relocated"
        relocated.mkdir()
        relocated_producer = relocated / "producer"
        relocated_runtime = relocated / "runtime.a"
        shutil.copyfile(str(arguments.producer), str(relocated_producer))
        shutil.copyfile(str(arguments.runtime_library), str(relocated_runtime))
        relocated_hit = run_build(arguments, output, relocated_producer, relocated_runtime,
                                  environment)
        require(relocated_hit.get("warm_cache_state") == "hit",
                "checkout/tool path leaked into warm identity")
        events.append("relocated-same-content=hit")

        changed_producer = relocated / "producer-changed"
        shutil.copy2(str(arguments.producer), str(changed_producer))
        with changed_producer.open("ab") as stream:
            stream.write(b"\nLIONS-BOOK12-COMPILER-IDENTITY-PROBE\n")
        compiler_changed = run_build(
            arguments, output, changed_producer, arguments.runtime_library, environment
        )
        require(compiler_changed.get("warm_cache_state") == "executed-stored" and
                compiler_changed.get("warm_cache_input_digest") != clean_input_digest,
                "compiler content change did not invalidate the verified build")
        compiler_changed_hit = run_build(
            arguments, output, changed_producer, arguments.runtime_library, environment
        )
        require(compiler_changed_hit.get("warm_cache_state") == "hit",
                "changed compiler content did not become an exact hit")
        events.append("compiler-change=rebuild-then-hit")

        changed_include = directory / "include-changed"
        shutil.copytree(str(arguments.include_root), str(changed_include))
        changed_header = changed_include / "lions/Runtime/Core.h"
        changed_header.write_text(
            changed_header.read_text(encoding="utf-8") +
            "\n// Book 12 verified warm-cache configuration probe.\n",
            encoding="utf-8",
        )
        configuration_changed = run_build(
            arguments, output, arguments.producer, arguments.runtime_library,
            environment, include_root=changed_include
        )
        require(configuration_changed.get("warm_cache_state") == "executed-stored" and
                configuration_changed.get("warm_cache_input_digest") != clean_input_digest,
                "include/configuration change did not invalidate the verified build")
        configuration_changed_hit = run_build(
            arguments, output, arguments.producer, arguments.runtime_library,
            environment, include_root=changed_include
        )
        require(configuration_changed_hit.get("warm_cache_state") == "hit",
                "changed include/configuration did not become an exact hit")
        events.append("configuration-change=rebuild-then-hit")

        changed_source = directory / "book10-core-capsules-changed.go"
        changed_source.write_text(
            arguments.source.read_text(encoding="utf-8") + "\n// identity probe\n",
            encoding="utf-8",
        )
        changed_arguments = argparse.Namespace(**vars(arguments))
        changed_arguments.source = changed_source
        rejected_source = subprocess.run(
            builder_command(changed_arguments, output, arguments.producer,
                            arguments.runtime_library),
            cwd=str(ROOT),
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=300,
        )
        require(rejected_source.returncode != 0 and
                "source is not the frozen repository file" in rejected_source.stderr,
                "mutated frozen source was not rejected before cache lookup")
        events.append("source-change=rejected-fail-closed")

        changed_environment = dict(environment)
        changed_environment["LIONS_RUNTIME_MODE"] = "book12-warm-cache-check"
        changed = run_build(arguments, output, arguments.producer, arguments.runtime_library,
                            changed_environment)
        require(changed.get("warm_cache_state") == "executed-stored",
                "whitelisted environment change did not invalidate")
        changed_hit = run_build(arguments, output, arguments.producer,
                                arguments.runtime_library, changed_environment)
        require(changed_hit.get("warm_cache_state") == "hit",
                "changed environment did not become an exact hit")
        events.append("environment-change=rebuild-then-hit")

        state = output.parent.parent / (
            "build-lions/book12-warm-state-" + output.name + ".json"
        )
        state.write_bytes(b"{not-valid-json\n")
        recovered_state = run_build(
            arguments, output, arguments.producer, arguments.runtime_library,
            changed_environment
        )
        quarantine = output.parent.parent / "build-lions/book12-warm-quarantine"
        require(recovered_state.get("warm_cache_state") == "executed-stored" and
                quarantine.is_dir() and any(quarantine.iterdir()),
                "corrupt state was accepted or left no quarantine evidence")
        events.append("corrupt-state=quarantine-rebuild")

        output.write_bytes(b"corrupt-output")
        recovered = run_build(arguments, output, arguments.producer, arguments.runtime_library,
                              changed_environment)
        require(recovered.get("warm_cache_state") == "executed-stored" and
                quarantine.is_dir() and any(quarantine.iterdir()),
                "corrupt output was accepted or left no quarantine evidence")
        events.append("corrupt-output=quarantine-rebuild")

        object_path = output.parent.parent / "build-lions/book10-core-capsules.o"
        object_path.unlink()
        missing = run_build(arguments, output, arguments.producer, arguments.runtime_library,
                            changed_environment)
        require(missing.get("warm_cache_state") == "executed-stored",
                "missing object did not force rebuild")
        final_hit = run_build(arguments, output, arguments.producer,
                              arguments.runtime_library, changed_environment)
        require(final_hit.get("warm_cache_state") == "hit",
                "recovered output set did not become a hit")
        events.append("missing-object=rebuild-then-hit")

        run_correctness(arguments, output)

        parallel_output = directory / "parallel/bin/lions-cache.test"
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(
                    run_build, arguments, parallel_output, arguments.producer,
                    arguments.runtime_library, environment
                )
                for _ in range(2)
            ]
            parallel = [future.result() for future in futures]
        require(sorted(item.get("warm_cache_state") for item in parallel) ==
                ["executed-stored", "hit"],
                "concurrent identical builds did not deduplicate to one execution")
        require(len({item.get("binary_sha256") for item in parallel}) == 1,
                "concurrent identical builds observed different outputs")
        run_correctness(arguments, parallel_output)
        events.append("concurrent-identical=one-build-one-hit")

        report = {
            "schema_id": "lions.performance.book-12-warm-cache-check.v1",
            "events": events,
            "binary_sha256": final_hit.get("binary_sha256"),
            "checks": len(events),
            "cache_false_hits": 0,
            "concurrent_executions": 1,
            "input_digest": final_hit.get("warm_cache_input_digest"),
            "status": "pass",
        }
        (directory / "report.json").write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        print("PASS Book 12 warm cache: " + ", ".join(events))
        return 0
    except (CheckError, OSError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 12 warm cache: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
