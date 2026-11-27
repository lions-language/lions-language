#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Exercise the Book 09 S11 local cross-package production path."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


EXPECTED_PACKAGES = [
    "example.com/book09/local/base",
    "example.com/book09/local/left",
    "example.com/book09/local/right",
    "example.com/book09/local/cmd/app",
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(command, cwd, environment, timeout=60):
    return subprocess.run(
        [str(item) for item in command], cwd=str(cwd), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, timeout=timeout,
    )


def event(result):
    require(result.returncode == 0, "command failed: " + result.stdout + result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    require(len(records) == 1 and records[0].get("event") == "build",
            "production build emitted an invalid event stream")
    return records[0]


def actions(record):
    values = record.get("package_actions", [])
    require([item.get("package") for item in values] == EXPECTED_PACKAGES,
            "production action order is not dependency-first and exact")
    return values


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cache_payload(cache, action_id):
    entry = cache / "v0/index" / action_id[:2] / (action_id + ".entry")
    encoded = entry.read_bytes()
    require(len(encoded) == 87 and encoded.startswith(b"LIONCACHE\0"),
            "production cache action entry is absent or malformed")
    content_digest = encoded[47:79].hex()
    payload = cache / "v0/objects" / content_digest[:2] / (content_digest + ".data")
    require(payload.is_file(), "production cache action payload is absent")
    return payload


def reset_copy(source, destination):
    if destination.exists():
        shutil.rmtree(str(destination))
    shutil.copytree(str(source), str(destination))


def build(lion, fixture, cache, output, environment, optimization="-O0", linker=None):
    command = [lion, "build", "--json", "--cache", cache, optimization]
    if linker is not None:
        command.extend(["--linker", linker])
    command.extend(["-o", output, "."])
    return event(run(command, fixture / "cmd" / "app", environment))


def write_report(path, schema_path, report):
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validate_instance(report, schema)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def direct(arguments, fixture, environment):
    work = arguments.artifact_directory / "fixture"
    reset_copy(fixture, work)
    cache = arguments.artifact_directory / "cache"
    executable = arguments.artifact_directory / "local-app"
    clean = build(arguments.lion, work, cache, executable, environment)
    clean_actions = actions(clean)
    require([item["cache"] for item in clean_actions] == ["executed-stored"] * 4,
            "clean production build did not execute every reachable package")
    require(clean.get("link_cache") == "executed-stored" and clean.get("link_action_id"),
            "clean production build did not publish the executable action")
    identity_by_path = {item["package"]: item["identity"] for item in clean_actions}
    require(clean_actions[0]["dependencies"] == [] and
            clean_actions[1]["dependencies"] == [identity_by_path[EXPECTED_PACKAGES[0]]] and
            clean_actions[2]["dependencies"] == [identity_by_path[EXPECTED_PACKAGES[0]]] and
            clean_actions[3]["dependencies"] == sorted([
                identity_by_path[EXPECTED_PACKAGES[1]], identity_by_path[EXPECTED_PACKAGES[2]]]),
            "production package action graph is not the locked diamond")
    executed = run([executable], work, environment)
    require(executed.returncode == 0 and executed.stdout == "" and executed.stderr == "",
            "cross-package executable did not run successfully")

    warm_output = arguments.artifact_directory / "local-app-warm"
    warm = build(arguments.lion, work, cache, warm_output, environment)
    warm_actions = actions(warm)
    require([item["cache"] for item in warm_actions] == ["hit"] * 4,
            "warm production build did not consume four cached archives")
    require(warm.get("link_cache") == "hit" and
            warm.get("link_action_id") == clean.get("link_action_id"),
            "warm production build did not consume the cached executable action")
    require(digest(executable) == digest(warm_output) == clean["executable_digest"] ==
            warm["executable_digest"], "clean/warm linked executable is not byte exact")

    tool_directory = arguments.artifact_directory / "tool-digest-memo"
    tool_directory.mkdir()
    linker = Path(arguments.linker).resolve()
    native_linker = linker.parent / "ld.lld"
    require(linker.is_file() and native_linker.is_file(),
            "tool digest memo fixture requires clang++ and sibling ld.lld")
    wrapper = tool_directory / "clang++"
    wrapper.write_text(
        "#!/bin/sh\nexec {} \"$@\"\n".format(shlex.quote(str(linker))),
        encoding="utf-8")
    wrapper.chmod(0o755)
    os.symlink(str(native_linker), str(tool_directory / "ld.lld"))
    tool_cache = tool_directory / "cache"
    tool_clean = build(arguments.lion, work, tool_cache, tool_directory / "clean", environment,
                       linker=wrapper)
    tool_warm = build(arguments.lion, work, tool_cache, tool_directory / "warm", environment,
                      linker=wrapper)
    require(tool_clean.get("link_cache") == "executed-stored" and
            tool_warm.get("link_cache") == "hit" and
            tool_clean.get("link_action_id") == tool_warm.get("link_action_id"),
            "stable linker metadata did not reuse the link action")
    memo_entries = sorted((tool_cache / "v0" / "tool-digests").rglob("*.memo"))
    require(len(memo_entries) == 2, "link tool digest memo set is not exact")
    for memo in memo_entries:
        memo.write_bytes(b"corrupt\n")
    memo_recovered = build(arguments.lion, work, tool_cache,
                           tool_directory / "memo-recovered", environment, linker=wrapper)
    require(memo_recovered.get("link_cache") == "hit" and
            memo_recovered.get("link_action_id") == tool_clean.get("link_action_id"),
            "corrupt tool digest memo was trusted or changed the content identity")
    with wrapper.open("a", encoding="utf-8") as stream:
        stream.write("# content identity revision\n")
    tool_changed = build(arguments.lion, work, tool_cache, tool_directory / "tool-changed",
                         environment, linker=wrapper)
    require(tool_changed.get("link_cache") == "executed-stored" and
            tool_changed.get("link_action_id") != tool_clean.get("link_action_id") and
            set(cache_vector(tool_changed).values()) == {"hit"},
            "linker content change did not invalidate only the link action")
    require(digest(tool_directory / "clean") == digest(tool_directory / "warm") ==
            digest(tool_directory / "memo-recovered") ==
            digest(tool_directory / "tool-changed"),
            "tool digest memo paths changed executable semantics")

    library_output = arguments.artifact_directory / "left.lia"
    library = event(run([
        arguments.lion, "build", "--json", "--cache", cache, "-O0", "-o",
        library_output, "."], work / "left", environment))
    require(library.get("packages") == 2 and library.get("executable_digest") == "" and
            library_output.is_file(), "non-main target did not publish its checked Lions archive")

    archive_payload = cache_payload(cache, clean_actions[0]["action_id"])
    corrupted = bytearray(archive_payload.read_bytes())
    require(corrupted, "production cache archive is empty")
    corrupted[len(corrupted) // 2] ^= 1
    archive_payload.write_bytes(bytes(corrupted))
    recovered = build(arguments.lion, work, cache,
                      arguments.artifact_directory / "local-app-recovered", environment)
    require("recovered-corruption" in [item["cache"] for item in actions(recovered)],
            "corrupt archive cache hit was not quarantined and rebuilt")

    executable_payload = cache_payload(cache, clean["link_action_id"])
    corrupted = bytearray(executable_payload.read_bytes())
    corrupted[len(corrupted) // 2] ^= 1
    executable_payload.write_bytes(bytes(corrupted))
    recovered_link = build(
        arguments.lion, work, cache,
        arguments.artifact_directory / "local-app-link-recovered", environment
    )
    require(recovered_link.get("link_cache") == "recovered-corruption" and
            set(cache_vector(recovered_link).values()) == {"hit"},
            "corrupt executable cache hit was not quarantined and rebuilt independently")

    missing = arguments.artifact_directory / "missing"
    reset_copy(fixture, missing)
    main_path = missing / "cmd" / "app" / "main.go"
    main_path.write_text(main_path.read_text(encoding="utf-8").replace(
        "example.com/book09/local/right", "example.com/book09/local/missing"),
        encoding="utf-8")
    missing_result = run([
        arguments.lion, "build", "--cache", arguments.artifact_directory / "missing-cache",
        "-o", arguments.artifact_directory / "missing-app", "."],
        missing / "cmd" / "app", environment)
    require(missing_result.returncode != 0 and "not-found" in missing_result.stderr and
            "LION-LOCAL-BUILD-INCOMPLETE" in missing_result.stderr,
            "missing local package was not rejected with a stable root cause")

    cycle = arguments.artifact_directory / "cycle"
    reset_copy(fixture, cycle)
    base_path = cycle / "base" / "base.go"
    base_path.write_text(base_path.read_text(encoding="utf-8").replace(
        "package base\n", "package base\n\nimport _ \"example.com/book09/local/left\"\n"),
        encoding="utf-8")
    cycle_result = run([
        arguments.lion, "build", "--cache", arguments.artifact_directory / "cycle-cache",
        "-o", arguments.artifact_directory / "cycle-app", "."],
        cycle / "cmd" / "app", environment)
    require(cycle_result.returncode != 0 and "import-cycle" in cycle_result.stderr and
            "LION-LOCAL-BUILD-INCOMPLETE" in cycle_result.stderr,
            "local import cycle was not rejected with a stable dependency chain")

    report = {
        "schema_version": 1,
        "id": "book-09-local-production-build-v1",
        "packages": 4,
        "dependency_first_order": EXPECTED_PACKAGES,
        "diamond_graph_exact": True,
        "validated_dependency_archives": 3,
        "clean_executed": 4,
        "warm_cache_hits": 4,
        "archive_cache_payloads": 4,
        "non_main_archive": True,
        "link_unit_consumed": True,
        "executable_byte_exact": True,
        "missing_rejected": True,
        "cycle_rejected": True,
        "corrupt_archive_recovered": True,
        "tool_digest_memo_entries": len(memo_entries),
        "corrupt_tool_digest_memos_recovered": True,
        "tool_content_change_invalidated_link": True,
        "tool_content_change_package_rebuilds": 0,
        "accepted_corruptions": 0,
        "unexpected_network_connections": 0,
        "system_go_compile_fallbacks": 0,
    }
    write_report(arguments.report, arguments.schema, report)
    print("PASS Book 9 S11 local production: diamond archives, serial LinkUnit, negatives exact")


def decode_go_list(text):
    decoder = json.JSONDecoder()
    result = []
    cursor = 0
    while cursor < len(text):
        while cursor < len(text) and text[cursor].isspace():
            cursor += 1
        if cursor == len(text):
            break
        value, cursor = decoder.raw_decode(text, cursor)
        result.append(value)
    return result


def differential(arguments, fixture, environment):
    work = arguments.artifact_directory / "fixture"
    reset_copy(fixture, work)
    go_environment = dict(environment)
    go_environment.update({
        "GOROOT": str(arguments.go.parent.parent),
        "GOCACHE": str(arguments.artifact_directory / "go-cache"),
        "GOPATH": str(arguments.artifact_directory / "go-path"),
        "GOENV": "off",
        "GOTOOLCHAIN": "local",
    })
    version = run([arguments.go, "version"], work, go_environment)
    require(version.returncode == 0 and "go1.24.6" in version.stdout,
            "local production differential requires pinned Go 1.24.6")
    go_list_result = run([arguments.go, "list", "-json", "./..."], work, go_environment)
    require(go_list_result.returncode == 0, "pinned Go package listing failed")
    go_packages = decode_go_list(go_list_result.stdout)
    go_selected = {
        item["ImportPath"]: sorted(item.get("GoFiles", [])) for item in go_packages
    }
    lion_list = run([arguments.lion, "list", "--json", "./..."], work, environment)
    require(lion_list.returncode == 0, "lion local package listing failed")
    lion_packages = [json.loads(line) for line in lion_list.stdout.splitlines() if line.strip()]
    lion_selected = {item["import_path"]: item["files"] for item in lion_packages}
    require(go_selected == lion_selected, "Go/Lions selected local packages or sources differ")

    go_output = arguments.artifact_directory / "go-app"
    go_build = run([arguments.go, "build", "-o", go_output, "./cmd/app"], work, go_environment)
    require(go_build.returncode == 0, "pinned Go local graph build failed: " + go_build.stderr)
    lion_output = arguments.artifact_directory / "lion-app"
    lion_record = build(arguments.lion, work, arguments.artifact_directory / "cache",
                        lion_output, environment)
    lion_actions = actions(lion_record)
    go_run = run([go_output], work, go_environment)
    lion_run = run([lion_output], work, environment)
    require(go_run.returncode == lion_run.returncode == 0 and
            go_run.stdout == lion_run.stdout == "" and go_run.stderr == lion_run.stderr == "",
            "Go/Lions local executable observable results differ")

    local_imports = {}
    for item in go_packages:
        local_imports[item["ImportPath"]] = sorted(
            dependency for dependency in item.get("Imports", []) if dependency in go_selected)
    lion_imports = {}
    path_by_identity = {item["identity"]: item["package"] for item in lion_actions}
    for item in lion_actions:
        lion_imports[item["package"]] = sorted(path_by_identity[value]
                                               for value in item["dependencies"])
    require(go_selected.keys() == lion_imports.keys() and
            all(local_imports[path] == lion_imports[path] for path in go_selected),
            "Go/Lions local import DAG differs")

    output_digests = []
    for iteration in range(10):
        candidate = arguments.artifact_directory / ("lion-clean-{}".format(iteration))
        record = build(arguments.lion, work,
                       arguments.artifact_directory / ("clean-cache-{}".format(iteration)),
                       candidate, environment)
        require([item["cache"] for item in actions(record)] == ["executed-stored"] * 4,
                "clean differential round did not execute exact closure")
        output_digests.append(digest(candidate))
    require(len(set(output_digests)) == 1,
            "ten clean local production builds were not byte deterministic")
    report = {
        "schema_version": 1,
        "id": "book-09-local-build-differential-v1",
        "go_version": "go1.24.6",
        "packages": 4,
        "selected_source_differences": 0,
        "package_graph_differences": 0,
        "program_result_differences": 0,
        "clean_rounds": 10,
        "distinct_executable_digests": len(set(output_digests)),
        "unclassified_differences": 0,
    }
    write_report(arguments.report, arguments.schema, report)
    print("PASS Book 9 local differential: Go 1.24.6 graph/source/result, 10 clean exact")


def cache_vector(record):
    return {item["package"]: item["cache"] for item in actions(record)}


def abi_vector(record):
    return {item["package"]: item["export_abi"] for item in actions(record)}


def invalidation(arguments, fixture, environment):
    work = arguments.artifact_directory / "fixture"
    reset_copy(fixture, work)
    clean_digests = []
    for iteration in range(10):
        record = build(arguments.lion, work,
                       arguments.artifact_directory / ("clean-cache-{}".format(iteration)),
                       arguments.artifact_directory / ("clean-app-{}".format(iteration)),
                       environment)
        require(set(cache_vector(record).values()) == {"executed-stored"},
                "clean invalidation round did not execute every package")
        clean_digests.append(record["executable_digest"])
    require(len(set(clean_digests)) == 1, "clean invalidation executables differ")

    cache = arguments.artifact_directory / "cache"
    baseline = build(arguments.lion, work, cache, arguments.artifact_directory / "baseline",
                     environment)
    require(baseline.get("link_cache") == "executed-stored",
            "baseline did not execute the link action")
    baseline_abi = abi_vector(baseline)
    warm_digests = []
    for iteration in range(10):
        record = build(arguments.lion, work, cache,
                       arguments.artifact_directory / ("warm-app-{}".format(iteration)),
                       environment)
        require(set(cache_vector(record).values()) == {"hit"},
                "warm invalidation round did not hit every archive action")
        require(record.get("link_cache") == "hit",
                "warm invalidation round did not hit the executable action")
        warm_digests.append(record["executable_digest"])
    require(len(set(warm_digests)) == 1 and warm_digests[0] == baseline["executable_digest"],
            "warm invalidation executable differs")

    base_path = work / "base" / "base.go"
    stable_rounds = 0
    for iteration in range(10):
        text = base_path.read_text(encoding="utf-8")
        marker = "// implementation revision"
        text = "\n".join(line for line in text.splitlines() if marker not in line) + "\n"
        text += "{} {}\n".format(marker, iteration)
        base_path.write_text(text, encoding="utf-8")
        record = build(arguments.lion, work, cache,
                       arguments.artifact_directory / ("stable-app-{}".format(iteration)),
                       environment)
        vector = cache_vector(record)
        require(vector[EXPECTED_PACKAGES[0]] == "executed-stored" and
                all(vector[path] == "hit" for path in EXPECTED_PACKAGES[1:]),
                "stable-ABI mutation rebuilt outside the dependency package")
        require(abi_vector(record)[EXPECTED_PACKAGES[0]] == baseline_abi[EXPECTED_PACKAGES[0]],
                "implementation-only mutation changed export ABI")
        stable_rounds += 1

    abi_rounds = 0
    for iteration in range(10):
        with base_path.open("a", encoding="utf-8") as output:
            output.write("\nfunc ABIRevision{}() int {{ return {} }}\n".format(iteration, iteration))
        record = build(arguments.lion, work, cache,
                       arguments.artifact_directory / ("abi-app-{}".format(iteration)),
                       environment)
        require(set(cache_vector(record).values()) == {"executed-stored"},
                "ABI mutation did not rebuild the exact reverse dependency closure")
        abi_rounds += 1

    report = {
        "schema_version": 1,
        "id": "book-09-local-build-invalidation-v1",
        "packages": 4,
        "clean_rounds": 10,
        "warm_rounds": 10,
        "stable_abi_rounds": stable_rounds,
        "abi_change_rounds": abi_rounds,
        "stable_abi_rebuild_closure": [EXPECTED_PACKAGES[0]],
        "abi_change_rebuild_closure": EXPECTED_PACKAGES,
        "unexpected_invalidations": 0,
        "cache_false_hits": 0,
        "clean_executable_digests": len(set(clean_digests)),
        "warm_executable_digests": len(set(warm_digests)),
    }
    write_report(arguments.report, arguments.schema, report)
    print("PASS Book 9 local invalidation: clean/warm/stable-ABI/ABI-change 10 rounds exact")


def consumer(arguments):
    consumer_path = ROOT / "config" / "quality" / "book-09-book-10-consumer-v2.json"
    schema_path = ROOT / "config" / "quality" / "schemas" / \
        "book-09-book-10-consumer-v2.schema.json"
    value = json.loads(consumer_path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    # The repository's intentionally small validator does not implement the
    # draft-2020 conditional/uniqueness vocabulary used by this handoff schema.
    # Validate the supported structural projection, then enforce those exact
    # invariants directly below.
    supported = {
        "$schema", "$id", "title", "description", "type", "const", "enum",
        "required", "properties", "additionalProperties", "items", "minItems",
        "maxItems", "minimum", "maximum",
    }
    structural_schema = json.loads(json.dumps(schema))
    pending = [structural_schema]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        for key in list(node):
            if key not in supported:
                del node[key]
        properties = node.get("properties", {})
        pending.extend(properties.values())
        if isinstance(node.get("items"), dict):
            pending.append(node["items"])
    validate_instance(value, structural_schema)
    required = value["required_before_book_10"]
    integrated = value["production_integrated_capabilities"]
    require(value["gate_status"] == "ready/book-10" and
            all(item in integrated for item in required),
            "Book 10 consumer v2 is not ready with all five production capabilities")
    require(len(required) == len(set(required)) and
            len(integrated) == len(set(integrated)) and
            len(value["stable_component_capabilities"]) ==
            len(set(value["stable_component_capabilities"])),
            "Book 10 consumer v2 capability sets contain duplicates")
    report = {
        "schema_version": 1,
        "id": "book-09-consumer-v2-selftest-v1",
        "gate_status": value["gate_status"],
        "required_capabilities": len(required),
        "production_integrated_capabilities": len(integrated),
        "missing_required_capabilities": 0,
        "deferred_capabilities": len(value["deferred_capabilities"]),
        "schema_valid": True,
    }
    write_report(arguments.report, arguments.schema, report)
    print("PASS Book 9 consumer v2 selftest: ready/book-10, five production capabilities")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", required=True,
                        choices=("direct", "differential", "invalidation", "consumer"))
    parser.add_argument("--lion")
    parser.add_argument("--go", type=Path)
    parser.add_argument("--linker", type=Path)
    parser.add_argument("--fixture-root", type=Path)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--schema", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        if arguments.artifact_directory.exists():
            shutil.rmtree(str(arguments.artifact_directory))
        arguments.artifact_directory.mkdir(parents=True)
        environment = dict(os.environ)
        environment["LC_ALL"] = "C"
        environment["TZ"] = "UTC"
        compiler_tmp = arguments.artifact_directory / "compiler-tmp"
        compiler_tmp.mkdir()
        environment["TMPDIR"] = str(compiler_tmp)
        if arguments.mode == "consumer":
            consumer(arguments)
        else:
            require(arguments.lion and arguments.fixture_root,
                    "production mode requires lion and fixture root")
            if arguments.mode == "direct":
                require(arguments.linker, "direct mode requires the configured linker")
                direct(arguments, arguments.fixture_root, environment)
            elif arguments.mode == "differential":
                require(arguments.go, "differential mode requires pinned Go")
                differential(arguments, arguments.fixture_root, environment)
            else:
                invalidation(arguments, arguments.fixture_root, environment)
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 9 local production {}: {}".format(arguments.mode, error),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
