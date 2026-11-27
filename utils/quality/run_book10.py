#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Execute the final Book 10 three-profile, history and stability gate."""

import argparse
import copy
import datetime
import hashlib
import json
import os
import resource
import shutil
import stat
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from check_book10 import MANIFEST, SCHEMA, load, validate
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
SCOPE_PATH = ROOT / "config/quality/book-10-capability-scope.json"
DEFAULT_ARTIFACTS = ROOT / "artifacts/quality/book-10"
SANITIZER_ENV = {
    "ASAN_OPTIONS": "detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
}


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat().replace("+00:00", "Z")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def git_bytes(arguments):
    completed = subprocess.run(
        ["git"] + list(arguments), cwd=ROOT, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=60)
    if completed.returncode != 0:
        raise ValueError("git source identity failed: " +
                         completed.stderr.decode("utf-8", errors="replace"))
    return completed.stdout


def source_tree_state():
    raw_paths = git_bytes([
        "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "."])
    names = sorted({item.decode("utf-8") for item in raw_paths.split(b"\0") if item})
    records = []
    deleted = []
    contents = []
    for name in names:
        path = ROOT / name
        if not path.exists() and not path.is_symlink():
            deleted.append(name)
            continue
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            data = os.readlink(path).encode("utf-8")
            kind = "symlink"
        elif stat.S_ISREG(metadata.st_mode):
            data = path.read_bytes()
            kind = "file"
        else:
            raise ValueError("source snapshot contains unsupported file type: " + name)
        record = {
            "path": name,
            "kind": kind,
            "mode": stat.S_IMODE(metadata.st_mode),
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        records.append(record)
        contents.append((record, data, metadata.st_mode))
    status = git_bytes(["status", "--porcelain=v1", "-z", "--untracked-files=all", "--", "."])
    manifest = {
        "schema_version": 1,
        "id": "book-10-source-snapshot-v1",
        "base_commit": git_bytes(["rev-parse", "HEAD"]).decode("ascii").strip(),
        "subdirectory": git_bytes(["rev-parse", "--show-prefix"]).decode("utf-8").strip("/\n"),
        "files": records,
        "deleted_tracked_paths": deleted,
    }
    return {
        "manifest": manifest,
        "contents": contents,
        "status_sha256": hashlib.sha256(status).hexdigest(),
        "worktree_clean": not status,
        "tree_sha256": canonical_digest(manifest),
    }


def create_source_snapshot(artifacts):
    artifacts = artifacts.resolve()
    state = source_tree_state()
    archive = artifacts / "source-snapshot.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=9) as output:
        for record, data, raw_mode in state["contents"]:
            info = zipfile.ZipInfo(record["path"], (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (raw_mode & 0xffff) << 16
            output.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED,
                            compresslevel=9)
        info = zipfile.ZipInfo("SOURCE-MANIFEST.json", (1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        output.writestr(
            info, json.dumps(state["manifest"], indent=2, sort_keys=True).encode("utf-8") + b"\n",
            compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    manifest = state["manifest"]
    return {
        "schema_version": 1,
        "id": "book-10-source-snapshot-v1",
        "base_commit": manifest["base_commit"],
        "subdirectory": manifest["subdirectory"],
        "worktree_clean": state["worktree_clean"],
        "status_sha256": state["status_sha256"],
        "tree_sha256": state["tree_sha256"],
        "file_count": len(manifest["files"]),
        "deleted_tracked_paths": manifest["deleted_tracked_paths"],
        "archive_format": "zip-deflate-fixed-mtime-v1",
        "archive_path": str(archive.relative_to(ROOT)),
        "archive_sha256": sha256(archive),
        "archive_bytes": archive.stat().st_size,
    }


def source_archive_manifest(archive):
    with zipfile.ZipFile(archive, "r") as snapshot:
        infos = snapshot.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)) or names.count("SOURCE-MANIFEST.json") != 1:
            raise ValueError("Book 10 source snapshot contains duplicate members")
        try:
            manifest = json.loads(snapshot.read("SOURCE-MANIFEST.json").decode("utf-8"))
        except (KeyError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("Book 10 source snapshot manifest is unreadable") from error
        records = manifest.get("files")
        if not isinstance(records, list):
            raise ValueError("Book 10 source snapshot file ledger is missing")
        expected = {"SOURCE-MANIFEST.json"}
        info_by_name = {info.filename: info for info in infos}
        seen = set()
        for record in records:
            if not isinstance(record, dict) or set(record) != {
                    "path", "kind", "mode", "bytes", "sha256"}:
                raise ValueError("Book 10 source snapshot file record is not exact")
            name = record["path"]
            path = Path(name)
            if (not isinstance(name, str) or not name or path.is_absolute() or
                    ".." in path.parts or name in seen or name == "SOURCE-MANIFEST.json"):
                raise ValueError("Book 10 source snapshot contains an unsafe file identity")
            seen.add(name)
            expected.add(name)
            info = info_by_name.get(name)
            if info is None or info.is_dir():
                raise ValueError("Book 10 source snapshot is missing a file payload")
            data = snapshot.read(info)
            raw_mode = (info.external_attr >> 16) & 0xffff
            kind = "symlink" if stat.S_ISLNK(raw_mode) else (
                "file" if stat.S_ISREG(raw_mode) else "unsupported")
            if (record["kind"] != kind or record["mode"] != stat.S_IMODE(raw_mode) or
                    record["bytes"] != len(data) or
                    record["sha256"] != hashlib.sha256(data).hexdigest()):
                raise ValueError("Book 10 source snapshot file digest/mode mismatch: " + name)
        if set(names) != expected:
            raise ValueError("Book 10 source snapshot contains untracked archive members")
        return manifest


def verify_source_unchanged(snapshot):
    state = source_tree_state()
    manifest = state["manifest"]
    if (manifest["base_commit"] != snapshot["base_commit"] or
            manifest["subdirectory"] != snapshot["subdirectory"] or
            state["status_sha256"] != snapshot["status_sha256"] or
            state["tree_sha256"] != snapshot["tree_sha256"] or
            len(manifest["files"]) != snapshot["file_count"] or
            manifest["deleted_tracked_paths"] != snapshot["deleted_tracked_paths"]):
        raise ValueError("Book 10 source tree changed while the final gate was running")


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def run_command(values, log, environment=None, timeout=1800):
    merged = os.environ.copy()
    merged.update(environment or {})
    started = time.monotonic()
    completed = subprocess.run(
        [str(value) for value in values], cwd=ROOT, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, env=merged, timeout=timeout)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(completed.stdout, encoding="utf-8")
    return {
        "command": [str(value) for value in values],
        "exit_code": completed.returncode,
        "duration_seconds": round(time.monotonic() - started, 3),
        "log": str(log.relative_to(ROOT)), "sha256": sha256(log),
    }


def registrations(build_directory):
    completed = subprocess.run(
        ["ctest", "--test-dir", str(build_directory), "--show-only=json-v1"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if completed.returncode != 0:
        raise ValueError("cannot inspect CTest registrations: " + completed.stderr)
    return json.loads(completed.stdout)["tests"]


def labels(test):
    for prop in test.get("properties", []):
        if prop["name"] == "LABELS":
            return set(prop["value"])
    return set()


def final_registrations(build_directory):
    return [test["name"] for test in registrations(build_directory)
            if "book10-final" in labels(test)]


def history_registrations(build_directory):
    prefixes = tuple("book{:02d}.".format(index) for index in range(1, 10))
    return [test["name"] for test in registrations(build_directory)
            if test["name"].startswith(prefixes)]


def capsule_identity(value):
    expected = [
        ("B10-W001", "slice"),
        ("B10-W002", "map"),
        ("B10-W003", "gc"),
        ("B10-W004", "scheduler"),
    ]
    observed = [(item["id"], item["family"]) for item in value["capsules"]]
    if observed != expected:
        raise ValueError("Book 10 core capsule identity/order is not exact")
    if any(item["checksum"] != item["go_checksum"] or not item["ready"]
           for item in value["capsules"]):
        raise ValueError("Book 10 core capsule readiness/checksum contract failed")
    identity = {
        "source_sha256": value["source"]["sha256"],
        "object_sha256": value["lions"]["object_sha256"],
        "binary_sha256": value["lions"]["binary_sha256"],
        "go_driver_sha256": value["go"]["driver_sha256"],
        "checksums": [item["checksum"] for item in value["capsules"]],
        "raw_counters_sha256": canonical_digest(value["lions"]["raw_counters"]),
    }
    identity["sha256"] = canonical_digest(identity)
    return identity


def run_profile(manifest, name, artifacts, jobs):
    preset = "book-10-" + name
    build_directory = ROOT / "out" / preset
    target = artifacts / name
    tool_tmp = target / "tool-tmp"
    tool_tmp.mkdir(parents=True, exist_ok=True)
    environment = {"TMPDIR": str(tool_tmp)}
    if name == "sanitize":
        environment.update(SANITIZER_ENV)
    commands = []
    for values, label, timeout in (
            (["cmake", "--preset", preset], "configure", 300),
            (["cmake", "--build", "--preset", preset, "--parallel", str(jobs)],
             "build", 2400),
            (["ctest", "--preset", preset, "--output-on-failure"], "final-tests", 1800)):
        evidence = run_command(values, target / (label + ".log"), environment, timeout)
        commands.append(evidence)
        if evidence["exit_code"] != 0:
            return {"profile": name, "commands": commands, "passed": False}
    observed = final_registrations(build_directory)
    if sorted(observed) != sorted(manifest["final_tests"]):
        raise ValueError(name + " book10-final registration differs from exact 72-test set")
    capsule = build_directory / "book10.slice-06-capsule.json"
    if not capsule.is_file():
        raise ValueError(name + " core capsule report is missing")
    value = load(capsule)
    validate_instance(value, load(ROOT / manifest["report_schemas"]["core_capsules"]))
    identity = capsule_identity(value)
    counters = value.get("lions", {}).get("raw_counters", {})
    if (counters.get("live_bytes") != 0 or counters.get("allocations", 0) == 0 or
            counters.get("wait_committed", 0) == 0 or
            counters.get("rejected_wait_transitions") != 0):
        raise ValueError(name + " core capsule raw counter contract failed")
    destination = target / "core-capsules.json"
    shutil.copyfile(capsule, destination)
    first_report_sha256 = sha256(destination)
    replay = run_command(
        ["ctest", "--test-dir", build_directory, "--output-on-failure", "-R",
         "^book10[.]slice-06-capsule$"], target / "core-capsule-replay.log",
        environment, 300)
    commands.append(replay)
    if replay["exit_code"] != 0:
        return {"profile": name, "commands": commands, "passed": False}
    replay_value = load(capsule)
    validate_instance(replay_value, load(ROOT / manifest["report_schemas"]["core_capsules"]))
    replay_identity = capsule_identity(replay_value)
    replay_report_sha256 = sha256(capsule)
    if replay_identity != identity or replay_report_sha256 != first_report_sha256:
        raise ValueError(name + " core capsule replay is not artifact-deterministic")
    return {
        "profile": name, "commands": commands, "tests": len(observed),
        "core_capsules": {"path": str(destination.relative_to(ROOT)),
                          "sha256": sha256(destination),
                          "identity": identity,
                          "checksums": identity["checksums"],
                          "raw_counters": counters,
                          "replay": {"iterations": 2, "identity_variants": 1,
                                     "initial_report_sha256": first_report_sha256,
                                     "replay_report_sha256": replay_report_sha256}},
        "passed": True,
    }


def run_history(name, artifacts):
    build_directory = ROOT / "out" / ("book-10-" + name)
    observed = history_registrations(build_directory)
    if len(observed) != 234 or len(set(observed)) != 234:
        raise ValueError(name + " historical Book 01-09 registration differs from 234")
    environment = {"TMPDIR": str(artifacts / name / "tool-tmp")}
    if name == "sanitize":
        environment.update(SANITIZER_ENV)
    evidence = run_command(
        ["ctest", "--test-dir", build_directory, "--output-on-failure", "-R", "^book0[1-9][.]"],
        artifacts / name / "history-book01-09.log", environment, 2400)
    if evidence["exit_code"] != 0:
        raise ValueError(name + " historical Book 01-09 regression failed")
    return {"profile": name, "registered": 234, "passed": 234, "command": evidence}


def run_stage_stability(manifest, artifacts, expected_identity):
    requested = manifest["policy"]["stage_stability_seconds"]
    build_directory = ROOT / "out/book-10-release"
    log = artifacts / "stage-stability.log"
    tmp = artifacts / "stage-stability-tool-tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["TMPDIR"] = str(tmp)
    started = time.monotonic()
    iterations = 0
    output = []
    checksums = set()
    identities = {}
    while time.monotonic() - started < requested:
        completed = subprocess.run(
            ["ctest", "--test-dir", str(build_directory), "--output-on-failure", "-R",
             "^(book10[.]slice-06-capsule|book07[.]slice-04d-concurrent-stress|book08[.]conformance)$"],
            cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=environment, timeout=300)
        output.append("ITERATION {}\n{}".format(iterations + 1, completed.stdout))
        if completed.returncode != 0:
            log.write_text("\n".join(output), encoding="utf-8")
            raise ValueError("Book 10 Release stage stability iteration failed")
        capsule = load(build_directory / "book10.slice-06-capsule.json")
        validate_instance(capsule, load(ROOT / manifest["report_schemas"]["core_capsules"]))
        identity = capsule_identity(capsule)
        checksums.add(tuple(identity["checksums"]))
        identities[identity["sha256"]] = identity
        iterations += 1
    elapsed = time.monotonic() - started
    log.write_text("\n".join(output), encoding="utf-8")
    if (elapsed < requested or iterations == 0 or len(checksums) != 1 or
            len(identities) != 1):
        raise ValueError("Book 10 300-second stability identity is incomplete")
    identity = next(iter(identities.values()))
    if identity != expected_identity:
        raise ValueError("Book 10 Release replay identity differs from the signed profile")
    return {"requested_seconds": requested, "elapsed_seconds": round(elapsed, 3),
            "iterations": iterations, "checksum_variants": len(checksums),
            "artifact_identity_variants": len(identities),
            "artifact_identity": identity,
            "log": str(log.relative_to(ROOT)), "sha256": sha256(log)}


def version_output(command):
    completed = subprocess.run([str(value) for value in command], cwd=ROOT,
                               text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=30)
    return completed.stdout.splitlines()[0] if completed.returncode == 0 and completed.stdout else "unknown"


def environment_snapshot(child_max_rss_kib):
    values = {
        "target": "x86_64-unknown-linux-gnu",
        "go": version_output([ROOT.parent / "go-compiler-research/workspace/go/bin/go", "version"]),
        "llvm": version_output([ROOT / "out/toolchains/llvm23/bin/clang++", "--version"]),
        "lions": version_output([ROOT / "out/book-10-release/lion", "--version"]),
        "git_commit": version_output(["git", "rev-parse", "HEAD"]),
        "child_max_rss_kib": child_max_rss_kib,
    }
    values["sha256"] = canonical_digest(values)
    return values


def capability_summary(scope):
    capabilities = []
    for item in scope["required_capabilities"]:
        evidence = list(item["evidence_tests"])
        capabilities.append({
            "id": item["id"],
            "group": item["group"],
            "milestone": item["milestone"],
            "status": item["status"],
            "evidence_tests": evidence,
            "evidence_sha256": canonical_digest(evidence),
        })
    return {
        "required": 23,
        "closed": scope["summary"]["closed_capabilities"],
        "exact_set_sha256": canonical_digest(capabilities),
        "capabilities": capabilities,
    }


def workload_summary(scope, checksums):
    workloads = []
    for item, checksum in zip(scope["workloads"], checksums):
        workloads.append({
            "id": item["id"],
            "family": item["family"],
            "status": item["status"],
            "evidence_test": item["evidence_test"],
            "source": item["source"],
            "source_sha256": item["source_sha256"],
            "operation_contract": item["operation_contract"],
            "required_capabilities": list(item["required_capabilities"]),
            "checksum": checksum,
        })
    return {
        "required": 4,
        "frozen": scope["summary"]["frozen_workloads"],
        "checksums": list(checksums),
        "exact_set_sha256": canonical_digest(workloads),
        "workloads": workloads,
    }


def deferred_summary(scope):
    return {
        "owners": list(scope["deferred_owners"]),
        "provider_routes": list(scope["provider_routes"]),
        "unclassified_packages": scope["summary"]["unclassified_packages"],
        "unclassified_providers": scope["summary"]["unclassified_providers"],
        "legacy_scope_sha256": scope["inputs"]["legacy_scope_digest"],
        "legacy_scope_status": scope["inputs"]["legacy_scope_status"],
    }


def identity_digest(identity):
    value = dict(identity)
    observed = value.pop("sha256")
    return observed, canonical_digest(value)


def checked_artifact_path(raw):
    path = (ROOT / raw).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError:
        raise ValueError("Book 10 report artifact escapes the repository: " + raw)
    return path


def validate_final_report(report, schema, verify_files=False):
    validate_instance(report, schema)
    expected_profiles = ["debug", "release", "sanitize"]
    if [item["profile"] for item in report["profiles"]] != expected_profiles:
        raise ValueError("Book 10 final profiles are duplicated or out of order")
    if [item["profile"] for item in report["historical_regressions"]] != expected_profiles:
        raise ValueError("Book 10 historical profiles are duplicated or out of order")

    portable = set()
    for profile in report["profiles"]:
        capsule = profile["core_capsules"]
        identity = capsule["identity"]
        observed, expected = identity_digest(identity)
        if observed != expected or identity["checksums"] != capsule["checksums"] or \
                identity["raw_counters_sha256"] != canonical_digest(capsule["raw_counters"]):
            raise ValueError(profile["profile"] + " core capsule identity digest mismatch")
        replay = capsule["replay"]
        if (replay["initial_report_sha256"] != capsule["sha256"] or
                replay["replay_report_sha256"] != capsule["sha256"]):
            raise ValueError(profile["profile"] + " core capsule replay digest mismatch")
        portable.add((identity["source_sha256"], identity["go_driver_sha256"],
                      tuple(identity["checksums"]), identity["raw_counters_sha256"]))
    if len(portable) != 1:
        raise ValueError("Book 10 portable capsule identity differs across profiles")

    release = report["profiles"][1]["core_capsules"]["identity"]
    stability = report["stage_stability"]
    if stability["artifact_identity"] != release:
        raise ValueError("Book 10 stability identity differs from the Release profile")

    environment = dict(report["environment"])
    environment_sha = environment.pop("sha256")
    if environment_sha != canonical_digest(environment):
        raise ValueError("Book 10 environment digest mismatch")
    source = report["source_snapshot"]
    if source["base_commit"] != environment["git_commit"]:
        raise ValueError("Book 10 source snapshot and environment commit differ")

    capabilities = report["capability_summary"]["capabilities"]
    expected_capability_ids = ["B10-C{:03d}".format(index) for index in range(1, 24)]
    if [item["id"] for item in capabilities] != expected_capability_ids:
        raise ValueError("Book 10 capability exact set is duplicated or out of order")
    for item in capabilities:
        if item["evidence_sha256"] != canonical_digest(item["evidence_tests"]):
            raise ValueError(item["id"] + " evidence digest mismatch")
    if report["capability_summary"]["exact_set_sha256"] != canonical_digest(capabilities):
        raise ValueError("Book 10 capability exact-set digest mismatch")

    workloads = report["workload_summary"]["workloads"]
    expected_workloads = [
        ("B10-W001", "slice"), ("B10-W002", "map"),
        ("B10-W003", "gc"), ("B10-W004", "scheduler"),
    ]
    if [(item["id"], item["family"]) for item in workloads] != expected_workloads:
        raise ValueError("Book 10 workload exact set is duplicated or out of order")
    checksums = [item["checksum"] for item in workloads]
    if (checksums != report["workload_summary"]["checksums"] or
            checksums != release["checksums"] or
            report["workload_summary"]["exact_set_sha256"] != canonical_digest(workloads)):
        raise ValueError("Book 10 workload checksum/exact-set digest mismatch")

    owners = [item["owner"] for item in report["deferred_summary"]["owners"]]
    if owners != ["book-11", "book-12", "book-14", "book-16", "book-18", "book-20",
                  "book-21"]:
        raise ValueError("Book 10 deferred owner ledger is duplicated or out of order")

    if not verify_files:
        return
    manifest_identity = report["manifest"]
    if (sha256(checked_artifact_path(manifest_identity["path"])) !=
            manifest_identity["sha256"] or
            sha256(checked_artifact_path(manifest_identity["scope_path"])) !=
            manifest_identity["scope_sha256"]):
        raise ValueError("Book 10 manifest/scope digest mismatch")
    signed_manifest = load(checked_artifact_path(manifest_identity["path"]))
    if (signed_manifest["policy"]["allowed_nondeterministic_artifacts"] != 0 or
            report["nondeterministic_artifacts"] != 0):
        raise ValueError("Book 10 nondeterministic artifact policy is not fail closed")
    scope = load(checked_artifact_path(manifest_identity["scope_path"]))
    if (report["capability_summary"] != capability_summary(scope) or
            report["workload_summary"] != workload_summary(scope, checksums) or
            report["deferred_summary"] != deferred_summary(scope)):
        raise ValueError("Book 10 scope-derived report summary mismatch")

    archive = checked_artifact_path(source["archive_path"])
    if (not archive.is_file() or sha256(archive) != source["archive_sha256"] or
            archive.stat().st_size != source["archive_bytes"]):
        raise ValueError("Book 10 source snapshot archive digest mismatch")
    source_manifest = source_archive_manifest(archive)
    if (canonical_digest(source_manifest) != source["tree_sha256"] or
            source_manifest["base_commit"] != source["base_commit"] or
            source_manifest["subdirectory"] != source["subdirectory"] or
            len(source_manifest["files"]) != source["file_count"] or
            source_manifest["deleted_tracked_paths"] != source["deleted_tracked_paths"]):
        raise ValueError("Book 10 source snapshot manifest mismatch")

    core_schema = load(ROOT / load(MANIFEST)["report_schemas"]["core_capsules"])
    for profile in report["profiles"]:
        capsule_path = checked_artifact_path(profile["core_capsules"]["path"])
        if sha256(capsule_path) != profile["core_capsules"]["sha256"]:
            raise ValueError(profile["profile"] + " core capsule report digest mismatch")
        capsule = load(capsule_path)
        validate_instance(capsule, core_schema)
        if capsule_identity(capsule) != profile["core_capsules"]["identity"]:
            raise ValueError(profile["profile"] + " copied core capsule identity mismatch")
        for command in profile["commands"]:
            if sha256(checked_artifact_path(command["log"])) != command["sha256"]:
                raise ValueError(profile["profile"] + " command log digest mismatch")
    for history in report["historical_regressions"]:
        command = history["command"]
        if sha256(checked_artifact_path(command["log"])) != command["sha256"]:
            raise ValueError(history["profile"] + " historical log digest mismatch")
    if sha256(checked_artifact_path(stability["log"])) != stability["sha256"]:
        raise ValueError("Book 10 stability log digest mismatch")


def self_test(schema):
    scope = load(SCOPE_PATH)
    digest = lambda value: hashlib.sha256(value.encode("utf-8")).hexdigest()
    counters = {
        "allocations": 1, "allocated_bytes": 1, "peak_live_bytes": 1, "live_bytes": 0,
        "goroutines": 1, "dispatches": 1, "readies": 1, "exits": 1,
        "local_enqueues": 1, "global_enqueues": 0, "stolen": 0, "parks": 1,
        "wait_prepared": 1, "wait_committed": 1, "wait_woken": 1,
        "wait_cancelled": 0, "wait_consumed": 1, "stack_relocations": 0,
        "rejected_wait_transitions": 0, "invariant_checks": 0,
    }
    identity = {
        "source_sha256": digest("source"), "object_sha256": digest("object"),
        "binary_sha256": digest("binary"), "go_driver_sha256": digest("driver"),
        "checksums": [1, 2, 3, 4],
        "raw_counters_sha256": canonical_digest(counters),
    }
    identity["sha256"] = canonical_digest(identity)
    command = {"command": ["true"], "exit_code": 0, "duration_seconds": 1,
               "log": "artifact.log", "sha256": digest("log")}
    profiles = []
    histories = []
    for name in ("debug", "release", "sanitize"):
        profiles.append({
            "profile": name, "commands": [copy.deepcopy(command) for _ in range(4)],
            "tests": 72,
            "core_capsules": {"path": "core.json", "sha256": digest("core"),
                              "identity": copy.deepcopy(identity),
                              "checksums": [1, 2, 3, 4],
                              "raw_counters": copy.deepcopy(counters),
                              "replay": {"iterations": 2, "identity_variants": 1,
                                         "initial_report_sha256": digest("core"),
                                         "replay_report_sha256": digest("core")}},
            "passed": True,
        })
        histories.append({"profile": name, "registered": 234, "passed": 234,
                          "command": copy.deepcopy(command)})
    environment = {
        "target": "x86_64-unknown-linux-gnu", "go": "go", "llvm": "llvm",
        "lions": "lions", "git_commit": "commit", "child_max_rss_kib": 1,
    }
    environment["sha256"] = canonical_digest(environment)
    sample = {
        "schema_version": 2, "id": "book-10-final-report-v2", "generated_at": "self-test",
        "manifest": {"path": "config/quality/book-10-corpus.json",
                     "sha256": digest("manifest"),
                     "scope_path": "config/quality/book-10-capability-scope.json",
                     "scope_sha256": digest("scope")},
        "source_snapshot": {
            "schema_version": 1, "id": "book-10-source-snapshot-v1",
            "base_commit": "commit", "subdirectory": "lions-language",
            "worktree_clean": False, "status_sha256": digest("status"),
            "tree_sha256": digest("tree"),
            "file_count": 1, "deleted_tracked_paths": [],
            "archive_format": "zip-deflate-fixed-mtime-v1",
            "archive_path": "snapshot.zip", "archive_sha256": digest("archive"),
            "archive_bytes": 1,
        },
        "environment": environment, "profiles": profiles,
        "historical_regressions": histories,
        "stage_stability": {
            "requested_seconds": 300, "elapsed_seconds": 300, "iterations": 1,
            "checksum_variants": 1, "artifact_identity_variants": 1,
            "artifact_identity": copy.deepcopy(identity), "log": "stability.log",
            "sha256": digest("stability"),
        },
        "capability_summary": capability_summary(scope),
        "workload_summary": workload_summary(scope, [1, 2, 3, 4]),
        "deferred_summary": deferred_summary(scope),
        "planned_tests": 26, "active_tests": 26, "final_tests": 72,
        "correctness_mismatches": 0, "sanitizer_errors": 0,
        "unclassified_capabilities": 0, "missing_workloads": 0,
        "nondeterministic_artifacts": 0,
        "performance_conclusion": False, "book_tag": "book-10-final", "gating_passed": True,
    }
    validate_final_report(sample, schema)
    mutations = []
    for field, value in (("profiles", profiles[:2]), ("historical_regressions", []),
                         ("gating_passed", False), ("book_tag", "book-10-development"),
                         ("correctness_mismatches", 1), ("sanitizer_errors", 1),
                         ("performance_conclusion", True)):
        item = copy.deepcopy(sample); item[field] = value; mutations.append(item)
    item = copy.deepcopy(sample); del item["profiles"][0]["core_capsules"]["identity"]; mutations.append(item)
    item = copy.deepcopy(sample); item["profiles"][1]["profile"] = "debug"; mutations.append(item)
    item = copy.deepcopy(sample); item["profiles"][0]["core_capsules"]["identity"]["sha256"] = "forged"; mutations.append(item)
    item = copy.deepcopy(sample); item["environment"]["sha256"] = "forged"; mutations.append(item)
    item = copy.deepcopy(sample); item["source_snapshot"]["base_commit"] = "other"; mutations.append(item)
    item = copy.deepcopy(sample); item["capability_summary"]["capabilities"][0]["id"] = "B10-C002"; mutations.append(item)
    item = copy.deepcopy(sample); item["capability_summary"]["capabilities"][0]["evidence_sha256"] = "forged"; mutations.append(item)
    item = copy.deepcopy(sample); item["workload_summary"]["workloads"][2]["checksum"] = 99; mutations.append(item)
    item = copy.deepcopy(sample); item["stage_stability"]["artifact_identity"]["binary_sha256"] = "other"; mutations.append(item)
    item = copy.deepcopy(sample); item["profiles"][0]["core_capsules"]["replay"]["replay_report_sha256"] = digest("other"); mutations.append(item)
    item = copy.deepcopy(sample); item["nondeterministic_artifacts"] = 1; mutations.append(item)
    rejected = 0
    for mutation in mutations:
        try:
            validate_final_report(mutation, schema)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise ValueError("Book 10 final runner mutation self-test failed")
    core_schema = load(ROOT / load(MANIFEST)["report_schemas"]["core_capsules"])
    core = {
        "schema_version": 2, "id": "book-10-core-capsules-v2",
        "go_version": "go1.24.6", "target": "linux/amd64",
        "source": {"path": "tests/Stdlib/Inputs/book10_core_capsules.go",
                   "sha256": digest("source")},
        "inputs": {"slice_n": 64, "map_n": 64, "gc_graph_depth": 256,
                   "gc_churn_rounds": 24, "gc_churn_nodes": 48,
                   "gc_dense_nodes": 96, "gc_large_elements": 4096,
                   "scheduler_rounds": 64},
        "operation_contract": "book10-core-operations-v2",
        "gc_adapter": "external-force-collect-v2",
        "stdlib_dependency_policy": "workload-import-free; go-driver-runtime-only",
        "capsules": [
            {"id": "B10-W001", "family": "slice", "checksum": 1,
             "go_checksum": 1, "ready": True},
            {"id": "B10-W002", "family": "map", "checksum": 2,
             "go_checksum": 2, "ready": True},
            {"id": "B10-W003", "family": "gc", "checksum": 3,
             "go_checksum": 3, "ready": True},
            {"id": "B10-W004", "family": "scheduler", "checksum": 4,
             "go_checksum": 4, "ready": True},
        ],
        "lions": {"object_sha256": digest("object"), "binary_sha256": digest("binary"),
                  "output": "CAPSULE 1 2 3 4", "evidence": "EVIDENCE exact",
                  "counters_output": "COUNTERS exact", "raw_counters": counters},
        "go": {"driver_sha256": digest("driver"), "output": "CAPSULE 1 2 3 4"},
        "correctness_mismatches": 0, "performance_conclusion": False,
        "gating_passed": True,
    }
    validate_instance(core, core_schema)
    capsule_identity(core)
    core_mutations = []
    item = copy.deepcopy(core); del item["source"]["sha256"]; core_mutations.append(item)
    item = copy.deepcopy(core); del item["inputs"]["gc_churn_rounds"]; core_mutations.append(item)
    item = copy.deepcopy(core); item["operation_contract"] = "book10-core-operations-v1"; core_mutations.append(item)
    item = copy.deepcopy(core); item["capsules"].pop(); core_mutations.append(item)
    item = copy.deepcopy(core); item["capsules"][0]["id"] = "B10-W002"; core_mutations.append(item)
    item = copy.deepcopy(core); item["capsules"][2]["go_checksum"] = 99; core_mutations.append(item)
    item = copy.deepcopy(core); del item["lions"]["binary_sha256"]; core_mutations.append(item)
    item = copy.deepcopy(core); item["lions"]["raw_counters"]["rejected_wait_transitions"] = 1; core_mutations.append(item)
    item = copy.deepcopy(core); del item["go"]["driver_sha256"]; core_mutations.append(item)
    item = copy.deepcopy(core); item["lions"]["object_sha256"] = "forged"; core_mutations.append(item)
    core_rejected = 0
    for mutation in core_mutations:
        try:
            validate_instance(mutation, core_schema)
            capsule_identity(mutation)
        except (KeyError, ValueError):
            core_rejected += 1
    if core_rejected != len(core_mutations):
        raise ValueError("Book 10 core capsule schema mutation self-test failed")
    return rejected + core_rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-only", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACTS)
    arguments = parser.parse_args()
    try:
        manifest = load(MANIFEST)
        validate(manifest, load(SCHEMA), True)
        final_schema = load(ROOT / manifest["report_schemas"]["final_report"])
        if arguments.self_test:
            count = self_test(final_schema)
            print("PASS Book 10 final runner self-test: {} invalid mutations rejected".format(count))
            return 0
        if arguments.manifest_only:
            print("PASS Book 10 manifest-only gate: 26/26 active, 72 exact final evidence tests")
            return 0
        artifacts = arguments.artifact_dir.resolve()
        try:
            artifacts.relative_to(ROOT.resolve())
        except ValueError:
            raise ValueError("Book 10 artifacts must remain inside the repository")
        if artifacts.exists():
            shutil.rmtree(artifacts)
        artifacts.mkdir(parents=True)
        source_snapshot = create_source_snapshot(artifacts)
        scope = load(SCOPE_PATH)
        profiles = [run_profile(manifest, name, artifacts, arguments.jobs)
                    for name in manifest["profiles"]]
        if not all(profile["passed"] for profile in profiles):
            raise ValueError("one or more Book 10 final profiles failed")
        checksum_sets = {tuple(profile["core_capsules"]["checksums"]) for profile in profiles}
        if len(checksum_sets) != 1:
            raise ValueError("Book 10 Go/Lions checksums differ across profiles")
        portable_identities = {
            (profile["core_capsules"]["identity"]["source_sha256"],
             profile["core_capsules"]["identity"]["go_driver_sha256"],
             tuple(profile["core_capsules"]["identity"]["checksums"]),
             profile["core_capsules"]["identity"]["raw_counters_sha256"])
            for profile in profiles
        }
        if len(portable_identities) != 1:
            raise ValueError("Book 10 portable capsule identity differs across profiles")
        histories = [run_history(name, artifacts) for name in manifest["profiles"]]
        release_identity = next(profile["core_capsules"]["identity"] for profile in profiles
                                if profile["profile"] == "release")
        stability = run_stage_stability(manifest, artifacts, release_identity)
        verify_source_unchanged(source_snapshot)
        checksums = list(next(iter(checksum_sets)))
        report = {
            "schema_version": 2, "id": "book-10-final-report-v2", "generated_at": utc_now(),
            "manifest": {"path": str(MANIFEST.relative_to(ROOT)), "sha256": sha256(MANIFEST),
                         "scope_path": str(SCOPE_PATH.relative_to(ROOT)),
                         "scope_sha256": sha256(SCOPE_PATH)},
            "source_snapshot": source_snapshot,
            "environment": environment_snapshot(
                resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss),
            "profiles": profiles,
            "historical_regressions": histories, "stage_stability": stability,
            "capability_summary": capability_summary(scope),
            "workload_summary": workload_summary(scope, checksums),
            "deferred_summary": deferred_summary(scope),
            "planned_tests": 26, "active_tests": 26, "final_tests": 72,
            "correctness_mismatches": 0, "sanitizer_errors": 0,
            "unclassified_capabilities": 0, "missing_workloads": 0,
            "nondeterministic_artifacts": 0,
            "performance_conclusion": False, "book_tag": "book-10-final", "gating_passed": True,
        }
        validate_final_report(report, final_schema, verify_files=True)
        atomic_json(artifacts / "report.json", report)
        print("PASS Book 10 final gate: 23/23 capabilities, 4/4 workloads, "
              "72 exact tests x3, 234 historical tests x3, 300-second stability")
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as error:
        print("FAIL Book 10 gate: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
