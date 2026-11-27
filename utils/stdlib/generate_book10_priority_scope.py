#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Reproduce the superseded ADR-0038 Book 10 package split."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "quality"))
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config" / "quality" / "book-10-inventory.json"
BOOTSTRAP = ROOT / "config" / "quality" / "book-10-bootstrap.json"
SCHEMA = ROOT / "config" / "quality" / "schemas" / "book-10-priority-scope-v1.schema.json"
DEFAULT_OUTPUT = ROOT / "config" / "quality" / "book-10-priority-scope.json"

ROOT_GROUPS = (
    (
        "compiler-runtime-bootstrap",
        "Compiler/runtime/descriptor bootstrap and observable language semantics.",
        ("same-source-language-codegen", "object-model", "allocation-gc-stack"),
        (
            "unsafe", "internal/abi", "internal/goarch", "internal/goos",
            "internal/goexperiment", "internal/goversion", "internal/unsafeheader",
            "runtime", "reflect", "errors",
        ),
    ),
    (
        "core-runtime-api",
        "Common synchronization, cancellation, time, and arithmetic APIs.",
        ("goroutine-channel-select-synchronization-timer",),
        ("sync", "sync/atomic", "time", "context", "math", "math/bits"),
    ),
    (
        "portable-core",
        "Allocation-sensitive text, collection, ordering, and regexp algorithms.",
        ("language-codegen", "portable-algorithm-differential"),
        (
            "bytes", "strings", "strconv", "unicode", "unicode/utf8", "unicode/utf16",
            "cmp", "iter", "slices", "maps", "sort", "container/heap",
            "container/list", "regexp", "regexp/syntax",
        ),
    ),
    (
        "cli-file-data",
        "Representative CLI, buffered file, path, JSON, and checksum workloads.",
        ("cli-json-transform", "concurrent-file-crc32"),
        (
            "io", "io/fs", "bufio", "fmt", "flag", "log", "path", "path/filepath",
            "os", "os/exec", "os/signal", "encoding", "encoding/base64",
            "encoding/binary", "encoding/hex", "encoding/json", "hash", "hash/crc32",
        ),
    ),
    (
        "raw-network",
        "Raw TCP correctness and throughput without pulling the HTTP/TLS long tail.",
        ("tcp-request-response",),
        ("net", "net/netip"),
    ),
    (
        "test-benchmark",
        "Go-shaped unit/benchmark execution and correctness-before-performance harnessing.",
        ("package-test", "package-benchmark"),
        ("testing",),
    ),
)


class ScopeError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ScopeError(message)


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def serialized(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def closure(packages, roots):
    reached = set()
    pending = list(roots)
    while pending:
        package = pending.pop()
        require(package in packages, "priority root/dependency is absent: " + package)
        if package in reached:
            continue
        reached.add(package)
        pending.extend(packages[package]["normal_dependencies"])
    return reached


def deferred_class(package):
    if package.startswith(("internal/", "vendor/")):
        return "transitive-internal-for-deferred-root"
    if package.startswith(("go/", "debug/")) or package in {
            "plugin", "embed", "runtime/cgo", "runtime/coverage", "runtime/metrics",
            "runtime/pprof", "runtime/trace", "runtime/debug"}:
        return "tooling-debug-observability"
    if package.startswith("crypto/") or package == "crypto":
        return "crypto-tls-security-long-tail"
    if package.startswith("net/") or package == "expvar":
        return "high-level-network-service"
    if package.startswith(("archive/", "compress/", "image/", "mime/", "html/",
                           "text/")) or package in {"html", "image", "mime"}:
        return "archive-media-template-format"
    if package.startswith(("encoding/", "hash/", "testing/")):
        return "supplementary-format-test-helper"
    if package.startswith("database/"):
        return "database-integration-post-performance"
    return "niche-or-not-in-frozen-comparison-workloads"


def build():
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
    require(inventory.get("packages_digest") ==
            "32195b9389b3c4cbe7456d69c8f205add557bffb180cb3fd4799692cb12198b3",
            "Book 10 inventory digest changed")
    require(isinstance(bootstrap.get("bootstrap_digest"), str) and
            len(bootstrap["bootstrap_digest"]) == 64,
            "Book 10 bootstrap digest is malformed")
    packages = {item["import_path"]: item for item in inventory["packages"]}
    publications = {item["import_path"]: item for item in bootstrap["packages"]}
    require(len(packages) == 345 and set(packages) == set(publications),
            "Book 10 package/bootstrap universe is incomplete")

    direct_groups = {name: [] for name in packages}
    reached_groups = {name: [] for name in packages}
    group_records = []
    essential = set()
    roots = set()
    for group_id, purpose, workloads, group_roots in ROOT_GROUPS:
        require(len(group_roots) == len(set(group_roots)), group_id + " has duplicate roots")
        group_closure = closure(packages, group_roots)
        introduced = group_closure - essential
        essential.update(group_closure)
        roots.update(group_roots)
        for package in group_roots:
            direct_groups[package].append(group_id)
        for package in group_closure:
            reached_groups[package].append(group_id)
        group_records.append({
            "id": group_id,
            "purpose": purpose,
            "comparison_workloads": list(workloads),
            "root_count": len(group_roots),
            "roots": list(group_roots),
            "closure_count": len(group_closure),
            "introduced_count": len(introduced),
        })

    deferred = set(packages) - essential
    require(len(roots) == 52 and len(essential) == 92 and len(deferred) == 253,
            "Book 10 priority split count changed")
    for package in essential:
        require(set(packages[package]["normal_dependencies"]).issubset(essential),
                package + " escapes the pre-performance dependency closure")

    required_records = []
    deferred_records = []
    for name in sorted(essential):
        package = packages[name]
        required_records.append({
            "import_path": name,
            "direct_root_groups": sorted(direct_groups[name]),
            "reached_from_groups": sorted(reached_groups[name]),
            "dependencies": package["normal_dependencies"],
            "provider_count": len(package["providers"]),
            "required_api_records": package["required_api_records"],
        })
    for name in sorted(deferred):
        package = packages[name]
        deferred_records.append({
            "import_path": name,
            "class": deferred_class(name),
            "provider_count": len(package["providers"]),
            "required_api_records": package["required_api_records"],
        })

    published_outside_required = sorted(
        name for name in deferred if publications[name]["sdk_publishable"])
    require(published_outside_required == [
        "internal/coverage", "internal/coverage/calloc", "internal/coverage/uleb128"],
        "opportunistic completed package set changed")
    summary = {
        "inventory_packages": 345,
        "root_packages": len(roots),
        "pre_performance_required_packages": len(essential),
        "pre_performance_required_public_packages": sum(
            packages[name]["required_api_records"] > 0 for name in essential),
        "pre_performance_required_api_records": sum(
            packages[name]["required_api_records"] for name in essential),
        "pre_performance_provider_requirements": sum(
            len(packages[name]["providers"]) for name in essential),
        "deferred_packages": len(deferred),
        "deferred_public_packages": sum(
            packages[name]["required_api_records"] > 0 for name in deferred),
        "deferred_api_records": sum(
            packages[name]["required_api_records"] for name in deferred),
        "deferred_provider_requirements": sum(
            len(packages[name]["providers"]) for name in deferred),
    }
    require(summary == {
        "inventory_packages": 345,
        "root_packages": 52,
        "pre_performance_required_packages": 92,
        "pre_performance_required_public_packages": 51,
        "pre_performance_required_api_records": 8051,
        "pre_performance_provider_requirements": 339,
        "deferred_packages": 253,
        "deferred_public_packages": 118,
        "deferred_api_records": 10860,
        "deferred_provider_requirements": 113,
    }, "Book 10 priority summary changed")

    fingerprint = {
        "inventory_digest": inventory["packages_digest"],
        "root_groups": group_records,
        "required_packages": required_records,
        "deferred_packages": deferred_records,
        "policy": "pre-performance-essential-v1",
    }
    result = {
        "schema_version": 1,
        "id": "book-10-priority-scope-v1",
        "status": "superseded-planning-input/adr-0039",
        "target": "linux/amd64",
        "go_version": "go1.24.6",
        "inventory_digest": inventory["packages_digest"],
        "bootstrap_digest": bootstrap["bootstrap_digest"],
        "policy": {
            "book_10_final_authority": False,
            "pre_performance_scope": "dependency closure of frozen roots/workloads",
            "same_source_core_stdlib_dependency": "forbidden-except-benchabi-adapter",
            "provider_ownership": "Book 11 cgo and Book 12 assembly/directives remain unchanged",
            "deferred_resume_after": "first accepted Book 10 same-source Go/Lions comparison",
            "release_requires_deferred_reconciliation": True,
            "unclassified_packages_allowed": 0,
        },
        "summary": summary,
        "root_groups": group_records,
        "required_packages": required_records,
        "deferred_packages": deferred_records,
        "progress_snapshot": {
            "bootstrap_digest": bootstrap["bootstrap_digest"],
            "sdk_publishable_required_packages": sum(
                publications[name]["sdk_publishable"] for name in essential),
            "published_outside_required": published_outside_required,
        },
        "scope_digest": digest(fingerprint),
    }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    try:
        value = build()
        validate_instance(value, json.loads(SCHEMA.read_text(encoding="utf-8")))
        expected = serialized(value)
        output = arguments.output.resolve()
        if arguments.check:
            require(output.is_file() and output.read_text(encoding="utf-8") == expected,
                    "checked-in Book 10 priority scope is stale")
            print("PASS Book 10 legacy priority scope: superseded, 52 roots -> 92/253 historical split")
            return 0
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(expected, encoding="utf-8")
        print("wrote superseded Book 10 priority scope: " + str(output))
        return 0
    except (OSError, ScopeError, KeyError, json.JSONDecodeError) as error:
        print("FAIL Book 10 priority scope: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
