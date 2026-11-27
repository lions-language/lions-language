#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Generate the ADR-0039 Book 10 capability/workload and stdlib-owner ledger."""

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "quality"))
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config/quality/book-10-inventory.json"
BOOTSTRAP = ROOT / "config/quality/book-10-bootstrap.json"
LEGACY_SCOPE = ROOT / "config/quality/book-10-priority-scope.json"
SCHEMA = ROOT / "config/quality/schemas/book-10-capability-scope-v1.schema.json"
DEFAULT_OUTPUT = ROOT / "config/quality/book-10-capability-scope.json"

INVENTORY_DIGEST = "32195b9389b3c4cbe7456d69c8f205add557bffb180cb3fd4799692cb12198b3"
BOOTSTRAP_DIGEST = "f897667175bae6f93c604775f4625d5f4b59040c4fe92a6027e251bb9ee8db57"
LEGACY_SCOPE_DIGEST = "63dd720a3519528d04149f431ee190937c9939aae1f1772239be9f03d893dd23"

CORE_ROOTS = ("unsafe", "runtime", "sync", "sync/atomic")
NETWORK_ROOTS = ("context", "errors", "net", "net/netip", "syscall", "time")
FILE_ROOTS = (
    "bufio", "bytes", "fmt", "io", "io/fs", "io/ioutil", "os", "path",
    "path/filepath", "strconv", "strings", "unicode", "unicode/utf16", "unicode/utf8",
)

CAPABILITIES = (
    ("B10-C001", "builtin-data", "parameter/result/local/global zero value", "S1", "closed", ("G10-021",)),
    ("B10-C002", "builtin-data", "len and cap over array/slice/string/map/channel", "S1", "closed", ("G10-002", "G10-003")),
    ("B10-C003", "builtin-data", "make and new allocation/status contract", "S1", "closed", ("G10-003", "G10-006")),
    ("B10-C004", "builtin-data", "append and overlap-safe copy", "S2", "closed", ("G10-003", "G10-006", "G10-026", "G10-027")),
    ("B10-C005", "builtin-data", "delete and clear for map and slice", "S3", "closed", ("G10-006", "G10-023")),
    ("B10-C006", "builtin-data", "close panic and recover provider boundary", "S1", "closed", ("G10-003", "G10-006", "G10-024", "G10-025")),
    ("B10-C007", "builtin-data", "array slice and string layout/index/reslice/conversion", "S2", "closed", ("G10-002", "G10-003")),
    ("B10-C008", "builtin-data", "map hash equality lookup insert growth range and iterator", "S3", "closed", ("G10-006", "G10-028", "G10-029")),
    ("B10-C009", "builtin-data", "interface aggregate projection comparison and typed copy", "S2", "closed", ("G10-002", "G10-005", "G10-006", "G10-027")),
    ("B10-C010", "memory", "descriptor provider startup and dynamic-call contract", "S2", "closed", ("G10-005", "G10-006")),
    ("B10-C011", "memory", "allocation fast/slow path and failure status", "S4", "closed", ("G10-003", "G10-006")),
    ("B10-C012", "memory", "stack global and heap root publication", "S4", "closed", ("G10-006", "G10-034")),
    ("B10-C013", "memory", "pointer-bearing typed copy and write barrier", "S4", "closed", ("G10-003", "G10-006", "G10-027")),
    ("B10-C014", "memory", "mark sweep assist and forced collection", "S4", "closed", ("G10-006",)),
    ("B10-C015", "memory", "stack map growth copy and safepoint integration", "S4", "closed", ("G10-006",)),
    ("B10-C016", "memory", "allocation GC heap RSS and stack counter snapshot", "S4", "closed", ("G10-006",)),
    ("B10-C017", "concurrency", "goroutine spawn ready park and exit", "S5", "closed", ("G10-006",)),
    ("B10-C018", "concurrency", "local/global run queue and work stealing", "S5", "closed", ("G10-006",)),
    ("B10-C019", "concurrency", "channel send receive close and wakeup", "S5", "closed", ("G10-006", "G10-025", "G10-030", "G10-031", "G10-032")),
    ("B10-C020", "concurrency", "select readiness fairness and cancellation", "S5", "closed", ("G10-006", "G10-033")),
    ("B10-C021", "concurrency", "mutex and atomic synchronization surface", "S5", "closed", ("G10-006",)),
    ("B10-C022", "concurrency", "cooperative preemption and blocking transition", "S5", "closed", ("G10-006",)),
    ("B10-C023", "concurrency", "lost-wakeup deadlock and misuse diagnostics", "S5", "closed", ("G10-006",)),
)

CAPABILITY_EVIDENCE = {
    "B10-C001": ("stdlib.string-slice-global", "stdlib.internal-runtime-sys-production-probe"),
    "B10-C002": ("stdlib.string-slice-global", "stdlib.channel-production-probe", "book10.slice-06-capsule"),
    "B10-C003": ("stdlib.string-slice-global", "stdlib.map-provider-abi-v1", "book10.slice-06-capsule"),
    "B10-C004": ("stdlib.string-slice-global", "stdlib.slice-clear-provider-abi-v1", "book10.slice-06-capsule"),
    "B10-C005": ("stdlib.string-slice-global", "stdlib.map-provider-abi-v1", "book10.slice-06-capsule"),
    "B10-C006": ("stdlib.panic-production-probe", "stdlib.defer-production-probe", "stdlib.channel-production-probe"),
    "B10-C007": ("stdlib.string-slice-global", "book10.slice-06-capsule"),
    "B10-C008": ("stdlib.map-provider-abi-v1", "stdlib.string-slice-global", "book10.slice-06-capsule"),
    "B10-C009": ("stdlib.descriptor-abi-v1", "stdlib.string-slice-global", "book10.slice-06-capsule"),
    "B10-C010": ("stdlib.descriptor-abi-v1", "stdlib.channel-production-probe", "book07.slice-03d-object-e2e"),
    "B10-C011": ("book07.slice-02b-object-allocation", "book07.slice-02d-runtime-integration", "book10.slice-06-capsule"),
    "B10-C012": ("book07.slice-03c1-gc-metadata", "book07.slice-03c2-llvm-stackmap", "book07.slice-03c3-semantic-section", "stdlib.channel-production-probe"),
    "B10-C013": ("book07.slice-04b-write-barriers", "stdlib.slice-clear-provider-abi-v1", "book10.slice-06-capsule"),
    "B10-C014": ("book07.slice-02c-precise-stw", "book07.slice-04a-incremental-mark", "book07.slice-04c-concurrent-lifecycle", "book07.slice-04d-concurrent-stress"),
    "B10-C015": ("book07.slice-05c-stack-adjustment", "book07.slice-05d1-safepoint-coordinator", "book07.slice-05d2-stack-integration"),
    "B10-C016": ("book07.conformance", "book10.slice-06-capsule"),
    "B10-C017": ("book08.slice-01b-scheduler-registry", "book08.slice-02b-goroutine-execution", "book10.slice-06-capsule"),
    "B10-C018": ("book08.slice-01c-run-queues", "book08.slice-02d-mn-stress", "book08.conformance"),
    "B10-C019": ("stdlib.channel-provider-abi-v1", "stdlib.channel-production-probe", "book08.slice-04-channel-select", "book10.slice-06-capsule"),
    "B10-C020": ("stdlib.channel-select-mir-provider-v1", "stdlib.channel-select-production-probe", "book08.slice-04-channel-select", "book10.slice-06-capsule"),
    "B10-C021": ("book08.slice-03-park-sync", "book08.conformance", "book10.slice-06-capsule"),
    "B10-C022": ("book08.slice-06-preemption-diagnostics", "book08.slice-02d-mn-stress"),
    "B10-C023": ("stdlib.map-provider-abi-v1", "book08.slice-06-preemption-diagnostics", "book08.conformance"),
}

WORKLOADS = (
    ("B10-W001", "slice", ("B10-C001", "B10-C002", "B10-C003", "B10-C004", "B10-C007", "B10-C011", "B10-C013")),
    ("B10-W002", "map", ("B10-C001", "B10-C002", "B10-C003", "B10-C005", "B10-C008", "B10-C011", "B10-C013")),
    ("B10-W003", "gc", ("B10-C009", "B10-C010", "B10-C011", "B10-C012", "B10-C013", "B10-C014", "B10-C015", "B10-C016")),
    ("B10-W004", "scheduler", ("B10-C017", "B10-C018", "B10-C019", "B10-C020", "B10-C021", "B10-C022", "B10-C023")),
)

TEST_EVIDENCE = (
    ("book10.slice-00-scope", "required-book10", "book-10"),
    ("book10.chapter-00", "required-book10", "book-10"),
    ("book10.scope", "required-book10", "book-10"),
    ("book10.scope-selftest", "required-book10", "book-10"),
    ("book10.inventory", "required-book10", "book-10"),
    ("book10.inventory-selftest", "required-book10", "book-10"),
    ("book10.consumer-v2-selftest", "required-book10", "book-10"),
    ("book10.manifest", "required-book10", "book-10"),
    ("book10.manifest-selftest", "required-book10", "book-10"),
    ("stdlib.inventory-bootstrap-contract-v1", "development-only", "none"),
    ("stdlib.descriptor-abi-v1", "required-book10", "book-10"),
    ("stdlib.go-panic-provider-abi-v1", "required-book10", "book-10"),
    ("stdlib.map-provider-abi-v1", "required-book10", "book-10"),
    ("stdlib.slice-clear-provider-abi-v1", "required-book10", "book-10"),
    ("stdlib.channel-provider-abi-v1", "required-book10", "book-10"),
    ("stdlib.execution-context-provider-abi-v1", "required-book10", "book-10"),
    ("stdlib.language-frame-provider-abi-v1", "required-book10", "book-10"),
    ("stdlib.panic-production-probe", "required-book10", "book-10"),
    ("stdlib.defer-production-probe", "required-book10", "book-10"),
    ("stdlib.frame-unwind-production-probe", "required-book10", "book-10"),
    ("stdlib.channel-production-probe", "required-book10", "book-10"),
    ("stdlib.channel-select-mir-provider-v1", "required-book10", "book-10"),
    ("stdlib.channel-select-production-probe", "required-book10", "book-10"),
    ("stdlib.package-publication-v1", "required-book10", "book-10"),
    ("stdlib.internal-abi-production-probe", "required-book10", "book-10"),
    ("stdlib.encoding-production-probe", "opportunistic-later-book", "book-20"),
    ("stdlib.container-list-production-probe", "opportunistic-later-book", "book-20"),
    ("stdlib.internal-byteorder-production-probe", "required-book10", "book-10"),
    ("stdlib.internal-runtime-math-production-probe", "required-book10", "book-10"),
    ("stdlib.internal-runtime-sys-production-probe", "required-book10", "book-10"),
    ("stdlib.internal-itoa-production-probe", "opportunistic-later-book", "book-12"),
    ("stdlib.internal-godebugs-production-probe", "required-book10", "book-10"),
    ("stdlib.internal-profilerecord-production-probe", "required-book10", "book-10"),
    ("stdlib.internal-coverage-rtcov-production-probe", "required-book10", "book-10"),
    ("stdlib.internal-coverage-uleb128-production-probe", "opportunistic-later-book", "book-21"),
    ("stdlib.internal-coverage-production-probe", "opportunistic-later-book", "book-21"),
    ("stdlib.internal-coverage-calloc-production-probe", "opportunistic-later-book", "book-21"),
    ("stdlib.internal-sanitizer-stubs-production-probe", "required-book10", "book-10"),
    ("stdlib.string-slice-global", "required-book10", "book-10"),
    ("book10.foundation-sdk", "development-only", "none"),
    ("book10.legacy-priority-scope", "development-only", "none"),
    ("book10.slice-01-zero-builtin", "required-book10", "book-10"),
    ("book10.slice-02-slice-string", "required-book10", "book-10"),
    ("book10.slice-03-map", "required-book10", "book-10"),
    ("book10.slice-04-gc-stack", "required-book10", "book-10"),
    ("book10.slice-05-scheduler", "required-book10", "book-10"),
    ("book10.slice-06-capsule", "required-book10", "book-10"),
    ("book10.slice-07-final", "required-book10", "book-10"),
    *(("book10.chapter-{:02d}".format(index), "required-book10", "book-10")
      for index in range(1, 9)),
    ("book10.regression-book01-09", "required-book10", "book-10"),
    ("book10.report", "required-book10", "book-10"),
    *((name, "required-book10", "book-10-inherited") for name in (
        "book07.slice-02b-object-allocation", "book07.slice-02c-precise-stw",
        "book07.slice-02d-runtime-integration", "book07.slice-03c1-gc-metadata",
        "book07.slice-03c2-llvm-stackmap", "book07.slice-03c3-semantic-section",
        "book07.slice-03d-object-e2e", "book07.slice-04a-incremental-mark",
        "book07.slice-04b-write-barriers", "book07.slice-04c-concurrent-lifecycle",
        "book07.slice-04d-concurrent-stress", "book07.slice-05c-stack-adjustment",
        "book07.slice-05d1-safepoint-coordinator", "book07.slice-05d2-stack-integration",
        "book07.conformance", "book08.slice-01b-scheduler-registry",
        "book08.slice-01c-run-queues", "book08.slice-02b-goroutine-execution",
        "book08.slice-02d-mn-stress", "book08.slice-03-park-sync",
        "book08.slice-04-channel-select", "book08.slice-06-preemption-diagnostics",
        "book08.conformance")),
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
        name = pending.pop()
        require(name in packages, "scope root/dependency is absent: " + name)
        if name in reached:
            continue
        reached.add(name)
        pending.extend(packages[name]["normal_dependencies"])
    return reached


def is_book20_public(name):
    prefixes = (
        "compress/", "crypto/", "encoding/", "net/http/", "testing/",
        "text/template/", "database/sql/",
    )
    exact = {
        "compress", "crypto", "encoding", "hash", "hash/adler32", "hash/crc32",
        "hash/crc64", "hash/fnv", "hash/maphash", "html", "html/template", "mime",
        "mime/multipart", "mime/quotedprintable", "net/http", "net/url", "testing",
        "text/template", "container/heap", "container/list", "database/sql",
    }
    return name in exact or name.startswith(prefixes)


def build():
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
    legacy = json.loads(LEGACY_SCOPE.read_text(encoding="utf-8"))
    require(inventory.get("packages_digest") == INVENTORY_DIGEST, "Book 10 inventory digest changed")
    require(bootstrap.get("bootstrap_digest") == BOOTSTRAP_DIGEST, "Book 10 bootstrap digest changed")
    require(legacy.get("scope_digest") == LEGACY_SCOPE_DIGEST and
            legacy.get("status") == "superseded-planning-input/adr-0039" and
            legacy.get("policy", {}).get("book_10_final_authority") is False,
            "legacy priority scope is not fail-closed superseded input")
    packages = {item["import_path"]: item for item in inventory["packages"]}
    require(len(packages) == 345, "Book 10 package owner universe is incomplete")

    core = closure(packages, CORE_ROOTS)
    network = closure(packages, NETWORK_ROOTS)
    files = closure(packages, FILE_ROOTS)
    book16 = closure(packages, ("runtime/cgo",))
    book20_public = {name for name, item in packages.items()
                     if item["required_api_records"] and is_book20_public(name)}
    book20 = closure(packages, book20_public)

    public_owner = {}
    for name, item in packages.items():
        if not item["required_api_records"]:
            continue
        if name in CORE_ROOTS:
            public_owner[name] = "book-10"
        elif name in NETWORK_ROOTS:
            public_owner[name] = "book-12"
        elif name in FILE_ROOTS:
            public_owner[name] = "book-14"
        elif name == "runtime/cgo":
            public_owner[name] = "book-16"
        elif is_book20_public(name):
            public_owner[name] = "book-20"
        else:
            public_owner[name] = "book-21"

    package_records = []
    owner_counts = {owner: 0 for owner in
                    ("book-10", "book-12", "book-14", "book-16", "book-20", "book-21")}
    for name in sorted(packages):
        package = packages[name]
        if package["required_api_records"]:
            owner = public_owner[name]
            role = "public-surface"
        elif name in core:
            owner, role = "book-10", "core-runtime-sdk"
        elif name in network:
            owner, role = "book-12", "transitive-internal"
        elif name in files:
            owner, role = "book-14", "transitive-internal"
        elif name in book16:
            owner, role = "book-16", "native-runtime-boundary"
        elif name in book20:
            owner, role = "book-20", "transitive-internal"
        else:
            owner, role = "book-21", "remaining-ledger"
        owner_counts[owner] += 1
        package_records.append({
            "import_path": name,
            "owner": owner,
            "role": role,
            "required_api_records": package["required_api_records"],
            "provider_requirements": len(package["providers"]),
        })

    provider_counts = inventory["provider_summary"]["by_disposition"]
    require(provider_counts == {
        "deferred/book-16": 32,
        "deferred/book-18": 419,
        "deferred/books-16-and-18": 1,
    }, "Book 16/18 provider routing changed")
    provider_routes = [
        {"disposition": "deferred/book-16", "owner": "book-16", "requirements": 32},
        {"disposition": "deferred/book-18", "owner": "book-18", "requirements": 419},
        {"disposition": "deferred/books-16-and-18", "owner": "books-16-and-18", "requirements": 1},
    ]

    capabilities = [{
        "id": item[0], "group": item[1], "title": item[2], "milestone": item[3],
        "status": item[4], "gap_ids": list(item[5]),
        "evidence_tests": list(CAPABILITY_EVIDENCE[item[0]]),
        "evidence_requirements": ["production-compile", "behavior-and-failure",
                                  "runtime-provider", "capsule-checksum"],
    } for item in CAPABILITIES]
    capsule_source = ROOT / "tests/Stdlib/Inputs/book10_core_capsules.go"
    require(capsule_source.is_file(), "Book 10 frozen capsule source is missing")
    capsule_source_digest = hashlib.sha256(capsule_source.read_bytes()).hexdigest()
    workloads = [{
        "id": item[0], "family": item[1], "owner": "book-11",
        "status": "frozen", "required_capabilities": list(item[2]),
        "evidence_test": "book10.slice-06-capsule",
        "source": "tests/Stdlib/Inputs/book10_core_capsules.go",
        "source_sha256": capsule_source_digest,
        "operation_contract": "book10-core-operations-v2",
        "stdlib_dependency_policy": "forbidden-except-versioned-benchabi",
    } for item in WORKLOADS]
    tests = [{"test": item[0], "classification": item[1], "owner": item[2]}
             for item in TEST_EVIDENCE]
    class_counts = {}
    for item in tests:
        class_counts[item["classification"]] = class_counts.get(item["classification"], 0) + 1

    deferred_owners = [
        {"owner": "book-11", "scope": "formal core runtime comparison", "package_count": 0},
        {"owner": "book-12", "scope": "raw network and netpoll", "package_count": owner_counts["book-12"]},
        {"owner": "book-14", "scope": "file and basic I/O", "package_count": owner_counts["book-14"]},
        {"owner": "book-16", "scope": "cgo Clang FFI and native provider", "package_count": owner_counts["book-16"]},
        {"owner": "book-18", "scope": "assembly directive object and build-mode provider", "package_count": 0},
        {"owner": "book-20", "scope": "service and data standard library", "package_count": owner_counts["book-20"]},
        {"owner": "book-21", "scope": "remaining long-tail standard library", "package_count": owner_counts["book-21"]},
    ]

    fingerprint = {
        "inventory_digest": INVENTORY_DIGEST,
        "bootstrap_digest": BOOTSTRAP_DIGEST,
        "legacy_scope_digest": LEGACY_SCOPE_DIGEST,
        "capabilities": capabilities,
        "workloads": workloads,
        "deferred_owners": deferred_owners,
        "package_owners": package_records,
        "provider_routes": provider_routes,
        "test_evidence": tests,
    }
    result = {
        "schema_version": 1,
        "id": "book-10-capability-scope-v1",
        "status": "final-ready",
        "target": "linux/amd64",
        "go_version": "go1.24.6",
        "completion_quantifier": "capability-workload-closure",
        "performance_conclusion": False,
        "inputs": {
            "inventory_digest": INVENTORY_DIGEST,
            "bootstrap_digest": BOOTSTRAP_DIGEST,
            "legacy_scope_digest": LEGACY_SCOPE_DIGEST,
            "legacy_scope_status": "superseded-planning-input/adr-0039",
        },
        "summary": {
            "required_capabilities": len(capabilities),
            "closed_capabilities": sum(item["status"] == "closed" for item in capabilities),
            "required_workloads": len(workloads),
            "frozen_workloads": sum(item["status"] == "frozen" for item in workloads),
            "inventory_packages": len(package_records),
            "inventory_api_records": sum(item["required_api_records"] for item in package_records),
            "unclassified_packages": 0,
            "unclassified_providers": 0,
            "owner_counts": owner_counts,
            "test_classification_counts": class_counts,
        },
        "required_capabilities": capabilities,
        "workloads": workloads,
        "deferred_owners": deferred_owners,
        "package_owners": package_records,
        "provider_routes": provider_routes,
        "test_evidence": tests,
        "scope_digest": digest(fingerprint),
    }
    validate(result)
    return result


def validate(value):
    require(value["status"] == "final-ready" and
            value["completion_quantifier"] == "capability-workload-closure" and
            value["performance_conclusion"] is False, "Book 10 quantifier or performance policy changed")
    capabilities = value["required_capabilities"]
    require(len(capabilities) == len(CAPABILITIES) and
            [item["id"] for item in capabilities] == [item[0] for item in CAPABILITIES],
            "Book 10 required capability set is not exact")
    require(len({item["id"] for item in capabilities}) == len(capabilities),
            "Book 10 capability ids contain duplicates")
    evidence_names = {item["test"] for item in value["test_evidence"]}
    require(all(item["status"] == "closed" and item["evidence_tests"] and
                set(item["evidence_tests"]).issubset(evidence_names)
                for item in capabilities),
            "Book 10 closed capability lacks registered machine evidence")
    require(value["summary"]["closed_capabilities"] == 23 and
            value["summary"]["frozen_workloads"] == 4,
            "Book 10 closure summary is not final")
    workloads = value["workloads"]
    require([item["family"] for item in workloads] == ["slice", "map", "gc", "scheduler"] and
            all(item["owner"] == "book-11" and item["status"] == "frozen" and
                item["evidence_test"] == "book10.slice-06-capsule" for item in workloads),
            "Book 11 workload handoff is not exact")
    package_records = value["package_owners"]
    require(len(package_records) == 345 and
            [item["import_path"] for item in package_records] ==
            sorted({item["import_path"] for item in package_records}),
            "Book 10 package owners are incomplete or non-canonical")
    allowed_owners = {"book-10", "book-12", "book-14", "book-16", "book-20", "book-21"}
    require(all(item["owner"] in allowed_owners for item in package_records),
            "Book 10 package owner is unclassified")
    require(sum(item["required_api_records"] for item in package_records) == 18911,
            "Book 10 package owner API ledger is incomplete")
    require([item["owner"] for item in value["deferred_owners"]] ==
            ["book-11", "book-12", "book-14", "book-16", "book-18", "book-20", "book-21"],
            "Book 10 deferred owner set is not exact")
    require(value["provider_routes"] == [
        {"disposition": "deferred/book-16", "owner": "book-16", "requirements": 32},
        {"disposition": "deferred/book-18", "owner": "book-18", "requirements": 419},
        {"disposition": "deferred/books-16-and-18", "owner": "books-16-and-18", "requirements": 1},
    ], "Book 16/18 provider routes are not exact")
    tests = value["test_evidence"]
    require([item["test"] for item in tests] == [item[0] for item in TEST_EVIDENCE] and
            len({item["test"] for item in tests}) == len(tests),
            "Book 10 test evidence classification is not exact")
    require(set(item["classification"] for item in tests) ==
            {"required-book10", "opportunistic-later-book", "development-only"},
            "Book 10 evidence classification is incomplete")
    require(value["summary"]["unclassified_packages"] == 0 and
            value["summary"]["unclassified_providers"] == 0,
            "Book 10 owner ledger contains unclassified items")


def self_test(value, schema):
    mutations = []
    item = copy.deepcopy(value); item["status"] = "migration-ready/not-final"; mutations.append(item)
    item = copy.deepcopy(value); item["completion_quantifier"] = "package-count"; mutations.append(item)
    item = copy.deepcopy(value); item["performance_conclusion"] = True; mutations.append(item)
    item = copy.deepcopy(value); item["required_capabilities"].pop(); mutations.append(item)
    item = copy.deepcopy(value); item["required_capabilities"][1]["id"] = "B10-C001"; mutations.append(item)
    item = copy.deepcopy(value); item["required_capabilities"][1]["status"] = "implementing"; mutations.append(item)
    item = copy.deepcopy(value); item["required_capabilities"][1]["evidence_tests"] = ["missing.test"]; mutations.append(item)
    item = copy.deepcopy(value); item["workloads"][0]["owner"] = "book-10"; mutations.append(item)
    item = copy.deepcopy(value); item["workloads"][0]["status"] = "planned/not-frozen"; mutations.append(item)
    item = copy.deepcopy(value); item["workloads"].pop(); mutations.append(item)
    item = copy.deepcopy(value); item["deferred_owners"].pop(); mutations.append(item)
    item = copy.deepcopy(value); item["package_owners"].pop(); mutations.append(item)
    item = copy.deepcopy(value); item["package_owners"][0]["owner"] = "book-11"; mutations.append(item)
    item = copy.deepcopy(value); item["package_owners"][1]["import_path"] = item["package_owners"][0]["import_path"]; mutations.append(item)
    item = copy.deepcopy(value); item["provider_routes"][0]["owner"] = "book-11"; mutations.append(item)
    item = copy.deepcopy(value); item["test_evidence"].pop(); mutations.append(item)
    item = copy.deepcopy(value); item["test_evidence"][0]["classification"] = "closed"; mutations.append(item)
    item = copy.deepcopy(value); item["summary"]["unclassified_packages"] = 1; mutations.append(item)
    item = copy.deepcopy(value); item["scope_digest"] = "0" * 64; mutations.append(item)
    rejected = 0
    for mutation in mutations:
        try:
            validate_instance(mutation, schema)
            validate(mutation)
            if mutation["scope_digest"] != value["scope_digest"]:
                raise ScopeError("scope digest mutation")
        except (ValueError, ScopeError):
            rejected += 1
    require(rejected == len(mutations), "invalid Book 10 capability scope mutation accepted")
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--self-test", action="store_true")
    arguments = parser.parse_args()
    try:
        value = build()
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        validate_instance(value, schema)
        expected = serialized(value)
        output = arguments.output.resolve()
        if arguments.self_test:
            count = self_test(value, schema)
            print("PASS Book 10 capability scope self-test: {} invalid mutations rejected".format(count))
        elif arguments.check:
            require(output.is_file() and output.read_text(encoding="utf-8") == expected,
                    "checked-in Book 10 capability scope is stale")
            print("PASS Book 10 capability scope: 23/23 closed, 4/4 workloads frozen, 345 owners, 0 unclassified")
        else:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(expected, encoding="utf-8")
            print("wrote Book 10 capability scope: " + str(output))
        return 0
    except (OSError, ScopeError, KeyError, json.JSONDecodeError, ValueError) as error:
        print("FAIL Book 10 capability scope: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
