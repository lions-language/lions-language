#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Generate the deterministic 345-package Book 10 bootstrap DAG."""

import argparse
import collections
import copy
import hashlib
import json
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config/quality/book-10-inventory.json"
DEFAULT_OUTPUT = ROOT / "config/quality/book-10-bootstrap.json"
STAGES = (
    "builtin", "internal-abi", "runtime-foundation", "portable-leaf", "os-service",
    "testing-tool",
)
COMPILED_FOUNDATION = {
    "unsafe", "internal/goarch", "internal/goos", "internal/goexperiment",
    "internal/goversion", "internal/unsafeheader",
}
COMPILED_PORTABLE = {
    "container/list": "stdlib.container-list-production-probe",
    "encoding": "stdlib.encoding-production-probe",
    "internal/asan": "stdlib.internal-sanitizer-stubs-production-probe",
    "internal/byteorder": "stdlib.internal-byteorder-production-probe",
    "internal/coverage": "stdlib.internal-coverage-production-probe",
    "internal/coverage/calloc": "stdlib.internal-coverage-calloc-production-probe",
    "internal/coverage/rtcov": "stdlib.internal-coverage-rtcov-production-probe",
    "internal/coverage/uleb128": "stdlib.internal-coverage-uleb128-production-probe",
    "internal/godebugs": "stdlib.internal-godebugs-production-probe",
    "internal/itoa": "stdlib.internal-itoa-production-probe",
    "internal/msan": "stdlib.internal-sanitizer-stubs-production-probe",
    "internal/profilerecord": "stdlib.internal-profilerecord-production-probe",
    "internal/runtime/math": "stdlib.internal-runtime-math-production-probe",
}
PORTABLE_BODY_BUILT = set()


class BootstrapError(ValueError):
    pass


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest_value(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def encoded_field(name, value):
    return "{}={}:{}\n".format(name, len(value.encode("utf-8")), value)


def provider_set_digest(providers):
    text = "lions-stdlib-provider-set-v1\nprovider-count={}\n".format(len(providers))
    for provider in providers:
        text += encoded_field("kind", provider["kind"])
        text += encoded_field("disposition", provider["disposition"])
        text += encoded_field("source", provider["source"])
        text += encoded_field("owner", provider["owner"])
        text += encoded_field("issue", provider["issue"])
        text += encoded_field("reason", provider["reason"])
        text += "rerun-count={}\n".format(len(provider["rerun_packages"]))
        for package in provider["rerun_packages"]:
            text += encoded_field("rerun", package)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def require(condition, message):
    if not condition:
        raise BootstrapError(message)


def base_stage(package):
    if package == "unsafe":
        return 0
    if (package in {"internal/abi", "internal/goarch", "internal/goos", "internal/cpu",
                    "internal/goexperiment", "internal/goversion"} or
            package.startswith("internal/runtime/")):
        return 1
    if package == "runtime" or package.startswith("runtime/"):
        return 2
    if (package in {"context", "time", "syscall", "os", "net"} or
            package.startswith(("os/", "net/", "internal/poll", "internal/syscall/"))):
        return 4
    if (package == "testing" or package.startswith(("testing/", "debug/", "go/")) or
            package in {"plugin"}):
        return 5
    return 3


def topological_order(packages):
    indegree = {name: len(record["normal_dependencies"]) for name, record in packages.items()}
    dependents = {name: [] for name in packages}
    for name, record in packages.items():
        for dependency in record["normal_dependencies"]:
            require(dependency in packages, name + " imports unknown package " + dependency)
            dependents[dependency].append(name)
    ready = sorted(name for name, degree in indegree.items() if degree == 0)
    result = []
    while ready:
        name = ready.pop(0)
        result.append(name)
        for dependent in sorted(dependents[name]):
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                ready.append(dependent)
                ready.sort()
    require(len(result) == len(packages), "standard-library bootstrap dependency cycle")
    return result


def build():
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    require(inventory.get("packages_digest") ==
            "32195b9389b3c4cbe7456d69c8f205add557bffb180cb3fd4799692cb12198b3",
            "Book 10 inventory digest changed")
    package_records = inventory.get("packages")
    require(isinstance(package_records, list) and len(package_records) == 345,
            "Book 10 package inventory is incomplete")
    packages = {record["import_path"]: record for record in package_records}
    require(len(packages) == 345, "Book 10 package inventory has duplicates")
    order = topological_order(packages)
    stage_by_package = {}
    records = []
    for ordinal, name in enumerate(order):
        package = packages[name]
        stage = base_stage(name)
        if package["normal_dependencies"]:
            stage = max(stage, max(stage_by_package[dependency]
                                   for dependency in package["normal_dependencies"]))
        stage_by_package[name] = stage
        providers = package["providers"]
        dispositions = sorted(set(item["disposition"] for item in providers))
        status = ("foundation-compiled" if name in COMPILED_FOUNDATION else
                  "portable-compiled" if name in COMPILED_PORTABLE else
                  "portable-body-built/provider-deferred" if name in PORTABLE_BODY_BUILT else
                  "provider-deferred" if providers else "planned/book-10")
        evidence_id = ("book10.foundation-sdk" if name in COMPILED_FOUNDATION else
                       COMPILED_PORTABLE[name] if name in COMPILED_PORTABLE else
                       "stdlib.internal-abi-production-probe"
                       if name in PORTABLE_BODY_BUILT else "")
        records.append({
            "ordinal": ordinal,
            "import_path": name,
            "stage": STAGES[stage],
            "dependencies": package["normal_dependencies"],
            "provider_dispositions": dispositions,
            "provider_count": len(providers),
            "provider_set_digest": provider_set_digest(providers),
            "status": status,
            "evidence_id": evidence_id,
            "archive_built": (name in COMPILED_FOUNDATION or
                              name in COMPILED_PORTABLE or name in PORTABLE_BODY_BUILT),
            "sdk_publishable": name in COMPILED_FOUNDATION or name in COMPILED_PORTABLE,
        })
    stage_counts = collections.Counter(record["stage"] for record in records)
    status_counts = collections.Counter(record["status"] for record in records)
    fingerprint = [{key: record[key] for key in (
        "ordinal", "import_path", "stage", "dependencies", "provider_dispositions",
        "provider_count", "provider_set_digest", "status", "evidence_id",
        "archive_built", "sdk_publishable"
    )} for record in records]
    result = {
        "schema_version": 1,
        "id": "book-10-go1.24.6-bootstrap-v1",
        "inventory_digest": inventory["packages_digest"],
        "target": "linux/amd64",
        "package_count": len(records),
        "stage_order": list(STAGES),
        "stage_counts": dict(sorted(stage_counts.items())),
        "status_counts": dict(sorted(status_counts.items())),
        "unclassified_packages": 0,
        "bootstrap_digest": digest_value(fingerprint),
        "packages": records,
    }
    validate(result)
    return result


def validate(value):
    require(set(value) == {
        "schema_version", "id", "inventory_digest", "target", "package_count",
        "stage_order", "stage_counts", "status_counts", "unclassified_packages",
        "bootstrap_digest", "packages",
    }, "bootstrap fields are not exact")
    require(value["schema_version"] == 1 and value["id"] == "book-10-go1.24.6-bootstrap-v1",
            "unsupported bootstrap schema or id")
    require(value["inventory_digest"] ==
            "32195b9389b3c4cbe7456d69c8f205add557bffb180cb3fd4799692cb12198b3" and
            value["target"] == "linux/amd64", "bootstrap baseline changed")
    require(value["package_count"] == 345 and len(value["packages"]) == 345,
            "bootstrap package quantifier changed")
    require(value["stage_order"] == list(STAGES), "bootstrap stage order changed")
    require(value["unclassified_packages"] == 0, "bootstrap has unclassified packages")
    packages = value["packages"]
    names = [record["import_path"] for record in packages]
    require(len(set(names)) == 345, "bootstrap has duplicate packages")
    positions = {name: index for index, name in enumerate(names)}
    stages = {name: STAGES.index(record["stage"]) for name, record in zip(names, packages)}
    compiled = set()
    compiled_portable = set()
    portable_body = set()
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    inventory_packages = {record["import_path"]: record for record in inventory["packages"]}
    for index, record in enumerate(packages):
        require(set(record) == {
            "ordinal", "import_path", "stage", "dependencies", "provider_dispositions",
            "provider_count", "provider_set_digest", "status", "evidence_id",
            "archive_built", "sdk_publishable"
        }, "bootstrap package fields are not exact")
        require(record["ordinal"] == index, "bootstrap ordinal is not canonical")
        require(record["dependencies"] == sorted(set(record["dependencies"])),
                "bootstrap dependencies are not canonical")
        require(record["provider_dispositions"] == sorted(set(record["provider_dispositions"])),
                "bootstrap provider dispositions are not canonical")
        inventory_package = inventory_packages[record["import_path"]]
        providers = inventory_package["providers"]
        require(record["provider_count"] == len(providers) and
                record["provider_set_digest"] == provider_set_digest(providers),
                "bootstrap provider set count or digest mismatch")
        require(record["status"] in (
            "foundation-compiled", "provider-deferred", "planned/book-10",
            "portable-body-built/provider-deferred", "portable-compiled"
        ), "unknown bootstrap status")
        if record["status"] == "foundation-compiled":
            compiled.add(record["import_path"])
        if record["status"] == "portable-body-built/provider-deferred":
            portable_body.add(record["import_path"])
        if record["status"] == "portable-compiled":
            compiled_portable.add(record["import_path"])
        expected_status = ("foundation-compiled"
                           if record["import_path"] in COMPILED_FOUNDATION else
                           "portable-compiled"
                           if record["import_path"] in COMPILED_PORTABLE else
                           "portable-body-built/provider-deferred"
                           if record["import_path"] in PORTABLE_BODY_BUILT else
                           "provider-deferred" if providers else "planned/book-10")
        expected_evidence = ("book10.foundation-sdk"
                             if record["import_path"] in COMPILED_FOUNDATION else
                             COMPILED_PORTABLE[record["import_path"]]
                             if record["import_path"] in COMPILED_PORTABLE else
                             "stdlib.internal-abi-production-probe"
                             if record["import_path"] in PORTABLE_BODY_BUILT else "")
        require(record["status"] == expected_status and
                record["evidence_id"] == expected_evidence and
                record["archive_built"] ==
                (record["import_path"] in COMPILED_FOUNDATION or
                 record["import_path"] in COMPILED_PORTABLE or
                 record["import_path"] in PORTABLE_BODY_BUILT) and
                record["sdk_publishable"] ==
                (record["import_path"] in COMPILED_FOUNDATION or
                 record["import_path"] in COMPILED_PORTABLE),
                "bootstrap publication state is incomplete or contradictory")
        for dependency in record["dependencies"]:
            require(dependency in positions and positions[dependency] < index,
                    "bootstrap dependency is missing or ordered after its consumer")
            require(stages[dependency] <= stages[record["import_path"]],
                    "bootstrap package depends on a later stage")
    require(compiled == COMPILED_FOUNDATION, "foundation compiled set changed")
    require(compiled_portable == set(COMPILED_PORTABLE), "portable compiled set changed")
    require(portable_body == PORTABLE_BODY_BUILT,
            "portable-body-built provider-deferred set changed")
    require(sum(value["stage_counts"].values()) == 345 and
            sum(value["status_counts"].values()) == 345,
            "bootstrap count summary is inconsistent")
    fingerprint = [{key: record[key] for key in (
        "ordinal", "import_path", "stage", "dependencies", "provider_dispositions",
        "provider_count", "provider_set_digest", "status", "evidence_id",
        "archive_built", "sdk_publishable"
    )} for record in packages]
    require(value["bootstrap_digest"] == digest_value(fingerprint),
            "bootstrap digest mismatch")


def self_test(value):
    mutations = []
    item = copy.deepcopy(value); item["schema_version"] = 99; mutations.append(item)
    item = copy.deepcopy(value); item["inventory_digest"] = "0" * 64; mutations.append(item)
    item = copy.deepcopy(value); item["package_count"] -= 1; mutations.append(item)
    item = copy.deepcopy(value); item["packages"].pop(); mutations.append(item)
    item = copy.deepcopy(value); item["packages"].append(copy.deepcopy(item["packages"][0])); mutations.append(item)
    item = copy.deepcopy(value); item["packages"][0]["ordinal"] = 1; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][1]["dependencies"] = ["missing"]; mutations.append(item)
    dependent = next(index for index, record in enumerate(value["packages"])
                     if record["dependencies"])
    item = copy.deepcopy(value); item["packages"][dependent]["dependencies"].append(
        item["packages"][dependent]["dependencies"][0]); mutations.append(item)
    item = copy.deepcopy(value); item["packages"][dependent]["stage"] = "builtin"; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][0]["status"] = "complete"; mutations.append(item)
    internal_abi = next(index for index, record in enumerate(value["packages"])
                        if record["import_path"] == "internal/abi")
    item = copy.deepcopy(value); item["packages"][internal_abi]["provider_count"] -= 1; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_abi]["provider_set_digest"] = "0" * 64; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_abi]["evidence_id"] = "unexpected"; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_abi]["archive_built"] = True; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_abi]["sdk_publishable"] = True; mutations.append(item)
    internal_byteorder = next(index for index, record in enumerate(value["packages"])
                              if record["import_path"] == "internal/byteorder")
    item = copy.deepcopy(value); item["packages"][internal_byteorder]["status"] = "planned/book-10"; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_byteorder]["evidence_id"] = ""; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_byteorder]["archive_built"] = False; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_byteorder]["sdk_publishable"] = False; mutations.append(item)
    internal_godebugs = next(index for index, record in enumerate(value["packages"])
                              if record["import_path"] == "internal/godebugs")
    item = copy.deepcopy(value); item["packages"][internal_godebugs]["status"] = "planned/book-10"; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_godebugs]["evidence_id"] = ""; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_godebugs]["archive_built"] = False; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_godebugs]["sdk_publishable"] = False; mutations.append(item)
    internal_profilerecord = next(
        index for index, record in enumerate(value["packages"])
        if record["import_path"] == "internal/profilerecord")
    item = copy.deepcopy(value); item["packages"][internal_profilerecord]["status"] = "planned/book-10"; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_profilerecord]["evidence_id"] = ""; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_profilerecord]["archive_built"] = False; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][internal_profilerecord]["sdk_publishable"] = False; mutations.append(item)
    item = copy.deepcopy(value); item["unclassified_packages"] = 1; mutations.append(item)
    item = copy.deepcopy(value); item["bootstrap_digest"] = "0" * 64; mutations.append(item)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation)
        except BootstrapError:
            rejected += 1
    require(rejected == len(mutations), "invalid bootstrap mutation accepted")
    return rejected


def serialized(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=str(path.parent),
                                         prefix=path.name + ".", suffix=".tmp",
                                         delete=False) as stream:
            stream.write(text)
            temporary = Path(stream.name)
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--self-test", action="store_true")
    arguments = parser.parse_args()
    try:
        value = build()
        if arguments.self_test:
            count = self_test(value)
            print("PASS Book 10 bootstrap self-test: {} invalid mutations rejected".format(count))
        elif arguments.check:
            require(arguments.output.is_file() and
                    arguments.output.read_text(encoding="utf-8") == serialized(value),
                    "Book 10 bootstrap inventory is missing or stale")
            print("PASS Book 10 bootstrap graph: 345 packages, 6 stages, 6 foundation compiled, 13 portable compiled, 85 provider deferred")
        else:
            write(arguments.output, serialized(value))
            print("wrote Book 10 bootstrap graph: " + str(arguments.output))
        return 0
    except (BootstrapError, OSError, KeyError, json.JSONDecodeError) as error:
        print("FAIL Book 10 bootstrap graph: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
