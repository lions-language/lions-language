#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Generate the locked Book 10 package/API/source/provider inventory."""

import argparse
import collections
import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
COMPATIBILITY_GENERATOR = ROOT / "utils/compatibility/generate_go_inventory.py"
FROZEN_INVENTORY = ROOT / "docs/compatibility/inventory/go1.24.6-linux-amd64.json"
DEFAULT_OUTPUT = ROOT / "config/quality/book-10-inventory.json"
SCRATCH_ROOT = ROOT / "out/tmp/book10-inventory"
SCHEMA_VERSION = 1

spec = importlib.util.spec_from_file_location("lions_go_inventory", str(COMPATIBILITY_GENERATOR))
compat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compat)

GO_LIST_FIELDS = (
    "GoFiles", "CgoFiles", "TestGoFiles", "XTestGoFiles", "IgnoredGoFiles",
    "IgnoredOtherFiles", "CFiles", "CXXFiles", "MFiles", "HFiles", "FFiles",
    "SFiles", "SwigFiles", "SwigCXXFiles", "SysoFiles", "EmbedFiles",
    "TestEmbedFiles", "XTestEmbedFiles",
)
CGO_PROVIDER_FIELDS = (
    "CgoFiles", "CFiles", "CXXFiles", "MFiles", "HFiles", "FFiles",
    "SwigFiles", "SwigCXXFiles",
)
DIRECTIVE_PROVIDER = re.compile(
    r"^\s*//go:(linkname|noescape|nocheckptr|noinline|nointerface|norace|nosplit|"
    r"nowritebarrier|nowritebarrierrec|registerparams|systemstack|uintptrescapes|"
    r"uintptrkeepalive|yeswritebarrierrec)\b",
    re.MULTILINE,
)


class Book10InventoryError(ValueError):
    pass


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest_value(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def decode_json_stream(text):
    decoder = json.JSONDecoder()
    values = []
    offset = 0
    while offset < len(text):
        while offset < len(text) and text[offset].isspace():
            offset += 1
        if offset == len(text):
            break
        value, offset = decoder.raw_decode(text, offset)
        values.append(value)
    return values


def run_go_list(go_root, go_binary, policy, cgo_enabled, cache):
    environment = compat.fixed_go_environment(
        go_root, policy, cgo_enabled=cgo_enabled, cache=cache
    )
    output = compat.run(
        [go_binary, "list", "-json", "std"], environment=environment, cwd=go_root / "src"
    )
    packages = decode_json_stream(output)
    result = {}
    for package in packages:
        import_path = package.get("ImportPath")
        if not isinstance(import_path, str) or not import_path or not package.get("Standard"):
            raise Book10InventoryError("go list returned a non-standard or invalid package")
        if import_path in result:
            raise Book10InventoryError("go list returned duplicate package: " + import_path)
        if package.get("Incomplete") or package.get("Error"):
            raise Book10InventoryError("go list returned incomplete package: " + import_path)
        result[import_path] = package
    return result


def package_relative_source(go_root, package, filename):
    directory = Path(package["Dir"]).resolve()
    try:
        directory_relative = directory.relative_to(go_root.resolve()).as_posix()
    except ValueError:
        raise Book10InventoryError("go list package directory escapes fixed GOROOT")
    source = Path(directory_relative, filename).as_posix()
    if not source.startswith("src/") or "/../" in "/" + source + "/":
        raise Book10InventoryError("invalid package source path: " + source)
    path = go_root / source
    if not path.is_file():
        raise Book10InventoryError("go list selected missing source: " + source)
    return source


def source_records(go_root, package_by_mode):
    records = {}
    for mode, package in sorted(package_by_mode.items()):
        for field in GO_LIST_FIELDS:
            for filename in package.get(field, []):
                source = package_relative_source(go_root, package, filename)
                record = records.setdefault(source, {
                    "path": source,
                    "sha256": sha256_file(go_root / source),
                    "selections": [],
                })
                selection = "cgo={}:{}".format(mode, field)
                if selection in record["selections"]:
                    raise Book10InventoryError("duplicate source selection: " + selection)
                record["selections"].append(selection)
    for record in records.values():
        record["selections"].sort()
    return [records[path] for path in sorted(records)]


def union_field(go_root, package_by_mode, fields):
    paths = set()
    for package in package_by_mode.values():
        for field in fields:
            for filename in package.get(field, []):
                paths.add(package_relative_source(go_root, package, filename))
    return sorted(paths)


def provider_record(kind, disposition, source, owner, issue, reason, import_path):
    return {
        "kind": kind,
        "disposition": disposition,
        "source": source,
        "owner": owner,
        "issue": issue,
        "reason": reason,
        "rerun_packages": [import_path],
    }


def provider_records(go_root, import_path, package_by_mode):
    providers = []
    for source in union_field(go_root, package_by_mode, CGO_PROVIDER_FIELDS):
        providers.append(provider_record(
            "cgo", "deferred/book-16", source, "book-16", "R10-PROVIDER-CGO",
            "selected source requires the Book 16 cgo/Clang provider", import_path,
        ))
    for source in union_field(go_root, package_by_mode, ("SFiles",)):
        if source.endswith(".S"):
            providers.append(provider_record(
                "cgo-assembly", "deferred/books-16-and-18", source,
                "books-16-and-18", "R10-PROVIDER-CGO-ASSEMBLY",
                "selected preprocessed assembly requires the Book 16/18 provider",
                import_path,
            ))
        else:
            providers.append(provider_record(
                "go-assembly", "deferred/book-18", source, "book-18",
                "R10-PROVIDER-GO-ASSEMBLY",
                "selected Go assembly requires the Book 18 provider or a Book 10 fallback",
                import_path,
            ))
    for source in union_field(go_root, package_by_mode, ("SysoFiles",)):
        providers.append(provider_record(
            "system-object", "deferred/book-18", source, "book-18",
            "R10-PROVIDER-SYSO", "selected system object requires the Book 18 provider",
            import_path,
        ))

    selected_go = union_field(go_root, package_by_mode, ("GoFiles", "CgoFiles"))
    for source in selected_go:
        text = (go_root / source).read_text(encoding="utf-8")
        directives = sorted(set(DIRECTIVE_PROVIDER.findall(text)))
        for directive in directives:
            providers.append(provider_record(
                "compiler-directive", "deferred/book-18", source, "book-18",
                "R10-PROVIDER-DIRECTIVE-" + directive.upper(),
                "selected source uses //go:{} owned by Book 18".format(directive),
                import_path,
            ))
    providers.sort(key=lambda item: (item["source"], item["kind"], item["issue"]))
    if len({(item["source"], item["kind"], item["issue"]) for item in providers}) != len(providers):
        raise Book10InventoryError("duplicate provider requirement for " + import_path)
    return providers


def api_by_package(go_root):
    summary, records, exceptions = compat.api_inventory(go_root)
    grouped = collections.defaultdict(list)
    for record in records:
        package = record.split(",", 1)[0][len("pkg "):]
        grouped[package].append(record)
    for package in grouped:
        grouped[package] = sorted(grouped[package])
    return summary, grouped, exceptions


def build_inventory(go_root_argument=None):
    provenance = compat.load_json(compat.PROVENANCE_FILE)
    source = compat.go_source_record(provenance)
    policy_path = compat.DEFAULT_POLICY.resolve()
    policy = compat.load_json(policy_path)
    policy["_path"] = policy_path
    go_root = compat.resolve_go_root(go_root_argument, source)
    revision, version, go_binary, tool_version = compat.validate_source(go_root, source, policy)
    frozen = compat.load_json(FROZEN_INVENTORY)

    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="generate-", dir=str(SCRATCH_ROOT)) as temporary:
        cache = Path(temporary) / "gocache"
        by_mode = {
            str(mode): run_go_list(go_root, go_binary, policy, mode, cache)
            for mode in policy["baseline"]["cgo_enabled"]
        }
    unions = sorted(set(by_mode["0"]) | set(by_mode["1"]))
    if unions != frozen["standard_library"]["packages_by_cgo"]["1"]:
        expected = frozen["standard_library"]["packages_by_cgo"]
        if sorted(by_mode["0"]) != expected["0"] or sorted(by_mode["1"]) != expected["1"]:
            raise Book10InventoryError("fixed go list std no longer matches the frozen inventory")

    api_summary, grouped_api, exceptions = api_by_package(go_root)
    frozen_api = frozen["public_api"]
    for field in ("package_count", "required_record_count", "required_records_sha256",
                  "exception_record_count", "exception_records_sha256"):
        if api_summary[field] != frozen_api[field]:
            raise Book10InventoryError("fixed API ledger no longer matches frozen field " + field)
    unknown_api_packages = sorted(set(grouped_api) - set(unions))
    if unknown_api_packages:
        raise Book10InventoryError("API ledger package is absent from go list std: " + unknown_api_packages[0])

    packages = []
    provider_counts = collections.Counter()
    for import_path in unions:
        package_by_mode = {
            mode: packages_by_path[import_path]
            for mode, packages_by_path in by_mode.items()
            if import_path in packages_by_path
        }
        sources = source_records(go_root, package_by_mode)
        providers = provider_records(go_root, import_path, package_by_mode)
        provider_counts.update(item["disposition"] for item in providers)
        api_records = grouped_api.get(import_path, [])
        normal_dependencies = sorted(set().union(*(
            set(package.get("Imports", [])) for package in package_by_mode.values()
        )) - {"C"})
        test_dependencies = sorted(set().union(*(
            set(package.get("TestImports", [])) | set(package.get("XTestImports", []))
            for package in package_by_mode.values()
        )) - {"C"})
        packages.append({
            "import_path": import_path,
            "selected_cgo_disabled": import_path in by_mode["0"],
            "selected_cgo_enabled": import_path in by_mode["1"],
            "go_files": union_field(go_root, package_by_mode, ("GoFiles",)),
            "cgo_files": union_field(go_root, package_by_mode, ("CgoFiles",)),
            "test_go_files": union_field(go_root, package_by_mode, ("TestGoFiles",)),
            "external_test_go_files": union_field(go_root, package_by_mode, ("XTestGoFiles",)),
            "ignored_files": union_field(
                go_root, package_by_mode, ("IgnoredGoFiles", "IgnoredOtherFiles")
            ),
            "embed_files": union_field(
                go_root, package_by_mode, ("EmbedFiles", "TestEmbedFiles", "XTestEmbedFiles")
            ),
            "normal_dependencies": normal_dependencies,
            "test_dependencies": test_dependencies,
            "providers": providers,
            "required_api_records": len(api_records),
            "required_api_digest": digest_value(api_records),
            "selected_source_records_digest": digest_value(sources),
            "source_records": sources,
        })

    package_fingerprint = [{
        "import_path": item["import_path"],
        "selected_cgo_disabled": item["selected_cgo_disabled"],
        "selected_cgo_enabled": item["selected_cgo_enabled"],
        "selected_source_records_digest": item["selected_source_records_digest"],
        "required_api_records": item["required_api_records"],
        "required_api_digest": item["required_api_digest"],
        "providers": item["providers"],
    } for item in packages]
    result = {
        "schema_version": SCHEMA_VERSION,
        "id": "book-10-go1.24.6-linux-amd64-inventory-v1",
        "baseline": {
            "go_version": version,
            "go_revision": revision,
            "go_tool": tool_version,
            "target": "linux/amd64",
            "cgo_enabled": [0, 1],
        },
        "environment": {
            "GOROOT": "pinned-source-root",
            "GOENV": "off",
            "GOFLAGS": "",
            "GO111MODULE": "off",
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "GOOS": "linux",
            "GOARCH": "amd64",
            "GOEXPERIMENT": "",
        },
        "frozen_inventory": {
            "path": FROZEN_INVENTORY.relative_to(ROOT).as_posix(),
            "inventory_sha256": frozen["inventory_sha256"],
            "file_sha256": sha256_file(FROZEN_INVENTORY),
        },
        "standard_library": {
            "cgo_disabled_packages": len(by_mode["0"]),
            "cgo_enabled_packages": len(by_mode["1"]),
            "union_packages": len(unions),
            "union_digest": digest_value(unions),
        },
        "public_api": {
            "packages": len(grouped_api),
            "required_records": sum(len(values) for values in grouped_api.values()),
            "required_records_digest": api_summary["required_records_sha256"],
            "exceptions": len(exceptions),
            "exceptions_digest": api_summary["exception_records_sha256"],
        },
        "provider_summary": {
            "requirements": sum(provider_counts.values()),
            "by_disposition": dict(sorted(provider_counts.items())),
            "unclassified": 0,
        },
        "packages_digest": digest_value(package_fingerprint),
        "packages": packages,
    }
    validate(result)
    return result


def require(condition, message):
    if not condition:
        raise Book10InventoryError(message)


def valid_digest(value):
    return isinstance(value, str) and re.match(r"^[0-9a-f]{64}$", value) is not None


def valid_path(value):
    return (isinstance(value, str) and value and not value.startswith("/") and
            "\\" not in value and all(part not in ("", ".", "..") for part in value.split("/")))


def validate(value):
    require(isinstance(value, dict), "inventory must be an object")
    require(set(value) == {
        "schema_version", "id", "baseline", "environment", "frozen_inventory",
        "standard_library", "public_api", "provider_summary", "packages_digest", "packages",
    }, "inventory fields are not exact")
    require(value["schema_version"] == 1, "unsupported inventory schema")
    require(value["id"] == "book-10-go1.24.6-linux-amd64-inventory-v1", "wrong inventory id")
    baseline = value["baseline"]
    require(baseline["go_version"] == "go1.24.6" and
            baseline["go_revision"] == "7f36edc26d4e3becb6d9c9008ff00f260bb19055" and
            baseline["target"] == "linux/amd64" and baseline["cgo_enabled"] == [0, 1],
            "baseline is not fixed Go 1.24.6 linux/amd64")
    environment = value["environment"]
    require(environment == {
        "GOROOT": "pinned-source-root", "GOENV": "off", "GOFLAGS": "",
        "GO111MODULE": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off",
        "GOOS": "linux", "GOARCH": "amd64", "GOEXPERIMENT": "",
    }, "fixed go command environment changed")
    standard = value["standard_library"]
    require(standard == {
        "cgo_disabled_packages": 344, "cgo_enabled_packages": 345,
        "union_packages": 345,
        "union_digest": "93197dfcedccdc0fa30431ff4f322a1c73d3bd743c85436e6a38a3bca4bbe8e5",
    }, "go list std package quantifier changed")
    public_api = value["public_api"]
    require(public_api == {
        "packages": 169, "required_records": 18911,
        "required_records_digest": "e8c09bc020ba7dc8f12899e52d0c7d26304007dd79bf1f8d3256ba9b09a1df29",
        "exceptions": 73,
        "exceptions_digest": "989499dd93e8c8d09ed59b37538586de81331d641e91280abdc21d3d2a409b0a",
    }, "Go API quantifier changed")
    require(valid_digest(value["packages_digest"]), "invalid package matrix digest")
    packages = value["packages"]
    require(isinstance(packages, list) and len(packages) == 345, "package matrix is incomplete")
    names = [package.get("import_path") for package in packages]
    require(names == sorted(set(names)), "package matrix is not canonical or has duplicates")
    api_packages = 0
    api_records = 0
    provider_count = 0
    for package in packages:
        require(set(package) == {
            "import_path", "selected_cgo_disabled", "selected_cgo_enabled", "go_files",
            "cgo_files", "test_go_files", "external_test_go_files", "ignored_files",
            "embed_files", "normal_dependencies", "test_dependencies", "providers", "required_api_records",
            "required_api_digest", "selected_source_records_digest", "source_records",
        }, "package fields are not exact")
        require(valid_path(package["import_path"]), "invalid package import path")
        require(package["selected_cgo_disabled"] or package["selected_cgo_enabled"],
                "package is selected in no fixed context")
        for field in ("go_files", "cgo_files", "test_go_files", "external_test_go_files",
                      "ignored_files", "embed_files", "normal_dependencies", "test_dependencies"):
            entries = package[field]
            require(entries == sorted(set(entries)), "non-canonical package " + field)
            require(all(valid_path(item) for item in entries), "invalid path in " + field)
        require(set(package["normal_dependencies"]).issubset(set(names)),
                "unknown normal stdlib dependency")
        require(set(package["test_dependencies"]).issubset(set(names)),
                "unknown test stdlib dependency")
        require(valid_digest(package["required_api_digest"]) and
                valid_digest(package["selected_source_records_digest"]),
                "invalid package digest")
        source_records = package["source_records"]
        require(isinstance(source_records, list), "package source records are not an array")
        source_paths = [record.get("path") for record in source_records]
        require(source_paths == sorted(set(source_paths)), "package source records are not canonical")
        for record in source_records:
            require(set(record) == {"path", "sha256", "selections"} and
                    valid_path(record["path"]) and valid_digest(record["sha256"]) and
                    record["selections"] == sorted(set(record["selections"])),
                    "invalid selected source record")
        require(digest_value(source_records) == package["selected_source_records_digest"],
                "selected source record digest mismatch")
        api_records += package["required_api_records"]
        api_packages += package["required_api_records"] != 0
        for provider in package["providers"]:
            require(set(provider) == {
                "kind", "disposition", "source", "owner", "issue", "reason",
                "rerun_packages",
            }, "provider fields are not exact")
            require(valid_path(provider["source"]) and provider["owner"] and
                    provider["issue"] and provider["reason"], "unclassified provider")
            require(provider["rerun_packages"] == [package["import_path"]],
                    "provider rerun set is not exact")
            provider_count += 1
    require(api_packages == 169 and api_records == 18911, "package API counts are incomplete")
    provider_summary = value["provider_summary"]
    require(provider_summary["requirements"] == provider_count and
            sum(provider_summary["by_disposition"].values()) == provider_count and
            provider_summary["unclassified"] == 0, "provider summary is inconsistent")
    require(value["packages_digest"] == digest_value([{
        "import_path": item["import_path"],
        "selected_cgo_disabled": item["selected_cgo_disabled"],
        "selected_cgo_enabled": item["selected_cgo_enabled"],
        "selected_source_records_digest": item["selected_source_records_digest"],
        "required_api_records": item["required_api_records"],
        "required_api_digest": item["required_api_digest"],
        "providers": item["providers"],
    } for item in packages]), "package matrix digest mismatch")


def self_test(value):
    mutations = []
    item = copy.deepcopy(value); item["schema_version"] = 99; mutations.append(item)
    item = copy.deepcopy(value); item["baseline"]["go_revision"] = "wrong"; mutations.append(item)
    item = copy.deepcopy(value); item["environment"]["GOENV"] = "user"; mutations.append(item)
    item = copy.deepcopy(value); item["standard_library"]["union_packages"] -= 1; mutations.append(item)
    item = copy.deepcopy(value); item["public_api"]["required_records"] -= 1; mutations.append(item)
    item = copy.deepcopy(value); item["packages"].pop(); mutations.append(item)
    item = copy.deepcopy(value); item["packages"].append(copy.deepcopy(item["packages"][0])); mutations.append(item)
    item = copy.deepcopy(value); item["packages"][0]["import_path"] = "../escape"; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][0]["go_files"].append("../escape.go"); mutations.append(item)
    item = copy.deepcopy(value); item["packages"][0]["normal_dependencies"] = ["missing/package"]; mutations.append(item)
    item = copy.deepcopy(value); item["packages"][0]["required_api_digest"] = "bad"; mutations.append(item)
    provider_index = next(index for index, package in enumerate(value["packages"]) if package["providers"])
    item = copy.deepcopy(value); item["packages"][provider_index]["providers"][0]["owner"] = ""; mutations.append(item)
    item = copy.deepcopy(value); item["provider_summary"]["unclassified"] = 1; mutations.append(item)
    item = copy.deepcopy(value); item["packages_digest"] = "0" * 64; mutations.append(item)
    rejected = 0
    for mutation in mutations:
        try:
            validate(mutation)
        except Book10InventoryError:
            rejected += 1
    if rejected != len(mutations):
        raise Book10InventoryError("invalid Book 10 inventory mutation accepted")
    return rejected


def serialized(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(path.parent),
            prefix=path.name + ".", suffix=".tmp", delete=False,
        ) as stream:
            stream.write(text)
            temporary = Path(stream.name)
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-root", help="fixed Go 1.24.6 source root")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--self-test", action="store_true")
    arguments = parser.parse_args()
    try:
        value = build_inventory(arguments.go_root)
        if arguments.self_test:
            count = self_test(value)
            print("PASS Book 10 inventory self-test: {} invalid mutations rejected".format(count))
        elif arguments.check:
            output = arguments.output.resolve()
            require(output.is_file(), "Book 10 inventory output is missing")
            require(output.read_text(encoding="utf-8") == serialized(value),
                    "Book 10 inventory is stale; regenerate without --check")
            print("PASS Book 10 inventory: 345 packages, 169 API packages, "
                  "18911 records, {} provider requirements".format(
                      value["provider_summary"]["requirements"]
                  ))
        else:
            atomic_write(arguments.output.resolve(), serialized(value))
            print("wrote Book 10 inventory: " + str(arguments.output.resolve()))
        return 0
    except (Book10InventoryError, compat.InventoryError, OSError, ValueError,
            KeyError, json.JSONDecodeError) as error:
        print("FAIL Book 10 inventory: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
