#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Generate the deterministic Go 1.24.6 source-compatibility inventory."""

import argparse
import collections
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
PROVENANCE_FILE = REPO_ROOT / "config/provenance/reference-sources.json"
DEFAULT_POLICY = REPO_ROOT / "config/compatibility/go1.24.6-linux-amd64-policy.json"
DEFAULT_OUTPUT = REPO_ROOT / "docs/compatibility/inventory/go1.24.6-linux-amd64.json"
COMPATIBILITY_MANIFEST = REPO_ROOT / "docs/compatibility/go1.24-manifest.yaml"
SCANNER_SOURCE = REPO_ROOT / "utils/compatibility/go-source-scan/main.go"
COMPATIBILITY_SCRATCH_ROOT = REPO_ROOT / "out/tmp/compatibility"
GENERATOR_VERSION = 1
API_CONTEXTS = {None, "linux-amd64", "linux-amd64-cgo"}
API_ALIASES = (
    ("os.FileInfo", "fs.FileInfo"),
    ("os.FileMode", "fs.FileMode"),
    ("os.PathError", "fs.PathError"),
)
SOURCE_SUFFIX_KINDS = {
    ".go": "go",
    ".s": "go-assembly",
    ".S": "cgo-assembly",
    ".sx": "cgo-assembly",
    ".c": "c-source",
    ".cc": "cxx-source",
    ".cpp": "cxx-source",
    ".cxx": "cxx-source",
    ".m": "objc-source",
    ".h": "native-header",
    ".hh": "native-header",
    ".hpp": "native-header",
    ".hxx": "native-header",
    ".f": "fortran-source",
    ".F": "fortran-source",
    ".for": "fortran-source",
    ".f90": "fortran-source",
    ".swig": "swig-source",
    ".swigcxx": "swig-cxx-source",
    ".syso": "syso",
}
LEXICALLY_SCANNED_SUFFIXES = set(SOURCE_SUFFIX_KINDS) - {".syso"}


class InventoryError(RuntimeError):
    pass


def load_json(path):
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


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


def run(command, environment=None, cwd=None):
    if environment is None:
        subprocess_scratch = COMPATIBILITY_SCRATCH_ROOT / "subprocess"
        subprocess_scratch.mkdir(parents=True, exist_ok=True)
        environment = os.environ.copy()
        environment["TMPDIR"] = str(subprocess_scratch)
    completed = subprocess.run(
        [str(argument) for argument in command],
        cwd=str(cwd) if cwd else None,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    if completed.returncode != 0:
        output = (completed.stdout + completed.stderr).strip()
        raise InventoryError("command failed ({}): {}\n{}".format(
            completed.returncode, " ".join(str(argument) for argument in command), output
        ))
    return completed.stdout


def go_source_record(provenance):
    matches = [source for source in provenance["sources"] if source["id"] == "go-1.24.6"]
    if len(matches) != 1:
        raise InventoryError("provenance must contain exactly one go-1.24.6 source")
    return matches[0]


def resolve_go_root(argument, source):
    if argument:
        return Path(argument).expanduser().resolve()
    configured = os.environ.get(source["environment"])
    if configured:
        return Path(configured).expanduser().resolve()
    return (REPO_ROOT / source["default_path"]).resolve()


def validate_source(go_root, source, policy):
    if not go_root.is_dir():
        raise InventoryError("Go source root does not exist: {}".format(go_root))
    actual_revision = run(["git", "-C", go_root, "rev-parse", "HEAD"]).strip()
    if actual_revision != source["revision"] or actual_revision != policy["baseline"]["go_revision"]:
        raise InventoryError("Go revision mismatch: expected {}, actual {} at {}".format(
            source["revision"], actual_revision, go_root
        ))
    dirty = run(["git", "-C", go_root, "status", "--porcelain"]).strip()
    if dirty:
        raise InventoryError("Go source tree must be clean; first entry: {}".format(dirty.splitlines()[0]))
    version_file = go_root / source["version_file"]
    version = version_file.read_text(encoding="utf-8").splitlines()[0]
    expected_version = source["version_first_line"]
    if version != expected_version or version != policy["baseline"]["go_version"]:
        raise InventoryError("Go version mismatch: expected {}, actual {}".format(expected_version, version))

    go_binary = go_root / "bin/go"
    if not go_binary.is_file():
        raise InventoryError("fixed Go binary is missing: {}".format(go_binary))
    actual_tool_version = run([go_binary, "version"]).strip()
    expected_prefix = "go version {} ".format(expected_version)
    if not actual_tool_version.startswith(expected_prefix):
        raise InventoryError("fixed Go binary mismatch: expected prefix {!r}, actual {!r}".format(
            expected_prefix, actual_tool_version
        ))
    return actual_revision, version, go_binary, actual_tool_version


def fixed_go_environment(go_root, policy, cgo_enabled=None, cache=None):
    subprocess_scratch = COMPATIBILITY_SCRATCH_ROOT / "subprocess"
    subprocess_scratch.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment.update({
        "GOROOT": str(go_root),
        "GOENV": "off",
        "GOFLAGS": "",
        "GO111MODULE": "off",
        "GOTOOLCHAIN": "local",
        "GOPROXY": "off",
        "GOOS": policy["baseline"]["goos"],
        "GOARCH": policy["baseline"]["goarch"],
        "GOEXPERIMENT": "",
        "TMPDIR": str(subprocess_scratch),
    })
    if cgo_enabled is not None:
        environment["CGO_ENABLED"] = str(cgo_enabled)
    if cache:
        environment["GOCACHE"] = str(cache)
    return environment


def source_kind(path, imports_c):
    suffix = Path(path).suffix
    kind = SOURCE_SUFFIX_KINDS.get(suffix)
    if kind is None:
        raise InventoryError("unclassified source suffix: {}".format(path))
    kinds = [kind]
    if suffix == ".go":
        if path.endswith("_test.go"):
            kinds.append("go-test")
    if imports_c:
        kinds.append("import-C")
    return kinds


def corpus_zone(path, zones):
    components = path.split("/")
    for rule in zones:
        if "prefix" in rule and path.startswith(rule["prefix"]):
            return rule["zone"], rule["owner"]
        if "component" in rule and rule["component"] in components:
            return rule["zone"], rule["owner"]
    raise InventoryError("source file has no corpus zone: {}".format(path))


def scan_source(go_root, go_binary, policy, cache):
    environment = fixed_go_environment(go_root, policy, cache=cache)
    raw = run([go_binary, "run", SCANNER_SOURCE, go_root], environment=environment, cwd=REPO_ROOT)
    scanner_result = json.loads(raw)
    if scanner_result.get("schema_version") != 1:
        raise InventoryError("unsupported go-source-scan schema")
    facts_by_path = {record["path"]: record for record in scanner_result["files"]}
    if len(facts_by_path) != len(scanner_result["files"]):
        raise InventoryError("go-source-scan returned duplicate paths")

    paths = []
    for path in (go_root / "src").rglob("*"):
        if path.is_file() and path.suffix in SOURCE_SUFFIX_KINDS:
            paths.append(path)
    paths.sort(key=lambda item: item.relative_to(go_root).as_posix())

    expected_scanned = set(
        path.relative_to(go_root).as_posix() for path in paths if path.suffix in LEXICALLY_SCANNED_SUFFIXES
    )
    if set(facts_by_path) != expected_scanned:
        missing = sorted(expected_scanned - set(facts_by_path))
        extra = sorted(set(facts_by_path) - expected_scanned)
        raise InventoryError("scanner/source mismatch: missing={}, extra={}".format(missing[:3], extra[:3]))

    directive_policy = dict(policy["directives"])
    directive_policy.update(policy["special_directives"])
    occurrences = []
    special_occurrences = {"legacy-plus-build": [], "line": []}
    records = []
    unclassified_directives = set()
    for absolute_path in paths:
        relative = absolute_path.relative_to(go_root).as_posix()
        facts = facts_by_path.get(relative, {})
        imports_c = bool(facts.get("imports_c"))
        kinds = source_kind(relative, imports_c)
        zone, zone_owner = corpus_zone(relative, policy["corpus_zones"])
        owners = {zone_owner}
        for kind in kinds:
            owners.add(policy["source_kinds"][kind]["owner"])
        directive_names = set()
        for directive in facts.get("directives", []):
            name = directive["name"]
            directive_names.add(name)
            classification = directive_policy.get(name)
            if classification is None:
                unclassified_directives.add(name)
                continue
            owners.add(classification["owner"])
            occurrences.append({
                "name": name,
                "path": relative,
                "line": directive["line"],
                "column": directive["column"],
            })
        for line in facts.get("legacy_plus_build_lines", []):
            special_occurrences["legacy-plus-build"].append({"path": relative, "line": line})
            owners.add(policy["special_directives"]["legacy-plus-build"]["owner"])
        for line in facts.get("line_directive_lines", []):
            special_occurrences["line"].append({"path": relative, "line": line})
            owners.add(policy["special_directives"]["line"]["owner"])
        records.append({
            "path": relative,
            "size": absolute_path.stat().st_size,
            "sha256": sha256_file(absolute_path),
            "kinds": kinds,
            "zone": zone,
            "owners": sorted(owners),
            "directive_names": sorted(directive_names),
            "lexical_error_count": facts.get("lexical_error_count", 0),
        })
    if unclassified_directives:
        raise InventoryError("unclassified directives: {}".format(", ".join(sorted(unclassified_directives))))
    return records, sorted(occurrences, key=lambda item: (
        item["path"], item["line"], item["column"], item["name"]
    )), special_occurrences


def summarize_source(records):
    kind_counts = collections.Counter()
    zone_counts = collections.Counter()
    lexical_error_files = []
    for record in records:
        kind_counts.update(record["kinds"])
        zone_counts[record["zone"]] += 1
        if record["lexical_error_count"]:
            lexical_error_files.append({
                "path": record["path"],
                "count": record["lexical_error_count"],
            })
    return {
        "file_count": len(records),
        "kind_counts": dict(sorted(kind_counts.items())),
        "zone_counts": dict(sorted(zone_counts.items())),
        "lexical_error_count": sum(item["count"] for item in lexical_error_files),
        "lexical_error_file_count": len(lexical_error_files),
        "records_sha256": digest_value(records),
    }, lexical_error_files


def summarize_directives(policy, occurrences, special_occurrences):
    by_name = collections.defaultdict(list)
    for occurrence in occurrences:
        by_name[occurrence["name"]].append(occurrence)
    summaries = []
    all_policy = dict(policy["directives"])
    all_policy.update({
        name: value for name, value in policy["special_directives"].items()
        if name.startswith("go:")
    })
    for name in sorted(all_policy):
        items = by_name.get(name, [])
        classification = all_policy[name]
        if not items and not classification.get("may_be_absent"):
            raise InventoryError("policy directive is absent from fixed source tree: {}".format(name))
        summaries.append({
            "name": name,
            "class": classification["class"],
            "status": classification["status"],
            "owner": classification["owner"],
            "occurrence_count": len(items),
            "file_count": len(set(item["path"] for item in items)),
            "occurrences_sha256": digest_value(items),
        })
    for name in ("legacy-plus-build", "line"):
        items = sorted(special_occurrences[name], key=lambda item: (item["path"], item["line"]))
        classification = policy["special_directives"][name]
        if not items:
            raise InventoryError("special directive is absent from fixed source tree: {}".format(name))
        summaries.append({
            "name": name,
            "class": classification["class"],
            "status": classification["status"],
            "owner": classification["owner"],
            "occurrence_count": len(items),
            "file_count": len(set(item["path"] for item in items)),
            "occurrences_sha256": digest_value(items),
        })
    summaries.sort(key=lambda item: item["name"])
    return {
        "entry_count": len(summaries),
        "observed_entry_count": sum(1 for item in summaries if item["occurrence_count"] > 0),
        "occurrence_count": sum(item["occurrence_count"] for item in summaries),
        "entries": summaries,
        "occurrences_sha256": digest_value({
            "go": occurrences,
            "legacy-plus-build": special_occurrences["legacy-plus-build"],
            "line": special_occurrences["line"],
        }),
    }


def list_std_packages(go_root, go_binary, policy, cache):
    packages_by_cgo = {}
    for cgo_enabled in policy["baseline"]["cgo_enabled"]:
        environment = fixed_go_environment(go_root, policy, cgo_enabled=cgo_enabled, cache=cache)
        output = run([go_binary, "list", "std"], environment=environment)
        packages = sorted(line.strip() for line in output.splitlines() if line.strip())
        if len(packages) != len(set(packages)):
            raise InventoryError("go list std returned duplicate packages for CGO_ENABLED={}".format(cgo_enabled))
        packages_by_cgo[str(cgo_enabled)] = packages
    union = sorted(set().union(*(set(items) for items in packages_by_cgo.values())))
    intersection = sorted(set(packages_by_cgo["0"]) & set(packages_by_cgo["1"]))
    return {
        "environment": {
            "GOOS": policy["baseline"]["goos"],
            "GOARCH": policy["baseline"]["goarch"],
            "CGO_ENABLED": policy["baseline"]["cgo_enabled"],
            "GO111MODULE": "off",
            "GOEXPERIMENT": "default",
        },
        "cgo_disabled_count": len(packages_by_cgo["0"]),
        "cgo_enabled_count": len(packages_by_cgo["1"]),
        "union_count": len(union),
        "intersection_count": len(intersection),
        "only_cgo_disabled": sorted(set(packages_by_cgo["0"]) - set(packages_by_cgo["1"])),
        "only_cgo_enabled": sorted(set(packages_by_cgo["1"]) - set(packages_by_cgo["0"])),
        "packages_by_cgo": packages_by_cgo,
        "union_sha256": digest_value(union),
    }


def normalize_api_line(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    line = re.sub(r"\s+#\d+\s*$", "", line)
    for old, new in API_ALIASES:
        line = line.replace(old, new)
    match = re.match(r"^pkg ([^ ,]+)(?: \(([^)]+)\))?, (.*)$", line)
    if not match:
        raise InventoryError("unrecognized Go API record: {!r}".format(line))
    package, context, feature = match.groups()
    if context not in API_CONTEXTS:
        return None
    return "pkg {}, {}".format(package, feature)


def read_api_records(path):
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        record = normalize_api_line(line)
        if record is not None:
            records.append(record)
    return records


def api_inventory(go_root):
    api_files = [go_root / "api/go1.txt"]
    api_files.extend(go_root / "api/go1.{}.txt".format(version) for version in range(1, 25))
    missing = [str(path) for path in api_files if not path.is_file()]
    if missing:
        raise InventoryError("missing Go API ledger files: {}".format(missing))
    input_records = []
    inputs = []
    for path in api_files:
        records = read_api_records(path)
        input_records.extend(records)
        inputs.append({
            "path": path.relative_to(go_root).as_posix(),
            "sha256": sha256_file(path),
            "applicable_record_count": len(records),
        })
    required = sorted(set(input_records))
    exception_path = go_root / "api/except.txt"
    exceptions = sorted(set(read_api_records(exception_path)))
    packages = sorted(set(record.split(",", 1)[0][len("pkg "):] for record in required))
    return {
        "interpretation": "frozen-ledger-for-linux-amd64-cgo-union; exceptions-are-reported-not-subtracted",
        "input_files": inputs,
        "input_applicable_record_count": len(input_records),
        "required_record_count": len(required),
        "required_records_sha256": digest_value(required),
        "exception_file": {
            "path": exception_path.relative_to(go_root).as_posix(),
            "sha256": sha256_file(exception_path),
        },
        "exception_record_count": len(exceptions),
        "exception_records_sha256": digest_value(exceptions),
        "package_count": len(packages),
        "packages": packages,
    }, required, exceptions


def build_mode_inventory(go_root, go_binary, policy, cache):
    environment = fixed_go_environment(go_root, policy, cgo_enabled=1, cache=cache)
    help_text = run([go_binary, "help", "buildmode"], environment=environment)
    documented = sorted(set(re.findall(r"^\s*-buildmode=([a-z-]+)\s*$", help_text, re.MULTILINE)))
    configured = sorted(policy["build_modes"])
    if documented != configured:
        raise InventoryError("build-mode policy/help mismatch: policy={}, help={}".format(configured, documented))
    anchors = []
    for relative in ("src/cmd/go/internal/work/init.go", "src/internal/platform/supported.go"):
        path = go_root / relative
        anchors.append({"path": relative, "sha256": sha256_file(path)})
    return {
        "documented_modes": documented,
        "entries": [dict({"name": name}, **policy["build_modes"][name]) for name in configured],
        "go_help_buildmode_sha256": hashlib.sha256(help_text.encode("utf-8")).hexdigest(),
        "source_anchors": anchors,
    }


def verify_api_checker(go_root, go_binary, policy, cache):
    environment = fixed_go_environment(go_root, policy, cgo_enabled=1, cache=cache)
    output = run(
        [go_binary, "test", "-json", "cmd/api", "-run", "^TestCheck$", "-count=1", "-check"],
        environment=environment,
        cwd=go_root / "src",
    )
    events = [json.loads(line) for line in output.splitlines() if line.strip()]
    passed = any(event.get("Test") == "TestCheck" and event.get("Action") == "pass" for event in events)
    skipped = any(event.get("Test") == "TestCheck" and event.get("Action") == "skip" for event in events)
    if not passed or skipped:
        raise InventoryError("cmd/api TestCheck did not produce an unskipped pass event")


def build_inventory(go_root, source, policy, verify_api):
    revision, version, go_binary, tool_version = validate_source(go_root, source, policy)
    COMPATIBILITY_SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="inventory-", dir=str(COMPATIBILITY_SCRATCH_ROOT)
    ) as temporary:
        cache = Path(temporary) / "gocache"
        records, occurrences, special_occurrences = scan_source(
            go_root, go_binary, policy, cache
        )
        source_summary, lexical_error_files = summarize_source(records)
        directive_summary = summarize_directives(policy, occurrences, special_occurrences)
        standard_library = list_std_packages(go_root, go_binary, policy, cache)
        build_modes = build_mode_inventory(go_root, go_binary, policy, cache)
        if verify_api:
            verify_api_checker(go_root, go_binary, policy, cache)

    public_api, api_records, api_exceptions = api_inventory(go_root)
    policy_digest = sha256_file(policy["_path"])
    generator_sources = [
        {"path": "utils/compatibility/generate_go_inventory.py", "sha256": sha256_file(Path(__file__))},
        {"path": "utils/compatibility/go-source-scan/main.go", "sha256": sha256_file(SCANNER_SOURCE)},
    ]
    fingerprint = {
        "generator_version": GENERATOR_VERSION,
        "go_revision": revision,
        "policy_sha256": policy_digest,
        "generator_sources": generator_sources,
        "source_records_sha256": source_summary["records_sha256"],
        "directive_occurrences_sha256": directive_summary["occurrences_sha256"],
        "stdlib_union_sha256": standard_library["union_sha256"],
        "api_required_records_sha256": public_api["required_records_sha256"],
        "api_exception_records_sha256": public_api["exception_records_sha256"],
        "build_mode_entries_sha256": digest_value(build_modes["entries"]),
    }
    try:
        policy_display_path = policy["_path"].relative_to(REPO_ROOT).as_posix()
    except ValueError:
        policy_display_path = str(policy["_path"])
    summary = {
        "schema_version": 1,
        "inventory_id": policy["policy_id"],
        "generator": {
            "version": GENERATOR_VERSION,
            "sources": generator_sources,
        },
        "baseline": {
            "go_version": version,
            "go_revision": revision,
            "go_tool": tool_version,
            "target": "{}/{}".format(policy["baseline"]["goos"], policy["baseline"]["goarch"]),
            "cgo_enabled": policy["baseline"]["cgo_enabled"],
        },
        "policy": {
            "path": policy_display_path,
            "sha256": policy_digest,
        },
        "source_files": source_summary,
        "directives": directive_summary,
        "standard_library": standard_library,
        "public_api": public_api,
        "build_modes": build_modes,
        "validation": {
            "unclassified_source_files": 0,
            "unclassified_directives": 0,
            "undocumented_build_modes": 0,
            "missing_policy_build_modes": 0,
            "api_checker_command": "go test -json cmd/api -run ^TestCheck$ -count=1 -check",
        },
        "inventory_sha256": digest_value(fingerprint),
    }
    details = {
        "schema_version": 1,
        "inventory_id": policy["policy_id"],
        "inventory_sha256": summary["inventory_sha256"],
        "source_files": records,
        "lexical_error_files": lexical_error_files,
        "directive_occurrences": occurrences,
        "special_directive_occurrences": special_occurrences,
        "api_required_records": api_records,
        "api_exception_records": api_exceptions,
    }
    return summary, details


def serialized(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def write_or_check(path, content, check):
    if check:
        if not path.is_file():
            raise InventoryError("generated inventory is missing: {}".format(path))
        actual = path.read_text(encoding="utf-8")
        if actual != content:
            raise InventoryError("generated inventory is stale: {}; rerun without --check".format(path))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as stream:
            stream.write(content)
            temporary = Path(stream.name)
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def check_manifest_lock(summary):
    text = COMPATIBILITY_MANIFEST.read_text(encoding="utf-8")
    expected_fields = {
        "summary": DEFAULT_OUTPUT.relative_to(REPO_ROOT).as_posix(),
        "policy": summary["policy"]["path"],
        "generator": "utils/compatibility/generate_go_inventory.py",
        "inventory_sha256": summary["inventory_sha256"],
    }
    for key, expected in expected_fields.items():
        match = re.search(r"^  {}: ([^\n]+)$".format(re.escape(key)), text, re.MULTILINE)
        actual = match.group(1).strip() if match else "<missing>"
        if actual != expected:
            raise InventoryError("manifest lock mismatch for {}: expected {!r}, actual {!r}".format(
                key, expected, actual
            ))


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-root", help="fixed Go 1.24.6 source root")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--details", type=Path, help="optional detailed inventory artifact")
    parser.add_argument("--check", action="store_true", help="fail unless the committed summary is byte-identical")
    parser.add_argument("--verify-api", action="store_true", help="also run the fixed tree's cmd/api TestCheck")
    return parser.parse_args()


def main():
    arguments = parse_arguments()
    try:
        provenance = load_json(PROVENANCE_FILE)
        source = go_source_record(provenance)
        policy_path = arguments.policy.resolve()
        policy = load_json(policy_path)
        policy["_path"] = policy_path
        go_root = resolve_go_root(arguments.go_root, source)
        summary, details = build_inventory(go_root, source, policy, arguments.verify_api)
        output = arguments.output.resolve()
        write_or_check(output, serialized(summary), arguments.check)
        if arguments.details:
            write_or_check(arguments.details.resolve(), serialized(details), arguments.check)
        if arguments.check and output == DEFAULT_OUTPUT and policy_path == DEFAULT_POLICY:
            check_manifest_lock(summary)
        print("inventory: {}".format(summary["inventory_sha256"]))
        native_companions = summary["source_files"]["file_count"] - (
            summary["source_files"]["kind_counts"]["go"]
            + summary["source_files"]["kind_counts"]["go-assembly"]
            + summary["source_files"]["kind_counts"]["syso"]
        )
        print("source files: {} (.go {}, _test.go {}, .s {}, native {}, .syso {}, import C {})".format(
            summary["source_files"]["file_count"],
            summary["source_files"]["kind_counts"]["go"],
            summary["source_files"]["kind_counts"]["go-test"],
            summary["source_files"]["kind_counts"]["go-assembly"],
            native_companions,
            summary["source_files"]["kind_counts"]["syso"],
            summary["source_files"]["kind_counts"]["import-C"],
        ))
        print("directives: {} kinds, {} occurrences".format(
            summary["directives"]["observed_entry_count"], summary["directives"]["occurrence_count"]
        ))
        print("stdlib: {} packages; API ledger: {} records".format(
            summary["standard_library"]["union_count"], summary["public_api"]["required_record_count"]
        ))
    except (InventoryError, OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("generate_go_inventory.py: error: {}".format(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
