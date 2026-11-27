#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""run_semantic_differential.py compares Lions kernels with pinned Go 1.24.6 go/types."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "config/quality/book-03-differential.json"
PROVENANCE_PATH = ROOT / "config/provenance/reference-sources.json"
ORACLE_PATH = ROOT / "utils/semantics/go_semantic_oracle.go"


class DifferentialError(RuntimeError):
    pass


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise DifferentialError("cannot read {}: {}".format(path, error))


def run(command, environment=None):
    try:
        completed = subprocess.run(
            [str(value) for value in command], cwd=str(ROOT), env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        )
    except OSError as error:
        raise DifferentialError("cannot execute {}: {}".format(command[0], error))
    if completed.returncode != 0:
        raise DifferentialError(
            "command failed ({}): {}".format(
                " ".join(str(value) for value in command),
                completed.stderr.strip() or completed.stdout.strip(),
            )
        )
    return completed.stdout


def resolve_repo_file(relative, field):
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise DifferentialError(field + " must be a repository-relative path")
    resolved = (ROOT / relative).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise DifferentialError(field + " escapes the repository")
    if not resolved.is_file():
        raise DifferentialError(field + " is missing: " + relative)
    return resolved


def validate_manifest(manifest):
    expected = {
        "schema_version", "id", "go_version", "go_revision", "language_version",
        "allowed_unclassified_differences", "cases",
    }
    if set(manifest) != expected or manifest["schema_version"] != 1 or (
            manifest["id"] != "book-03-semantic-differential-v1"):
        raise DifferentialError("Book 3 semantic differential manifest identity is invalid")
    if manifest["go_version"] != "go1.24.6" or len(manifest["go_revision"]) != 40:
        raise DifferentialError("Go semantic oracle baseline is not pinned")
    if manifest["language_version"] != "go1.24":
        raise DifferentialError("Go language version is not pinned to go1.24")
    if manifest["allowed_unclassified_differences"] != 0:
        raise DifferentialError("unclassified semantic differences must remain zero")
    cases = manifest["cases"]
    if not isinstance(cases, list) or len(cases) != 12:
        raise DifferentialError("focused semantic corpus must contain exactly 12 cases")
    identifiers = set()
    for index, case in enumerate(cases):
        if set(case) != {"id", "source", "queries"}:
            raise DifferentialError("case {} fields are invalid".format(index))
        identifier = case["id"]
        if not isinstance(identifier, str) or not identifier or identifier in identifiers:
            raise DifferentialError("case IDs must be unique non-empty strings")
        identifiers.add(identifier)
        resolve_repo_file(case["source"], "case source")
        if not isinstance(case["queries"], list):
            raise DifferentialError("case queries must be a list")
        for query in case["queries"]:
            if (set(query) != {"kind", "name"} or query["kind"] not in {
                    "constant", "object-type", "selection", "instance", "init-order"
            } or not isinstance(query["name"], str) or not query["name"]):
                raise DifferentialError("case query is invalid")
    return identifiers


def go_source_record():
    provenance = load_json(PROVENANCE_PATH)
    records = [record for record in provenance.get("sources", [])
               if record.get("id") == "go-1.24.6"]
    if len(records) != 1:
        raise DifferentialError("provenance lacks one go-1.24.6 record")
    return records[0]


def validate_go_source(go_root, manifest, source):
    if not go_root.is_dir():
        raise DifferentialError("Go source root does not exist: {}".format(go_root))
    revision = run(["git", "-C", go_root, "rev-parse", "HEAD"]).strip()
    if revision != manifest["go_revision"] or revision != source["revision"]:
        raise DifferentialError("Go source revision mismatch: " + revision)
    dirty = run(["git", "-C", go_root, "status", "--porcelain"]).strip()
    if dirty:
        raise DifferentialError("Go source tree must be clean")
    version = (go_root / source["version_file"]).read_text(encoding="utf-8").splitlines()[0]
    if version != manifest["go_version"] or version != source["version_first_line"]:
        raise DifferentialError("Go source version mismatch: " + version)
    go = go_root / "bin/go"
    if not go.is_file():
        raise DifferentialError("pinned Go binary is missing: {}".format(go))
    return go, revision, version


def corpus_inventory(go_root):
    groups = {
        "types": go_root / "src/internal/types/testdata",
        "compile": go_root / "test",
    }
    result = {}
    for name, directory in groups.items():
        files = sorted(directory.rglob("*.go"))
        digest = hashlib.sha256()
        for path in files:
            relative = path.relative_to(go_root).as_posix()
            digest.update(relative.encode("utf-8"))
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
        result[name] = {"files": len(files), "sha256": digest.hexdigest()}
    if result["types"]["files"] != 342 or result["compile"]["files"] != 3250:
        raise DifferentialError("pinned semantic corpus file counts changed: {}".format(result))
    return result


def parse_lions(output):
    results = {}
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) < 3:
            raise DifferentialError("malformed Lions differential output: " + line)
        identifier, accepted, category = fields[:3]
        if identifier in results or accepted not in ("true", "false"):
            raise DifferentialError("invalid Lions case record: " + line)
        facts = {}
        for field in fields[3:]:
            name, separator, value = field.partition("=")
            if not separator or not name or name in facts:
                raise DifferentialError("invalid Lions fact: " + field)
            facts[name] = value
        results[identifier] = {
            "accepted": accepted == "true", "category": category, "facts": facts,
        }
    return results


def compare(expected_ids, lions, oracle):
    oracle_by_id = {}
    for record in oracle:
        if not isinstance(record, dict) or record.get("id") in oracle_by_id:
            raise DifferentialError("Go oracle returned malformed or duplicate records")
        oracle_by_id[record.get("id")] = record
    if set(lions) != expected_ids or set(oracle_by_id) != expected_ids:
        raise DifferentialError("differential case sets do not match the manifest")
    differences = []
    records = []
    for identifier in sorted(expected_ids):
        left = lions[identifier]
        right = oracle_by_id[identifier]
        observed = {
            "accepted": right.get("accepted"), "category": right.get("category"),
            "facts": right.get("facts"),
        }
        case_differences = []
        for field in ("accepted", "category", "facts"):
            if left[field] != observed[field]:
                case_differences.append({
                    "field": field, "lions": left[field], "go_types": observed[field],
                })
        differences.extend({"id": identifier, **difference}
                           for difference in case_differences)
        records.append({
            "id": identifier, "lions": left, "go_types": observed,
            "go_errors": right.get("errors") or [], "differences": case_differences,
        })
    return records, differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lions", type=Path, required=True)
    parser.add_argument("--go-source", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        manifest = load_json(MANIFEST_PATH)
        expected_ids = validate_manifest(manifest)
        source = go_source_record()
        configured = arguments.go_source or Path(os.environ.get(
            source["environment"], source["default_path"]
        ))
        go_root = configured.expanduser()
        if not go_root.is_absolute():
            go_root = (ROOT / go_root).resolve()
        else:
            go_root = go_root.resolve()
        go, revision, version = validate_go_source(go_root, manifest, source)
        inventory = corpus_inventory(go_root)
        lions = arguments.lions.resolve()
        if not lions.is_file():
            raise DifferentialError("Lions differential executable is missing")
        lions_results = parse_lions(run([lions]))
        with tempfile.TemporaryDirectory(prefix="lions-go124-cache-") as cache:
            environment = os.environ.copy()
            environment.update({
                "GO111MODULE": "off", "GOTOOLCHAIN": "local",
                "GOROOT": str(go_root), "GOCACHE": cache,
            })
            oracle_output = run(
                [go, "run", ORACLE_PATH, "--manifest", MANIFEST_PATH], environment
            )
        oracle_results = json.loads(oracle_output)
        records, differences = compare(expected_ids, lions_results, oracle_results)
        report = {
            "schema_version": 1,
            "id": "book-03-semantic-differential-report-v1",
            "baseline": {"go_version": version, "go_revision": revision},
            "manifest": str(MANIFEST_PATH.relative_to(ROOT)),
            "reference_inventory": inventory,
            "results": {
                "focused_cases": len(records),
                "differences": len(differences),
                "unclassified_differences": len(differences),
                "cases": records,
            },
        }
        report_path = arguments.report
        if not report_path.is_absolute():
            report_path = (ROOT / report_path).resolve()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = report_path.with_name(report_path.name + ".tmp")
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
        temporary.replace(report_path)
        if differences:
            raise DifferentialError("{} semantic differences; inspect {}".format(
                len(differences), report_path
            ))
        print(
            "PASS Go semantic differential: 12 focused cases, 0 differences, "
            "342 types corpus and 3250 compile corpus inventoried"
        )
        return 0
    except (DifferentialError, OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("FAIL Go semantic differential: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
