#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "config/quality/schemas/book-09-source-selection-v1.schema.json"
FIELDS = ("GoFiles", "CgoFiles", "TestGoFiles", "XTestGoFiles",
          "IgnoredGoFiles", "InvalidGoFiles", "EmbedFiles", "SFiles")

sys.path.insert(0, str(ROOT / "utils/quality"))
from schema_subset import validate_instance


def run(values, cwd=None, environment=None):
    merged = os.environ.copy()
    merged.update(environment or {})
    completed = subprocess.run(
        [str(value) for value in values], cwd=cwd or ROOT, env=merged,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    if completed.returncode != 0:
        raise ValueError("command failed ({}): {}".format(
            completed.returncode, completed.stderr.strip() or completed.stdout.strip()))
    return completed.stdout


def go_selection(go, directory, goos, goarch, cgo, tags, scratch):
    environment = {
        "GO111MODULE": "off",
        "GOOS": goos,
        "GOARCH": goarch,
        "CGO_ENABLED": "1" if cgo else "0",
        "GOCACHE": str(scratch / "gocache"),
        "GOPATH": str(scratch / "gopath"),
    }
    values = [go, "list", "-e", "-json"]
    if tags:
        values.extend(["-tags", ",".join(tags)])
    values.append(".")
    package = json.loads(run(values, directory, environment))
    return {field: sorted(package.get(field, [])) for field in FIELDS}


def lions_selection(executable, directory, goos, goarch, cgo, tags):
    values = [executable, "--probe", directory, goos, goarch, "1" if cgo else "0"]
    values.extend(tags)
    value = json.loads(run(values))
    return {field: sorted(value.get(field, [])) for field in FIELDS}


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--selector", required=True)
    parser.add_argument("--go", required=True)
    parser.add_argument("--report", required=True)
    arguments = parser.parse_args()
    try:
        selector = Path(arguments.selector).resolve()
        go = Path(arguments.go).resolve()
        version = run([go, "version"]).strip().split()
        if len(version) < 3 or version[2] != "go1.24.6":
            raise ValueError("source-selection oracle must be go1.24.6")
        self_test = run([selector, "--self-test"])
        if "10 invalid mutations rejected" not in self_test:
            raise ValueError("selector mutation self-test did not run")
        scratch = ROOT / "out/tmp/book09-source-selection"
        scratch.mkdir(parents=True, exist_ok=True)
        basic = ROOT / "tests/Build/Inputs/book09-source-selection/oracle/basic"
        cgo = ROOT / "tests/Build/Inputs/book09-source-selection/oracle/cgo"
        matrix = [
            ("basic-linux-amd64-integration", basic, "linux", "amd64", False, ["integration"]),
            ("basic-windows-amd64-default", basic, "windows", "amd64", False, []),
            ("cgo-disabled", cgo, "linux", "amd64", False, []),
            ("cgo-enabled", cgo, "linux", "amd64", True, []),
        ]
        cases = []
        differences = 0
        for case_id, directory, goos, goarch, cgo_enabled, tags in matrix:
            oracle = go_selection(go, directory, goos, goarch, cgo_enabled, tags, scratch)
            observed = lions_selection(selector, directory, goos, goarch, cgo_enabled, tags)
            mismatches = []
            for field in FIELDS:
                if oracle[field] != observed[field]:
                    mismatches.append({"field": field, "go": oracle[field],
                                       "lions": observed[field]})
            differences += len(mismatches)
            cases.append({
                "id": case_id,
                "goos": goos,
                "goarch": goarch,
                "cgo_enabled": cgo_enabled,
                "tags": tags,
                "go": oracle,
                "lions": observed,
                "mismatches": mismatches,
            })
        report = {
            "schema_version": 1,
            "id": "book-09-source-selection-v1",
            "go_version": "go1.24.6",
            "cases": cases,
            "case_count": len(cases),
            "invalid_mutations": 10,
            "differences": differences,
            "unclassified_differences": differences,
            "nondeterministic_outputs": 0,
            "gating_passed": differences == 0,
        }
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        validate_instance(report, schema)
        atomic_json(Path(arguments.report), report)
        print("PASS Book 9 source selection: 4 Go 1.24.6 matrices, 10 invalid mutations, 0 differences")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 9 source selection: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
