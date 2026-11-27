#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate canonical manifest records against fixed Go 1.24.6 module views."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def decode_stream(text):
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


def run(command, *, cwd=None, environment=None):
    return subprocess.run(
        [str(item) for item in command],
        cwd=str(cwd) if cwd else None,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )


def module_projection(values):
    result = []
    for value in values:
        replacement = value.get("Replace", {})
        result.append({
            "path": value["Path"],
            "version": value.get("Version", ""),
            "main": value.get("Main", False),
            "replacement": replacement.get("Path", ""),
        })
    return sorted(result, key=lambda item: item["path"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--fixture-root", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    for name in ("producer", "go", "fixture_root", "artifact_directory", "report"):
        setattr(arguments, name, getattr(arguments, name).resolve())
    try:
        arguments.artifact_directory.mkdir(parents=True, exist_ok=True)
        fixture_files = sorted(path for path in arguments.fixture_root.rglob("*") if path.is_file())
        before = {str(path.relative_to(arguments.fixture_root)): digest(path)
                  for path in fixture_files}
        candidate_report = arguments.artifact_directory / "candidate-report.json"
        candidate = run([
            arguments.producer,
            "--fixture-root", arguments.fixture_root,
            "--report", candidate_report,
        ])
        require(candidate.returncode == 0,
                "module manifest producer failed: " + candidate.stdout + candidate.stderr)
        require("PASS Book 9 module manifest candidate" in candidate.stdout,
                "module manifest producer omitted stable success marker")
        report = json.loads(candidate_report.read_text(encoding="utf-8"))
        require(report.get("rejected_manifest_mutations") == 27 and
                report.get("rejected_graph_mutations") == 5 and
                report.get("authority_conflicts_accepted") == 0 and
                report.get("host_paths_in_graph") == 0,
                "manifest fail-closed policy changed")

        go_environment = dict(os.environ)
        go_environment.update({
            "GOROOT": str(arguments.go.parent.parent),
            "GOCACHE": str(arguments.artifact_directory / "go-cache"),
            "GOMODCACHE": str(arguments.artifact_directory / "go-mod-cache"),
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "GOSUMDB": "off",
        })
        go_version = run([arguments.go, "version"], environment=go_environment)
        require(go_version.returncode == 0 and "go1.24.6" in go_version.stdout,
                "module differential requires fixed Go 1.24.6")
        single = run([arguments.go, "list", "-m", "-json", "all"],
                     cwd=arguments.fixture_root / "single", environment=go_environment)
        workspace = run([arguments.go, "list", "-m", "-json", "all"],
                        cwd=arguments.fixture_root / "workspace", environment=go_environment)
        require(single.returncode == 0,
                "single-module Go oracle failed: " + single.stdout + single.stderr)
        require(workspace.returncode == 0,
                "workspace Go oracle failed: " + workspace.stdout + workspace.stderr)
        single_modules = module_projection(decode_stream(single.stdout))
        workspace_modules = module_projection(decode_stream(workspace.stdout))
        require(single_modules == [
            {"path": "example.com/book09/dep", "version": "v1.2.0",
             "main": False, "replacement": "./dep"},
            {"path": "example.com/book09/single", "version": "",
             "main": True, "replacement": ""},
        ], "single-module selected graph differs from locked oracle")
        require(workspace_modules == [
            {"path": "example.com/book09/app", "version": "",
             "main": True, "replacement": ""},
            {"path": "example.com/book09/lib", "version": "",
             "main": True, "replacement": ""},
            {"path": "example.com/book09/third", "version": "v1.0.0",
             "main": False, "replacement": "./third"},
        ], "workspace selected graph differs from locked oracle")
        require(report.get("single_roots") == ["example.com/book09/single"] and
                report.get("workspace_roots") ==
                ["example.com/book09/app", "example.com/book09/lib"],
                "Lions manifest roots differ from Go main modules")

        after = {str(path.relative_to(arguments.fixture_root)): digest(path)
                 for path in fixture_files}
        require(before == after, "parse/list workflow modified a locked manifest fixture")
        report.update({
            "go_differential_cases": 2,
            "go_version": go_version.stdout.strip(),
            "go_single_modules": len(single_modules),
            "go_workspace_modules": len(workspace_modules),
            "unclassified_differences": 0,
            "manifest_bytes_unchanged": True,
        })
        schema = json.loads((ROOT / "config" / "quality" / "schemas" /
                             "book-09-module-manifest-v1.schema.json").read_text(
                                 encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 9 module manifest: four formats, Go roots exact, readonly")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 9 module manifest: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
