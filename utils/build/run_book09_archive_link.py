#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build, validate, link, run, and Go-differentiate Lions archives."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def run(command, *, cwd=None, environment=None):
    return subprocess.run(
        [str(item) for item in command],
        cwd=str(cwd) if cwd is not None else None,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--go-fixture", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    for field in ("producer", "clang", "go", "go_fixture",
                  "artifact_directory", "report"):
        setattr(arguments, field, getattr(arguments, field).resolve())
    try:
        arguments.artifact_directory.mkdir(parents=True, exist_ok=True)
        candidate_report = arguments.artifact_directory / "producer-report.json"
        produced = run([
            arguments.producer,
            "--clang", arguments.clang,
            "--artifact-directory", arguments.artifact_directory,
            "--report", candidate_report,
        ])
        require(produced.returncode == 0,
                "archive/link producer failed: " + produced.stdout + produced.stderr)
        require("PASS Book 9 archive/link candidate" in produced.stdout,
                "archive/link producer omitted its stable success marker")
        report = json.loads(candidate_report.read_text(encoding="utf-8"))
        require(report.get("rejected_mutations") == 36 and
                report.get("accepted_corruptions") == 0 and
                report.get("corrupt_tool_launches") == 0,
                "archive/link corruption policy changed")
        require(report.get("archive_only_dependencies") is True and
                report.get("dependency_source_reads_during_link") == 0,
                "LinkUnit reopened dependency source after archive production")
        require(report.get("executable_byte_exact") is True and
                report.get("link_failure_preserved_target") is True,
                "link reproducibility or atomic failure publication changed")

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
                "archive/init differential requires fixed Go 1.24.6")
        go_run = run([arguments.go, "run", "./cmd/app"], cwd=arguments.go_fixture,
                     environment=go_environment)
        require(go_run.returncode == 0,
                "Go archive/init reference failed: " + go_run.stdout + go_run.stderr)
        require(go_run.stdout == report.get("lions_stdout"),
                "Lions LinkUnit init/result trace differs from Go")
        report.update({
            "go_differential_cases": 1,
            "go_version": go_version.stdout.strip(),
            "go_stdout": go_run.stdout,
            "init_trace_matches_go": True,
        })
        schema = json.loads((ROOT / "config" / "quality" / "schemas" /
                             "book-09-archive-link-v1.schema.json").read_text(
                                 encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 9 archive/link: deterministic .lia, archive-only LLD, Go init exact")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 9 archive/link: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
