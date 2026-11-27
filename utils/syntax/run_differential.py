#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Replay the Book 2 parse-only differential against pinned Go 1.24.6."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GO = ROOT.parent / "go-compiler-research" / "workspace" / "go"
PINNED_REVISION = "7f36edc26d4e3becb6d9c9008ff00f260bb19055"


def run(command, cwd=ROOT, env=None):
    return subprocess.run(
        [str(item) for item in command], cwd=str(cwd), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)


def validate_go(go_source):
    revision = run(["git", "rev-parse", "HEAD"], cwd=go_source)
    if revision.returncode or revision.stdout.strip() != PINNED_REVISION:
        raise RuntimeError("Go source revision is not pinned Go 1.24.6")
    version = (go_source / "VERSION").read_text(encoding="utf-8").splitlines()[0]
    if version != "go1.24.6":
        raise RuntimeError("Go VERSION is not go1.24.6")


def build_oracle(go_source):
    output = ROOT / "out" / "tools" / "go-parse-oracle"
    cache = ROOT / "out" / "cache" / "book-02-go1.24.6"
    scratch = ROOT / "out" / "tmp" / "syntax" / "differential"
    output.parent.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    scratch.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["GOROOT"] = str(go_source)
    env["GOCACHE"] = str(cache)
    env["GOTMPDIR"] = str(scratch)
    command = [go_source / "bin" / "go", "build", "-o", output,
               ROOT / "utils" / "syntax" / "go-parse-oracle" / "main.go"]
    built = run(command, env=env)
    if built.returncode:
        raise RuntimeError("failed to build Go parser oracle: " + built.stderr)
    return output


def corpus(go_source):
    production = sorted(path for path in (go_source / "src").rglob("*.go")
                        if path.is_file() and "testdata" not in path.parts)
    focused = sorted(path for path in
                     (go_source / "src" / "cmd" / "compile" / "internal" /
                      "syntax" / "testdata").rglob("*.go") if path.is_file())
    focused += sorted(path for path in
                      (go_source / "src" / "go" / "parser" / "testdata").rglob("*.go")
                      if path.is_file())
    focused += sorted(path for path in (go_source / "test" / "syntax").rglob("*.go")
                      if path.is_file())
    # Preserve stable order while removing paths shared by nested roots.
    seen = set()
    unique = []
    for path in focused:
        resolved = str(path.resolve())
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return production, unique


def oracle_results(oracle, paths):
    result = run([oracle] + paths)
    if result.returncode:
        raise RuntimeError("Go parser oracle failed: " + result.stderr)
    records = {}
    for line in result.stdout.splitlines():
        record = json.loads(line)
        records[str(Path(record["path"]).resolve())] = record
    return records


def lions_valid(lion, path):
    result = run([lion, "--syntax-only", "--color=never", path])
    return result.returncode == 0, result.stderr.splitlines()[:4]


def digest_paths(paths, source_root):
    digest = hashlib.sha256()
    source_root = source_root.resolve()
    for path in paths:
        relative = path.resolve().relative_to(source_root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        data = path.read_bytes()
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def main():
    parser_ = argparse.ArgumentParser()
    parser_.add_argument("--lion", required=True, type=Path)
    parser_.add_argument("--go-source", type=Path,
                         default=Path(os.environ.get("LIONS_GO_SOURCE", DEFAULT_GO)))
    parser_.add_argument("--report", type=Path)
    args = parser_.parse_args()
    go_source = args.go_source.resolve()
    lion = args.lion.resolve()
    validate_go(go_source)
    oracle = build_oracle(go_source)
    production, focused = corpus(go_source)
    all_paths = production + focused
    expected = oracle_results(oracle, all_paths)

    invalid_production = [path for path in production
                          if not expected[str(path.resolve())]["valid"]]
    if invalid_production:
        raise RuntimeError("production corpus contains Go-parser-invalid files")
    # One process proves the complete positive corpus while avoiding thousands
    # of startup cycles. Focused mixed-validity files are compared individually.
    positive = run([lion, "--syntax-only", "--color=never"] + production)
    differences = []
    if positive.returncode:
        differences.append({"path": "<production-batch>", "go_valid": True,
                            "lions_valid": False,
                            "diagnostic": positive.stderr.splitlines()[:8]})
    for path in focused:
        actual, diagnostic = lions_valid(lion, path)
        go_valid = expected[str(path.resolve())]["valid"]
        if actual != go_valid:
            differences.append({"path": str(path.relative_to(go_source)),
                                "go_valid": go_valid, "lions_valid": actual,
                                "diagnostic": diagnostic,
                                "go_error": expected[str(path.resolve())].get("error", "")})

    report = {
        "schema_version": 1,
        "baseline": {"go_version": "go1.24.6", "go_revision": PINNED_REVISION},
        "corpus": {"production_files": len(production), "focused_files": len(focused),
                   "sha256": digest_paths(all_paths, go_source)},
        "results": {"unclassified_differences": len(differences),
                    "differences": differences},
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
    if differences:
        print(json.dumps(report, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    print("PASS Go parse differential: {} production, {} focused, 0 differences".format(
        len(production), len(focused)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
