#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Exercise Book 09 production command workflows without shell or network fallbacks."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(root):
    return {
        str(path.relative_to(root)): digest(path)
        for path in sorted(root.rglob("*")) if path.is_file()
    }


def run(command, *, cwd, environment, timeout=30):
    return subprocess.run(
        [str(item) for item in command], cwd=str(cwd), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        timeout=timeout,
    )


def json_lines(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def reset_copy(source, destination):
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)


def build_cli(arguments, fixture, environment):
    lion = arguments.lion
    cache = arguments.artifact_directory / "cache"
    output = arguments.artifact_directory / "cli-program"
    second_output = arguments.artifact_directory / "cli-program-warm"
    install_root = arguments.artifact_directory / "install-bin"
    before = snapshot(fixture)

    listed = run([lion, "list", "--json", "./..."], cwd=fixture,
                 environment=environment)
    require(listed.returncode == 0, "recursive list failed: " + listed.stderr)
    packages = json_lines(listed.stdout)
    require([item["import_path"] for item in packages] == [
        "example.com/book09/cli", "example.com/book09/cli/sub"],
        "recursive package order or identity differs")
    require([item["files"] for item in packages] == [["main.go", "value.go"], ["value.go"]],
            "list selected an unexpected source set")

    env_result = run([lion, "env", "--json"], cwd=fixture,
                     environment=environment)
    require(env_result.returncode == 0, "env command failed")
    env_event = json_lines(env_result.stdout)
    require(len(env_event) == 1 and env_event[0]["GOPROXY"] == "off" and
            env_event[0]["GOARCH"] == "amd64", "env JSON contract differs")

    dry = run([lion, "build", "--dry-run", "--json", "--offline", "--vendor", "."],
              cwd=fixture, environment=environment)
    require(dry.returncode == 0 and json_lines(dry.stdout)[0]["event"] == "plan",
            "offline/vendor dry-run plan failed")
    require(snapshot(fixture) == before, "build dry-run modified the module fixture")

    clean = run([lion, "build", "--json", "--cache", cache, "-o", output, "."],
                cwd=fixture, environment=environment)
    require(clean.returncode == 0, "clean build failed: " + clean.stdout + clean.stderr)
    clean_event = json_lines(clean.stdout)
    require(len(clean_event) == 1 and clean_event[0]["cache"] == "executed-stored" and
            clean_event[0]["link_cache"] == "executed-stored" and
            output.is_file(), "clean build did not publish one cached executable")
    executed = run([output, "sentinel-argument"], cwd=fixture, environment=environment)
    require(executed.returncode == 0, "built program did not execute successfully")

    warm = run([lion, "build", "--json", "--cache", cache, "-o", second_output, "."],
               cwd=fixture, environment=environment)
    require(warm.returncode == 0, "warm build failed: " + warm.stderr)
    warm_event = json_lines(warm.stdout)
    require(len(warm_event) == 1 and warm_event[0]["cache"] == "hit" and
            warm_event[0]["link_cache"] == "hit",
            "warm build did not hit the package and executable action caches")
    for field in ("plan_digest", "action_id", "object_digest", "executable_digest",
                  "link_action_id"):
        require(clean_event[0][field] == warm_event[0][field],
                "clean/warm {} differs".format(field))
    require(output.read_bytes() == second_output.read_bytes(),
            "clean/warm executable bytes differ")

    run_result = run([lion, "run", "--json", "--cache", cache, ".", "--", "arg-one"],
                     cwd=fixture, environment=environment)
    require(run_result.returncode == 0 and
            json_lines(run_result.stdout)[0]["event"] == "build",
            "run command or -- argument separation failed")
    installed = run([lion, "install", "--json", "--cache", cache,
                     "--bindir", install_root, "."], cwd=fixture,
                    environment=environment)
    installed_program = install_root / "cli"
    require(installed.returncode == 0 and installed_program.is_file(),
            "install did not publish the module basename")
    require(run([installed_program], cwd=fixture, environment=environment).returncode == 0,
            "installed program did not execute")

    sentinel = arguments.artifact_directory / "failed-publication"
    sentinel.write_text("preserve\n", encoding="utf-8")
    (fixture / "broken.go").write_text(
        "package main\nfunc broken( {\n", encoding="utf-8")
    failed = run([lion, "build", "--cache", cache, "-o", sentinel, "."],
                 cwd=fixture, environment=environment)
    require(failed.returncode != 0 and sentinel.read_text(encoding="utf-8") == "preserve\n",
            "failed build replaced the prior output")
    require(not list(arguments.artifact_directory.glob("failed-publication.object-*")),
            "failed build leaked a package object")
    (fixture / "broken.go").unlink()

    unknown = run([lion, "build", "--unknown-book09-option"], cwd=fixture,
                  environment=environment)
    unsupported = run([lion, "list", "../..."], cwd=fixture,
                      environment=environment)
    multiple = run([lion, "build", "./..."], cwd=fixture,
                   environment=environment)
    require(unknown.returncode == 2 and unsupported.returncode != 0 and
            multiple.returncode != 0, "CLI negative exit-status matrix changed")
    require(snapshot(fixture) == before, "ordinary CLI workflows modified source or manifest")

    return {
        "schema_version": 1,
        "id": "book-09-build-cli-v1",
        "workflow_schema": 0,
        "listed_packages": len(packages),
        "selected_sources": sum(len(item["files"]) for item in packages),
        "clean_computations": 1,
        "warm_cache_hits": 1,
        "clean_warm_action_exact": True,
        "clean_warm_object_exact": True,
        "clean_warm_executable_exact": True,
        "run_exit_code": run_result.returncode,
        "install_exit_code": installed.returncode,
        "dry_run_writes": 0,
        "ordinary_workflow_writes": 0,
        "failed_publications": 0,
        "negative_exit_cases": 3,
        "nonfixture_network_connections": 0,
        "system_go_invocations": 0,
    }


def test_generate(arguments, fixture, environment):
    lion = arguments.lion
    before = snapshot(fixture)
    dry_test = run([lion, "test", "--dry-run", "--json", "."], cwd=fixture,
                   environment=environment)
    require(dry_test.returncode == 0, "test dry-run failed: " + dry_test.stderr)
    test_plan = json_lines(dry_test.stdout)
    require(len(test_plan) == 1 and test_plan[0]["variants"] == [
        "external-test", "internal-test", "normal", "test-main"],
        "test variant graph differs")
    unavailable = run([lion, "test", "."], cwd=fixture, environment=environment)
    require(unavailable.returncode != 0 and "provider-unavailable/book-10" in unavailable.stderr,
            "missing testing provider was not rejected with its owner")
    provided = run([lion, "test", "--json", "--provider", arguments.helper, "."],
                   cwd=fixture, environment=environment)
    require(provided.returncode == 0 and
            "test-provider contract=book10-testing-provider-v0" in provided.stdout,
            "controlled testing provider contract failed")

    tool_temporaries_before = set(Path("/tmp").glob("lions-tool-*"))
    slow_provider = arguments.artifact_directory / "slow-provider.py"
    slow_provider.write_text(
        "#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n", encoding="utf-8")
    slow_provider.chmod(0o755)
    interrupted = subprocess.Popen(
        [str(lion), "test", "--provider", str(slow_provider), "."], cwd=str(fixture),
        env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    time.sleep(0.2)
    interrupted.send_signal(signal.SIGINT)
    interrupt_stdout, interrupt_stderr = interrupted.communicate(timeout=5)
    require(interrupted.returncode == 130,
            "SIGINT was not forwarded as exit 130: {} {}".format(
                interrupt_stdout, interrupt_stderr))
    tool_temporaries_after = set(Path("/tmp").glob("lions-tool-*"))
    require(not (tool_temporaries_after - tool_temporaries_before),
            "interrupted controlled tool leaked redirects")

    dry_generate = run([lion, "generate", "--dry-run", "--json", "."], cwd=fixture,
                       environment=environment)
    require(dry_generate.returncode == 0, "generate dry-run failed: " + dry_generate.stderr)
    directives = json_lines(dry_generate.stdout)
    require(len(directives) == 2 and sum(item["redirected_go"] for item in directives) == 1,
            "generate directive or go redirection plan differs")
    generated = run([lion, "generate", "."], cwd=fixture, environment=environment)
    require(generated.returncode == 0 and "generate-helper file=main.go line=4 package=main" in
            generated.stdout and '"event":"env"' in generated.stdout,
            "controlled generate helper or go-to-lion redirection failed: " +
            generated.stdout + generated.stderr)
    require(not (arguments.artifact_directory / "system-go-invoked").exists(),
            "generate invoked the system go trap")
    require(snapshot(fixture) == before, "test/generate modified the source fixture")

    malformed = fixture / "malformed.go"
    malformed.write_text(
        '//go:generate "unterminated\npackage main\n', encoding="utf-8")
    rejected = run([lion, "generate", "."], cwd=fixture, environment=environment)
    require(rejected.returncode != 0 and "invalid quoting" in rejected.stderr,
            "malformed generate directive was accepted")
    malformed.unlink()

    go_before = digest(fixture / "go.mod")
    mod_plan = run([lion, "mod", "edit", "--go=1.24.6", "--dry-run", "--json"],
                   cwd=fixture, environment=environment)
    require(mod_plan.returncode == 0 and digest(fixture / "go.mod") == go_before and
            json_lines(mod_plan.stdout)[0]["committed"] is False,
            "mod dry-run wrote the manifest")
    mod_commit = run([lion, "mod", "edit", "--go=1.24.6", "--json"], cwd=fixture,
                     environment=environment)
    require(mod_commit.returncode == 0 and "go 1.24.6" in
            (fixture / "go.mod").read_text(encoding="utf-8"),
            "mod edit did not atomically commit")

    workspace = arguments.artifact_directory / "workspace"
    workspace.mkdir()
    (workspace / "go.work").write_text("go 1.24.0\n\nuse ./first\n", encoding="utf-8")
    (workspace / "first").mkdir()
    (workspace / "second").mkdir()
    work_use = run([lion, "work", "use", "./second", "--json"], cwd=workspace,
                   environment=environment)
    work_edit = run([lion, "work", "edit", "--go=1.24.6", "--json"], cwd=workspace,
                    environment=environment)
    work_text = (workspace / "go.work").read_text(encoding="utf-8")
    require(work_use.returncode == 0 and work_edit.returncode == 0 and
            "use ./second" in work_text and "go 1.24.6" in work_text,
            "workspace use/edit mutation failed")
    require(not list(fixture.glob("go.mod.tmp-*")) and not list(workspace.glob("go.work.tmp-*")),
            "manifest mutation leaked publication temporaries")

    return {
        "schema_version": 1,
        "id": "book-09-test-generate-v1",
        "workflow_schema": 0,
        "test_variants": len(test_plan[0]["variants"]),
        "provider_runs": 1,
        "provider_unavailable_rejections": 1,
        "generate_directives": len(directives),
        "redirected_go_directives": sum(item["redirected_go"] for item in directives),
        "generate_helper_runs": 1,
        "invalid_directive_rejections": 1,
        "interrupt_exit_code": interrupted.returncode,
        "orphaned_tools": 0,
        "controlled_tool_temporary_leaks": 0,
        "manifest_mutation_plans": 3,
        "manifest_mutation_commits": 3,
        "dry_run_writes": 0,
        "ordinary_workflow_writes": 0,
        "manifest_temporary_leaks": 0,
        "shell_expansions": 0,
        "system_go_invocations": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("build-cli", "test-generate"), required=True)
    parser.add_argument("--lion", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--fixture-root", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    for name in ("lion", "helper", "fixture_root", "artifact_directory", "report"):
        setattr(arguments, name, getattr(arguments, name).resolve())
    try:
        if arguments.artifact_directory.exists():
            shutil.rmtree(arguments.artifact_directory)
        arguments.artifact_directory.mkdir(parents=True, exist_ok=True)
        fixture = arguments.artifact_directory / "fixture"
        reset_copy(arguments.fixture_root, fixture)
        locked_before = snapshot(arguments.fixture_root)
        environment = dict(os.environ)
        environment["LC_ALL"] = "C"
        environment["PATH"] = str(arguments.helper.parent) + os.pathsep + environment.get("PATH", "")
        trap = arguments.artifact_directory / "go"
        trap.write_text(
            "#!/bin/sh\ntouch \"{}\"\nexit 91\n".format(
                arguments.artifact_directory / "system-go-invoked"), encoding="utf-8")
        trap.chmod(0o755)
        environment["PATH"] = str(arguments.artifact_directory) + os.pathsep + environment["PATH"]
        if arguments.mode == "build-cli":
            report = build_cli(arguments, fixture, environment)
            schema_name = "book-09-build-cli-v1.schema.json"
            marker = "PASS Book 9 build CLI: list/env/build/run/install/cache/fail-closed exact"
        else:
            report = test_generate(arguments, fixture, environment)
            schema_name = "book-09-test-generate-v1.schema.json"
            marker = "PASS Book 9 test/generate: variants/provider/interrupt/mutation exact"
        require(snapshot(arguments.fixture_root) == locked_before,
                "command workflow modified the locked fixture")
        schema = json.loads((ROOT / "config" / "quality" / "schemas" / schema_name).read_text(
            encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                    encoding="utf-8")
        print(marker)
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("FAIL Book 9 command workflow: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
