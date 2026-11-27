#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the Book 1 source, bootstrap, LLVM SDK, and license baseline."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE_FILE = REPO_ROOT / "config/baselines/book-01-linux-x86_64.json"
PROVENANCE_FILE = REPO_ROOT / "config/provenance/reference-sources.json"
SPDX_MARKER = "SPDX-License-Identifier:"


class Results:
    def __init__(self):
        self.records = []

    def add(self, name, ok, detail):
        self.records.append({"name": name, "ok": bool(ok), "detail": str(detail)})
        state = "PASS" if ok else "FAIL"
        print("{:<4} {:<36} {}".format(state, name, detail))

    @property
    def ok(self):
        return all(record["ok"] for record in self.records)


def load_json(path):
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def run(command):
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    except OSError as error:
        return 127, str(error)
    return completed.returncode, completed.stdout.strip()


def version_tuple(text):
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not match:
        return None
    return tuple(int(part or "0") for part in match.groups())


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_source(source):
    configured = os.environ.get(source["environment"])
    if configured:
        return Path(configured).expanduser().resolve()
    return (REPO_ROOT / source["default_path"]).resolve()


def check_host(results, baseline):
    expected = baseline["host"]
    actual_system = platform.system()
    actual_arch = platform.machine()
    results.add("host.system", actual_system == expected["system"], actual_system)
    results.add("host.architecture", actual_arch == expected["architecture"], actual_arch)
    code, libc_output = run(["getconf", "GNU_LIBC_VERSION"])
    expected_libc = "{} {}".format(expected["libc"], expected["tested_libc_version"])
    results.add("host.libc", code == 0 and libc_output == expected_libc, libc_output or "getconf failed")


def check_sources(results, provenance):
    for source in provenance["sources"]:
        source_id = source["id"]
        root = resolve_source(source)
        results.add(source_id + ".path", root.is_dir(), root)
        if not root.is_dir():
            continue

        code, commit = run(["git", "-C", str(root), "rev-parse", "HEAD"])
        results.add(
            source_id + ".revision",
            code == 0 and commit == source["revision"],
            commit or "git rev-parse failed",
        )

        code, dirty = run(["git", "-C", str(root), "status", "--porcelain"])
        if code != 0:
            clean_detail = dirty or "git status failed"
        elif dirty:
            clean_detail = dirty.splitlines()[0]
        else:
            clean_detail = "tracked and untracked tree clean"
        results.add(
            source_id + ".clean",
            code == 0 and not dirty,
            clean_detail,
        )

        version_path = root / source["version_file"]
        if not version_path.is_file():
            results.add(source_id + ".version", False, "missing " + str(version_path))
        else:
            content = version_path.read_text(encoding="utf-8")
            if "version_first_line" in source:
                actual = content.splitlines()[0] if content.splitlines() else ""
                ok = actual == source["version_first_line"]
                detail = actual
            else:
                missing = [item for item in source["version_contains"] if item not in content]
                ok = not missing
                detail = "23.0.0git" if ok else "missing " + repr(missing)
            results.add(source_id + ".version", ok, detail)

        for relative, expected in source.get("additional_files", {}).items():
            path = root / relative
            actual = path.read_text(encoding="utf-8").strip() if path.is_file() else "<missing>"
            results.add(source_id + "." + relative, actual == expected, actual)


def executable(name, environment=None):
    if environment and os.environ.get(environment):
        return os.environ[environment]
    return shutil.which(name)


def check_command_version(results, name, command, minimum, tested=None):
    if not command:
        results.add("tool." + name, False, "not found")
        return
    code, output = run([command, "--version"])
    actual = version_tuple(output)
    required = version_tuple(minimum)
    ok = code == 0 and actual is not None and required is not None and actual >= required
    detail = "{} at {}".format(output.splitlines()[0] if output else "no output", command)
    if tested and actual != version_tuple(tested):
        detail += " (accepted >= {}, tested {})".format(minimum, tested)
    results.add("tool." + name, ok, detail)


def compiler_family(output):
    lowered = output.lower()
    if "clang" in lowered:
        return "Clang"
    if "gcc" in lowered or "g++" in lowered or "free software foundation" in lowered:
        return "GNU"
    return "Unknown"


def check_bootstrap(results, baseline):
    tools = baseline["build_tools"]
    check_command_version(
        results, "cmake", executable("cmake", "CMAKE"), tools["cmake"]["minimum"], tools["cmake"]["tested"]
    )
    check_command_version(
        results, "ninja", executable("ninja", "NINJA"), tools["ninja"]["minimum"], tools["ninja"]["tested"]
    )
    check_command_version(
        results, "make", executable("make", "MAKE"), tools["make"]["minimum"], tools["make"]["tested"]
    )
    check_command_version(
        results, "python", sys.executable, tools["python"]["minimum"], tools["python"]["tested"]
    )

    compiler = executable("g++", "CXX")
    if not compiler:
        results.add("tool.bootstrap-cxx", False, "CXX/g++ not found")
        return
    code, output = run([compiler, "--version"])
    family = compiler_family(output)
    actual = version_tuple(output)
    minimum_text = baseline["bootstrap_compiler"]["minimum_by_family"].get(family)
    minimum = version_tuple(minimum_text) if minimum_text else None
    ok = code == 0 and actual is not None and minimum is not None and actual >= minimum
    detail = "{} {} at {}".format(family, ".".join(str(part) for part in actual) if actual else "?", compiler)
    results.add("tool.bootstrap-cxx", ok, detail)


def check_llvm_sdk(results, baseline, install_argument):
    configured = (
        install_argument
        or os.environ.get("LIONS_LLVM_INSTALL")
        or str(REPO_ROOT / "out/toolchains/llvm23")
    )
    prefix = Path(configured).expanduser().resolve()
    results.add("llvm-sdk.prefix", prefix.is_dir(), prefix)
    if not prefix.is_dir():
        return

    clang = prefix / "bin/clang++"
    llvm_config = prefix / "bin/llvm-config"
    lld = prefix / "bin/ld.lld"
    cmake_config = prefix / "lib/cmake/llvm/LLVMConfig.cmake"
    llvm_dylib = prefix / "lib/libLLVM.so"
    runtime_dir = prefix / "lib/clang/23/lib/x86_64-unknown-linux-gnu"
    asan_runtime = runtime_dir / "libclang_rt.asan.a"
    ubsan_runtime = runtime_dir / "libclang_rt.ubsan_standalone.a"
    for name, path in (
        ("clang++", clang),
        ("llvm-config", llvm_config),
        ("ld.lld", lld),
        ("LLVMConfig.cmake", cmake_config),
        ("libLLVM.so", llvm_dylib),
        ("asan-runtime", asan_runtime),
        ("ubsan-runtime", ubsan_runtime),
    ):
        results.add("llvm-sdk." + name, path.is_file(), path)

    if clang.is_file():
        code, output = run([str(clang), "--version"])
        actual = version_tuple(output)
        required_major = baseline["lions_compiler"]["required_major"]
        expected_version = baseline["llvm_sdk"]["package_version"]
        expected_revision = baseline["lions_compiler"]["source_revision"]
        results.add(
            "llvm-sdk.clang-identity",
            code == 0
            and actual is not None
            and actual[0] == required_major
            and expected_version in output
            and expected_revision in output,
            output.splitlines()[0] if output else "no output",
        )

    if llvm_config.is_file():
        probes = {
            "version": ["--version"],
            "assertions": ["--assertion-mode"],
            "rtti": ["--has-rtti"],
            "shared-mode": ["--shared-mode"],
            "targets": ["--targets-built"],
        }
        observed = {}
        all_commands_ok = True
        for name, arguments in probes.items():
            code, output = run([str(llvm_config)] + arguments)
            observed[name] = output
            all_commands_ok = all_commands_ok and code == 0
        expected = baseline["llvm_sdk"]
        targets = observed.get("targets", "").split()
        llvm_version = version_tuple(observed.get("version", ""))
        ok = (
            all_commands_ok
            and llvm_version is not None
            and llvm_version[0] == expected["package_major"]
            and observed.get("version") == expected["package_version"]
            and observed.get("assertions") == ("ON" if expected["assertions"] else "OFF")
            and observed.get("rtti") == ("YES" if expected["rtti"] else "NO")
            and observed.get("shared-mode") == ("shared" if expected["link_llvm_dylib"] else "static")
            and all(target in targets for target in expected["targets"])
        )
        results.add("llvm-sdk.configuration", ok, json.dumps(observed, sort_keys=True))

    if cmake_config.is_file():
        cmake_text = cmake_config.read_text(encoding="utf-8")
        expected = baseline["llvm_sdk"]
        required_lines = (
            "set(LLVM_PACKAGE_VERSION {})".format(expected["package_version"]),
            "set(LLVM_LINK_LLVM_DYLIB {})".format("ON" if expected["link_llvm_dylib"] else "OFF"),
            "set(LLVM_ENABLE_ASSERTIONS {})".format("ON" if expected["assertions"] else "OFF"),
            "set(LLVM_ENABLE_EH {})".format("ON" if expected["exceptions"] else "OFF"),
            "set(LLVM_ENABLE_RTTI {})".format("ON" if expected["rtti"] else "OFF"),
        )
        missing = [line for line in required_lines if line not in cmake_text]
        results.add(
            "llvm-sdk.cmake-flags",
            not missing,
            "package/assertions/EH/RTTI/shared match" if not missing else "missing " + repr(missing),
        )

    revision_header = prefix / "include/llvm/Support/VCSRevision.h"
    revision_text = revision_header.read_text(encoding="utf-8") if revision_header.is_file() else ""
    expected_revision = baseline["lions_compiler"]["source_revision"]
    results.add(
        "llvm-sdk.revision",
        expected_revision in revision_text,
        expected_revision if expected_revision in revision_text else "missing expected revision",
    )


def check_licenses(results, provenance):
    for source in provenance["sources"]:
        root = resolve_source(source)
        for license_record in source["licenses"]:
            path = root / license_record["path"]
            actual = sha256(path) if path.is_file() else "<missing>"
            normalized_path = license_record["path"].replace("/", ".")
            name = "license.{}.{}".format(source["id"], normalized_path)
            results.add(name, actual == license_record["sha256"], actual)

    owned_patterns = (
        ".clang-format",
        ".gitignore",
        "REUSE.toml",
        "CMakeLists.txt",
        "cmake/*.cmake",
        "cmake/**/*.cmake",
        "cmake/**/*.in",
        "include/**/*.h",
        "lib/**/CMakeLists.txt",
        "benchmarks/**/*.go",
        "benchmarks/**/go.mod",
        "lib/**/*.cpp",
        "tools/**/*.cpp",
        "tests/**/*.cmake",
        "tests/**/CMakeLists.txt",
        "tests/**/*.cpp",
        "tests/**/*.py",
        "utils/**/*.go",
        "utils/**/*.py",
        "utils/**/*.sh",
    )
    owned_files = set()
    for pattern in owned_patterns:
        owned_files.update(path for path in REPO_ROOT.glob(pattern) if path.is_file())
    missing = []
    for path in sorted(owned_files):
        first_lines = "\n".join(path.read_text(encoding="utf-8").splitlines()[:12])
        if SPDX_MARKER not in first_lines:
            missing.append(str(path.relative_to(REPO_ROOT)))
    results.add(
        "license.owned-spdx",
        not missing,
        "{} checked".format(len(owned_files)) if not missing else "missing: " + ", ".join(missing),
    )

    reuse = REPO_ROOT / "REUSE.toml"
    project_license = REPO_ROOT / "LICENSES/LicenseRef-Lions-Project.txt"
    notice = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    reuse_text = reuse.read_text(encoding="utf-8") if reuse.is_file() else ""
    reuse_fragments = (
        "version = 1",
        '"CMakePresets.json"',
        '"config/**"',
        '"docs/**"',
        'precedence = "override"',
        'SPDX-License-Identifier = "LicenseRef-Lions-Project"',
    )
    missing_reuse = [fragment for fragment in reuse_fragments if fragment not in reuse_text]
    results.add(
        "license.REUSE.toml",
        not missing_reuse,
        reuse if not missing_reuse else "missing " + repr(missing_reuse),
    )

    project_text = project_license.read_text(encoding="utf-8") if project_license.is_file() else ""
    project_ok = "All rights reserved." in project_text and "public distribution license" in project_text
    results.add("license.project-text", project_ok, project_license)

    notice_text = notice.read_text(encoding="utf-8") if notice.is_file() else ""
    notice_fragments = []
    for source in provenance["sources"]:
        notice_fragments.append(source["revision"])
        notice_fragments.extend(record["spdx"] for record in source["licenses"])
    missing_notice = [fragment for fragment in notice_fragments if fragment not in notice_text]
    results.add(
        "license.third-party-notice",
        not missing_notice,
        notice if not missing_notice else "missing " + repr(missing_notice),
    )


def write_report(path, scope, results):
    report = {
        "schema_version": 1,
        "baseline": str(BASELINE_FILE.relative_to(REPO_ROOT)),
        "provenance": str(PROVENANCE_FILE.relative_to(REPO_ROOT)),
        "scope": scope,
        "ok": results.ok,
        "checks": results.records,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scope",
        choices=("sources", "bootstrap", "sdk", "licenses", "all"),
        default="all",
    )
    parser.add_argument("--llvm-install", help="LLVM/Clang installation prefix")
    parser.add_argument("--report", type=Path, help="write a machine-readable JSON report")
    arguments = parser.parse_args()

    baseline = load_json(BASELINE_FILE)
    provenance = load_json(PROVENANCE_FILE)
    results = Results()
    check_host(results, baseline)

    if arguments.scope in ("sources", "all"):
        check_sources(results, provenance)
    if arguments.scope in ("bootstrap", "all"):
        check_bootstrap(results, baseline)
    if arguments.scope in ("sdk", "all"):
        check_llvm_sdk(results, baseline, arguments.llvm_install)
    if arguments.scope in ("licenses", "all"):
        check_licenses(results, provenance)

    if arguments.report:
        write_report(arguments.report.resolve(), arguments.scope, results)
        print("REPORT {}".format(arguments.report.resolve()))

    return 0 if results.ok else 1


if __name__ == "__main__":
    sys.exit(main())
