#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Exercise lion from source through ELF object and executable."""

import argparse
from pathlib import Path
import subprocess
import sys


def run(lion, arguments):
    return subprocess.run(
        [lion] + arguments,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lion", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-readobj", required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--harness", type=Path, required=True)
    arguments = parser.parse_args()

    help_result = run(arguments.lion, ["--help"])
    require(help_result.returncode == 0, "--help must exit 0")
    require("USAGE: lion" in help_result.stdout, "--help must describe usage")
    require("--error-limit=<n>" in help_result.stdout, "--help must describe diagnostics")
    require(not help_result.stderr, "--help must not write stderr")

    version_result = run(arguments.lion, ["--version"])
    require(version_result.returncode == 0, "--version must exit 0")
    require(version_result.stdout == "lion 0.1.0-dev\n", "unexpected version output")
    require(not version_result.stderr, "--version must not write stderr")

    plan_result = run(
        arguments.lion,
        [
            "--print-plan",
            "-O3",
            "--target=aarch64-unknown-linux-gnu",
            "--dump=tokens,mir",
            "--color=never",
            "--error-limit=0",
            "--tab-width=4",
            "-o",
            "program.o",
            "main.go",
            "support.go",
        ],
    )
    require(plan_result.returncode == 0, "--print-plan must exit 0")
    for fragment in (
        "action: emit-object",
        'target: "aarch64-unknown-linux-gnu"',
        "optimization: O3",
        "diagnostics: color=never,error-limit=0,tab-width=4",
        'output: "program.o"',
        'inputs: "main.go" "support.go"',
        "dumps: tokens,mir",
    ):
        require(fragment in plan_result.stdout, "plan is missing " + repr(fragment))
    require(not plan_result.stderr, "--print-plan must not write stderr")

    invalid_result = run(arguments.lion, ["--not-an-option"])
    require(invalid_result.returncode == 2, "invalid option must exit 2")
    require(not invalid_result.stdout, "invalid option must not write stdout")
    require(
        invalid_result.stderr.startswith("lion: error: unknown argument"),
        "invalid option must have a stable stderr diagnostic",
    )

    scratch = Path(arguments.lion).resolve().parent
    source_input = scratch / "lion-cli-input.go"
    invalid_source = scratch / "lion-cli-invalid.go"
    invalid_syntax = scratch / "lion-cli-invalid-syntax.go"
    semantic_invalid = scratch / "lion-cli-invalid-sema.go"
    object_output = scratch / "lion-cli-output.o"
    invalid_output = scratch / "lion-cli-invalid.o"
    executable_output = scratch / "lion-cli-output"
    probe_object = scratch / "lion-cli-probe.o"
    harness_output = scratch / "lion-cli-harness"
    missing_input = scratch / "lion-cli-missing.go"
    for path in (
        source_input,
        invalid_source,
        invalid_syntax,
        semantic_invalid,
        object_output,
        invalid_output,
        executable_output,
        probe_object,
        harness_output,
        missing_input,
    ):
        if path.exists():
            path.unlink()
    source_input.write_text(
        "package main\n"
        "func add(a int, b int) int { return a + b }\n"
        "func main() { add(20, 22) }\n",
        encoding="utf-8",
    )
    invalid_source.write_text("package @ main\n", encoding="utf-8")
    invalid_syntax.write_text(
        "package main\nfunc main( { return 1 + }\n", encoding="utf-8"
    )
    semantic_invalid.write_text(
        "package main\nfunc main() int { return missing }\n", encoding="utf-8"
    )
    try:
        compile_result = run(
            arguments.lion, ["-o", str(object_output), str(source_input)]
        )
        require(compile_result.returncode == 0, "valid input must emit an object")
        require(not compile_result.stdout, "ordinary compilation must not write stdout")
        require(not compile_result.stderr, "ordinary compilation must not diagnose")
        require(
            "\x1b[" not in compile_result.stderr,
            "successful compilation must not contain ANSI escapes",
        )
        require(
            object_output.read_bytes()[:4] == b"\x7fELF",
            "successful compile must publish an ELF object",
        )

        inspected = subprocess.run(
            [arguments.llvm_readobj, "--file-headers", "--symbols", str(object_output)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        require(inspected.returncode == 0, "llvm-readobj must accept Lions object")
        for symbol in ("lions.main.add", "lions.main.main", "main"):
            require(symbol in inspected.stdout, "object is missing symbol " + symbol)

        linked = subprocess.run(
            [arguments.clang, "-fuse-ld=lld", str(object_output), "-o", str(executable_output)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        require(linked.returncode == 0, "Lions object must link into an executable")
        executed = subprocess.run([str(executable_output)])
        require(executed.returncode == 0, "generated main entry wrapper must exit 0")

        probe_compile = run(
            arguments.lion, ["-O0", "-o", str(probe_object), str(arguments.probe)]
        )
        require(probe_compile.returncode == 0, "non-main package must emit an object")
        harness_link = subprocess.run(
            [
                arguments.clang,
                "-fuse-ld=lld",
                str(arguments.harness),
                str(probe_object),
                "-o",
                str(harness_output),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        require(harness_link.returncode == 0, "test harness must link against Lions function")
        harness_run = subprocess.run([str(harness_output)])
        require(harness_run.returncode == 0, "add(20, 22) must produce 42")

        dump_result = run(
            arguments.lion,
            [
                "--dump=tokens,ast,hir,mir,llvm",
                "-o",
                str(object_output),
                str(source_input),
            ],
        )
        require(dump_result.returncode == 0, "all stage dumps preserve successful compilation")
        require(
            "token-buffer file=1 complete=true errors=0" in dump_result.stdout
            and " inserted text=\"\"" in dump_result.stdout,
            "--dump=tokens must expose the complete normalized token stream",
        )
        require(not dump_result.stderr, "successful dumps must not diagnose")
        require(
            "parse-output complete=true errors=0" in dump_result.stdout
            and "function-decl" in dump_result.stdout,
            "--dump=ast must expose the parser-created tree",
        )
        for fragment in (
            'hir-module package="main"',
            'mir-module package="main"',
            'target triple = "x86_64-unknown-linux-gnu"',
        ):
            require(fragment in dump_result.stdout, "dump is missing " + repr(fragment))

        invalid_compile = run(
            arguments.lion,
            ["--dump=tokens", "-o", str(invalid_output), str(invalid_source)],
        )
        require(invalid_compile.returncode == 1, "lexically invalid input must exit 1")
        require(
            "token-buffer file=1 complete=true errors=1" in invalid_compile.stdout
            and " invalid " in invalid_compile.stdout,
            "invalid input must retain a dumpable recovery token buffer",
        )
        require(
            "error[L2001]: invalid character byte 0x40" in invalid_compile.stderr,
            "invalid source must use the stable lexical diagnostic",
        )
        require(
            "error[L9001]" not in invalid_compile.stderr,
            "a lexical failure must not continue to Sema/CodeGen",
        )
        require(
            not invalid_output.exists(),
            "a lexical failure must not leave an output artifact",
        )

        invalid_parse = run(
            arguments.lion,
            ["--dump=ast", "-o", str(invalid_output), str(invalid_syntax)],
        )
        require(invalid_parse.returncode == 1, "syntactically invalid input must exit 1")
        require(
            "parse-output complete=true errors=" in invalid_parse.stdout
            and "error-expr" in invalid_parse.stdout,
            "syntax recovery must remain inspectable through --dump=ast",
        )
        require(
            "error[L3001]" in invalid_parse.stderr,
            "syntax failure must use a stable parser diagnostic",
        )
        require(
            "error[L9001]" not in invalid_parse.stderr,
            "a syntax failure must not continue to Sema/CodeGen",
        )
        require(
            not invalid_output.exists(),
            "a syntax failure must not leave an output artifact",
        )

        semantic_result = run(
            arguments.lion,
            ["-o", str(invalid_output), str(semantic_invalid)],
        )
        require(semantic_result.returncode == 1, "semantic failure must exit 1")
        require(
            "error[L4010]" in semantic_result.stderr
            and "error[L4001]" in semantic_result.stderr,
            "semantic failure must retain classified main/name diagnostics",
        )
        require(not invalid_output.exists(), "semantic failure must not publish an object")

        missing_result = run(arguments.lion, [str(missing_input)])
        require(missing_result.returncode == 1, "missing source input must exit 1")
        require(not missing_result.stdout, "missing source input must not write stdout")
        require(
            "error[L1001]: unable to open source file" in missing_result.stderr,
            "missing source input must report the SourceManager failure",
        )
        require(
            "\x1b[" not in missing_result.stderr,
            "captured missing-file diagnostics must be plain by default",
        )

        always_result = run(arguments.lion, ["--color=always", str(missing_input)])
        require(always_result.returncode == 1, "forced-color failure must exit 1")
        require(
            "\x1b[1;31merror\x1b[0m[L1001]" in always_result.stderr,
            "--color=always must force ANSI severity styling",
        )

        never_result = run(arguments.lion, ["--color=never", str(missing_input)])
        require(never_result.returncode == 1, "color-disabled failure must exit 1")
        require(
            "\x1b[" not in never_result.stderr,
            "--color=never must suppress ANSI styling",
        )

        for option, fragment in (
            ("--color=sometimes", "invalid diagnostic color mode"),
            ("--error-limit=-1", "expected an unsigned decimal integer"),
            ("--tab-width=17", "expected an integer between 1 and 16"),
        ):
            invalid_diagnostic = run(arguments.lion, [option, str(source_input)])
            require(
                invalid_diagnostic.returncode == 2,
                option + " must be a command-line error",
            )
            require(
                fragment in invalid_diagnostic.stderr,
                option + " must explain its accepted domain",
            )
    finally:
        for path in (
            source_input,
            invalid_source,
            invalid_syntax,
            semantic_invalid,
            object_output,
            invalid_output,
            executable_output,
            probe_object,
            harness_output,
        ):
            if path.exists():
                path.unlink()

    print("PASS lion executable CLI tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
