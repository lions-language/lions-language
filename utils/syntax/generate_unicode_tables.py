#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Generate or check Lions Unicode L/Nd/Lu tables from fixed Go 1.24.6."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
PROVENANCE_PATH = REPO_ROOT / "config/provenance/reference-sources.json"
SCANNER_PATH = REPO_ROOT / "utils/syntax/go-unicode-scan/main.go"
OUTPUT_PATH = REPO_ROOT / "lib/Lex/UnicodeTables.inc"
MANIFEST_PATH = REPO_ROOT / "config/syntax/go-unicode15-tables.json"
SCRATCH_ROOT = REPO_ROOT / "out/tmp/syntax/unicode-tables"
GENERATOR_VERSION = 1
EXPECTED_UNICODE_VERSION = "15.0.0"


class GenerationError(RuntimeError):
    pass


def load_json(path):
    try:
        with path.open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError) as error:
        raise GenerationError("cannot read JSON {}: {}".format(path, error))


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def sha256_file(path):
    return sha256_bytes(path.read_bytes())


def canonical_bytes(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def source_record():
    provenance = load_json(PROVENANCE_PATH)
    records = [
        record
        for record in provenance.get("sources", [])
        if record.get("id") == "go-1.24.6"
    ]
    if len(records) != 1:
        raise GenerationError("provenance must contain exactly one go-1.24.6 source")
    return records[0]


def resolve_go_root(argument, source):
    if argument:
        return argument.expanduser().resolve()
    configured = os.environ.get(source["environment"])
    if configured:
        return Path(configured).expanduser().resolve()
    return (REPO_ROOT / source["default_path"]).resolve()


def run(command, environment=None, cwd=None):
    try:
        completed = subprocess.run(
            [str(argument) for argument in command],
            cwd=str(cwd) if cwd else None,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
    except OSError as error:
        raise GenerationError("cannot execute {}: {}".format(command[0], error))
    if completed.returncode != 0:
        raise GenerationError(
            "command failed ({}): {}\n{}".format(
                completed.returncode,
                " ".join(str(argument) for argument in command),
                (completed.stdout + completed.stderr).strip(),
            )
        )
    return completed.stdout


def validate_source(go_root, source):
    if not go_root.is_dir():
        raise GenerationError("Go source root does not exist: {}".format(go_root))
    revision = run(["git", "-C", go_root, "rev-parse", "HEAD"]).strip()
    if revision != source["revision"]:
        raise GenerationError(
            "Go revision mismatch: expected {}, actual {}".format(
                source["revision"], revision
            )
        )
    dirty = run(["git", "-C", go_root, "status", "--porcelain"]).strip()
    if dirty:
        raise GenerationError(
            "Go source tree must be clean; first entry: {}".format(
                dirty.splitlines()[0]
            )
        )
    version_path = go_root / source["version_file"]
    version_lines = version_path.read_text(encoding="utf-8").splitlines()
    version = version_lines[0] if version_lines else ""
    if version != source["version_first_line"]:
        raise GenerationError(
            "Go version mismatch: expected {}, actual {}".format(
                source["version_first_line"], version
            )
        )
    go_binary = go_root / "bin/go"
    if not go_binary.is_file():
        raise GenerationError("fixed Go binary is missing: {}".format(go_binary))
    return revision, version, go_binary


def scan(go_root, go_binary):
    scratch_tmp = SCRATCH_ROOT / "tmp"
    go_cache = SCRATCH_ROOT / "go-build-cache"
    scratch_tmp.mkdir(parents=True, exist_ok=True)
    go_cache.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment.update(
        {
            "GOROOT": str(go_root),
            "GOENV": "off",
            "GOFLAGS": "",
            "GO111MODULE": "off",
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "GOCACHE": str(go_cache),
            "TMPDIR": str(scratch_tmp),
        }
    )
    raw = run([go_binary, "run", SCANNER_PATH], environment=environment, cwd=REPO_ROOT)
    try:
        result = json.loads(raw)
    except ValueError as error:
        raise GenerationError("go-unicode-scan returned invalid JSON: {}".format(error))
    validate_scan(result)
    return result


def validate_scan(result):
    expected_keys = {
        "schema_version",
        "unicode_version",
        "first_code_point",
        "last_code_point",
        "letter",
        "digit",
        "uppercase",
    }
    if not isinstance(result, dict) or set(result) != expected_keys:
        raise GenerationError("go-unicode-scan returned an unexpected schema")
    if result["schema_version"] != 1:
        raise GenerationError("unsupported go-unicode-scan schema")
    if result["unicode_version"] != EXPECTED_UNICODE_VERSION:
        raise GenerationError(
            "Unicode version mismatch: expected {}, actual {}".format(
                EXPECTED_UNICODE_VERSION, result["unicode_version"]
            )
        )
    if result["first_code_point"] != 0x80 or result["last_code_point"] != 0x10FFFF:
        raise GenerationError("go-unicode-scan returned an unexpected code point domain")
    for name in ("letter", "digit", "uppercase"):
        category = result[name]
        if not isinstance(category, dict) or set(category) != {"code_point_count", "ranges"}:
            raise GenerationError("{} category has an unexpected schema".format(name))
        ranges = category["ranges"]
        if not isinstance(ranges, list) or not ranges:
            raise GenerationError("{} category has no ranges".format(name))
        count = 0
        previous_last = 0x7F
        for index, record in enumerate(ranges):
            if not isinstance(record, dict) or set(record) != {"first", "last"}:
                raise GenerationError("{} range {} is invalid".format(name, index))
            first = record["first"]
            last = record["last"]
            if (
                not isinstance(first, int)
                or not isinstance(last, int)
                or first < 0x80
                or last > 0x10FFFF
                or first > last
                or first <= previous_last + 1
            ):
                raise GenerationError(
                    "{} range {} is overlapping, adjacent, or out of range".format(name, index)
                )
            count += last - first + 1
            previous_last = last
        if count != category["code_point_count"]:
            raise GenerationError(
                "{} code point count mismatch: declared {}, ranges {}".format(
                    name, category["code_point_count"], count
                )
            )


def format_code_point(value):
    width = 4 if value <= 0xFFFF else 6
    return "0x{:0{}X}".format(value, width)


def render_ranges(name, records):
    lines = [
        "constexpr std::array<UnicodeRange, {}> {}{{{{".format(len(records), name)
    ]
    for record in records:
        lines.append(
            "    {{{}, {}}},".format(
                format_code_point(record["first"]), format_code_point(record["last"])
            )
        )
    lines.append("}};")
    return "\n".join(lines)


def render_output(result, table_digest):
    parts = [
        "// SPDX-FileCopyrightText: 2009 The Go Authors",
        "// SPDX-FileCopyrightText: 2026 Lions contributors",
        "// SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Lions-Project",
        "//",
        "// Generated by utils/syntax/generate_unicode_tables.py from the fixed",
        "// Go 1.24.6 unicode.IsLetter/IsDigit/IsUpper tables. Do not edit manually.",
        "",
        'constexpr std::string_view kGoUnicodeVersion = "{}";'.format(
            result["unicode_version"]
        ),
        'constexpr std::string_view kGoUnicodeTableDigest = "{}";'.format(table_digest),
        "",
        render_ranges("kGoLetterRanges", result["letter"]["ranges"]),
        "",
        render_ranges("kGoDigitRanges", result["digit"]["ranges"]),
        "",
        render_ranges("kGoUppercaseRanges", result["uppercase"]["ranges"]),
        "",
    ]
    return "\n".join(parts).encode("utf-8")


def expected_manifest(source, revision, version, result, output_bytes, table_digest):
    return {
        "schema_version": 1,
        "generator_version": GENERATOR_VERSION,
        "source": {
            "id": source["id"],
            "go_version": version,
            "go_revision": revision,
            "unicode_version": result["unicode_version"],
            "scanner": str(SCANNER_PATH.relative_to(REPO_ROOT)),
            "scanner_sha256": sha256_file(SCANNER_PATH),
        },
        "domain": {
            "first_code_point": result["first_code_point"],
            "last_code_point": result["last_code_point"],
            "ascii_fast_path": True,
        },
        "letter": {
            "code_point_count": result["letter"]["code_point_count"],
            "range_count": len(result["letter"]["ranges"]),
        },
        "digit": {
            "code_point_count": result["digit"]["code_point_count"],
            "range_count": len(result["digit"]["ranges"]),
        },
        "uppercase": {
            "code_point_count": result["uppercase"]["code_point_count"],
            "range_count": len(result["uppercase"]["ranges"]),
        },
        "table_sha256": table_digest,
        "output": str(OUTPUT_PATH.relative_to(REPO_ROOT)),
        "output_sha256": sha256_bytes(output_bytes),
    }


def atomic_write(path, data):
    generated = SCRATCH_ROOT / "generated" / path.relative_to(REPO_ROOT)
    generated.parent.mkdir(parents=True, exist_ok=True)
    generated.write_bytes(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.replace(str(generated), str(path))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--go-root", type=Path)
    arguments = parser.parse_args()

    try:
        source = source_record()
        go_root = resolve_go_root(arguments.go_root, source)
        revision, version, go_binary = validate_source(go_root, source)
        result = scan(go_root, go_binary)
        table_digest = sha256_bytes(canonical_bytes(result))
        output_bytes = render_output(result, table_digest)
        manifest = expected_manifest(
            source, revision, version, result, output_bytes, table_digest
        )
        manifest_bytes = (
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")

        if arguments.write:
            atomic_write(OUTPUT_PATH, output_bytes)
            atomic_write(MANIFEST_PATH, manifest_bytes)
            print(
                "WROTE Go Unicode {} tables: {} letter ranges, {} digit ranges".format(
                    result["unicode_version"],
                    len(result["letter"]["ranges"]),
                    len(result["digit"]["ranges"]),
                )
            )
            return 0

        missing = [path for path in (OUTPUT_PATH, MANIFEST_PATH) if not path.is_file()]
        if missing:
            raise GenerationError(
                "generated Unicode artifacts are missing: {}".format(
                    ", ".join(str(path.relative_to(REPO_ROOT)) for path in missing)
                )
            )
        if OUTPUT_PATH.read_bytes() != output_bytes:
            raise GenerationError(
                "{} is stale; run with --write".format(OUTPUT_PATH.relative_to(REPO_ROOT))
            )
        if MANIFEST_PATH.read_bytes() != manifest_bytes:
            raise GenerationError(
                "{} is stale; run with --write".format(MANIFEST_PATH.relative_to(REPO_ROOT))
            )
        print(
            "PASS Go Unicode {} tables: {} letters/{}, {} digits/{} ranges".format(
                result["unicode_version"],
                result["letter"]["code_point_count"],
                len(result["letter"]["ranges"]),
                result["digit"]["code_point_count"],
                len(result["digit"]["ranges"]),
            )
        )
        return 0
    except (GenerationError, OSError, KeyError, TypeError, ValueError) as error:
        print("FAIL Go Unicode tables: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
