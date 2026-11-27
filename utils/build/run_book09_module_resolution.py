#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run Book 09 MVS/fetch/checksum/private/vendor/offline against local fixtures."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import zipfile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utils" / "quality"))
from schema_subset import validate_instance  # noqa: E402


def require(condition, message):
    if not condition:
        raise ValueError(message)


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def module_zip(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, contents, mode in entries:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = mode << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, contents)
    return output.getvalue()


def h1(entries):
    summary = b""
    for name, contents, _ in sorted(entries):
        summary += hashlib.sha256(contents).hexdigest().encode("ascii")
        summary += b"  " + name.encode("utf-8") + b"\n"
    return "h1:" + base64.b64encode(hashlib.sha256(summary).digest()).decode("ascii")


class FixtureServer:
    def __init__(self, payloads):
        self.payloads = payloads
        self.requests = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def do_GET(self):  # noqa: N802
                route = urlsplit(self.path).path.strip("/").split("/", 1)[0]
                owner.requests.append(urlsplit(self.path).path)
                if route == "missing":
                    self.send_error(404)
                    return
                if route == "gone":
                    self.send_error(410)
                    return
                if route == "error":
                    self.send_error(500)
                    return
                payload = owner.payloads.get(route)
                if payload is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format_string, *args):
                del format_string, args

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        port = self.server.server_address[1]
        return self, "http://user:secret@127.0.0.1:{}".format(port)

    def __exit__(self, exception_type, exception, traceback):
        del exception_type, exception, traceback
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def run(command, *, cwd=None, environment=None):
    return subprocess.run(
        [str(item) for item in command], cwd=str(cwd) if cwd else None,
        env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True,
    )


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


def module_identity(value):
    return value["Path"] + "@" + value.get("Version", "")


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
        before = {str(path.relative_to(arguments.fixture_root)): file_digest(path)
                  for path in fixture_files}

        prefix = "example.com/book09/fetched@v1.2.0/"
        valid_entries = [
            (prefix + "fetched.go", b"package fetched\n", stat.S_IFREG | 0o644),
            (prefix + "go.mod", b"module example.com/book09/fetched\n\ngo 1.24\n",
             stat.S_IFREG | 0o644),
        ]
        valid = module_zip(valid_entries)
        slip = module_zip([(prefix + "../escape", b"escape", stat.S_IFREG | 0o644)])
        case = module_zip([
            (prefix + "A.go", b"package fetched\n", stat.S_IFREG | 0o644),
            (prefix + "a.go", b"package fetched\n", stat.S_IFREG | 0o644),
        ])
        symlink = module_zip([(prefix + "link", b"target", stat.S_IFLNK | 0o777)])
        payloads = {
            "proxy": valid, "slip": slip, "case": case, "symlink": symlink,
            "truncated": valid[:-7],
        }
        checksum = h1(valid_entries)
        candidate_report = arguments.artifact_directory / "candidate-report.json"
        store_root = arguments.artifact_directory / "module-store"
        if store_root.exists():
            shutil.rmtree(store_root)
        with FixtureServer(payloads) as (server, proxy):
            candidate = run([
                arguments.producer,
                "--fixture-root", arguments.fixture_root,
                "--proxy", proxy,
                "--checksum", checksum,
                "--store", store_root,
                "--report", candidate_report,
            ])
            require(candidate.returncode == 0,
                    "module resolution producer failed: " + candidate.stdout + candidate.stderr)
            require("PASS Book 9 module resolution candidate" in candidate.stdout,
                    "module resolution producer omitted stable success marker")
            requests = list(server.requests)

        report = json.loads(candidate_report.read_text(encoding="utf-8"))
        require(report.get("resolver_rejections") == 3 and
                report.get("archive_store_rejections") == 11 and
                report.get("vendor_rejections") == 5 and
                report.get("accepted_corruptions") == 0,
                "module resolution fail-closed matrix changed")
        require(report.get("h1_checksum") == checksum,
                "Lions h1 checksum differs from fixed directory hash")
        require(len(requests) == report.get("loopback_connections") == 13,
                "loopback proxy request accounting differs")
        require(not any("private.example.com" in path for path in requests),
                "private module path leaked to fixture proxy")
        require(not any("secret" in path or "user" in path for path in requests),
                "proxy credentials leaked into request path")

        go_environment = dict(os.environ)
        go_environment.update({
            "GOROOT": str(arguments.go.parent.parent),
            "GOCACHE": str(arguments.artifact_directory / "go-cache"),
            "GOMODCACHE": str(arguments.artifact_directory / "go-mod-cache"),
            "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off",
        })
        go_version = run([arguments.go, "version"], environment=go_environment)
        require(go_version.returncode == 0 and "go1.24.6" in go_version.stdout,
                "module resolution differential requires fixed Go 1.24.6")
        oracle_fixture = arguments.artifact_directory / "go-oracle-fixture"
        if oracle_fixture.exists():
            shutil.rmtree(oracle_fixture)
        shutil.copytree(arguments.fixture_root, oracle_fixture)
        oracle = run([arguments.go, "list", "-mod=mod", "-m", "-json", "all"],
                     cwd=oracle_fixture / "main", environment=go_environment)
        require(oracle.returncode == 0,
                "Go MVS oracle failed: " + oracle.stdout + oracle.stderr)
        go_modules = [module_identity(value) for value in decode_stream(oracle.stdout)]
        require(go_modules == report.get("unpruned_modules"),
                "Lions unpruned selected list differs from Go 1.24.6")

        after = {str(path.relative_to(arguments.fixture_root)): file_digest(path)
                 for path in fixture_files}
        require(before == after, "module resolution modified locked source fixtures")
        report.update({
            "go_version": go_version.stdout.strip(),
            "go_selected_modules": len(go_modules),
            "go_differences": 0,
            "proxy_requests": len(requests),
            "private_proxy_requests": sum("private.example.com" in path for path in requests),
            "fixture_bytes_unchanged": True,
        })
        schema = json.loads((ROOT / "config" / "quality" / "schemas" /
                             "book-09-module-resolution-v1.schema.json").read_text(
                                 encoding="utf-8"))
        validate_instance(report, schema)
        arguments.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                    encoding="utf-8")
        print("PASS Book 9 module resolution: MVS/proxy/checksum/private/vendor/offline exact")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, zipfile.BadZipFile) as error:
        print("FAIL Book 9 module resolution: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
