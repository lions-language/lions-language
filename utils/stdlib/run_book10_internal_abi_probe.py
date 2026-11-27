#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Run the repeatable production internal/abi probe after the NewName vertical slice."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config" / "quality" / "book-10-inventory.json"
BOOTSTRAP = ROOT / "config" / "quality" / "book-10-bootstrap.json"
EXPECTED_SUCCESS = "PROBE status=success packages=3 root=internal/abi"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def encoded_field(name, value):
    return "{}={}:{}\n".format(name, len(value.encode("utf-8")), value)


def provider_set_digest(providers):
    text = "lions-stdlib-provider-set-v1\nprovider-count={}\n".format(len(providers))
    for provider in providers:
        text += encoded_field("kind", provider["kind"])
        text += encoded_field("disposition", provider["disposition"])
        text += encoded_field("source", provider["source"])
        text += encoded_field("owner", provider["owner"])
        text += encoded_field("issue", provider["issue"])
        text += encoded_field("reason", provider["reason"])
        text += "rerun-count={}\n".format(len(provider["rerun_packages"]))
        for package in provider["rerun_packages"]:
            text += encoded_field("rerun", package)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--go-root", type=Path, required=True)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        probe = arguments.probe.resolve()
        go_root = arguments.go_root.resolve()
        linker = arguments.linker.resolve()
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(str(artifact))
        source_root = artifact / "source"
        source_root.mkdir(parents=True)
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/abi probe requires Go 1.24.6")
        packages = {item["import_path"]: item for item in inventory["packages"]}
        providers = packages["internal/abi"]["providers"]
        provider_digest = provider_set_digest(providers)
        require(len(providers) == 5 and
                all(item["disposition"] == "deferred/book-18" for item in providers),
                "internal/abi provider set is not the five deferred Book 18 requirements")
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == "internal/abi")
        require(publication["status"] == "provider-deferred" and
                publication["provider_count"] == len(providers) and
                publication["provider_set_digest"] == provider_digest and
                publication["evidence_id"] == "" and
                not publication["archive_built"] and not publication["sdk_publishable"],
                "internal/abi tracked publication record is incomplete or mismatched")
        selected = set()
        pending = ["internal/abi"]
        while pending:
            package = pending.pop()
            if package in selected:
                continue
            require(package in packages, "probe dependency is absent from inventory: " + package)
            selected.add(package)
            pending.extend(packages[package]["normal_dependencies"])
        require(selected == {"unsafe", "internal/goarch", "internal/abi"},
                "internal/abi probe dependency closure changed")
        staged = []
        for package in sorted(selected):
            records = {item["path"]: item for item in packages[package]["source_records"]}
            for source in packages[package]["go_files"]:
                origin = go_root / source
                require(source in records and origin.is_file() and
                        sha256(origin) == records[source]["sha256"],
                        "probe source digest mismatch: " + source)
                relative = Path(source).relative_to("src")
                destination = source_root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(origin), str(destination))
                staged.append(source)
        archive = artifact / "internal-abi.lia"
        completed = subprocess.run(
            [str(probe), str(source_root), str(archive), str(artifact / "cache"), str(linker)],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        require(completed.returncode == 0, "internal/abi probe helper crashed")
        observed = completed.stdout.strip()
        require(observed == EXPECTED_SUCCESS,
                "internal/abi production result changed: " + observed + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0,
                "successful full-method internal/abi probe did not build an archive")
        report = {
            "schema_version": 1,
            "id": "book-10-internal-abi-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": "internal/abi",
            "dependency_packages": sorted(selected - {"internal/abi"}),
            "staged_go_sources": len(staged),
            "deferred_provider_sources_linked": 0,
            "deferred_provider_requirements": 5,
            "provider_set_digest": provider_digest,
            "publication_status": "provider-deferred",
            "publication_evidence_id": "",
            "sdk_publishable": False,
            "g10_008_closed": True,
            "g10_009_closed": True,
            "g10_002a_closed": True,
            "g10_002b_closed": True,
            "g10_002c_closed": True,
            "g10_002d_closed": True,
            "g10_002e_closed": True,
            "g10_002f_closed": True,
            "g10_002g_closed": True,
            "new_name_vertical_slice_closed": True,
            "method_body_coverage_closed": True,
            "pointer_element_slice_closed": True,
            "pointer_array_full_slice_closed": True,
            "three_index_slice_closed": True,
            "debug_print_projection_closed": True,
            "array_slice_range_closed": True,
            "pointer_array_direct_index_closed": True,
            "indexed_binary_tail_closed": True,
            "opaque_function_field_layout_closed": True,
            "unsafe_slice_closed": True,
            "direct_method_call_closed": True,
            "integer_switch_closed": True,
            "promoted_field_projection_closed": True,
            "multi_result_method_call_closed": True,
            "lexical_shadow_binding_closed": True,
            "first_full_method_gap": "",
            "next_gap": "Book 18 provider closure before SDK publication",
            "result": "production-compiled-provider-deferred",
            "probe_archive_built": True,
            "archive_published": False,
        }
        write_json(arguments.report.resolve(), report)
        print("PASS Book 10 internal/abi probe: all selected Go bodies compile to a production archive, SDK publication remains blocked by 5 deferred Book 18 providers")
        return 0
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/abi probe: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
