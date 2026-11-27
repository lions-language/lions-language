#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Exercise the production lion SDK bootstrap and fail-closed paths."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "quality"))
from schema_subset import validate_instance
sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_book10_bootstrap as bootstrap_generator


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config/quality/book-10-inventory.json"
BOOTSTRAP = ROOT / "config/quality/book-10-bootstrap.json"
SCHEMA = ROOT / "config/quality/schemas/book-10-sdk-bootstrap-v1.schema.json"
SDK_PACKAGES = (
    "unsafe", "internal/goarch", "internal/goos", "internal/goexperiment",
    "internal/goversion", "internal/unsafeheader", "container/list", "encoding",
    "internal/byteorder", "internal/coverage", "internal/coverage/calloc",
    "internal/coverage/rtcov", "internal/coverage/uleb128", "internal/asan",
    "internal/msan", "internal/godebugs", "internal/itoa", "internal/profilerecord",
    "internal/runtime/math",
)


class SDKTestError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise SDKTestError(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def invoke(lion, inventory, go_root, sdk, expect_success, extra=None):
    command = [
        str(lion), "stdlib", "bootstrap", "--inventory=" + str(inventory),
        "--go-root=" + str(go_root), "--sdk=" + str(sdk), "--json",
    ]
    if extra:
        command.extend(extra)
    completed = subprocess.run(command, cwd=str(ROOT), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True)
    if expect_success:
        require(completed.returncode == 0,
                "SDK bootstrap failed: " + completed.stderr.strip())
        try:
            event = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise SDKTestError("bootstrap did not emit one JSON event: " + str(error))
        require(event.get("event") == "stdlib-bootstrap", "wrong bootstrap event")
        return event
    require(completed.returncode != 0, "invalid SDK bootstrap unexpectedly succeeded")
    return completed


def snapshot(root):
    files = sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())
    return files, {path: sha256(root / path) for path in files}


def inspect_descriptors(inspector, sdk):
    records = []
    pattern = re.compile(
        r"^DESCRIPTOR fingerprint=([0-9a-f]{64}) types=([0-9]+) "
        r"signatures=([0-9]+) plans=([0-9]+)$"
    )
    for package in SDK_PACKAGES:
        completed = subprocess.run(
            [str(inspector), "--inspect-archive", str(sdk / "archives" / (package + ".lia"))],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        require(completed.returncode == 0,
                "production descriptor inspection failed for {}: {}".format(
                    package, completed.stderr.strip()))
        matched = pattern.fullmatch(completed.stdout.strip())
        require(matched is not None,
                "descriptor inspector output is malformed for " + package)
        record = {
            "package": package,
            "fingerprint": matched.group(1),
            "types": int(matched.group(2)),
            "signatures": int(matched.group(3)),
            "call_plans": int(matched.group(4)),
        }
        require(record["types"] > 0, "descriptor type table is empty for " + package)
        records.append(record)
    return records


def copy_fixed_sources(go_root, destination, inventory, corrupt=False, wrong_version=False):
    destination.mkdir(parents=True)
    version = "go1.25.0\n" if wrong_version else (go_root / "VERSION").read_text(encoding="utf-8")
    (destination / "VERSION").write_text(version, encoding="utf-8")
    packages = {record["import_path"]: record for record in inventory["packages"]}
    for package in SDK_PACKAGES:
        for relative in packages[package]["go_files"]:
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(go_root / relative), str(target))
    if corrupt:
        with (destination / "src/unsafe/unsafe.go").open("a", encoding="utf-8") as stream:
            stream.write("\n// corrupt\n")


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lion", type=Path, required=True)
    parser.add_argument("--descriptor-inspector", type=Path, required=True)
    parser.add_argument("--go-root", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(str(artifact))
        artifact.mkdir(parents=True)
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        generated_bootstrap = bootstrap_generator.build()
        require(BOOTSTRAP.read_text(encoding="utf-8") ==
                bootstrap_generator.serialized(generated_bootstrap),
                "checked-in bootstrap graph is stale")
        require(bootstrap_generator.self_test(generated_bootstrap) == 29,
                "bootstrap graph negative self-test is incomplete")
        internal_abi_publication = next(
            item for item in bootstrap["packages"] if item["import_path"] == "internal/abi")
        require(internal_abi_publication["status"] == "provider-deferred" and
                internal_abi_publication["provider_count"] == 5 and
                internal_abi_publication["evidence_id"] == "" and
                not internal_abi_publication["archive_built"] and
                not internal_abi_publication["sdk_publishable"],
                "internal/abi publication state is incomplete or falsely publishable")
        internal_byteorder_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/byteorder")
        require(internal_byteorder_publication["status"] == "portable-compiled" and
                internal_byteorder_publication["provider_count"] == 0 and
                internal_byteorder_publication["evidence_id"] ==
                "stdlib.internal-byteorder-production-probe" and
                internal_byteorder_publication["archive_built"] and
                internal_byteorder_publication["sdk_publishable"],
                "internal/byteorder publication state is incomplete or not publishable")
        encoding_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "encoding")
        require(encoding_publication["status"] == "portable-compiled" and
                encoding_publication["provider_count"] == 0 and
                encoding_publication["evidence_id"] ==
                "stdlib.encoding-production-probe" and
                encoding_publication["archive_built"] and
                encoding_publication["sdk_publishable"],
                "encoding publication state is incomplete or not publishable")
        container_list_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "container/list")
        require(container_list_publication["status"] == "portable-compiled" and
                container_list_publication["provider_count"] == 0 and
                container_list_publication["evidence_id"] ==
                "stdlib.container-list-production-probe" and
                container_list_publication["archive_built"] and
                container_list_publication["sdk_publishable"],
                "container/list publication state is incomplete or not publishable")
        internal_godebugs_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/godebugs")
        require(internal_godebugs_publication["status"] == "portable-compiled" and
                internal_godebugs_publication["provider_count"] == 0 and
                internal_godebugs_publication["evidence_id"] ==
                "stdlib.internal-godebugs-production-probe" and
                internal_godebugs_publication["archive_built"] and
                internal_godebugs_publication["sdk_publishable"],
                "internal/godebugs publication state is incomplete or not publishable")
        internal_coverage_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/coverage")
        require(internal_coverage_publication["status"] == "portable-compiled" and
                internal_coverage_publication["provider_count"] == 0 and
                internal_coverage_publication["evidence_id"] ==
                "stdlib.internal-coverage-production-probe" and
                internal_coverage_publication["archive_built"] and
                internal_coverage_publication["sdk_publishable"],
                "internal/coverage publication state is incomplete or not publishable")
        internal_coverage_calloc_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/coverage/calloc")
        require(internal_coverage_calloc_publication["status"] == "portable-compiled" and
                internal_coverage_calloc_publication["provider_count"] == 0 and
                internal_coverage_calloc_publication["evidence_id"] ==
                "stdlib.internal-coverage-calloc-production-probe" and
                internal_coverage_calloc_publication["archive_built"] and
                internal_coverage_calloc_publication["sdk_publishable"],
                "internal/coverage/calloc publication state is incomplete or not publishable")
        internal_rtcov_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/coverage/rtcov")
        require(internal_rtcov_publication["status"] == "portable-compiled" and
                internal_rtcov_publication["provider_count"] == 0 and
                internal_rtcov_publication["evidence_id"] ==
                "stdlib.internal-coverage-rtcov-production-probe" and
                internal_rtcov_publication["archive_built"] and
                internal_rtcov_publication["sdk_publishable"],
                "internal/coverage/rtcov publication state is incomplete or not publishable")
        internal_uleb128_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/coverage/uleb128")
        require(internal_uleb128_publication["status"] == "portable-compiled" and
                internal_uleb128_publication["provider_count"] == 0 and
                internal_uleb128_publication["evidence_id"] ==
                "stdlib.internal-coverage-uleb128-production-probe" and
                internal_uleb128_publication["archive_built"] and
                internal_uleb128_publication["sdk_publishable"],
                "internal/coverage/uleb128 publication state is incomplete or not publishable")
        for package_name in ("internal/asan", "internal/msan"):
            sanitizer_publication = next(
                item for item in bootstrap["packages"]
                if item["import_path"] == package_name)
            require(sanitizer_publication["status"] == "portable-compiled" and
                    sanitizer_publication["provider_count"] == 0 and
                    sanitizer_publication["evidence_id"] ==
                    "stdlib.internal-sanitizer-stubs-production-probe" and
                    sanitizer_publication["archive_built"] and
                    sanitizer_publication["sdk_publishable"],
                    package_name + " publication state is incomplete or not publishable")
        internal_runtime_math_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/runtime/math")
        require(internal_runtime_math_publication["status"] == "portable-compiled" and
                internal_runtime_math_publication["provider_count"] == 0 and
                internal_runtime_math_publication["evidence_id"] ==
                "stdlib.internal-runtime-math-production-probe" and
                internal_runtime_math_publication["archive_built"] and
                internal_runtime_math_publication["sdk_publishable"],
                "internal/runtime/math publication state is incomplete or not publishable")
        internal_itoa_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/itoa")
        require(internal_itoa_publication["status"] == "portable-compiled" and
                internal_itoa_publication["provider_count"] == 0 and
                internal_itoa_publication["evidence_id"] ==
                "stdlib.internal-itoa-production-probe" and
                internal_itoa_publication["archive_built"] and
                internal_itoa_publication["sdk_publishable"],
                "internal/itoa publication state is incomplete or not publishable")
        internal_profilerecord_publication = next(
            item for item in bootstrap["packages"]
            if item["import_path"] == "internal/profilerecord")
        require(internal_profilerecord_publication["status"] == "portable-compiled" and
                internal_profilerecord_publication["provider_count"] == 0 and
                internal_profilerecord_publication["evidence_id"] ==
                "stdlib.internal-profilerecord-production-probe" and
                internal_profilerecord_publication["archive_built"] and
                internal_profilerecord_publication["sdk_publishable"],
                "internal/profilerecord publication state is incomplete or not publishable")
        sdk_a = artifact / "sdk-a"
        sdk_b = artifact / "sdk-b"
        first = invoke(arguments.lion.resolve(), INVENTORY, arguments.go_root.resolve(), sdk_a, True)
        second = invoke(arguments.lion.resolve(), INVENTORY, arguments.go_root.resolve(), sdk_b, True)
        require([item["import_path"] for item in first["packages"]] == list(SDK_PACKAGES),
                "first bootstrap package set is not exact")
        require([item["import_path"] for item in second["packages"]] == list(SDK_PACKAGES),
                "second bootstrap package set is not exact")
        files_a, digests_a = snapshot(sdk_a)
        files_b, digests_b = snapshot(sdk_b)
        require(files_a == files_b and digests_a == digests_b,
                "two clean SDK builds are not byte exact")
        descriptors_a = inspect_descriptors(arguments.descriptor_inspector.resolve(), sdk_a)
        descriptors_b = inspect_descriptors(arguments.descriptor_inspector.resolve(), sdk_b)
        require(descriptors_a == descriptors_b,
                "two clean SDK descriptor tables are not exact")
        expected_files = sorted(
            ["archives/" + package + ".lia" for package in SDK_PACKAGES] +
            ["manifest.json"] +
            [source for package in SDK_PACKAGES
             for source in next(item for item in inventory["packages"]
                                if item["import_path"] == package)["go_files"]]
        )
        require(files_a == expected_files, "SDK file inventory is not exact")
        require(all(item["cache"] == "executed-stored" for item in first["packages"]),
                "clean SDK build reported a false cache hit")

        negative = 0
        before = sha256(sdk_a / "manifest.json")
        invoke(arguments.lion.resolve(), INVENTORY, arguments.go_root.resolve(), sdk_a, False)
        require(sha256(sdk_a / "manifest.json") == before,
                "existing SDK output changed after rejected publication")
        negative += 1

        bad_inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        bad_inventory["packages_digest"] = "0" * 64
        bad_inventory_path = artifact / "bad-digest-inventory.json"
        write_json(bad_inventory_path, bad_inventory)
        bad_sdk = artifact / "bad-digest-sdk"
        invoke(arguments.lion.resolve(), bad_inventory_path, arguments.go_root.resolve(), bad_sdk, False)
        require(not bad_sdk.exists(), "bad inventory published an SDK")
        negative += 1

        corrupt_root = artifact / "corrupt-go"
        copy_fixed_sources(arguments.go_root.resolve(), corrupt_root, inventory, corrupt=True)
        corrupt_sdk = artifact / "corrupt-sdk"
        invoke(arguments.lion.resolve(), INVENTORY, corrupt_root, corrupt_sdk, False)
        require(not corrupt_sdk.exists(), "corrupt Go source published an SDK")
        negative += 1

        provider_inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        unsafe = next(item for item in provider_inventory["packages"]
                      if item["import_path"] == "unsafe")
        unsafe["providers"].append({
            "kind": "go-assembly", "disposition": "deferred/book-18",
            "source": "src/unsafe/unsafe.s", "owner": "book-18",
            "issue": "R10-TEST", "reason": "mutation", "rerun_packages": ["unsafe"],
        })
        provider_path = artifact / "provider-inventory.json"
        write_json(provider_path, provider_inventory)
        provider_sdk = artifact / "provider-sdk"
        invoke(arguments.lion.resolve(), provider_path, arguments.go_root.resolve(), provider_sdk, False)
        require(not provider_sdk.exists(), "deferred foundation provider published an SDK")
        negative += 1

        wrong_root = artifact / "wrong-version-go"
        copy_fixed_sources(arguments.go_root.resolve(), wrong_root, inventory, wrong_version=True)
        wrong_sdk = artifact / "wrong-version-sdk"
        invoke(arguments.lion.resolve(), INVENTORY, wrong_root, wrong_sdk, False)
        require(not wrong_sdk.exists(), "wrong Go VERSION published an SDK")
        negative += 1

        unknown_sdk = artifact / "unknown-option-sdk"
        invoke(arguments.lion.resolve(), INVENTORY, arguments.go_root.resolve(), unknown_sdk,
               False, ["--unknown"])
        require(not unknown_sdk.exists(), "unknown CLI option published an SDK")
        negative += 1

        report = {
            "schema_version": 1,
            "id": "book-10-sdk-bootstrap-v1",
            "status": "pass",
            "inventory_digest": inventory["packages_digest"],
            "bootstrap_digest": bootstrap["bootstrap_digest"],
            "package_count": len(SDK_PACKAGES),
            "packages": list(SDK_PACKAGES),
            "clean_builds": 2,
            "byte_exact": True,
            "negative_cases": negative,
            "accepted_invalid_cases": 0,
            "descriptor_objects": descriptors_a,
            "sdk_files": [{"path": path, "sha256": digests_a[path]} for path in files_a],
        }
        validate_instance(report, json.loads(SCHEMA.read_text(encoding="utf-8")))
        arguments.report.parent.mkdir(parents=True, exist_ok=True)
        write_json(arguments.report, report)
        print("PASS Book 10 S1 SDK bootstrap: 345-node graph, 6 foundation + 13 portable archives, "
              "2 clean byte-exact builds, 19 descriptor sections, 6 negatives")
        return 0
    except (OSError, SDKTestError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("FAIL Book 10 S1 SDK bootstrap: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
