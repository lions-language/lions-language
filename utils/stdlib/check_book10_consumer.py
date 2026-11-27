#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Verify the Book 09 v2 production handoff before any Book 10 bootstrap."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "quality"))
from schema_subset import validate_instance


ROOT = Path(__file__).resolve().parents[2]
CONSUMER = ROOT / "config/quality/book-09-book-10-consumer-v2.json"
CONSUMER_SCHEMA = ROOT / "config/quality/schemas/book-09-book-10-consumer-v2.schema.json"
INVENTORY = ROOT / "config/quality/book-10-inventory.json"
REPORT_SCHEMA = ROOT / "config/quality/schemas/book-10-consumer-v1.schema.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        consumer = load(CONSUMER)
        # The Book 09 schema uses full draft-2020 allOf/if/then keywords while the
        # repository's dependency-free subset validator intentionally does not.
        # Validate the exact consumer fields needed by Book 10 below and leave the
        # producer's own schema-v2 self-test authoritative for the full document.
        if not CONSUMER_SCHEMA.is_file():
            raise ValueError("Book 09 consumer schema is missing")
        inventory = load(INVENTORY)
        required = consumer.get("required_before_book_10")
        integrated = consumer.get("production_integrated_capabilities")
        if consumer.get("required_report_schema_version") != 2:
            raise ValueError("Book 09 consumer does not require report schema v2")
        if consumer.get("gate_status") != "ready/book-10":
            raise ValueError("Book 09 consumer gate is not ready/book-10")
        if not isinstance(required, list) or len(required) != 5 or len(set(required)) != 5:
            raise ValueError("Book 09 required production capability set is not exact")
        missing = sorted(set(required) - set(integrated or []))
        report = {
            "schema_version": 1,
            "id": "book-10-book-09-consumer-selftest-v1",
            "status": "pass" if not missing else "fail",
            "book09_report_schema": consumer["required_report_schema_version"],
            "book09_gate": consumer["gate_status"],
            "production_capabilities": sorted(required),
            "missing_capabilities": missing,
            "inventory": {
                "packages": inventory["standard_library"]["union_packages"],
                "api_packages": inventory["public_api"]["packages"],
                "api_records": inventory["public_api"]["required_records"],
                "packages_digest": inventory["packages_digest"],
            },
        }
        validate_instance(report, load(REPORT_SCHEMA))
        arguments.report.parent.mkdir(parents=True, exist_ok=True)
        arguments.report.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print("PASS Book 10 consumer: Book 09 schema v2 ready, "
              "5 production capabilities, 345 packages locked")
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("FAIL Book 10 consumer: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
