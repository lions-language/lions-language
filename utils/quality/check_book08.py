#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse, copy, json, sys
from pathlib import Path

from book_citations import is_external_book_citation
from schema_subset import validate_instance

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config/quality/book-08-corpus.json"
SCHEMA = ROOT / "config/quality/schemas/book-08-quality-v2.schema.json"


def load(path): return json.loads(path.read_text(encoding="utf-8"))


def resolve(relative):
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError("path must be repository-relative")
    value = (ROOT / relative).resolve()
    try: value.relative_to(ROOT.resolve())
    except ValueError: raise ValueError("path escapes repository: " + relative)
    if not value.is_file(): raise ValueError("missing file: " + relative)


def expected_tests():
    values = [
        "book08.slice-01a-scheduler-abi", "book08.slice-01b-scheduler-registry", "book08.slice-01c-run-queues",
        "book08.slice-02a-context-roundtrip", "book08.slice-02b-goroutine-execution", "book08.slice-02c-worker-tls",
        "book08.slice-02d-mn-stress", "book08.slice-03-park-sync", "book08.slice-04-channel-select",
        "book08.slice-05-os-runtime", "book08.slice-05b-tcp-echo", "book08.slice-06-preemption-diagnostics"]
    values.extend("book08.chapter-{:02d}".format(index) for index in range(19))
    values.extend(["book08.conformance", "book08.stress", "book08.performance",
                   "book08.soak-smoke", "book08.manifest", "book08.manifest-selftest"])
    return values


def validate(manifest, schema, check_files=True):
    validate_instance(manifest, schema)
    fields = {"schema_version","id","book","primary_target","profiles","go_baseline",
              "contracts","report_schemas","required_tests","policy","cases","coverage"}
    if set(manifest) != fields: raise ValueError("manifest fields are not exact")
    if manifest["required_tests"] != expected_tests(): raise ValueError("required tests are not exact")
    policy = manifest["policy"]
    exact = {"chapter_cases":19,"slice_tests":12,"required_tests":37,
             "deterministic_goroutines":128,"pipeline_values":200,"forced_stack_relocations":1,
             "performance_kernels":6,"valid_samples_per_implementation":30,
             "performance_checkpoint_status":"approved-scheduler-runtime-delta-v1",
             "development_smoke_seconds":1,"stage_stability_seconds":300,
             "prerelease_soak_seconds":14400,"prerelease_soak_required_for_book_gate":False,
             "prerelease_soak_closing_book":14,"async_preemption_level":"cooperative-only",
             "allowed_correctness_failures":0,"allowed_lost_wakeups":0,"allowed_data_mismatches":0,
             "allowed_sanitizer_errors":0,"allowed_crashes_or_timeouts":0,
             "allowed_unclassified_samples":0,"allowed_missing_workloads":0}
    if policy != exact: raise ValueError("zero-failure/staged-stability policy changed")
    cases = manifest["cases"]
    if len(cases) != 19 or len({item["id"] for item in cases}) != 19:
        raise ValueError("chapter cases are incomplete")
    for index, case in enumerate(cases):
        chapter = "{:02d}".format(index)
        if set(case) != {"id","chapter","test","features","sources"} or case["chapter"] != chapter or case["test"] != "book08.chapter-" + chapter:
            raise ValueError("chapter mapping is not exact")
        if len(case["features"]) < 2 or len(case["sources"]) < 2:
            raise ValueError("chapter evidence is incomplete")
        if check_files:
            for source in case["sources"]:
                if not is_external_book_citation(ROOT, source):
                    resolve(source)
    if check_files:
        for path in manifest["contracts"].values(): resolve(path)
        for path in manifest["report_schemas"].values(): resolve(path)


def self_test(manifest, schema):
    mutations = []
    value=copy.deepcopy(manifest); value["id"]="wrong"; mutations.append(value)
    value=copy.deepcopy(manifest); value["required_tests"].pop(); mutations.append(value)
    value=copy.deepcopy(manifest); value["cases"].pop(); mutations.append(value)
    value=copy.deepcopy(manifest); value["cases"][3]["chapter"]="02"; mutations.append(value)
    value=copy.deepcopy(manifest); value["cases"][0]["sources"][0]="../escape"; mutations.append(value)
    value=copy.deepcopy(manifest); value["policy"]["stage_stability_seconds"]=1; mutations.append(value)
    value=copy.deepcopy(manifest); value["policy"]["prerelease_soak_seconds"]=300; mutations.append(value)
    value=copy.deepcopy(manifest); value["policy"]["prerelease_soak_required_for_book_gate"]=True; mutations.append(value)
    value=copy.deepcopy(manifest); value["policy"]["prerelease_soak_closing_book"]=8; mutations.append(value)
    value=copy.deepcopy(manifest); value["policy"]["allowed_lost_wakeups"]=1; mutations.append(value)
    value=copy.deepcopy(manifest); value["policy"]["async_preemption_level"]="full"; mutations.append(value)
    value=copy.deepcopy(manifest); value["policy"]["performance_checkpoint_status"]="scheduler-delta-only"; mutations.append(value)
    value=copy.deepcopy(manifest); value["go_baseline"]="current"; mutations.append(value)
    rejected = 0
    for mutation in mutations:
        try: validate(mutation, schema, True)
        except ValueError: rejected += 1
    if rejected != len(mutations): raise ValueError("invalid mutation accepted")
    return rejected


def main():
    parser=argparse.ArgumentParser(); group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check",action="store_true"); group.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    try:
        manifest=load(MANIFEST); schema=load(SCHEMA)
        if args.self_test:
            count=self_test(manifest,schema); print("PASS Book 8 manifest self-test: {} invalid mutations rejected".format(count))
        else:
            validate(manifest,schema,True); print("PASS Book 8 manifest: 19 chapters, 37 tests, 300-second stage policy")
        return 0
    except (OSError,ValueError,json.JSONDecodeError) as error:
        print("FAIL Book 8 manifest: "+str(error),file=sys.stderr); return 1


if __name__ == "__main__": sys.exit(main())
