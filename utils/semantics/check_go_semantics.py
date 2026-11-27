#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate Book 3 Go 1.24.6 static-semantics ownership and evidence."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "config/semantics/go1.24.6-static-semantics-coverage.json"
SCHEMA_PATH = ROOT / "config/semantics/schemas/go-static-semantics-coverage-v1.schema.json"
PROVENANCE_PATH = ROOT / "config/provenance/reference-sources.json"
CMAKE_PATH = ROOT / "CMakeLists.txt"
IMPLEMENTATION_ANCHORS = {
    "PackageQueryKey::create": ROOT / "lib/Sema/SemanticQuery.cpp",
    "PackageSemanticsQuery": ROOT / "include/lions/Sema/SemanticQuery.h",
    "PackageSemanticArtifact": ROOT / "include/lions/Sema/SemanticQuery.h",
    "PackageSemanticArtifact::hadErrors": ROOT / "lib/Sema/SemanticQuery.cpp",
    "recoverPackageSemantics": ROOT / "lib/Frontend/SemanticQuerySupport.cpp",
    "printPackageSemanticArtifact": ROOT / "lib/Sema/SemanticQuery.cpp",
    "ScopeGraph": ROOT / "include/lions/Sema/SemanticCore.h",
    "collectFileObjects": ROOT / "lib/Sema/PackageModel.cpp",
    "SourcePackageLoader": ROOT / "lib/Frontend/SourcePackageLoader.cpp",
    "FileSystemPackageSourceProvider": ROOT / "lib/Frontend/SourcePackageLoader.cpp",
    "SemanticPackageModel::bindDefaultImport": ROOT / "lib/Sema/PackageModel.cpp",
    "LoadedSourcePackage::lookupImportedObject": ROOT / "lib/Frontend/SourcePackageLoader.cpp",
    "TypeContext": ROOT / "include/lions/Sema/SemanticCore.h",
    "TypeContext::underlying": ROOT / "lib/Sema/SemanticCore.cpp",
    "TypeContext::identical": ROOT / "lib/Sema/SemanticCore.cpp",
    "TypeContext::identicalIgnoringTags": ROOT / "lib/Sema/SemanticCore.cpp",
    "DeclarationGraph": ROOT / "include/lions/Sema/SemanticCore.h",
    "DeclarationGraph::checkCycles": ROOT / "lib/Sema/SemanticCore.cpp",
    "ConstantValue": ROOT / "include/lions/Sema/SemanticCore.h",
    "evaluateBinaryConstant": ROOT / "lib/Sema/Constant.cpp",
    "convertConstantValue": ROOT / "lib/Sema/Constant.cpp",
    "representable": ROOT / "lib/Sema/Constant.cpp",
    "iotaConstant": ROOT / "lib/Sema/Constant.cpp",
    "Operand": ROOT / "include/lions/Sema/SemanticCore.h",
    "ExpressionTable::record": ROOT / "lib/Sema/SemanticCore.cpp",
    "checkExpressionContext": ROOT / "lib/Sema/Operations.cpp",
    "checkFunctionLiteral": ROOT / "lib/Sema/Operations.cpp",
    "checkIndex": ROOT / "lib/Sema/Operations.cpp",
    "checkSlice": ROOT / "lib/Sema/Operations.cpp",
    "checkUnary": ROOT / "lib/Sema/Operations.cpp",
    "checkBinary": ROOT / "lib/Sema/Operations.cpp",
    "TypeContext::isComparable": ROOT / "lib/Sema/SemanticCore.cpp",
    "assignableTo": ROOT / "lib/Sema/Operations.cpp",
    "convertibleTo": ROOT / "lib/Sema/Operations.cpp",
    "checkAssignment": ROOT / "lib/Sema/Operations.cpp",
    "checkShortDeclaration": ROOT / "lib/Sema/Operations.cpp",
    "checkCall": ROOT / "lib/Sema/Operations.cpp",
    "checkBuiltin": ROOT / "lib/Sema/Operations.cpp",
    "checkGoDeferCall": ROOT / "lib/Sema/Operations.cpp",
    "TypeContext::structure": ROOT / "lib/Sema/SemanticCore.cpp",
    "checkCompositeLiteral": ROOT / "lib/Sema/Operations.cpp",
    "lookupFieldOrMethod": ROOT / "lib/Sema/Operations.cpp",
    "Selection": ROOT / "include/lions/Sema/SemanticCore.h",
    "MethodSet": ROOT / "include/lions/Sema/AdvancedSemantics.h",
    "buildMethodSet": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "implements": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "missingMethod": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "checkTypeAssertion": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "checkTypeSwitch": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "TypeSet": ROOT / "include/lions/Sema/AdvancedSemantics.h",
    "normalizeConstraint": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "coreType": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "checkTypeParameterScope": ROOT / "lib/Sema/MethodAndTypeSet.cpp",
    "GenericInstanceCache": ROOT / "include/lions/Sema/AdvancedSemantics.h",
    "GenericInstanceCache::instantiate": ROOT / "lib/Sema/Generics.cpp",
    "checkRange": ROOT / "lib/Sema/StatementsAndInitialization.cpp",
    "checkSend": ROOT / "lib/Sema/StatementsAndInitialization.cpp",
    "checkReceive": ROOT / "lib/Sema/StatementsAndInitialization.cpp",
    "checkBranchTargets": ROOT / "lib/Sema/StatementsAndInitialization.cpp",
    "InitializationGraph": ROOT / "include/lions/Sema/AdvancedSemantics.h",
    "InitializationGraph::compute": ROOT / "lib/Sema/StatementsAndInitialization.cpp",
    "checkEntryFunctions": ROOT / "lib/Sema/StatementsAndInitialization.cpp",
    "effectiveLanguageVersion": ROOT / "lib/Sema/StatementsAndInitialization.cpp",
    "SemanticInvalidValue": ROOT / "include/lions/Sema/AdvancedSemantics.h",
    "SemanticDiagnosticBuffer::report": ROOT / "lib/Sema/SemanticDiagnostics.cpp",
    "diagnoseCandidates": ROOT / "lib/Sema/SemanticDiagnostics.cpp",
    "diagnoseMissingMethod": ROOT / "lib/Sema/SemanticDiagnostics.cpp",
    "diagnoseInferenceFailure": ROOT / "lib/Sema/SemanticDiagnostics.cpp",
    "go_semantic_oracle": ROOT / "utils/semantics/go_semantic_oracle.go",
    "go_compile_semantic_oracle": ROOT / "utils/semantics/go_compile_semantic_oracle.go",
    "run_semantic_differential.py": ROOT / "utils/semantics/run_semantic_differential.py",
    "book-03-full-semantic-corpus-report-v2": ROOT / "utils/semantics/run_semantic_corpus.py",
}


class CoverageError(RuntimeError):
    pass


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CoverageError("cannot read {}: {}".format(path, error))


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run(command):
    completed = subprocess.run(
        [str(value) for value in command],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    if completed.returncode != 0:
        raise CoverageError(
            "command failed ({}): {}".format(
                " ".join(str(value) for value in command),
                completed.stderr.strip() or completed.stdout.strip(),
            )
        )
    return completed.stdout.strip()


def exact_fields(value, expected, context):
    if not isinstance(value, dict):
        raise CoverageError("{} must be an object".format(context))
    actual = set(value)
    expected = set(expected)
    if actual != expected:
        raise CoverageError(
            "{} fields mismatch: missing={}, unexpected={}".format(
                context, sorted(expected - actual), sorted(actual - expected)
            )
        )


def string_list(value, context, allow_empty=False):
    if not isinstance(value, list) or (not value and not allow_empty):
        raise CoverageError("{} must be {}string list".format(
            context, "an optionally empty " if allow_empty else "a non-empty "
        ))
    if any(not isinstance(item, str) or not item for item in value):
        raise CoverageError("{} contains a non-string or empty item".format(context))
    if len(value) != len(set(value)):
        raise CoverageError("{} contains duplicates".format(context))
    return value


def go_source_record():
    provenance = load_json(PROVENANCE_PATH)
    records = [
        record for record in provenance.get("sources", [])
        if record.get("id") == "go-1.24.6"
    ]
    if len(records) != 1:
        raise CoverageError("provenance must contain one go-1.24.6 record")
    return records[0]


def resolve_go_root(argument, source):
    if argument:
        return argument.expanduser().resolve()
    configured = os.environ.get(source["environment"])
    if configured:
        return Path(configured).expanduser().resolve()
    return (ROOT / source["default_path"]).resolve()


def validate_go_source(go_root, source, baseline):
    if not go_root.is_dir():
        raise CoverageError("Go source root does not exist: {}".format(go_root))
    revision = run(["git", "-C", go_root, "rev-parse", "HEAD"])
    if revision != baseline["go_revision"] or revision != source["revision"]:
        raise CoverageError("Go revision mismatch: {}".format(revision))
    dirty = run(["git", "-C", go_root, "status", "--porcelain"])
    if dirty:
        raise CoverageError("Go source tree must be clean: {}".format(dirty.splitlines()[0]))
    version_path = go_root / source["version_file"]
    version = version_path.read_text(encoding="utf-8").splitlines()[0]
    if version != baseline["go_version"] or version != source["version_first_line"]:
        raise CoverageError("Go version mismatch: {}".format(version))
    spec_path = (go_root / baseline["spec_path"]).resolve()
    try:
        spec_path.relative_to(go_root)
    except ValueError:
        raise CoverageError("Go specification path escapes source root")
    if not spec_path.is_file():
        raise CoverageError("Go specification is missing: {}".format(spec_path))
    if sha256_file(spec_path) != baseline["spec_sha256"]:
        raise CoverageError("Go specification digest mismatch")
    return spec_path


def extract_headings(spec_path):
    text = spec_path.read_text(encoding="utf-8")
    return re.findall(r'<h[23] id="([^"]+)">', text)


def validate_manifest(manifest, headings, check_anchors=True):
    exact_fields(
        manifest,
        {
            "schema_version", "id", "baseline", "coverage_policy",
            "static_semantic_sections", "outside_scope", "coverage_records",
        },
        "manifest",
    )
    if manifest["schema_version"] != 1 or manifest["id"] != (
            "go1.24.6-static-semantics-coverage-v1"):
        raise CoverageError("static semantics manifest identity is invalid")
    baseline = manifest["baseline"]
    exact_fields(
        baseline,
        {
            "go_version", "go_revision", "spec_path", "spec_sha256",
            "heading_count", "static_semantic_section_count",
        },
        "baseline",
    )
    if baseline["go_version"] != "go1.24.6" or len(baseline["go_revision"]) != 40:
        raise CoverageError("Go baseline identity is invalid")
    if baseline["heading_count"] != 128 or len(headings) != baseline["heading_count"]:
        raise CoverageError("Go specification heading count is not pinned to 128")
    if len(headings) != len(set(headings)):
        raise CoverageError("Go specification heading IDs are not unique")

    policy = manifest["coverage_policy"]
    exact_fields(policy, {"statuses", "complete_status", "required_evidence"}, "policy")
    if policy != {
        "statuses": ["planned", "partial", "implemented", "verified"],
        "complete_status": "verified",
        "required_evidence": ["implementation", "positive", "negative", "recovery"],
    }:
        raise CoverageError("coverage policy differs from version-1 contract")

    static_sections = string_list(manifest["static_semantic_sections"], "static sections")
    if len(static_sections) != baseline["static_semantic_section_count"] or len(static_sections) != 108:
        raise CoverageError("static semantic section count is not pinned to 108")

    outside = manifest["outside_scope"]
    if not isinstance(outside, list) or len(outside) != 5:
        raise CoverageError("outside_scope must contain five classified groups")
    outside_ids = set()
    outside_sections = []
    for index, record in enumerate(outside):
        context = "outside_scope[{}]".format(index)
        exact_fields(record, {"id", "sections", "owner", "reason"}, context)
        if record["id"] in outside_ids:
            raise CoverageError("duplicate outside_scope id: {}".format(record["id"]))
        outside_ids.add(record["id"])
        outside_sections.extend(string_list(record["sections"], context + ".sections"))
        if not isinstance(record["owner"], str) or not record["owner"]:
            raise CoverageError(context + " owner is empty")
        if not isinstance(record["reason"], str) or not record["reason"]:
            raise CoverageError(context + " reason is empty")
    if len(outside_sections) != len(set(outside_sections)):
        raise CoverageError("outside_scope sections overlap")
    if set(static_sections) & set(outside_sections):
        raise CoverageError("static and outside-scope sections overlap")
    classified = set(static_sections) | set(outside_sections)
    if classified != set(headings):
        raise CoverageError(
            "heading classification mismatch: missing={}, unknown={}".format(
                sorted(set(headings) - classified), sorted(classified - set(headings))
            )
        )

    records = manifest["coverage_records"]
    if not isinstance(records, list) or len(records) != 19:
        raise CoverageError("coverage_records must contain one owner record per chapter")
    record_ids = set()
    chapters = set()
    owned_sections = set()
    statuses = {name: 0 for name in policy["statuses"]}
    cmake_text = CMAKE_PATH.read_text(encoding="utf-8") if check_anchors else ""
    for index, record in enumerate(records):
        context = "coverage_records[{}]".format(index)
        exact_fields(
            record,
            {"id", "chapter", "status", "spec_sections", "requirements", "planned", "evidence"},
            context,
        )
        if record["id"] in record_ids:
            raise CoverageError("duplicate coverage record id: {}".format(record["id"]))
        record_ids.add(record["id"])
        if not re.match(r"^[a-z][a-z0-9-]*$", record["id"]):
            raise CoverageError(context + " id is invalid")
        if not re.match(r"^(0[0-9]|1[0-8])$", record["chapter"]):
            raise CoverageError(context + " chapter is invalid")
        chapters.add(record["chapter"])
        if record["status"] not in statuses:
            raise CoverageError(context + " status is invalid")
        statuses[record["status"]] += 1
        sections = string_list(record["spec_sections"], context + ".spec_sections")
        if not set(sections) <= set(static_sections):
            raise CoverageError(context + " references a non-static or unknown section")
        owned_sections.update(sections)
        string_list(record["requirements"], context + ".requirements")

        planned = record["planned"]
        exact_fields(planned, {"components", "entry_points", "test_categories"}, context + ".planned")
        for field in ("components", "entry_points", "test_categories"):
            string_list(planned[field], context + ".planned." + field)

        evidence = record["evidence"]
        exact_fields(evidence, set(policy["required_evidence"]), context + ".evidence")
        for field in policy["required_evidence"]:
            string_list(evidence[field], context + ".evidence." + field, allow_empty=True)
        status = record["status"]
        if status == "planned" and any(evidence[field] for field in evidence):
            raise CoverageError(context + " planned record cannot claim observed evidence")
        if status in ("partial", "implemented", "verified") and not evidence["implementation"]:
            raise CoverageError(context + " non-planned record lacks implementation evidence")
        if status in ("implemented", "verified") and (
                not evidence["positive"] or not evidence["negative"]):
            raise CoverageError(context + " implemented record lacks positive/negative evidence")
        if status == "verified" and not evidence["recovery"]:
            raise CoverageError(context + " verified record lacks recovery evidence")
        if check_anchors:
            for anchor in evidence["implementation"]:
                path = IMPLEMENTATION_ANCHORS.get(anchor)
                if path is None:
                    raise CoverageError("implementation anchor is not inventoried: " + anchor)
                if anchor not in path.read_text(encoding="utf-8"):
                    raise CoverageError("implementation anchor is absent: " + anchor)
            for field in ("positive", "negative", "recovery"):
                for test in evidence[field]:
                    if "NAME " + test not in cmake_text:
                        raise CoverageError("CTest evidence is absent: " + test)

    expected_chapters = {"{:02d}".format(value) for value in range(19)}
    if chapters != expected_chapters:
        raise CoverageError(
            "chapter ownership mismatch: missing={}, unexpected={}".format(
                sorted(expected_chapters - chapters), sorted(chapters - expected_chapters)
            )
        )
    if owned_sections != set(static_sections):
        raise CoverageError(
            "static sections lack chapter ownership: {}".format(
                sorted(set(static_sections) - owned_sections)
            )
        )
    if statuses != {"planned": 0, "partial": 0, "implemented": 0, "verified": 19}:
        raise CoverageError("Book 3 Chapter 18 checkpoint status counts are invalid: {}".format(statuses))
    return statuses


def run_self_test(manifest, headings):
    mutations = []

    missing_classification = copy.deepcopy(manifest)
    missing_classification["static_semantic_sections"].remove("Constants")
    mutations.append(("missing heading classification", missing_classification))

    overlap = copy.deepcopy(manifest)
    overlap["outside_scope"][0]["sections"].append("Constants")
    mutations.append(("static/outside overlap", overlap))

    unknown = copy.deepcopy(manifest)
    unknown["outside_scope"][0]["sections"].append("Invented_spec_section")
    mutations.append(("unknown heading", unknown))

    duplicate_id = copy.deepcopy(manifest)
    duplicate_id["coverage_records"][1]["id"] = duplicate_id["coverage_records"][0]["id"]
    mutations.append(("duplicate record id", duplicate_id))

    bad_chapter = copy.deepcopy(manifest)
    bad_chapter["coverage_records"][1]["chapter"] = "19"
    mutations.append(("invalid chapter", bad_chapter))

    missing_recovery = copy.deepcopy(manifest)
    missing_recovery["coverage_records"][0]["evidence"]["recovery"] = []
    mutations.append(("verified without recovery", missing_recovery))

    implemented_without_negative = copy.deepcopy(manifest)
    implemented_without_negative["coverage_records"][-1]["evidence"]["negative"] = []
    mutations.append(("implemented record lacks negative evidence", implemented_without_negative))

    invented_anchor = copy.deepcopy(manifest)
    invented_anchor["coverage_records"][0]["evidence"]["implementation"].append("InventedType")
    mutations.append(("invented implementation anchor", invented_anchor))

    for name, mutated in mutations:
        try:
            validate_manifest(mutated, headings, check_anchors=True)
        except CoverageError:
            continue
        raise CoverageError("self-test mutation was accepted: " + name)
    return len(mutations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--go-source", type=Path)
    arguments = parser.parse_args()
    if not arguments.check and not arguments.self_test:
        parser.error("select --check and/or --self-test")

    try:
        manifest = load_json(MANIFEST_PATH)
        schema = load_json(SCHEMA_PATH)
        if schema.get("$id") != (
                "https://lions-lang.invalid/schemas/go-static-semantics-coverage-v1.schema.json"):
            raise CoverageError("static semantics schema identity is invalid")
        source = go_source_record()
        go_root = resolve_go_root(arguments.go_source, source)
        spec_path = validate_go_source(go_root, source, manifest["baseline"])
        headings = extract_headings(spec_path)
        if arguments.check:
            statuses = validate_manifest(manifest, headings, check_anchors=True)
            print(
                "PASS Go static semantics coverage: 128 headings classified, "
                "108 in scope, 19 chapters, {} verified/{} implemented records".format(
                    statuses["verified"], statuses["implemented"]
                )
            )
        if arguments.self_test:
            validate_manifest(manifest, headings, check_anchors=True)
            count = run_self_test(manifest, headings)
            print("PASS Go static semantics coverage self-test: {} invalid mutations rejected".format(count))
    except (CoverageError, OSError, KeyError, IndexError) as error:
        print("FAIL Go static semantics coverage: {}".format(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
