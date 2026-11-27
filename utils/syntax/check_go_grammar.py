#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the source-derived Go 1.24.6 grammar coverage matrix."""

import argparse
import copy
import hashlib
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "config/syntax/go1.24.6-grammar-coverage.json"
SCHEMA_PATH = REPO_ROOT / "config/syntax/schemas/go-grammar-coverage-v1.schema.json"
PROVENANCE_PATH = REPO_ROOT / "config/provenance/reference-sources.json"
COMPONENT_GRAPH_PATH = REPO_ROOT / "config/architecture/component-graph.json"
COMPATIBILITY_POLICY_PATH = (
    REPO_ROOT / "config/compatibility/go1.24.6-linux-amd64-policy.json"
)
CORPUS_EVIDENCE_PATH = REPO_ROOT / "config/syntax/book-02-corpus-evidence.json"

TOP_LEVEL_KEYS = {
    "schema_version",
    "id",
    "baseline",
    "coverage_policy",
    "lexical_sections",
    "coverage_groups",
    "compatibility_requirements",
}
BASELINE_KEYS = {
    "go_version",
    "go_revision",
    "spec_path",
    "spec_sha256",
    "ebnf_production_count",
    "ebnf_sha256",
}
COMMON_RECORD_KEYS = {
    "id",
    "chapter",
    "status",
    "implementation",
    "representation",
    "corpus",
}
EXPECTED_LEXICAL_SECTION_IDS = (
    "Source_code_representation",
    "Characters",
    "Letters_and_digits",
    "Comments",
    "Tokens",
    "Semicolons",
    "Identifiers",
    "Keywords",
    "Operators_and_punctuation",
    "Integer_literals",
    "Floating-point_literals",
    "Imaginary_literals",
    "Rune_literals",
    "String_literals",
)
EXPECTED_COMPATIBILITY_REQUIREMENT_IDS = (
    "invalid-utf8-forward-progress",
    "lossless-trivia",
    "line-directive-position",
    "go-build-constraint-preservation",
    "legacy-build-constraint-preservation",
    "known-directive-preservation",
    "unknown-directive-classification",
)
STATUS_VALUES = ("planned", "partial", "implemented", "verified")
CORPUS_KINDS = ("positive", "negative", "recovery")
IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9-]*$")
CHAPTER_RE = re.compile(r"^(0[1-9]|1[0-7])$")
PRODUCTION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CORPUS_RE = re.compile(
    r"^(spec|negative|recovery)/ch(0[1-9]|1[0-7])-[a-z0-9-]+$"
)
# Coverage records must name representation symbols that actually exist in
# Book 2.  Keeping this inventory explicit prevents an aspirational wrapper
# name (for example ``TypeSyntax``) from making a ``verified`` record look
# stronger than the checked-in data model.
REPRESENTATION_ANCHORS = frozenset(
    {
        "Diagnostic",
        "Directive",
        "DirectiveKind::GoBuild",
        "DirectiveKind::KnownCompiler",
        "DirectiveKind::LegacyBuild",
        "DirectiveKind::Line",
        "DirectiveKind::UnknownCompiler",
        "PresumedSourcePosition",
        "SourceBuffer",
        "SourceLocation",
        "SourcePosition",
        "SyntaxKind::AssignmentStmt",
        "SyntaxKind::BinaryExpr",
        "SyntaxKind::BlockStmt",
        "SyntaxKind::BranchStmt",
        "SyntaxKind::CallExpr",
        "SyntaxKind::CommClause",
        "SyntaxKind::CompositeLiteralExpr",
        "SyntaxKind::DeferStmt",
        "SyntaxKind::EmptyStmt",
        "SyntaxKind::ExprStmt",
        "SyntaxKind::Expression",
        "SyntaxKind::ExpressionList",
        "SyntaxKind::FieldDecl",
        "SyntaxKind::ForStmt",
        "SyntaxKind::FuncDecl",
        "SyntaxKind::FunctionLiteralExpr",
        "SyntaxKind::GoStmt",
        "SyntaxKind::IfStmt",
        "SyntaxKind::ImportDecl",
        "SyntaxKind::IncDecStmt",
        "SyntaxKind::LabeledStmt",
        "SyntaxKind::MethodDecl",
        "SyntaxKind::PackageClause",
        "SyntaxKind::ParameterDecl",
        "SyntaxKind::ParameterList",
        "SyntaxKind::ReturnStmt",
        "SyntaxKind::SelectStmt",
        "SyntaxKind::SendStmt",
        "SyntaxKind::ShortVarDeclStmt",
        "SyntaxKind::SourceFile",
        "SyntaxKind::SwitchStmt",
        "SyntaxKind::Type",
        "SyntaxKind::TypeDecl",
        "SyntaxKind::TypeParameters",
        "SyntaxKind::TypeSpec",
        "SyntaxKind::UnaryExpr",
        "SyntaxKind::VarDecl",
        "SyntaxKind::VarSpec",
        "SyntaxNode",
        "SyntaxTree",
        "Token",
        "TokenBuffer",
        "TokenFlags::Inserted",
        "TokenKind",
        "TokenKind::FloatLiteral",
        "TokenKind::Identifier",
        "TokenKind::ImaginaryLiteral",
        "TokenKind::IntegerLiteral",
        "TokenKind::Invalid",
        "TokenKind::RuneLiteral",
        "TokenKind::StringLiteral",
        "Trivia",
        "UTF8DecodeResult",
    }
)
EBNF_BLOCK_RE = re.compile(r'<pre class="ebnf">(.*?)</pre>', re.DOTALL)
EBNF_START_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)[ \t]*=", re.MULTILINE
)
HTML_TAG_RE = re.compile(r"<[^>]+>")


class CoverageError(RuntimeError):
    pass


def load_json(path):
    try:
        with path.open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError) as error:
        raise CoverageError("cannot read JSON {}: {}".format(path, error))


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_digest(value):
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def run(command):
    try:
        completed = subprocess.run(
            [str(argument) for argument in command],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    except OSError as error:
        raise CoverageError("cannot execute {}: {}".format(command[0], error))
    if completed.returncode != 0:
        raise CoverageError(
            "command failed ({}): {}\n{}".format(
                completed.returncode,
                " ".join(str(argument) for argument in command),
                completed.stdout.strip(),
            )
        )
    return completed.stdout.strip()


def require_exact_keys(value, expected, context):
    if not isinstance(value, dict):
        raise CoverageError("{} must be an object".format(context))
    actual = set(value)
    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    if missing or unexpected:
        raise CoverageError(
            "{} fields mismatch: missing={}, unexpected={}".format(
                context, missing, unexpected
            )
        )


def go_source_record():
    provenance = load_json(PROVENANCE_PATH)
    records = [
        record
        for record in provenance.get("sources", [])
        if record.get("id") == "go-1.24.6"
    ]
    if len(records) != 1:
        raise CoverageError(
            "provenance must contain exactly one go-1.24.6 source record"
        )
    return records[0]


def resolve_go_root(argument, source):
    if argument:
        return argument.expanduser().resolve()
    configured = os.environ.get(source["environment"])
    if configured:
        return Path(configured).expanduser().resolve()
    return (REPO_ROOT / source["default_path"]).resolve()


def validate_go_source(go_root, source, baseline):
    if not go_root.is_dir():
        raise CoverageError("Go source root does not exist: {}".format(go_root))

    revision = run(["git", "-C", go_root, "rev-parse", "HEAD"])
    expected_revision = baseline["go_revision"]
    if revision != expected_revision or revision != source["revision"]:
        raise CoverageError(
            "Go revision mismatch: expected {}, actual {}".format(
                expected_revision, revision
            )
        )
    dirty = run(["git", "-C", go_root, "status", "--porcelain"])
    if dirty:
        raise CoverageError(
            "Go source tree must be clean; first entry: {}".format(
                dirty.splitlines()[0]
            )
        )

    version_path = go_root / source["version_file"]
    if not version_path.is_file():
        raise CoverageError("Go VERSION file is missing: {}".format(version_path))
    version_lines = version_path.read_text(encoding="utf-8").splitlines()
    version = version_lines[0] if version_lines else ""
    if version != baseline["go_version"] or version != source["version_first_line"]:
        raise CoverageError(
            "Go version mismatch: expected {}, actual {}".format(
                baseline["go_version"], version
            )
        )

    spec_path = go_root / baseline["spec_path"]
    try:
        spec_path.resolve().relative_to(go_root)
    except ValueError:
        raise CoverageError("spec_path escapes the fixed Go source root")
    if not spec_path.is_file():
        raise CoverageError("Go language specification is missing: {}".format(spec_path))
    actual_spec_sha256 = sha256_file(spec_path)
    if actual_spec_sha256 != baseline["spec_sha256"]:
        raise CoverageError(
            "Go specification digest mismatch: expected {}, actual {}".format(
                baseline["spec_sha256"], actual_spec_sha256
            )
        )
    return spec_path


def extract_ebnf_productions(spec_text):
    productions = []
    for raw_block in EBNF_BLOCK_RE.findall(spec_text):
        without_tags = HTML_TAG_RE.sub("", raw_block)
        block = html.unescape(without_tags)
        starts = list(EBNF_START_RE.finditer(block))
        for index, match in enumerate(starts):
            end = starts[index + 1].start() if index + 1 < len(starts) else len(block)
            ebnf = re.sub(r"\s+", " ", block[match.start() : end].strip())
            if not ebnf.endswith("."):
                raise CoverageError(
                    "EBNF production {} has no final period".format(match.group(1))
                )
            productions.append({"name": match.group(1), "ebnf": ebnf})

    names = [record["name"] for record in productions]
    duplicates = sorted(name for name in set(names) if names.count(name) > 1)
    if duplicates:
        raise CoverageError("duplicate EBNF productions in Go spec: {}".format(duplicates))
    if not productions:
        raise CoverageError("no EBNF productions found in Go specification")
    return productions


def validate_common_record(record, expected_keys, context, component_names):
    require_exact_keys(record, expected_keys, context)
    record_id = record["id"]
    if not isinstance(record_id, str) or not IDENTIFIER_RE.match(record_id):
        raise CoverageError("{}.id is invalid: {!r}".format(context, record_id))
    chapter = record["chapter"]
    if not isinstance(chapter, str) or not CHAPTER_RE.match(chapter):
        raise CoverageError("{}.chapter is invalid: {!r}".format(context, chapter))
    if record["status"] not in STATUS_VALUES:
        raise CoverageError("{}.status is invalid: {!r}".format(context, record["status"]))

    implementation = record["implementation"]
    require_exact_keys(
        implementation, {"components", "entry_points"}, context + ".implementation"
    )
    components = implementation["components"]
    if (
        not isinstance(components, list)
        or not components
        or any(not isinstance(item, str) or item not in component_names for item in components)
        or len(set(components)) != len(components)
    ):
        raise CoverageError("{}.implementation.components is invalid".format(context))
    entry_points = implementation["entry_points"]
    if (
        not isinstance(entry_points, list)
        or not entry_points
        or any(not isinstance(item, str) or not item for item in entry_points)
        or len(set(entry_points)) != len(entry_points)
    ):
        raise CoverageError("{}.implementation.entry_points is invalid".format(context))

    representation = record["representation"]
    if (
        not isinstance(representation, list)
        or not representation
        or any(
            not isinstance(item, str) or item not in REPRESENTATION_ANCHORS
            for item in representation
        )
        or len(set(representation)) != len(representation)
    ):
        raise CoverageError("{}.representation is invalid".format(context))

    corpus = record["corpus"]
    require_exact_keys(corpus, set(CORPUS_KINDS), context + ".corpus")
    for kind in CORPUS_KINDS:
        corpus_id = corpus[kind]
        match = CORPUS_RE.match(corpus_id) if isinstance(corpus_id, str) else None
        expected_prefix = "spec" if kind == "positive" else kind
        if (
            match is None
            or match.group(1) != expected_prefix
            or match.group(2) != chapter
        ):
            raise CoverageError(
                "{}.corpus.{} does not match chapter {}: {!r}".format(
                    context, kind, chapter, corpus_id
                )
            )


def validate_corpus_evidence(evidence, records):
    require_exact_keys(
        evidence,
        {"schema_version", "id", "required_tests", "chapter_evidence"},
        "corpus_evidence",
    )
    if evidence["schema_version"] != 1 or evidence["id"] != "book-02-syntax-corpus-evidence-v1":
        raise CoverageError("corpus evidence has an unsupported identity")
    required_tests = evidence["required_tests"]
    if (
        not isinstance(required_tests, list)
        or not required_tests
        or any(not isinstance(name, str) or not name.startswith("book02.") for name in required_tests)
        or len(set(required_tests)) != len(required_tests)
    ):
        raise CoverageError("corpus evidence required_tests is invalid")
    chapters = evidence["chapter_evidence"]
    required_chapters = sorted({record["chapter"] for record in records})
    if not isinstance(chapters, dict) or sorted(chapters) != required_chapters:
        raise CoverageError(
            "corpus evidence chapters mismatch: expected {}, actual {}".format(
                required_chapters, sorted(chapters) if isinstance(chapters, dict) else None
            )
        )
    known_tests = set(required_tests)
    for chapter, classifications in chapters.items():
        require_exact_keys(classifications, set(CORPUS_KINDS), "chapter_evidence." + chapter)
        for kind, tests in classifications.items():
            if (
                not isinstance(tests, list)
                or not tests
                or any(test not in known_tests for test in tests)
                or len(set(tests)) != len(tests)
            ):
                raise CoverageError(
                    "chapter_evidence.{}.{} has invalid tests".format(chapter, kind)
                )


def validate_representation_sources(records):
    source_text = []
    for root in (REPO_ROOT / "include" / "lions", REPO_ROOT / "lib"):
        for path in root.rglob("*"):
            if path.suffix in (".h", ".cpp", ".def"):
                source_text.append(path.read_text(encoding="utf-8"))
    joined = "\n".join(source_text)
    missing = sorted(
        {
            anchor
            for record in records
            for anchor in record["representation"]
            if anchor not in joined
        }
    )
    if missing:
        raise CoverageError(
            "representation anchors are absent from checked-in source: {}".format(missing)
        )


def validate_authority(authority, compatibility_policy, context):
    if authority in ("book-02-exit-gate", "ADR-0008"):
        return
    prefix = "go1.24.6-policy:"
    if not isinstance(authority, str) or not authority.startswith(prefix):
        raise CoverageError("{}.authority is invalid: {!r}".format(context, authority))
    selector = authority[len(prefix) :]
    if selector == "directives":
        if not compatibility_policy.get("directives"):
            raise CoverageError("compatibility directive policy is empty")
        return
    if selector == "unknown-directive-test-fixture":
        values = compatibility_policy.get("directives", {}).values()
        if not any(item.get("class") == selector for item in values):
            raise CoverageError("compatibility policy has no unknown directive fixtures")
        return
    if selector == "directives.go:build":
        value = compatibility_policy.get("directives", {}).get("go:build")
    elif selector.startswith("special_directives."):
        name = selector.split(".", 1)[1]
        value = compatibility_policy.get("special_directives", {}).get(name)
    else:
        value = None
    if value is None:
        raise CoverageError(
            "{}.authority does not resolve in compatibility policy: {}".format(
                context, authority
            )
        )


def validate_manifest(manifest, productions, spec_text, corpus_evidence):
    require_exact_keys(manifest, TOP_LEVEL_KEYS, "manifest")
    if manifest["schema_version"] != 1:
        raise CoverageError("unsupported grammar coverage schema_version")
    if manifest["id"] != "go1.24.6-grammar-coverage-v1":
        raise CoverageError("unexpected grammar coverage manifest id")

    baseline = manifest["baseline"]
    require_exact_keys(baseline, BASELINE_KEYS, "baseline")
    if baseline["go_version"] != "go1.24.6":
        raise CoverageError("baseline.go_version must be go1.24.6")
    if baseline["spec_path"] != "doc/go_spec.html":
        raise CoverageError("baseline.spec_path must be doc/go_spec.html")
    expected_count = baseline["ebnf_production_count"]
    if expected_count != len(productions):
        raise CoverageError(
            "EBNF production count mismatch: manifest {}, source {}".format(
                expected_count, len(productions)
            )
        )
    actual_ebnf_sha256 = canonical_digest(productions)
    if baseline["ebnf_sha256"] != actual_ebnf_sha256:
        raise CoverageError(
            "EBNF digest mismatch: expected {}, actual {}".format(
                baseline["ebnf_sha256"], actual_ebnf_sha256
            )
        )

    policy = manifest["coverage_policy"]
    require_exact_keys(
        policy,
        {"statuses", "complete_status", "required_corpus_kinds"},
        "coverage_policy",
    )
    if policy["statuses"] != list(STATUS_VALUES):
        raise CoverageError("coverage_policy.statuses is not the fixed progression")
    if policy["complete_status"] != "verified":
        raise CoverageError("coverage_policy.complete_status must be verified")
    if policy["required_corpus_kinds"] != list(CORPUS_KINDS):
        raise CoverageError("coverage_policy.required_corpus_kinds is invalid")

    component_graph = load_json(COMPONENT_GRAPH_PATH)
    component_names = {record["name"] for record in component_graph["components"]}
    compatibility_policy = load_json(COMPATIBILITY_POLICY_PATH)

    lexical_sections = manifest["lexical_sections"]
    if not isinstance(lexical_sections, list):
        raise CoverageError("lexical_sections must be an array")
    section_ids = []
    lexical_ids = []
    for index, record in enumerate(lexical_sections):
        context = "lexical_sections[{}]".format(index)
        validate_common_record(
            record,
            COMMON_RECORD_KEYS | {"spec_section_id"},
            context,
            component_names,
        )
        section_id = record["spec_section_id"]
        if not isinstance(section_id, str):
            raise CoverageError("{}.spec_section_id must be a string".format(context))
        section_ids.append(section_id)
        lexical_ids.append(record["id"])
        anchor = re.compile(r'<h[23] id="{}">'.format(re.escape(section_id)))
        if not anchor.search(spec_text):
            raise CoverageError(
                "{} references missing Go spec section {}".format(context, section_id)
            )
    if tuple(section_ids) != EXPECTED_LEXICAL_SECTION_IDS:
        raise CoverageError(
            "lexical section coverage mismatch: expected {}, actual {}".format(
                list(EXPECTED_LEXICAL_SECTION_IDS), section_ids
            )
        )
    if len(set(lexical_ids)) != len(lexical_ids):
        raise CoverageError("lexical_sections contains duplicate record ids")

    groups = manifest["coverage_groups"]
    if not isinstance(groups, list) or not groups:
        raise CoverageError("coverage_groups must be a non-empty array")
    flattened_productions = []
    group_ids = []
    for index, record in enumerate(groups):
        context = "coverage_groups[{}]".format(index)
        validate_common_record(
            record,
            COMMON_RECORD_KEYS | {"productions"},
            context,
            component_names,
        )
        names = record["productions"]
        if (
            not isinstance(names, list)
            or not names
            or any(not isinstance(name, str) or not PRODUCTION_RE.match(name) for name in names)
            or len(set(names)) != len(names)
        ):
            raise CoverageError("{}.productions is invalid".format(context))
        flattened_productions.extend(names)
        group_ids.append(record["id"])
    if len(set(group_ids)) != len(group_ids):
        raise CoverageError("coverage_groups contains duplicate record ids")

    expected_names = [record["name"] for record in productions]
    if flattened_productions != expected_names:
        expected_set = set(expected_names)
        actual_set = set(flattened_productions)
        duplicates = sorted(
            name
            for name in actual_set
            if flattened_productions.count(name) > 1
        )
        raise CoverageError(
            "grammar coverage mismatch: missing={}, unexpected={}, duplicates={}, order_matches={}".format(
                sorted(expected_set - actual_set),
                sorted(actual_set - expected_set),
                duplicates,
                flattened_productions == expected_names,
            )
        )

    requirements = manifest["compatibility_requirements"]
    if not isinstance(requirements, list):
        raise CoverageError("compatibility_requirements must be an array")
    requirement_ids = []
    for index, record in enumerate(requirements):
        context = "compatibility_requirements[{}]".format(index)
        validate_common_record(
            record,
            COMMON_RECORD_KEYS | {"authority"},
            context,
            component_names,
        )
        validate_authority(record["authority"], compatibility_policy, context)
        requirement_ids.append(record["id"])
    if tuple(requirement_ids) != EXPECTED_COMPATIBILITY_REQUIREMENT_IDS:
        raise CoverageError(
            "compatibility requirement coverage mismatch: expected {}, actual {}".format(
                list(EXPECTED_COMPATIBILITY_REQUIREMENT_IDS), requirement_ids
            )
        )

    all_record_ids = lexical_ids + group_ids + requirement_ids
    if len(set(all_record_ids)) != len(all_record_ids):
        raise CoverageError("coverage record ids must be globally unique")
    all_records = lexical_sections + groups + requirements
    validate_representation_sources(all_records)
    validate_corpus_evidence(corpus_evidence, all_records)
    for kind in CORPUS_KINDS:
        corpus_ids = [record["corpus"][kind] for record in all_records]
        if len(set(corpus_ids)) != len(corpus_ids):
            raise CoverageError(
                "{} corpus ids must be globally unique".format(kind)
            )


def run_self_test(manifest, productions, spec_text, corpus_evidence):
    mutations = []

    missing_production = copy.deepcopy(manifest)
    missing_production["coverage_groups"][0]["productions"].pop()
    mutations.append(("missing-production", missing_production))

    duplicate_production = copy.deepcopy(manifest)
    duplicate_production["coverage_groups"][1]["productions"].append("newline")
    mutations.append(("duplicate-production", duplicate_production))

    wrong_digest = copy.deepcopy(manifest)
    wrong_digest["baseline"]["ebnf_sha256"] = "0" * 64
    mutations.append(("wrong-ebnf-digest", wrong_digest))

    missing_lexical_section = copy.deepcopy(manifest)
    missing_lexical_section["lexical_sections"].pop()
    mutations.append(("missing-lexical-section", missing_lexical_section))

    wrong_corpus_chapter = copy.deepcopy(manifest)
    wrong_corpus_chapter["coverage_groups"][0]["corpus"]["positive"] = (
        "spec/ch02-character-classes"
    )
    mutations.append(("wrong-corpus-chapter", wrong_corpus_chapter))

    unexpected_requirement = copy.deepcopy(manifest)
    unexpected_requirement["compatibility_requirements"][-1]["id"] = (
        "silent-unknown-directive"
    )
    mutations.append(("unexpected-compatibility-requirement", unexpected_requirement))

    invented_representation = copy.deepcopy(manifest)
    invented_representation["coverage_groups"][0]["representation"] = ["TypeSyntax"]
    mutations.append(("invented-representation", invented_representation))

    accepted = []
    for name, mutated in mutations:
        try:
            validate_manifest(mutated, productions, spec_text, corpus_evidence)
        except CoverageError:
            continue
        accepted.append(name)
    if accepted:
        raise CoverageError(
            "grammar coverage self-test accepted invalid mutations: {}".format(accepted)
        )
    missing_evidence = copy.deepcopy(corpus_evidence)
    missing_evidence["chapter_evidence"].pop("14")
    try:
        validate_manifest(manifest, productions, spec_text, missing_evidence)
    except CoverageError:
        pass
    else:
        raise CoverageError(
            "grammar coverage self-test accepted invalid mutation: missing-corpus-evidence"
        )
    return len(mutations) + 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--go-root", type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    arguments = parser.parse_args()
    if not arguments.check and not arguments.self_test:
        parser.error("select --check and/or --self-test")

    try:
        if not SCHEMA_PATH.is_file():
            raise CoverageError("grammar coverage schema is missing: {}".format(SCHEMA_PATH))
        load_json(SCHEMA_PATH)
        manifest_path = arguments.manifest
        if not manifest_path.is_absolute():
            manifest_path = (REPO_ROOT / manifest_path).resolve()
        manifest = load_json(manifest_path)
        require_exact_keys(manifest, TOP_LEVEL_KEYS, "manifest")
        require_exact_keys(manifest["baseline"], BASELINE_KEYS, "baseline")
        source = go_source_record()
        baseline = manifest.get("baseline", {})
        go_root = resolve_go_root(arguments.go_root, source)
        spec_path = validate_go_source(go_root, source, baseline)
        spec_text = spec_path.read_text(encoding="utf-8")
        productions = extract_ebnf_productions(spec_text)
        corpus_evidence = load_json(CORPUS_EVIDENCE_PATH)
        validate_manifest(manifest, productions, spec_text, corpus_evidence)

        if arguments.check:
            print(
                "PASS Go grammar coverage: {} productions, {} lexical sections, "
                "{} compatibility requirements, {} ownership groups".format(
                    len(productions),
                    len(manifest["lexical_sections"]),
                    len(manifest["compatibility_requirements"]),
                    len(manifest["coverage_groups"]),
                )
            )
        if arguments.self_test:
            mutation_count = run_self_test(manifest, productions, spec_text, corpus_evidence)
            print(
                "PASS Go grammar coverage self-test: {} invalid mutations rejected".format(
                    mutation_count
                )
            )
        return 0
    except (CoverageError, OSError, UnicodeError, KeyError, TypeError, ValueError) as error:
        print("FAIL Go grammar coverage: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
