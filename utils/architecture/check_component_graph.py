#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Validate the Lions component manifest, directories, and include edges."""

import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "config/architecture/component-graph.json"
SCHEMA_PATH = REPO_ROOT / "config/architecture/schemas/component-graph-v1.schema.json"
ARCHITECTURE_SCRATCH_ROOT = REPO_ROOT / "out/tmp/architecture"
EXPECTED_COMPONENTS = (
    "Basic",
    "Runtime",
    "Lex",
    "AST",
    "Parse",
    "Sema",
    "HIR",
    "MIR",
    "CodeGen",
    "Frontend",
    "Build",
    "Stdlib",
    "Driver",
)
EXPECTED_COMPILED_COMPONENTS = {
    "Basic",
    "Runtime",
    "Lex",
    "AST",
    "Parse",
    "Sema",
    "HIR",
    "MIR",
    "CodeGen",
    "Frontend",
    "Build",
    "Stdlib",
    "Driver",
}
EXPECTED_ROOTS = {"Tools": "tools", "Tests": "tests"}
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".inc"}
INCLUDE_PATTERN = re.compile(
    r'^\s*#\s*include\s*[<"]lions/([A-Z][A-Za-z0-9]*)/', re.MULTILINE
)


class GraphError(ValueError):
    """A stable, user-facing component graph validation error."""


def load_json(path):
    try:
        with path.open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError) as error:
        raise GraphError("cannot read {}: {}".format(path, error))


def require(condition, message):
    if not condition:
        raise GraphError(message)


def require_exact_keys(value, expected, context):
    actual = set(value)
    expected = set(expected)
    missing = sorted(expected - actual)
    unknown = sorted(actual - expected)
    require(not missing, "{} is missing keys: {}".format(context, ", ".join(missing)))
    require(not unknown, "{} has unknown keys: {}".format(context, ", ".join(unknown)))


def validate_shape(graph):
    require(isinstance(graph, dict), "component graph must be a JSON object")
    require_exact_keys(
        graph,
        {"$schema", "schema_version", "edge_semantics", "components", "consumer_roots"},
        "component graph",
    )
    require(graph["$schema"] == "schemas/component-graph-v1.schema.json", "unexpected $schema")
    require(graph["schema_version"] == 1, "unsupported component graph schema_version")
    require(
        graph["edge_semantics"] == "consumer-to-direct-dependency",
        "unexpected component edge semantics",
    )
    require(isinstance(graph["components"], list), "components must be an array")
    require(isinstance(graph["consumer_roots"], list), "consumer_roots must be an array")


def validate_components(graph):
    required_keys = {
        "name",
        "target",
        "alias",
        "layer",
        "implementation",
        "public_include",
        "private_source",
        "allowed_direct_dependencies",
        "role",
    }
    components = graph["components"]
    names = []
    targets = []
    aliases = []
    public_paths = []
    private_paths = []
    by_name = {}

    for index, component in enumerate(components):
        context = "components[{}]".format(index)
        require(isinstance(component, dict), "{} must be an object".format(context))
        require_exact_keys(component, required_keys, context)
        name = component["name"]
        require(re.match(r"^[A-Z][A-Za-z0-9]*$", name or ""), "{} has invalid name".format(context))
        require(name not in by_name, "duplicate component name: {}".format(name))
        require(
            component["target"] == "lions" + name,
            "component {} target must be lions{}".format(name, name),
        )
        require(
            component["alias"] == "Lions::" + name,
            "component {} alias must be Lions::{}".format(name, name),
        )
        require(
            isinstance(component["layer"], int) and component["layer"] >= 0,
            "component {} layer must be a non-negative integer".format(name),
        )
        require(
            component["implementation"] in ("compiled-static", "reserved-interface"),
            "component {} has invalid implementation state".format(name),
        )
        require(
            component["public_include"] == "include/lions/" + name,
            "component {} public_include does not match its name".format(name),
        )
        require(
            component["private_source"] == "lib/" + name,
            "component {} private_source does not match its name".format(name),
        )
        dependencies = component["allowed_direct_dependencies"]
        require(isinstance(dependencies, list), "component {} dependencies must be an array".format(name))
        require(
            all(isinstance(item, str) and item for item in dependencies),
            "component {} dependencies must be non-empty strings".format(name),
        )
        require(
            len(dependencies) == len(set(dependencies)),
            "component {} has duplicate dependencies".format(name),
        )
        require(isinstance(component["role"], str) and component["role"], "component {} has no role".format(name))

        names.append(name)
        targets.append(component["target"])
        aliases.append(component["alias"])
        public_paths.append(component["public_include"])
        private_paths.append(component["private_source"])
        by_name[name] = component

    require(tuple(names) == EXPECTED_COMPONENTS, "component order/set changed without an architecture migration")
    require(len(targets) == len(set(targets)), "duplicate component target")
    require(len(aliases) == len(set(aliases)), "duplicate component alias")
    require(len(public_paths) == len(set(public_paths)), "duplicate component public_include")
    require(len(private_paths) == len(set(private_paths)), "duplicate component private_source")
    for name in EXPECTED_COMPONENTS:
        if name in EXPECTED_COMPILED_COMPONENTS:
            require(
                by_name[name]["implementation"] == "compiled-static",
                "{} must be compiled-static at the current architecture checkpoint".format(name),
            )
        else:
            require(
                by_name[name]["implementation"] == "reserved-interface",
                "{} must remain an honest reserved-interface at the current architecture checkpoint".format(name),
            )

    positions = {name: index for index, name in enumerate(names)}
    for name in names:
        component = by_name[name]
        dependencies = component["allowed_direct_dependencies"]
        if name == "Basic":
            require(not dependencies, "Basic must not depend on another component")
        if name == "Runtime":
            require(
                dependencies == ["Basic"],
                "Runtime may depend only on the Basic cross-stage ABI component",
            )
        for dependency in dependencies:
            require(dependency in by_name, "component {} references unknown dependency {}".format(name, dependency))
            require(dependency != "Runtime", "compiler component {} must not depend on Runtime".format(name))
            require(
                by_name[dependency]["layer"] < component["layer"],
                "dependency must point to a lower layer: {}[{}] -> {}[{}]".format(
                    name,
                    component["layer"],
                    dependency,
                    by_name[dependency]["layer"],
                ),
            )
            require(
                positions[dependency] < positions[name],
                "component graph is not in topological order: {} -> {}".format(name, dependency),
            )
    return by_name


def validate_roots(graph):
    roots = graph["consumer_roots"]
    require(len(roots) == 2, "consumer_roots must contain exactly Tools and Tests")
    observed = {}
    for index, root in enumerate(roots):
        context = "consumer_roots[{}]".format(index)
        require(isinstance(root, dict), "{} must be an object".format(context))
        require_exact_keys(root, {"name", "path", "role"}, context)
        require(root["name"] not in observed, "duplicate consumer root: {}".format(root["name"]))
        require(isinstance(root["role"], str) and root["role"], "{} has no role".format(context))
        observed[root["name"]] = root["path"]
    require(observed == EXPECTED_ROOTS, "consumer roots must be Tools=tools and Tests=tests")


def validate_paths(by_name):
    for name, component in by_name.items():
        public_path = REPO_ROOT / component["public_include"]
        private_path = REPO_ROOT / component["private_source"]
        require(public_path.is_dir(), "missing public include directory: {}".format(public_path))
        require(private_path.is_dir(), "missing private source directory: {}".format(private_path))
        require((public_path / "README.md").is_file(), "missing boundary README: {}".format(public_path))
        cmake_file = private_path / "CMakeLists.txt"
        require(cmake_file.is_file(), "missing component CMakeLists.txt: {}".format(cmake_file))
        cmake_text = cmake_file.read_text(encoding="utf-8")
        require(
            re.search(r"lions_add_component\s*\([^)]*\bNAME\s+{}\b".format(name), cmake_text, re.DOTALL),
            "{} does not register component {}".format(cmake_file, name),
        )
        expected_type = "STATIC" if component["implementation"] == "compiled-static" else "INTERFACE"
        require(
            re.search(
                r"lions_add_component\s*\([^)]*\bNAME\s+{}\b[^)]*\bTYPE\s+{}\b".format(
                    name, expected_type
                ),
                cmake_text,
                re.DOTALL,
            ),
            "{} must register {} as {}".format(cmake_file, name, expected_type),
        )
        require(
            "target_link_libraries" not in cmake_text and "add_library" not in cmake_text,
            "{} bypasses lions_add_component".format(cmake_file),
        )
    for path in EXPECTED_ROOTS.values():
        require((REPO_ROOT / path).is_dir(), "missing consumer root: {}".format(path))


def owner_for_path(path, by_name):
    for name, component in by_name.items():
        for root_key in ("public_include", "private_source"):
            root = REPO_ROOT / component[root_key]
            try:
                path.relative_to(root)
                return name
            except ValueError:
                pass
    return None


def validate_includes(by_name):
    allowed = {
        name: set(component["allowed_direct_dependencies"]) | {name}
        for name, component in by_name.items()
    }
    violations = []
    for component in by_name.values():
        for root_key in ("public_include", "private_source"):
            root = REPO_ROOT / component[root_key]
            for path in sorted(root.rglob("*")):
                if not path.is_file() or path.suffix not in SOURCE_SUFFIXES:
                    continue
                owner = owner_for_path(path, by_name)
                text = path.read_text(encoding="utf-8")
                for dependency in INCLUDE_PATTERN.findall(text):
                    if dependency in by_name and dependency not in allowed[owner]:
                        violations.append(
                            "{}: {} -> {}".format(path.relative_to(REPO_ROOT), owner, dependency)
                        )
    require(not violations, "forbidden component includes: {}".format("; ".join(violations)))


def validate_repository_contract():
    root_cmake = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    for fragment in (
        "include(LionsComponents)",
        "lions_load_component_manifest(",
        "lions_add_component_subdirectories()",
        "lions_finalize_component_graph()",
    ):
        require(fragment in root_cmake, "root CMakeLists.txt is missing {}".format(fragment))


def validate(graph, check_paths):
    validate_shape(graph)
    by_name = validate_components(graph)
    validate_roots(graph)
    if check_paths:
        validate_paths(by_name)
        validate_includes(by_name)
        validate_repository_contract()


def expect_failure(graph, expected_fragment):
    try:
        validate(graph, check_paths=False)
    except GraphError as error:
        require(expected_fragment in str(error), "wrong self-test failure: {}".format(error))
        return
    raise GraphError("self-test mutation unexpectedly passed: {}".format(expected_fragment))


def self_test(graph):
    validate(graph, check_paths=False)

    reverse_edge = copy.deepcopy(graph)
    reverse_edge["components"][0]["allowed_direct_dependencies"] = ["Driver"]
    expect_failure(reverse_edge, "Basic must not depend")

    runtime_edge = copy.deepcopy(graph)
    runtime_edge["components"][2]["allowed_direct_dependencies"].append("Runtime")
    expect_failure(runtime_edge, "must not depend on Runtime")

    wrong_layer = copy.deepcopy(graph)
    wrong_layer["components"][2]["allowed_direct_dependencies"].append("CodeGen")
    expect_failure(wrong_layer, "lower layer")

    duplicate_target = copy.deepcopy(graph)
    duplicate_target["components"][3]["target"] = duplicate_target["components"][2]["target"]
    expect_failure(duplicate_target, "target must be")

    implementation_rollback = copy.deepcopy(graph)
    implementation_rollback["components"][1]["implementation"] = "reserved-interface"
    expect_failure(implementation_rollback, "Runtime must be compiled-static")

    build_reverse_edge = copy.deepcopy(graph)
    build_reverse_edge["components"][10]["allowed_direct_dependencies"].append("Driver")
    expect_failure(build_reverse_edge, "lower layer")


def cmake_negative_test(cmake):
    subprocess_scratch = ARCHITECTURE_SCRATCH_ROOT / "subprocess"
    subprocess_scratch.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["TMPDIR"] = str(subprocess_scratch)
    assertion_fixture = REPO_ROOT / "tests/Architecture/forbidden-basic-to-driver.cmake"
    assertion = subprocess.run(
        [
            cmake,
            "-DLIONS_SOURCE_DIR={}".format(REPO_ROOT),
            "-P",
            str(assertion_fixture),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        env=environment,
    )
    require(assertion.returncode != 0, "forbidden CMake assertion unexpectedly passed")
    require(
        "forbidden component dependency: Basic -> Driver" in assertion.stdout,
        "forbidden CMake assertion produced the wrong diagnostic: {}".format(assertion.stdout.strip()),
    )

    build_assertion_fixture = REPO_ROOT / "tests/Architecture/forbidden-build-to-driver.cmake"
    build_assertion = subprocess.run(
        [
            cmake,
            "-DLIONS_SOURCE_DIR={}".format(REPO_ROOT),
            "-P",
            str(build_assertion_fixture),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        env=environment,
    )
    require(build_assertion.returncode != 0, "forbidden Build CMake assertion unexpectedly passed")
    require(
        "forbidden component dependency: Build -> Driver" in build_assertion.stdout,
        "forbidden Build CMake assertion produced the wrong diagnostic: {}".format(
            build_assertion.stdout.strip()
        ),
    )

    direct_fixture = REPO_ROOT / "tests/Architecture/forbidden-direct-link"
    ARCHITECTURE_SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="forbidden-direct-link-", dir=str(ARCHITECTURE_SCRATCH_ROOT)
    ) as build_directory:
        direct_link = subprocess.run(
            [
                cmake,
                "-S",
                str(direct_fixture),
                "-B",
                build_directory,
                "-DLIONS_SOURCE_DIR={}".format(REPO_ROOT),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            env=environment,
        )
    require(direct_link.returncode != 0, "forbidden direct CMake link unexpectedly configured")
    require(
        "forbidden component dependency: Basic -> Driver" in direct_link.stdout,
        "forbidden direct CMake link produced the wrong diagnostic: {}".format(
            direct_link.stdout.strip()
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="validate the checked-in architecture")
    action.add_argument("--self-test", action="store_true", help="run deterministic negative mutations")
    action.add_argument(
        "--cmake-negative",
        action="store_true",
        help="prove that CMake rejects a forbidden component edge",
    )
    parser.add_argument("--cmake", help="CMake executable used by --cmake-negative")
    arguments = parser.parse_args()

    try:
        graph = load_json(MANIFEST_PATH)
        require(SCHEMA_PATH.is_file(), "missing schema: {}".format(SCHEMA_PATH))
        if arguments.check:
            validate(graph, check_paths=True)
            print("PASS component architecture: 13 components, 2 consumer roots")
        elif arguments.self_test:
            self_test(graph)
            print("PASS component architecture self-test: 6 mutations rejected")
        else:
            require(arguments.cmake, "--cmake-negative requires --cmake")
            cmake_negative_test(arguments.cmake)
            print("PASS CMake dependency negative: 2 Basic paths and Build -> Driver rejected")
    except GraphError as error:
        print("FAIL component architecture: {}".format(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
