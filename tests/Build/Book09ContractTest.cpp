// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/BuildContract.h"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace build = lions::build;

int failures = 0;
int invalid_mutations = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <typename Value>
void expectInvalid(const lions::Result<Value, build::ContractError> &result,
                   build::ContractErrorCode code, std::string_view message) {
  ++invalid_mutations;
  if (result || result.error().code != code) {
    std::cerr << "FAIL: " << message;
    if (!result) {
      std::cerr << " expected=" << build::contractErrorCodeName(code)
                << " actual=" << build::contractErrorCodeName(result.error().code);
    }
    std::cerr << '\n';
    ++failures;
  }
}

build::Digest256 digest(char value) {
  auto result = build::Digest256::create(std::string(64, value));
  expect(static_cast<bool>(result), "test digest is valid");
  return result.value();
}

build::ModuleIdentity mainModule() {
  auto result = build::ModuleIdentity::create(
      {build::persistentIdentitySchemaVersion, "example.com/lions/app", "", "", true});
  expect(static_cast<bool>(result), "main module identity is valid");
  return result.value();
}

build::PackageIdentity package(std::string path,
                               build::PackageVariant variant = build::PackageVariant::Normal) {
  auto result = build::PackageIdentity::create(
      {build::persistentIdentitySchemaVersion, mainModule(), std::move(path), variant});
  expect(static_cast<bool>(result), "package identity is valid");
  return result.value();
}

std::string actionIdentity(const build::Digest256 &value) {
  return "action-sha256:" + value.hexadecimal();
}

} // namespace

int main() {
  const auto module = mainModule();
  const auto dependency = package("internal/dep");
  const auto root = package("cmd/app");
  const auto external_test = package("cmd/app", build::PackageVariant::ExternalTest);
  expect(root.canonical() != external_test.canonical(),
         "package variant participates in persistent identity");
  expect(root.canonical().find("FileID") == std::string::npos &&
             root.canonical().find("TypeID") == std::string::npos,
         "persistent identity does not expose session-local IDs");

  const auto source_digest = digest('a');
  auto source = build::SourceFileIdentity::create(
      {build::persistentIdentitySchemaVersion, root, "main.go", source_digest});
  expect(source && source.value().canonical().find("main.go") != std::string::npos,
         "source identity contains a package-relative path");

  build::BuildContextInput context_input{
      build::persistentIdentitySchemaVersion,
      "linux",
      "amd64",
      "go1.24",
      "gc",
      {"integration", "netgo", "integration"},
      false,
      "x86_64-unknown-linux-gnu",
      "debug",
  };
  auto context = build::BuildContext::create(context_input);
  std::reverse(context_input.custom_tags.begin(), context_input.custom_tags.end());
  auto reordered_context = build::BuildContext::create(context_input);
  expect(context && reordered_context &&
             context.value().canonical() == reordered_context.value().canonical() &&
             context.value().customTags() == std::vector<std::string>({"integration", "netgo"}),
         "build tags are sorted and deduplicated before canonicalization");

  auto package_graph = build::PackageGraph::create(
      build::graphSchemaVersion,
      {{root.canonical(), {dependency.canonical()}}, {dependency.canonical(), {}}});
  expect(package_graph && package_graph.value().topologicalOrder() ==
                              std::vector<std::string>({dependency.canonical(), root.canonical()}),
         "package graph has deterministic dependency-first order");
  auto reordered_graph = build::PackageGraph::create(
      build::graphSchemaVersion,
      {{dependency.canonical(), {}}, {root.canonical(), {dependency.canonical()}}});
  expect(reordered_graph &&
             reordered_graph.value().topologicalOrder() == package_graph.value().topologicalOrder(),
         "package graph order is independent of insertion order");

  const auto select_action = digest('1');
  const auto compile_action = digest('2');
  auto action_graph = build::ActionGraph::create(
      build::graphSchemaVersion,
      {{compile_action,
        build::ActionKind::CompilePackage,
        {actionIdentity(select_action)},
        "obj/app.o"},
       {select_action, build::ActionKind::SourceSelection, {}, "graph/sources.json"}});
  expect(action_graph && action_graph.value().topologicalOrder() ==
                             std::vector<std::string>(
                                 {actionIdentity(select_action), actionIdentity(compile_action)}),
         "action graph has deterministic dependency-first order");

  auto artifact =
      build::validateArtifact({build::persistentIdentitySchemaVersion, build::ArtifactKind::Object,
                               "obj/app.o", digest('b'), compile_action});
  auto failure =
      build::validateFailure({build::persistentIdentitySchemaVersion,
                              compile_action,
                              "compile-failed",
                              "source error",
                              {actionIdentity(digest('4')), actionIdentity(digest('3'))}});
  auto trace = build::validateTraceEvent(
      {build::persistentIdentitySchemaVersion, 1, compile_action, "started", "worker=0"});
  expect(artifact && failure && trace &&
             failure.value().incomplete_dependents.front() == actionIdentity(digest('3')),
         "artifact, failure-root and trace candidate records validate canonically");

  expectInvalid(build::Digest256::create(std::string(64, 'A')),
                build::ContractErrorCode::InvalidDigest, "uppercase digest is rejected");
  expectInvalid(build::ModuleIdentity::create({1, "example.com/app", "", "", true}),
                build::ContractErrorCode::UnsupportedSchema,
                "unknown identity schema fails closed");
  expectInvalid(build::ModuleIdentity::create({0, "/example.com/app", "", "", true}),
                build::ContractErrorCode::InvalidPath, "absolute module path is rejected");
  expectInvalid(build::ModuleIdentity::create({0, "example.com/app", "v1.0.0", "", true}),
                build::ContractErrorCode::InvalidVersion,
                "main module selected version is rejected");
  expectInvalid(build::ModuleIdentity::create({0, "example.com/app", "", "../local", true}),
                build::ContractErrorCode::InvalidReplacement,
                "unidentified local replacement is rejected");
  expectInvalid(build::ModuleIdentity::create({0, "example.com/dep", "", "", false}),
                build::ContractErrorCode::InvalidVersion, "dependency without version is rejected");
  expectInvalid(
      build::PackageIdentity::create({0, module, "../escape", build::PackageVariant::Normal}),
      build::ContractErrorCode::InvalidPath, "escaping package path is rejected");
  expectInvalid(
      build::PackageIdentity::create({0, module, ".", static_cast<build::PackageVariant>(255)}),
      build::ContractErrorCode::InvalidVariant, "unknown package variant is rejected");
  expectInvalid(build::SourceFileIdentity::create({0, root, "/main.go", source_digest}),
                build::ContractErrorCode::InvalidPath, "absolute source path is rejected");
  auto invalid_context = context_input;
  invalid_context.goos = "linux/amd64";
  expectInvalid(build::BuildContext::create(std::move(invalid_context)),
                build::ContractErrorCode::InvalidContext, "invalid context token is rejected");
  expectInvalid(build::PackageGraph::create(1, {}), build::ContractErrorCode::UnsupportedSchema,
                "unknown graph schema fails closed");
  expectInvalid(build::PackageGraph::create(0, {{root.canonical(), {}}, {root.canonical(), {}}}),
                build::ContractErrorCode::DuplicateNode, "duplicate package node is rejected");
  expectInvalid(build::PackageGraph::create(0, {{root.canonical(), {dependency.canonical()}}}),
                build::ContractErrorCode::UnknownDependency,
                "unknown package dependency is rejected");
  expectInvalid(build::PackageGraph::create(0, {{root.canonical(), {dependency.canonical()}},
                                                {dependency.canonical(), {root.canonical()}}}),
                build::ContractErrorCode::Cycle, "package cycle is rejected");
  expectInvalid(build::ActionGraph::create(
                    0, {{compile_action, static_cast<build::ActionKind>(255), {}, "obj/app.o"}}),
                build::ContractErrorCode::InvalidNode, "unknown action kind is rejected");
  expectInvalid(build::ActionGraph::create(0, {{compile_action,
                                                build::ActionKind::CompilePackage,
                                                {actionIdentity(select_action)},
                                                "obj/app.o"},
                                               {select_action,
                                                build::ActionKind::SourceSelection,
                                                {actionIdentity(compile_action)},
                                                "graph/sources.json"}}),
                build::ContractErrorCode::Cycle, "action cycle is rejected");
  expectInvalid(build::validateArtifact(
                    {1, build::ArtifactKind::Object, "obj/app.o", digest('b'), compile_action}),
                build::ContractErrorCode::UnsupportedSchema,
                "unknown artifact schema fails closed");
  expectInvalid(build::validateArtifact({0, static_cast<build::ArtifactKind>(255), "obj/app.o",
                                         digest('b'), compile_action}),
                build::ContractErrorCode::InvalidArtifact, "unknown artifact kind is rejected");
  expectInvalid(
      build::validateFailure({0,
                              compile_action,
                              "compile-failed",
                              "source error",
                              {actionIdentity(select_action), actionIdentity(select_action)}}),
      build::ContractErrorCode::InvalidArtifact, "duplicate incomplete dependent is rejected");
  expectInvalid(build::validateTraceEvent({0, 0, compile_action, "started", "worker=0"}),
                build::ContractErrorCode::InvalidArtifact, "zero trace sequence is rejected");

  if (invalid_mutations != 20) {
    std::cerr << "FAIL: expected 20 invalid mutations, saw " << invalid_mutations << '\n';
    ++failures;
  }
  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 9 slice 00 contract: persistent identities and deterministic graphs, "
            << invalid_mutations << " invalid mutations rejected\n";
  return 0;
}
