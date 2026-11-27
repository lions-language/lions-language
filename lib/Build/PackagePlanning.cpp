// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/PackagePlanning.h"

#include "lions/Basic/SourceManager.h"

#include <algorithm>
#include <cctype>
#include <deque>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>

namespace lions::build {
namespace {

ContractError packageError(ContractErrorCode code, std::string message) {
  return ContractError{code, std::move(message)};
}

std::string packageSourceErrorName(frontend::PackageSourceErrorCode code) {
  switch (code) {
  case frontend::PackageSourceErrorCode::InvalidImportPath:
    return "invalid-import-path";
  case frontend::PackageSourceErrorCode::NotFound:
    return "not-found";
  case frontend::PackageSourceErrorCode::ReadFailure:
    return "read-failure";
  case frontend::PackageSourceErrorCode::DuplicateIdentity:
    return "duplicate-identity";
  case frontend::PackageSourceErrorCode::InternalImport:
    return "internal-import";
  case frontend::PackageSourceErrorCode::ImportCycle:
    return "import-cycle";
  case frontend::PackageSourceErrorCode::InvalidSource:
    return "invalid-source";
  }
  return "unknown";
}

frontend::PackageSourceResult providerFailure(frontend::PackageSourceErrorCode code,
                                              std::string path, std::string message) {
  return frontend::PackageSourceResult::failure(
      frontend::PackageSourceError{code, std::move(path), std::move(message), {}});
}

struct LexicalToken final {
  std::string text;
  std::uint32_t brace_depth;
};

std::vector<LexicalToken> topLevelTokens(std::string_view source) {
  enum class State { Code, LineComment, BlockComment, String, Rune, RawString };
  State state = State::Code;
  std::uint32_t brace_depth = 0;
  std::vector<LexicalToken> tokens;
  for (std::size_t index = 0; index < source.size();) {
    const char character = source[index];
    if (state == State::LineComment) {
      if (character == '\n') {
        state = State::Code;
      }
      ++index;
      continue;
    }
    if (state == State::BlockComment) {
      if (character == '*' && index + 1 < source.size() && source[index + 1] == '/') {
        state = State::Code;
        index += 2;
      } else {
        ++index;
      }
      continue;
    }
    if (state == State::String || state == State::Rune) {
      const char terminator = state == State::String ? '"' : '\'';
      if (character == '\\' && index + 1 < source.size()) {
        index += 2;
      } else {
        ++index;
        if (character == terminator) {
          state = State::Code;
        }
      }
      continue;
    }
    if (state == State::RawString) {
      ++index;
      if (character == '`') {
        state = State::Code;
      }
      continue;
    }
    if (character == '/' && index + 1 < source.size()) {
      if (source[index + 1] == '/') {
        state = State::LineComment;
        index += 2;
        continue;
      }
      if (source[index + 1] == '*') {
        state = State::BlockComment;
        index += 2;
        continue;
      }
    }
    if (character == '"') {
      state = State::String;
      ++index;
      continue;
    }
    if (character == '\'') {
      state = State::Rune;
      ++index;
      continue;
    }
    if (character == '`') {
      state = State::RawString;
      ++index;
      continue;
    }
    if (character == '{') {
      tokens.push_back({"{", brace_depth});
      ++brace_depth;
      ++index;
      continue;
    }
    if (character == '}') {
      if (brace_depth != 0) {
        --brace_depth;
      }
      tokens.push_back({"}", brace_depth});
      ++index;
      continue;
    }
    if (std::isalpha(static_cast<unsigned char>(character)) || character == '_') {
      const std::size_t start = index++;
      while (index < source.size() &&
             (std::isalnum(static_cast<unsigned char>(source[index])) || source[index] == '_')) {
        ++index;
      }
      tokens.push_back({std::string(source.substr(start, index - start)), brace_depth});
      continue;
    }
    if (character == '(' || character == ')') {
      tokens.push_back({std::string(1, character), brace_depth});
    }
    ++index;
  }
  return tokens;
}

std::vector<InitFunctionIdentity>
findInitFunctions(const std::vector<frontend::SourcePackageFile> &files) {
  std::vector<InitFunctionIdentity> result;
  for (const auto &file : files) {
    const auto tokens = topLevelTokens(file.contents);
    std::uint32_t ordinal = 0;
    for (std::size_t index = 0; index + 2 < tokens.size(); ++index) {
      if (tokens[index].brace_depth == 0 && tokens[index].text == "func" &&
          tokens[index + 1].brace_depth == 0 && tokens[index + 1].text == "init" &&
          tokens[index + 2].brace_depth == 0 && tokens[index + 2].text == "(") {
        result.push_back({file.name, ordinal++});
      }
    }
  }
  return result;
}

std::string relativeSourceName(const SourceManager &sources, const sema::SemanticObject &object,
                               std::string_view import_path) {
  if (!object.declaration.isValid()) {
    return {};
  }
  auto buffer = sources.getBuffer(object.declaration.begin().file());
  if (!buffer) {
    return {};
  }
  std::string_view name = buffer.value().get().name();
  if (name.size() > import_path.size() && name.substr(0, import_path.size()) == import_path &&
      name[import_path.size()] == '/') {
    name.remove_prefix(import_path.size() + 1);
  }
  return std::string(name);
}

} // namespace

Result<bool, ContractError>
SelectedPackageSourceProvider::addPackage(std::string import_path, PackageIdentity identity,
                                          const SourceSelection &selection,
                                          const std::vector<SourceEntry> &entries) {
  if (import_path.empty() || selection.package().canonical() != identity.canonical() ||
      !selection.valid()) {
    return Result<bool, ContractError>::failure(packageError(
        ContractErrorCode::InvalidContext,
        "selected package source has inconsistent identity or invalid source selection"));
  }
  if (!selection.providersAvailable()) {
    const auto &provider = selection.providerInputs().front();
    return Result<bool, ContractError>::failure(
        packageError(ContractErrorCode::InvalidContext,
                     provider.unavailable_code + ": " + provider.relative_path));
  }
  if (packages_.find(import_path) != packages_.end()) {
    return Result<bool, ContractError>::failure(
        packageError(ContractErrorCode::DuplicateNode, "duplicate selected import path"));
  }
  const auto identity_owner = identity_owners_.find(identity.canonical());
  if (identity_owner != identity_owners_.end() && identity_owner->second != import_path) {
    return Result<bool, ContractError>::failure(packageError(
        ContractErrorCode::DuplicateNode, "two import paths share one PackageIdentity"));
  }

  std::map<std::string, const SourceEntry *, std::less<>> by_path;
  for (const auto &entry : entries) {
    by_path.emplace(entry.relative_path, &entry);
  }
  std::vector<const SelectedSource *> selected;
  for (const auto &file : selection.normalFiles()) {
    selected.push_back(&file);
  }
  if (identity.variant() == PackageVariant::InternalTest) {
    for (const auto &file : selection.internalTestFiles()) {
      selected.push_back(&file);
    }
  } else if (identity.variant() == PackageVariant::ExternalTest) {
    selected.clear();
    for (const auto &file : selection.externalTestFiles()) {
      selected.push_back(&file);
    }
  } else if (identity.variant() == PackageVariant::TestMain) {
    return Result<bool, ContractError>::failure(packageError(
        ContractErrorCode::InvalidVariant, "test-main source generation is unavailable before S9"));
  }
  std::sort(selected.begin(), selected.end(), [](const auto *left, const auto *right) {
    return left->relative_path < right->relative_path;
  });
  std::vector<frontend::SourcePackageFile> files;
  for (const auto *file : selected) {
    const auto found = by_path.find(file->relative_path);
    if (found == by_path.end() || found->second->kind == SourceEntryKind::Directory) {
      return Result<bool, ContractError>::failure(packageError(
          ContractErrorCode::InvalidContext, "selected source bytes are missing from inventory"));
    }
    files.push_back({file->relative_path, found->second->contents});
  }
  if (files.empty()) {
    return Result<bool, ContractError>::failure(
        packageError(ContractErrorCode::InvalidContext, "package variant selects no Go source"));
  }

  frontend::SourcePackageInput source{import_path, identity.canonical(), std::move(files)};
  std::vector<InitFunctionIdentity> init_functions = findInitFunctions(source.files);
  identity_owners_.emplace(identity.canonical(), import_path);
  packages_.emplace(import_path,
                    Entry{std::move(identity), std::move(source), std::move(init_functions)});
  return Result<bool, ContractError>::success(true);
}

frontend::PackageSourceResult SelectedPackageSourceProvider::open(std::string_view import_path) {
  const auto found = packages_.find(import_path);
  if (found == packages_.end()) {
    return providerFailure(frontend::PackageSourceErrorCode::NotFound, std::string(import_path),
                           "selected package is absent from the locked package graph");
  }
  return frontend::PackageSourceResult::success(found->second.source);
}

const PackageIdentity *
SelectedPackageSourceProvider::identity(std::string_view import_path) const noexcept {
  const auto found = packages_.find(import_path);
  return found == packages_.end() ? nullptr : &found->second.identity;
}

const std::vector<InitFunctionIdentity> *
SelectedPackageSourceProvider::initFunctions(std::string_view import_path) const noexcept {
  const auto found = packages_.find(import_path);
  return found == packages_.end() ? nullptr : &found->second.init_functions;
}

Result<frontend::PackageCompilationInput, ContractError>
SelectedPackageSourceProvider::compilationInput(std::string_view import_path,
                                                std::string target_triple,
                                                frontend::OptimizationLevel optimization,
                                                std::string output_path) const {
  const auto found = packages_.find(import_path);
  if (found == packages_.end()) {
    return Result<frontend::PackageCompilationInput, ContractError>::failure(
        packageError(ContractErrorCode::UnknownDependency,
                     "package compilation input refers to an unselected import path"));
  }
  std::vector<frontend::PackageSource> sources;
  sources.reserve(found->second.source.files.size());
  for (const frontend::SourcePackageFile &file : found->second.source.files) {
    sources.push_back({file.name, file.contents});
  }
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      found->second.identity.canonical(), found->second.source.import_path, std::move(sources),
      std::move(target_triple), optimization, std::move(output_path),
      found->second.identity.module().modulePath() == "stdlib");
  if (!input) {
    return Result<frontend::PackageCompilationInput, ContractError>::failure(packageError(
        ContractErrorCode::InvalidContext,
        "selected package cannot form a frontend compilation input: " + input.error().message));
  }
  return Result<frontend::PackageCompilationInput, ContractError>::success(
      std::move(input).value());
}

Result<PackageBuildPlan, ContractError>
PackageBuildPlan::create(frontend::LoadedSourcePackagePtr root,
                         const SelectedPackageSourceProvider &provider,
                         const SourceManager &sources) {
  if (!root) {
    return Result<PackageBuildPlan, ContractError>::failure(
        packageError(ContractErrorCode::InvalidNode, "package plan requires a root package"));
  }
  std::map<std::string, frontend::LoadedSourcePackagePtr, std::less<>> loaded;
  std::deque<frontend::LoadedSourcePackagePtr> pending;
  pending.push_back(root);
  while (!pending.empty()) {
    frontend::LoadedSourcePackagePtr package = pending.front();
    pending.pop_front();
    const PackageIdentity *identity = provider.identity(package->importPath());
    if (identity == nullptr || identity->canonical() != package->canonicalIdentity()) {
      return Result<PackageBuildPlan, ContractError>::failure(
          packageError(ContractErrorCode::InvalidNode,
                       "semantic package identity differs from selected package identity"));
    }
    if (!loaded.emplace(identity->canonical(), package).second) {
      continue;
    }
    for (const auto &dependency : package->imports()) {
      pending.push_back(dependency);
    }
  }

  std::vector<GraphNodeInput> graph_inputs;
  std::vector<PlannedPackageNode> nodes;
  for (const auto &[identity, package] : loaded) {
    std::vector<std::string> dependencies;
    for (const auto &dependency : package->imports()) {
      dependencies.push_back(dependency->canonicalIdentity());
    }
    std::sort(dependencies.begin(), dependencies.end());
    dependencies.erase(std::unique(dependencies.begin(), dependencies.end()), dependencies.end());
    std::vector<PackagePlanFailure> failures;
    for (const auto &failure : package->importFailures()) {
      failures.push_back({identity, failure.import_path, packageSourceErrorName(failure.error.code),
                          failure.error.message, failure.error.dependency_chain});
    }
    std::sort(failures.begin(), failures.end(), [](const auto &left, const auto &right) {
      return std::tie(left.import_path, left.code, left.message, left.dependency_chain) <
             std::tie(right.import_path, right.code, right.message, right.dependency_chain);
    });
    graph_inputs.push_back({identity, dependencies});
    nodes.push_back({identity, package->importPath(),
                     package->state() == frontend::PackageLoadState::Complete
                         ? PlannedPackageState::Complete
                         : PlannedPackageState::Recovered,
                     std::move(dependencies), std::move(failures)});
  }
  auto graph_result = PackageGraph::create(graphSchemaVersion, std::move(graph_inputs));
  if (!graph_result) {
    return Result<PackageBuildPlan, ContractError>::failure(std::move(graph_result).error());
  }
  PackageGraph graph = std::move(graph_result).value();
  std::map<std::string, const PlannedPackageNode *, std::less<>> node_by_identity;
  for (const auto &node : nodes) {
    node_by_identity.emplace(node.identity, &node);
  }
  std::vector<InitStep> initialization;
  for (const auto &identity : graph.topologicalOrder()) {
    const auto package_found = loaded.find(identity);
    const auto node_found = node_by_identity.find(identity);
    if (package_found == loaded.end() || node_found == node_by_identity.end()) {
      return Result<PackageBuildPlan, ContractError>::failure(
          packageError(ContractErrorCode::InvalidNode, "package graph projection is incomplete"));
    }
    const auto &package = package_found->second;
    for (const sema::ObjectID object_id : package->model().initializationOrder()) {
      const sema::SemanticObject *object = package->model().scopeGraph().object(object_id);
      if (object == nullptr) {
        return Result<PackageBuildPlan, ContractError>::failure(packageError(
            ContractErrorCode::InvalidNode, "semantic initialization order has invalid object"));
      }
      initialization.push_back({identity, InitStepKind::Variable, object->name,
                                relativeSourceName(sources, *object, package->importPath()), 0});
    }
    const auto *functions = provider.initFunctions(package->importPath());
    if (functions == nullptr) {
      return Result<PackageBuildPlan, ContractError>::failure(
          packageError(ContractErrorCode::InvalidNode, "package init metadata is unavailable"));
    }
    for (const auto &function : *functions) {
      initialization.push_back(
          {identity, InitStepKind::Function, "init", function.relative_file, function.ordinal});
    }
  }
  if (root->model().packageName() == "main") {
    initialization.push_back({root->canonicalIdentity(), InitStepKind::UserMain, "main", {}, 0});
  }
  return Result<PackageBuildPlan, ContractError>::success(
      PackageBuildPlan(std::move(graph), std::move(nodes), std::move(initialization)));
}

bool PackageBuildPlan::complete() const noexcept {
  return std::all_of(nodes_.begin(), nodes_.end(), [](const PlannedPackageNode &node) {
    return node.state == PlannedPackageState::Complete && node.failures.empty();
  });
}

std::string PackageBuildPlan::canonicalDump() const {
  std::ostringstream output;
  output << "package-build-plan-v0\n";
  for (const auto &identity : graph_.topologicalOrder()) {
    output << "topo " << identity.size() << ':' << identity << '\n';
  }
  for (const auto &node : nodes_) {
    output << "package " << node.identity.size() << ':' << node.identity
           << " import=" << node.import_path
           << " state=" << (node.state == PlannedPackageState::Complete ? "complete" : "recovered")
           << '\n';
    for (const auto &dependency : node.dependencies) {
      output << "dependency " << dependency.size() << ':' << dependency << '\n';
    }
    for (const auto &failure : node.failures) {
      output << "failure import=" << failure.import_path << " code=" << failure.code
             << " message=" << failure.message;
      for (const auto &chain : failure.dependency_chain) {
        output << " chain=" << chain;
      }
      output << '\n';
    }
  }
  for (const auto &step : initialization_steps_) {
    const char *kind = step.kind == InitStepKind::Variable
                           ? "variable"
                           : (step.kind == InitStepKind::Function ? "function" : "user-main");
    output << "init package=" << step.package_identity.size() << ':' << step.package_identity
           << " kind=" << kind << " name=" << step.stable_name << " file=" << step.relative_file
           << " ordinal=" << step.ordinal << '\n';
  }
  return output.str();
}

} // namespace lions::build
