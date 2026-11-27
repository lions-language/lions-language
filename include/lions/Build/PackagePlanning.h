// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_PACKAGEPLANNING_H
#define LIONS_BUILD_PACKAGEPLANNING_H

#include "lions/Build/BuildContract.h"
#include "lions/Build/SourceSelection.h"
#include "lions/Frontend/PackageCompilation.h"
#include "lions/Frontend/SourcePackageLoader.h"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace lions {
class SourceManager;
}

namespace lions::build {

struct InitFunctionIdentity final {
  std::string relative_file;
  std::uint32_t ordinal = 0;
};

class SelectedPackageSourceProvider final : public frontend::PackageSourceProvider {
public:
  [[nodiscard]] Result<bool, ContractError> addPackage(std::string import_path,
                                                       PackageIdentity identity,
                                                       const SourceSelection &selection,
                                                       const std::vector<SourceEntry> &entries);
  [[nodiscard]] frontend::PackageSourceResult open(std::string_view import_path) override;

  [[nodiscard]] const PackageIdentity *identity(std::string_view import_path) const noexcept;
  [[nodiscard]] const std::vector<InitFunctionIdentity> *
  initFunctions(std::string_view import_path) const noexcept;
  [[nodiscard]] Result<frontend::PackageCompilationInput, ContractError>
  compilationInput(std::string_view import_path, std::string target_triple,
                   frontend::OptimizationLevel optimization, std::string output_path) const;
  [[nodiscard]] std::size_t packageCount() const noexcept { return packages_.size(); }

private:
  struct Entry final {
    PackageIdentity identity;
    frontend::SourcePackageInput source;
    std::vector<InitFunctionIdentity> init_functions;
  };
  std::map<std::string, Entry, std::less<>> packages_;
  std::map<std::string, std::string, std::less<>> identity_owners_;
};

enum class PlannedPackageState : std::uint8_t {
  Complete,
  Recovered,
};

struct PackagePlanFailure final {
  std::string package_identity;
  std::string import_path;
  std::string code;
  std::string message;
  std::vector<std::string> dependency_chain;
};

struct PlannedPackageNode final {
  std::string identity;
  std::string import_path;
  PlannedPackageState state = PlannedPackageState::Complete;
  std::vector<std::string> dependencies;
  std::vector<PackagePlanFailure> failures;
};

enum class InitStepKind : std::uint8_t {
  Variable,
  Function,
  UserMain,
};

struct InitStep final {
  std::string package_identity;
  InitStepKind kind = InitStepKind::Variable;
  std::string stable_name;
  std::string relative_file;
  std::uint32_t ordinal = 0;
};

class PackageBuildPlan final {
public:
  [[nodiscard]] static Result<PackageBuildPlan, ContractError>
  create(frontend::LoadedSourcePackagePtr root, const SelectedPackageSourceProvider &provider,
         const SourceManager &sources);

  [[nodiscard]] const PackageGraph &graph() const noexcept { return graph_; }
  [[nodiscard]] const std::vector<PlannedPackageNode> &nodes() const noexcept { return nodes_; }
  [[nodiscard]] const std::vector<InitStep> &initializationSteps() const noexcept {
    return initialization_steps_;
  }
  [[nodiscard]] bool complete() const noexcept;
  [[nodiscard]] std::string canonicalDump() const;

private:
  PackageBuildPlan(PackageGraph graph, std::vector<PlannedPackageNode> nodes,
                   std::vector<InitStep> initialization_steps)
      : graph_(std::move(graph)), nodes_(std::move(nodes)),
        initialization_steps_(std::move(initialization_steps)) {}

  PackageGraph graph_;
  std::vector<PlannedPackageNode> nodes_;
  std::vector<InitStep> initialization_steps_;
};

} // namespace lions::build

#endif
