// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_LOCALBUILD_H
#define LIONS_BUILD_LOCALBUILD_H

#include "lions/Basic/Result.h"
#include "lions/Build/ArtifactCache.h"
#include "lions/Build/CommandWorkflow.h"
#include "lions/Frontend/CompilerInvocation.h"

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <string>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t localBuildSchemaVersion = 0;

enum class LocalBuildErrorCode : std::uint8_t {
  InvalidInput,
  PlanningFailed,
  ExportFailed,
  CacheFailed,
  CompilationFailed,
  ArchiveInvalid,
  LinkFailed,
  PublicationFailed,
};

struct LocalBuildError final {
  LocalBuildErrorCode code = LocalBuildErrorCode::InvalidInput;
  std::string stable_code;
  std::string message;
};

struct LocalBuildOptions final {
  std::uint32_t schema_version = localBuildSchemaVersion;
  std::filesystem::path cache_directory;
  std::filesystem::path output_path;
  std::string linker;
  frontend::OptimizationLevel optimization = frontend::OptimizationLevel::O2;
  unsigned timeout_seconds = 120;
};

struct LocalPackageEvidence final {
  std::string package_identity;
  std::string import_path;
  std::vector<std::string> dependencies;
  std::string action_id;
  std::string cache_state;
  std::string export_abi_digest;
  std::string archive_content_digest;
  std::string object_content_digest;
};

struct LocalBuildResult final {
  std::string root_package_identity;
  std::string root_import_path;
  std::string package_plan;
  std::string package_plan_digest;
  std::vector<LocalPackageEvidence> packages;
  bool executable = false;
  std::string link_plan;
  std::string link_action_id;
  std::string link_cache_state;
  std::string executable_content_digest;
  std::vector<std::string> linker_argv;
};

class LocalProductionBuild final {
public:
  [[nodiscard]] static Result<LocalBuildResult, LocalBuildError>
  execute(const PackageCommandPlan &root, LocalBuildOptions options,
          std::ostream &diagnostic_output);
};

} // namespace lions::build

#endif
