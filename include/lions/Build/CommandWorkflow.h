// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_COMMANDWORKFLOW_H
#define LIONS_BUILD_COMMANDWORKFLOW_H

#include "lions/Basic/Result.h"
#include "lions/Build/BuildContract.h"
#include "lions/Build/Manifest.h"
#include "lions/Build/SourceSelection.h"
#include "lions/Frontend/PackageCompilation.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t commandWorkflowSchemaVersion = 0;

enum class CommandWorkflowErrorCode : std::uint8_t {
  UnsupportedSchema,
  InvalidInput,
  MissingManifest,
  InvalidManifest,
  PackageNotFound,
  SourceSelectionFailed,
  ProviderUnavailable,
  InvalidDirective,
  MutationConflict,
  PublicationFailed,
  ToolFailed,
  ToolTimeout,
};

struct CommandWorkflowError final {
  CommandWorkflowErrorCode code = CommandWorkflowErrorCode::InvalidInput;
  std::string stable_code;
  std::string message;
};

[[nodiscard]] std::string_view
commandWorkflowErrorCodeName(CommandWorkflowErrorCode code) noexcept;

struct PackageCommandInput final {
  std::uint32_t schema_version = commandWorkflowSchemaVersion;
  std::filesystem::path directory;
  BuildContext context;
  PackageVariant variant = PackageVariant::Normal;
};

struct StandardLibraryPackageCommandInput final {
  std::uint32_t schema_version = commandWorkflowSchemaVersion;
  std::filesystem::path source_root;
  std::string import_path;
  std::string sdk_manifest_digest;
  BuildContext context;
  PackageVariant variant = PackageVariant::Normal;
  bool allow_deferred_providers_for_probe = false;
};

class PackageCommandPlan final {
public:
  [[nodiscard]] static Result<PackageCommandPlan, CommandWorkflowError>
  load(PackageCommandInput input);
  [[nodiscard]] static Result<PackageCommandPlan, CommandWorkflowError>
  loadStandardLibrary(StandardLibraryPackageCommandInput input);

  [[nodiscard]] const std::filesystem::path &moduleRoot() const noexcept { return module_root_; }
  [[nodiscard]] const std::filesystem::path &packageDirectory() const noexcept {
    return package_directory_;
  }
  [[nodiscard]] const ManifestModel &manifest() const noexcept { return manifest_; }
  [[nodiscard]] const PackageIdentity &identity() const noexcept { return identity_; }
  [[nodiscard]] const BuildContext &context() const noexcept { return context_; }
  [[nodiscard]] const SourceSelection &selection() const noexcept { return selection_; }
  [[nodiscard]] const std::vector<SourceEntry> &entries() const noexcept { return entries_; }
  [[nodiscard]] const std::vector<frontend::PackageSource> &sources() const noexcept {
    return sources_;
  }
  [[nodiscard]] const std::string &importPath() const noexcept { return import_path_; }
  [[nodiscard]] const std::string &moduleRelativePath() const noexcept {
    return module_relative_path_;
  }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  [[nodiscard]] const std::string &digest() const noexcept { return digest_; }
  [[nodiscard]] bool standardLibrary() const noexcept { return standard_library_; }
  [[nodiscard]] bool allowsDeferredProvidersForProbe() const noexcept {
    return allow_deferred_providers_for_probe_;
  }

  [[nodiscard]] Result<frontend::PackageCompilationInput, CommandWorkflowError>
  compilationInput(frontend::PackageInputMode mode, frontend::OptimizationLevel optimization,
                   std::string output_path) const;

private:
  PackageCommandPlan(std::filesystem::path module_root,
                     std::filesystem::path package_directory, ManifestModel manifest,
                     PackageIdentity identity, BuildContext context, SourceSelection selection,
                     std::vector<SourceEntry> entries,
                     std::vector<frontend::PackageSource> sources, std::string import_path,
                     std::string module_relative_path, std::string canonical, std::string digest,
                     bool standard_library = false,
                     bool allow_deferred_providers_for_probe = false)
      : module_root_(std::move(module_root)), package_directory_(std::move(package_directory)),
        manifest_(std::move(manifest)), identity_(std::move(identity)),
        context_(std::move(context)), selection_(std::move(selection)),
        entries_(std::move(entries)), sources_(std::move(sources)),
        import_path_(std::move(import_path)),
        module_relative_path_(std::move(module_relative_path)),
        canonical_(std::move(canonical)), digest_(std::move(digest)),
        standard_library_(standard_library),
        allow_deferred_providers_for_probe_(allow_deferred_providers_for_probe) {}

  std::filesystem::path module_root_;
  std::filesystem::path package_directory_;
  ManifestModel manifest_;
  PackageIdentity identity_;
  BuildContext context_;
  SourceSelection selection_;
  std::vector<SourceEntry> entries_;
  std::vector<frontend::PackageSource> sources_;
  std::string import_path_;
  std::string module_relative_path_;
  std::string canonical_;
  std::string digest_;
  bool standard_library_ = false;
  bool allow_deferred_providers_for_probe_ = false;
};

[[nodiscard]] Result<std::vector<std::filesystem::path>, CommandWorkflowError>
discoverPackageDirectories(const std::filesystem::path &working_directory,
                           std::string_view pattern);

struct TestVariantAction final {
  PackageVariant variant = PackageVariant::Normal;
  std::string identity;
  std::vector<std::string> dependencies;
  std::size_t source_files = 0;
};

class TestCommandPlan final {
public:
  [[nodiscard]] static Result<TestCommandPlan, CommandWorkflowError>
  create(const PackageCommandPlan &package);

  [[nodiscard]] const std::vector<TestVariantAction> &actions() const noexcept {
    return actions_;
  }
  [[nodiscard]] const std::string &providerContract() const noexcept {
    return provider_contract_;
  }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  [[nodiscard]] const std::string &digest() const noexcept { return digest_; }

private:
  std::vector<TestVariantAction> actions_;
  std::string provider_contract_;
  std::string canonical_;
  std::string digest_;
};

struct GenerateDirective final {
  std::string relative_file;
  std::size_t line = 0;
  std::string raw;
  std::vector<std::string> argv;
  bool redirected_go = false;
};

class GenerateDirectiveScanner final {
public:
  [[nodiscard]] static Result<std::vector<GenerateDirective>, CommandWorkflowError>
  scan(const PackageCommandPlan &package);
};

class ManifestMutationPlan final {
public:
  [[nodiscard]] static Result<ManifestMutationPlan, CommandWorkflowError>
  replaceDirective(std::filesystem::path manifest_path, ManifestFormat format,
                   std::string directive, std::string value);
  [[nodiscard]] static Result<ManifestMutationPlan, CommandWorkflowError>
  appendWorkspaceUse(std::filesystem::path manifest_path, std::string value);

  [[nodiscard]] const std::filesystem::path &path() const noexcept { return path_; }
  [[nodiscard]] const std::string &beforeDigest() const noexcept { return before_digest_; }
  [[nodiscard]] const std::string &afterDigest() const noexcept { return after_digest_; }
  [[nodiscard]] const std::string &before() const noexcept { return before_; }
  [[nodiscard]] const std::string &after() const noexcept { return after_; }
  [[nodiscard]] const std::string &unifiedDiff() const noexcept { return unified_diff_; }
  [[nodiscard]] Result<bool, CommandWorkflowError> commit() const;

  ManifestMutationPlan(std::filesystem::path path, std::string before_digest,
                       std::string after_digest, std::string before, std::string after,
                       std::string unified_diff)
      : path_(std::move(path)), before_digest_(std::move(before_digest)),
        after_digest_(std::move(after_digest)), before_(std::move(before)),
        after_(std::move(after)), unified_diff_(std::move(unified_diff)) {}

private:

  std::filesystem::path path_;
  std::string before_digest_;
  std::string after_digest_;
  std::string before_;
  std::string after_;
  std::string unified_diff_;
};

struct ControlledToolRequest final {
  std::uint32_t schema_version = commandWorkflowSchemaVersion;
  std::string program;
  std::vector<std::string> arguments;
  std::filesystem::path working_directory;
  std::vector<std::pair<std::string, std::string>> environment;
  unsigned timeout_seconds = 120;
};

struct ControlledToolResult final {
  int exit_code = -1;
  std::string standard_output;
  std::string standard_error;
  std::vector<std::string> argv;
};

[[nodiscard]] Result<ControlledToolResult, CommandWorkflowError>
runControlledTool(const ControlledToolRequest &request);

struct SingleObjectLinkRequest final {
  std::uint32_t schema_version = commandWorkflowSchemaVersion;
  std::string linker;
  std::filesystem::path object_path;
  std::filesystem::path output_path;
  unsigned timeout_seconds = 120;
};

struct SingleObjectLinkResult final {
  std::string content_digest;
  std::vector<std::string> argv;
};

[[nodiscard]] Result<SingleObjectLinkResult, CommandWorkflowError>
linkSinglePackageObject(const SingleObjectLinkRequest &request);

} // namespace lions::build

#endif
