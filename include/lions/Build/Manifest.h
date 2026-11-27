// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_MANIFEST_H
#define LIONS_BUILD_MANIFEST_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t manifestSchemaVersion = 0;
inline constexpr std::uint32_t moduleGraphInputSchemaVersion = 0;

enum class ManifestFormat : std::uint8_t {
  LionsModule,
  GoModule,
  GoWorkspace,
  GoChecksum,
};

enum class ManifestErrorCode : std::uint8_t {
  UnsupportedSchema,
  InvalidInput,
  ResourceLimit,
  Syntax,
  UnknownDirective,
  InvalidDirective,
  InvalidModulePath,
  InvalidVersion,
  InvalidLocalPath,
  Duplicate,
  AuthorityConflict,
  MissingRoot,
  UnknownWorkspaceRoot,
};

struct ManifestError final {
  ManifestErrorCode code = ManifestErrorCode::InvalidInput;
  std::string logical_name;
  std::size_t line = 0;
  std::size_t column = 0;
  std::string message;
};

[[nodiscard]] std::string_view manifestErrorCodeName(ManifestErrorCode code) noexcept;

struct ManifestParseOptions final {
  std::uint32_t schema_version = manifestSchemaVersion;
  std::size_t maximum_bytes = 16U * 1024U * 1024U;
  std::size_t maximum_records = 100000;
  std::size_t maximum_token_bytes = 1024U * 1024U;
};

struct ManifestLocation final {
  std::string logical_name;
  std::size_t line = 0;
  std::size_t column = 0;
};

struct ModuleRequirementRecord final {
  std::string path;
  std::string version;
  bool indirect = false;
  ManifestLocation location;
};

struct ModuleReplacementRecord final {
  std::string old_path;
  std::string old_version;
  std::string new_path;
  std::string new_version;
  bool local = false;
  ManifestLocation location;
};

struct ModuleExclusionRecord final {
  std::string path;
  std::string version;
  ManifestLocation location;
};

struct ModuleRetractionRecord final {
  std::string low;
  std::string high;
  ManifestLocation location;
};

struct WorkspaceUseRecord final {
  std::string path;
  ManifestLocation location;
};

struct ModuleChecksumRecord final {
  std::string path;
  std::string version;
  bool go_mod = false;
  std::string checksum;
  ManifestLocation location;
};

struct ManifestOptionRecord final {
  std::string directive;
  std::string key;
  std::string value;
  ManifestLocation location;
};

struct ManifestModel final {
  std::uint32_t schema_version = manifestSchemaVersion;
  ManifestFormat format = ManifestFormat::GoModule;
  std::string logical_name;
  std::string module_path;
  std::string language_version;
  std::string go_version;
  std::string toolchain;
  std::vector<ModuleRequirementRecord> requirements;
  std::vector<ModuleReplacementRecord> replacements;
  std::vector<ModuleExclusionRecord> exclusions;
  std::vector<ModuleRetractionRecord> retractions;
  std::vector<WorkspaceUseRecord> uses;
  std::vector<ModuleChecksumRecord> checksums;
  std::vector<ManifestOptionRecord> options;
  std::string content_digest;
  std::string canonical;
};

using ManifestParseResult = Result<ManifestModel, ManifestError>;

class ManifestParser final {
public:
  [[nodiscard]] static ManifestParseResult parse(ManifestFormat format, std::string logical_name,
                                                 ArrayRef<std::uint8_t> bytes,
                                                 ManifestParseOptions options = {});
};

enum class ManifestAuthority : std::uint8_t {
  Lions,
  GoModule,
  GoWorkspace,
};

struct ModuleGraphInput final {
  std::uint32_t schema_version = moduleGraphInputSchemaVersion;
  std::optional<ManifestModel> lions_module;
  std::vector<ManifestModel> go_modules;
  std::optional<ManifestModel> go_workspace;
  std::optional<ManifestModel> go_checksums;
};

struct CanonicalModuleRoot final {
  std::string logical_directory;
  std::string module_path;
  std::string go_version;
  std::string manifest_digest;
};

class CanonicalModuleGraph final {
public:
  [[nodiscard]] static Result<CanonicalModuleGraph, ManifestError> create(ModuleGraphInput input);

  [[nodiscard]] ManifestAuthority authority() const noexcept { return authority_; }
  [[nodiscard]] const std::vector<CanonicalModuleRoot> &roots() const noexcept { return roots_; }
  [[nodiscard]] const std::vector<ModuleRequirementRecord> &requirements() const noexcept {
    return requirements_;
  }
  [[nodiscard]] const std::vector<ModuleReplacementRecord> &replacements() const noexcept {
    return replacements_;
  }
  [[nodiscard]] const std::vector<ModuleExclusionRecord> &exclusions() const noexcept {
    return exclusions_;
  }
  [[nodiscard]] const std::vector<ModuleRetractionRecord> &retractions() const noexcept {
    return retractions_;
  }
  [[nodiscard]] const std::vector<ModuleChecksumRecord> &checksums() const noexcept {
    return checksums_;
  }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  [[nodiscard]] const std::string &digest() const noexcept { return digest_; }

private:
  ManifestAuthority authority_ = ManifestAuthority::GoModule;
  std::vector<CanonicalModuleRoot> roots_;
  std::vector<ModuleRequirementRecord> requirements_;
  std::vector<ModuleReplacementRecord> replacements_;
  std::vector<ModuleExclusionRecord> exclusions_;
  std::vector<ModuleRetractionRecord> retractions_;
  std::vector<ModuleChecksumRecord> checksums_;
  std::string canonical_;
  std::string digest_;
};

[[nodiscard]] bool isValidModulePath(std::string_view path) noexcept;
[[nodiscard]] bool isValidModuleVersion(std::string_view version) noexcept;

} // namespace lions::build

#endif
