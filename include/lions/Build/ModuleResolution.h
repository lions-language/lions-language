// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_MODULERESOLUTION_H
#define LIONS_BUILD_MODULERESOLUTION_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Build/Manifest.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t moduleResolutionSchemaVersion = 0;
inline constexpr std::uint32_t moduleFetchSchemaVersion = 0;
inline constexpr std::uint32_t vendorManifestSchemaVersion = 0;

struct ModuleVersion final {
  std::string path;
  std::string version;

  [[nodiscard]] bool operator==(const ModuleVersion &) const = default;
};

enum class ModuleResolutionErrorCode : std::uint8_t {
  UnsupportedSchema,
  InvalidInput,
  InvalidVersion,
  Duplicate,
  ResourceLimit,
  MissingMetadata,
  ExcludedVersion,
  AmbiguousReplacement,
  OfflineMiss,
  NetworkDisabled,
  FetchNotFound,
  FetchFailed,
  MissingChecksum,
  ChecksumMismatch,
  InvalidArchive,
  CorruptStore,
  PublicationFailed,
  InvalidVendorManifest,
  InconsistentVendor,
};

struct ModuleResolutionError final {
  ModuleResolutionErrorCode code = ModuleResolutionErrorCode::InvalidInput;
  std::string module;
  std::string stable_code;
  std::string message;
};

[[nodiscard]] std::string_view
moduleResolutionErrorCodeName(ModuleResolutionErrorCode code) noexcept;

enum class ModulePruningMode : std::uint8_t {
  Unpruned,
  Pruned,
  Workspace,
};

struct ModuleRequirementMetadata final {
  std::uint32_t schema_version = moduleResolutionSchemaVersion;
  ModuleVersion module;
  std::string go_version;
  std::vector<ModuleVersion> requirements;
  std::vector<ModuleRetractionRecord> retractions;
  std::string provenance_digest;
};

class ModuleRequirementProvider {
public:
  virtual ~ModuleRequirementProvider() = default;
  [[nodiscard]] virtual Result<ModuleRequirementMetadata, ModuleResolutionError>
  load(const ModuleVersion &requested, const ModuleVersion &effective,
       bool local_replacement) = 0;
};

struct ModuleResolverOptions final {
  std::uint32_t schema_version = moduleResolutionSchemaVersion;
  ModulePruningMode pruning = ModulePruningMode::Pruned;
  std::size_t maximum_modules = 100000;
  std::size_t maximum_requirements = 1000000;
};

struct ResolvedModule final {
  ModuleVersion selected;
  ModuleVersion effective;
  bool main = false;
  bool direct = false;
  bool local_replacement = false;
  bool retracted = false;
  std::string provenance_digest;
};

class ResolvedModuleGraph final {
public:
  [[nodiscard]] const std::vector<ResolvedModule> &modules() const noexcept { return modules_; }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  [[nodiscard]] const std::string &digest() const noexcept { return digest_; }
  [[nodiscard]] std::size_t providerLoads() const noexcept { return provider_loads_; }

private:
  friend class ModuleResolver;
  std::vector<ResolvedModule> modules_;
  std::string canonical_;
  std::string digest_;
  std::size_t provider_loads_ = 0;
};

class ModuleResolver final {
public:
  [[nodiscard]] static Result<ResolvedModuleGraph, ModuleResolutionError>
  resolve(const CanonicalModuleGraph &graph, ModuleRequirementProvider &provider,
          ModuleResolverOptions options = {});
};

struct ModuleEnvironmentRecord final {
  std::string name;
  std::string value;
};

enum class ModuleFetchAttemptKind : std::uint8_t {
  Proxy,
  Direct,
  Disabled,
};

struct ModuleFetchAttempt final {
  ModuleFetchAttemptKind kind = ModuleFetchAttemptKind::Proxy;
  std::string endpoint;
  std::string redacted_endpoint;
  bool fallback_on_any_error = false;
};

class ModuleNetworkPolicy final {
public:
  [[nodiscard]] static Result<ModuleNetworkPolicy, ModuleResolutionError>
  create(std::vector<ModuleEnvironmentRecord> environment, bool offline = false);

  [[nodiscard]] Result<std::vector<ModuleFetchAttempt>, ModuleResolutionError>
  attemptsFor(std::string_view module_path) const;
  [[nodiscard]] bool checksumRequired(std::string_view module_path) const noexcept;
  [[nodiscard]] bool privateModule(std::string_view module_path) const noexcept;
  [[nodiscard]] bool offline() const noexcept { return offline_; }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }

private:
  std::string goproxy_;
  std::string gonoproxy_;
  std::string goprivate_;
  std::string gosumdb_;
  std::string gonosumdb_;
  bool offline_ = false;
  std::string canonical_;
};

enum class ModuleFetchStatus : std::uint8_t {
  Success,
  NotFound,
  Gone,
  TransportError,
  Denied,
};

struct ModuleFetchRequest final {
  std::uint32_t schema_version = moduleFetchSchemaVersion;
  ModuleVersion module;
  ModuleFetchAttemptKind attempt_kind = ModuleFetchAttemptKind::Proxy;
  std::string endpoint;
  std::string redacted_endpoint;
  std::vector<std::string> argv;
};

struct ModuleFetchResponse final {
  ModuleFetchStatus status = ModuleFetchStatus::TransportError;
  std::vector<std::uint8_t> bytes;
  std::string detail;
};

class ModuleTransport {
public:
  virtual ~ModuleTransport() = default;
  [[nodiscard]] virtual ModuleFetchResponse fetch(const ModuleFetchRequest &request) = 0;
};

struct ModuleArchiveLimits final {
  std::uint32_t schema_version = moduleFetchSchemaVersion;
  std::size_t maximum_zip_bytes = 64U * 1024U * 1024U;
  std::size_t maximum_files = 100000;
  std::size_t maximum_file_bytes = 16U * 1024U * 1024U;
  std::size_t maximum_uncompressed_bytes = 128U * 1024U * 1024U;
};

class ValidatedModuleArchive final {
public:
  [[nodiscard]] const ModuleVersion &module() const noexcept { return module_; }
  [[nodiscard]] const std::string &contentDigest() const noexcept { return content_digest_; }
  [[nodiscard]] const std::string &h1Checksum() const noexcept { return h1_checksum_; }
  [[nodiscard]] const std::vector<std::string> &files() const noexcept { return files_; }
  [[nodiscard]] ArrayRef<std::uint8_t> bytes() const noexcept {
    return ArrayRef<std::uint8_t>(bytes_.data(), bytes_.size());
  }

private:
  friend class ModuleArchiveValidator;
  ModuleVersion module_;
  std::string content_digest_;
  std::string h1_checksum_;
  std::vector<std::string> files_;
  std::vector<std::uint8_t> bytes_;
};

class ModuleArchiveValidator final {
public:
  [[nodiscard]] static Result<ValidatedModuleArchive, ModuleResolutionError>
  validate(ModuleVersion module, ArrayRef<std::uint8_t> bytes,
           ModuleArchiveLimits limits = {});
};

struct ModuleStoreOptions final {
  std::uint32_t schema_version = moduleFetchSchemaVersion;
  bool read_only = false;
  std::size_t maximum_entry_bytes = 64U * 1024U * 1024U;
};

class ModuleContentStore final {
public:
  [[nodiscard]] static Result<std::unique_ptr<ModuleContentStore>, ModuleResolutionError>
  open(std::string root, ModuleStoreOptions options = {});

  [[nodiscard]] Result<bool, ModuleResolutionError>
  publish(const ValidatedModuleArchive &archive);
  [[nodiscard]] Result<std::optional<std::vector<std::uint8_t>>, ModuleResolutionError>
  lookup(const ModuleVersion &module);
  [[nodiscard]] const std::string &root() const noexcept { return root_; }

private:
  ModuleContentStore(std::string root, ModuleStoreOptions options)
      : root_(std::move(root)), options_(options) {}

  std::string root_;
  ModuleStoreOptions options_;
};

struct ModuleFetchTrace final {
  std::size_t ordinal = 0;
  ModuleFetchAttemptKind kind = ModuleFetchAttemptKind::Proxy;
  std::string redacted_endpoint;
  ModuleFetchStatus status = ModuleFetchStatus::TransportError;
  std::string stable_code;
};

struct ModuleFetchResult final {
  ModuleVersion module;
  std::string content_digest;
  std::string h1_checksum;
  bool cache_hit = false;
  std::vector<ModuleFetchTrace> trace;
};

class ModuleFetchCoordinator final {
public:
  [[nodiscard]] static Result<ModuleFetchResult, ModuleResolutionError>
  fetch(const ModuleVersion &module, std::optional<std::string> expected_h1,
        const ModuleNetworkPolicy &policy, ModuleTransport &transport,
        ModuleContentStore &store, ModuleArchiveLimits limits = {});
};

struct VendorModuleRecord final {
  ModuleVersion module;
  bool explicit_requirement = false;
  std::optional<ModuleVersion> replacement;
  bool local_replacement = false;
  std::vector<std::string> packages;
};

class VendorManifest final {
public:
  [[nodiscard]] const std::vector<VendorModuleRecord> &modules() const noexcept {
    return modules_;
  }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  [[nodiscard]] const std::string &digest() const noexcept { return digest_; }

private:
  friend class VendorManifestParser;
  std::vector<VendorModuleRecord> modules_;
  std::string canonical_;
  std::string digest_;
};

class VendorManifestParser final {
public:
  [[nodiscard]] static Result<VendorManifest, ModuleResolutionError>
  parse(ArrayRef<std::uint8_t> bytes, std::uint32_t schema_version = vendorManifestSchemaVersion);

  [[nodiscard]] static Result<bool, ModuleResolutionError>
  validate(const VendorManifest &vendor, const CanonicalModuleGraph &graph);
};

[[nodiscard]] int compareModuleVersions(std::string_view left, std::string_view right) noexcept;

} // namespace lions::build

#endif
