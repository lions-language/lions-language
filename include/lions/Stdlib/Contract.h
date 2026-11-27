// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_STDLIB_CONTRACT_H
#define LIONS_STDLIB_CONTRACT_H

#include "lions/Basic/Result.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace lions::stdlib {

inline constexpr std::uint32_t inventorySchemaVersion = 0;
inline constexpr std::uint32_t bootstrapSchemaVersion = 0;

enum class ContractErrorCode : std::uint8_t {
  UnsupportedSchema,
  InvalidBaseline,
  InvalidDigest,
  InvalidPackage,
  InvalidSource,
  InvalidProvider,
  DuplicatePackage,
  UnknownDependency,
  BootstrapCycle,
  StageViolation,
  CountMismatch,
  InvalidPublication,
};

struct ContractError final {
  ContractErrorCode code = ContractErrorCode::InvalidBaseline;
  std::string stable_code;
  std::string message;
};

[[nodiscard]] std::string_view contractErrorCodeName(ContractErrorCode code) noexcept;

enum class ProviderKind : std::uint8_t {
  PortableGo,
  CompilerIntrinsic,
  CompilerDirective,
  RuntimeHook,
  Syscall,
  Cgo,
  CgoAssembly,
  GoAssembly,
  SystemObject,
};

[[nodiscard]] std::string_view providerKindName(ProviderKind kind) noexcept;

enum class ProviderDisposition : std::uint8_t {
  RequiredBook10,
  DeferredBook16,
  DeferredBook18,
  DeferredBooks16And18,
  TargetInapplicable,
};

[[nodiscard]] std::string_view
providerDispositionName(ProviderDisposition disposition) noexcept;

struct ProviderRequirementInput final {
  ProviderKind kind = ProviderKind::PortableGo;
  ProviderDisposition disposition = ProviderDisposition::RequiredBook10;
  std::string source;
  std::string owner;
  std::string issue;
  std::string reason;
  std::vector<std::string> rerun_packages;
};

struct PackageInventoryInput final {
  std::string import_path;
  bool selected_cgo_disabled = false;
  bool selected_cgo_enabled = false;
  std::vector<std::string> go_files;
  std::vector<std::string> cgo_files;
  std::vector<std::string> test_go_files;
  std::vector<std::string> external_test_go_files;
  std::vector<std::string> ignored_files;
  std::vector<std::string> dependencies;
  std::vector<ProviderRequirementInput> providers;
  std::uint32_t required_api_records = 0;
  std::string required_api_digest;
};

struct InventoryBaselineInput final {
  std::uint32_t schema_version = inventorySchemaVersion;
  std::string go_version;
  std::string go_revision;
  std::string target;
  std::uint32_t cgo_disabled_packages = 0;
  std::uint32_t cgo_enabled_packages = 0;
  std::uint32_t union_packages = 0;
  std::string union_digest;
  std::uint32_t public_api_packages = 0;
  std::uint32_t required_api_records = 0;
  std::string required_api_digest;
};

class StandardLibraryInventory final {
public:
  [[nodiscard]] static Result<StandardLibraryInventory, ContractError>
  create(InventoryBaselineInput baseline, std::vector<PackageInventoryInput> packages);

  [[nodiscard]] const InventoryBaselineInput &baseline() const noexcept { return baseline_; }
  [[nodiscard]] const std::vector<PackageInventoryInput> &packages() const noexcept {
    return packages_;
  }
  [[nodiscard]] const PackageInventoryInput *find(std::string_view import_path) const noexcept;
  [[nodiscard]] std::string canonicalDump() const;

private:
  StandardLibraryInventory(InventoryBaselineInput baseline,
                           std::vector<PackageInventoryInput> packages)
      : baseline_(std::move(baseline)), packages_(std::move(packages)) {}

  InventoryBaselineInput baseline_;
  std::vector<PackageInventoryInput> packages_;
};

enum class BootstrapStage : std::uint8_t {
  Builtin,
  InternalABI,
  RuntimeFoundation,
  PortableLeaf,
  OSService,
  TestingTool,
};

[[nodiscard]] std::string_view bootstrapStageName(BootstrapStage stage) noexcept;

struct BootstrapPackageInput final {
  std::string import_path;
  BootstrapStage stage = BootstrapStage::PortableLeaf;
  std::vector<std::string> dependencies;
};

inline constexpr std::uint32_t publicationSchemaVersion = 0;

enum class PackagePublicationStatus : std::uint8_t {
  PlannedBook10,
  FoundationCompiled,
  ProviderDeferred,
  PortableBodyBuiltProviderDeferred,
  PortableCompiled,
};

[[nodiscard]] std::string_view
packagePublicationStatusName(PackagePublicationStatus status) noexcept;

struct PackagePublicationInput final {
  std::uint32_t schema_version = publicationSchemaVersion;
  std::string import_path;
  PackagePublicationStatus status = PackagePublicationStatus::PlannedBook10;
  std::uint32_t provider_count = 0;
  std::string provider_set_digest;
  std::string evidence_id;
  bool archive_built = false;
  bool sdk_publishable = false;
};

[[nodiscard]] std::string providerSetDigest(const PackageInventoryInput &package);

class PackagePublicationRecord final {
public:
  [[nodiscard]] static Result<PackagePublicationRecord, ContractError>
  create(const StandardLibraryInventory &inventory, PackagePublicationInput input);

  [[nodiscard]] const PackagePublicationInput &input() const noexcept { return input_; }
  [[nodiscard]] std::string canonicalDump() const;

private:
  explicit PackagePublicationRecord(PackagePublicationInput input)
      : input_(std::move(input)) {}

  PackagePublicationInput input_;
};

class BootstrapPlan final {
public:
  [[nodiscard]] static Result<BootstrapPlan, ContractError>
  create(std::uint32_t schema_version, const StandardLibraryInventory &inventory,
         std::vector<BootstrapPackageInput> packages);

  [[nodiscard]] const std::vector<BootstrapPackageInput> &packages() const noexcept {
    return packages_;
  }
  [[nodiscard]] const std::vector<std::string> &order() const noexcept { return order_; }
  [[nodiscard]] std::string canonicalDump() const;

private:
  BootstrapPlan(std::vector<BootstrapPackageInput> packages,
                std::vector<std::string> order)
      : packages_(std::move(packages)), order_(std::move(order)) {}

  std::vector<BootstrapPackageInput> packages_;
  std::vector<std::string> order_;
};

} // namespace lions::stdlib

#endif
