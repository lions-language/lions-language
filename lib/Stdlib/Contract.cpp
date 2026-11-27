// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Stdlib/Contract.h"

#include "lions/Build/BuildContract.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace lions::stdlib {
namespace {

ContractError error(ContractErrorCode code, std::string stable_code, std::string message) {
  return ContractError{code, std::move(stable_code), std::move(message)};
}

bool validDigest(std::string_view value) {
  return static_cast<bool>(build::Digest256::create(std::string(value)));
}

bool validToken(std::string_view value) {
  return !value.empty() && std::all_of(value.begin(), value.end(), [](char character) {
           const auto byte = static_cast<unsigned char>(character);
           return std::isalnum(byte) != 0 || character == '-' || character == '_' ||
                  character == '.';
         });
}

bool validRelativePath(std::string_view value) {
  if (value.empty() || value.front() == '/' || value.back() == '/' ||
      value.find('\\') != std::string_view::npos) {
    return false;
  }
  std::size_t begin = 0;
  while (begin < value.size()) {
    const std::size_t slash = value.find('/', begin);
    const std::size_t end = slash == std::string_view::npos ? value.size() : slash;
    const std::string_view segment = value.substr(begin, end - begin);
    if (segment.empty() || segment == "." || segment == ".." ||
        !std::all_of(segment.begin(), segment.end(), [](char character) {
          const auto byte = static_cast<unsigned char>(character);
          return std::isalnum(byte) != 0 || character == '-' || character == '_' ||
                 character == '.' || character == '~' || character == '+';
        })) {
      return false;
    }
    if (slash == std::string_view::npos) {
      break;
    }
    begin = slash + 1;
  }
  return true;
}

bool validPackage(std::string_view value) {
  return value == "builtin" || value == "unsafe" || validRelativePath(value);
}

bool validProviderKind(ProviderKind kind) {
  return kind == ProviderKind::PortableGo || kind == ProviderKind::CompilerIntrinsic ||
         kind == ProviderKind::CompilerDirective || kind == ProviderKind::RuntimeHook ||
         kind == ProviderKind::Syscall || kind == ProviderKind::Cgo ||
         kind == ProviderKind::CgoAssembly || kind == ProviderKind::GoAssembly ||
         kind == ProviderKind::SystemObject;
}

bool validDisposition(ProviderDisposition disposition) {
  return disposition == ProviderDisposition::RequiredBook10 ||
         disposition == ProviderDisposition::DeferredBook16 ||
         disposition == ProviderDisposition::DeferredBook18 ||
         disposition == ProviderDisposition::DeferredBooks16And18 ||
         disposition == ProviderDisposition::TargetInapplicable;
}

bool validStage(BootstrapStage stage) {
  return stage == BootstrapStage::Builtin || stage == BootstrapStage::InternalABI ||
         stage == BootstrapStage::RuntimeFoundation || stage == BootstrapStage::PortableLeaf ||
         stage == BootstrapStage::OSService || stage == BootstrapStage::TestingTool;
}

bool deferredProvider(ProviderDisposition disposition) {
  return disposition == ProviderDisposition::DeferredBook16 ||
         disposition == ProviderDisposition::DeferredBook18 ||
         disposition == ProviderDisposition::DeferredBooks16And18;
}

unsigned stageOrdinal(BootstrapStage stage) { return static_cast<unsigned>(stage); }

std::string bootstrapIdentity(std::string_view import_path) {
  return "package-v0\nstdlib=" + std::to_string(import_path.size()) + ":" +
         std::string(import_path);
}

void sortUnique(std::vector<std::string> &values) {
  std::sort(values.begin(), values.end());
  values.erase(std::unique(values.begin(), values.end()), values.end());
}

bool canonicalizePaths(std::vector<std::string> &paths) {
  if (!std::all_of(paths.begin(), paths.end(), validRelativePath)) {
    return false;
  }
  const std::size_t original = paths.size();
  sortUnique(paths);
  return paths.size() == original;
}

void appendField(std::ostringstream &output, std::string_view name, std::string_view value) {
  output << name << '=' << value.size() << ':' << value << '\n';
}

void appendList(std::ostringstream &output, std::string_view name,
                const std::vector<std::string> &values) {
  output << name << "-count=" << values.size() << '\n';
  for (const auto &value : values) {
    appendField(output, name, value);
  }
}

std::string hexadecimal(llvm::ArrayRef<std::uint8_t> bytes) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(bytes.size() * 2U);
  for (std::uint8_t byte : bytes) {
    result.push_back(digits[byte >> 4U]);
    result.push_back(digits[byte & 0x0fU]);
  }
  return result;
}

std::string sha256(std::string_view bytes) {
  const auto hashed = llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(
      reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()));
  return hexadecimal(hashed);
}

} // namespace

std::string_view contractErrorCodeName(ContractErrorCode code) noexcept {
  switch (code) {
  case ContractErrorCode::UnsupportedSchema: return "unsupported-schema";
  case ContractErrorCode::InvalidBaseline: return "invalid-baseline";
  case ContractErrorCode::InvalidDigest: return "invalid-digest";
  case ContractErrorCode::InvalidPackage: return "invalid-package";
  case ContractErrorCode::InvalidSource: return "invalid-source";
  case ContractErrorCode::InvalidProvider: return "invalid-provider";
  case ContractErrorCode::DuplicatePackage: return "duplicate-package";
  case ContractErrorCode::UnknownDependency: return "unknown-dependency";
  case ContractErrorCode::BootstrapCycle: return "bootstrap-cycle";
  case ContractErrorCode::StageViolation: return "stage-violation";
  case ContractErrorCode::CountMismatch: return "count-mismatch";
  case ContractErrorCode::InvalidPublication: return "invalid-publication";
  }
  return "unknown";
}

std::string_view providerKindName(ProviderKind kind) noexcept {
  switch (kind) {
  case ProviderKind::PortableGo: return "portable-go";
  case ProviderKind::CompilerIntrinsic: return "compiler-intrinsic";
  case ProviderKind::CompilerDirective: return "compiler-directive";
  case ProviderKind::RuntimeHook: return "runtime-hook";
  case ProviderKind::Syscall: return "syscall";
  case ProviderKind::Cgo: return "cgo";
  case ProviderKind::CgoAssembly: return "cgo-assembly";
  case ProviderKind::GoAssembly: return "go-assembly";
  case ProviderKind::SystemObject: return "system-object";
  }
  return "unknown";
}

std::string_view providerDispositionName(ProviderDisposition disposition) noexcept {
  switch (disposition) {
  case ProviderDisposition::RequiredBook10: return "required/book-10";
  case ProviderDisposition::DeferredBook16: return "deferred/book-16";
  case ProviderDisposition::DeferredBook18: return "deferred/book-18";
  case ProviderDisposition::DeferredBooks16And18: return "deferred/books-16-and-18";
  case ProviderDisposition::TargetInapplicable: return "target-inapplicable";
  }
  return "unknown";
}

Result<StandardLibraryInventory, ContractError>
StandardLibraryInventory::create(InventoryBaselineInput baseline,
                                 std::vector<PackageInventoryInput> packages) {
  if (baseline.schema_version != inventorySchemaVersion) {
    return Result<StandardLibraryInventory, ContractError>::failure(error(
        ContractErrorCode::UnsupportedSchema, "LION-STDLIB-SCHEMA",
        "unsupported standard-library inventory schema version"));
  }
  if (baseline.go_version != "go1.24.6" || baseline.go_revision.size() != 40 ||
      !std::all_of(baseline.go_revision.begin(), baseline.go_revision.end(), [](char character) {
        return std::isdigit(static_cast<unsigned char>(character)) != 0 ||
               (character >= 'a' && character <= 'f');
      }) ||
      baseline.target != "linux/amd64" || baseline.cgo_disabled_packages == 0 ||
      baseline.cgo_enabled_packages == 0 || baseline.union_packages == 0 ||
      baseline.public_api_packages == 0 || baseline.required_api_records == 0) {
    return Result<StandardLibraryInventory, ContractError>::failure(error(
        ContractErrorCode::InvalidBaseline, "LION-STDLIB-BASELINE",
        "standard-library baseline is not the fixed Go 1.24.6 linux/amd64 contract"));
  }
  if (!validDigest(baseline.union_digest) || !validDigest(baseline.required_api_digest)) {
    return Result<StandardLibraryInventory, ContractError>::failure(error(
        ContractErrorCode::InvalidDigest, "LION-STDLIB-BASELINE-DIGEST",
        "standard-library baseline digest is not lowercase SHA-256"));
  }

  std::sort(packages.begin(), packages.end(), [](const auto &left, const auto &right) {
    return left.import_path < right.import_path;
  });
  std::set<std::string, std::less<>> package_names;
  std::uint64_t api_records = 0;
  std::uint32_t public_api_packages = 0;
  std::uint32_t selected_cgo_disabled = 0;
  std::uint32_t selected_cgo_enabled = 0;
  for (auto &package : packages) {
    if (!validPackage(package.import_path) ||
        (!package.selected_cgo_disabled && !package.selected_cgo_enabled)) {
      return Result<StandardLibraryInventory, ContractError>::failure(error(
          ContractErrorCode::InvalidPackage, "LION-STDLIB-PACKAGE",
          "stdlib package has an invalid import path or no selected target context"));
    }
    if (!package_names.insert(package.import_path).second) {
      return Result<StandardLibraryInventory, ContractError>::failure(error(
          ContractErrorCode::DuplicatePackage, "LION-STDLIB-DUPLICATE-PACKAGE",
          "duplicate stdlib package: " + package.import_path));
    }
    if (!canonicalizePaths(package.go_files) || !canonicalizePaths(package.cgo_files) ||
        !canonicalizePaths(package.test_go_files) ||
        !canonicalizePaths(package.external_test_go_files) ||
        !canonicalizePaths(package.ignored_files)) {
      return Result<StandardLibraryInventory, ContractError>::failure(error(
          ContractErrorCode::InvalidSource, "LION-STDLIB-SOURCE",
          "stdlib package contains an invalid or duplicate source path"));
    }
    const std::size_t dependency_count = package.dependencies.size();
    sortUnique(package.dependencies);
    if (dependency_count != package.dependencies.size() ||
        !std::all_of(package.dependencies.begin(), package.dependencies.end(), validPackage)) {
      return Result<StandardLibraryInventory, ContractError>::failure(error(
          ContractErrorCode::UnknownDependency, "LION-STDLIB-DEPENDENCY",
          "stdlib package contains an invalid or duplicate dependency"));
    }
    for (auto &provider : package.providers) {
      if (!validProviderKind(provider.kind) || !validDisposition(provider.disposition) ||
          !validRelativePath(provider.source) || !validToken(provider.owner) ||
          !validToken(provider.issue) || provider.reason.empty() ||
          provider.rerun_packages.empty()) {
        return Result<StandardLibraryInventory, ContractError>::failure(error(
            ContractErrorCode::InvalidProvider, "LION-STDLIB-PROVIDER",
            "provider requirement lacks exact source, owner, issue, reason, or rerun set"));
      }
      const std::size_t rerun_count = provider.rerun_packages.size();
      sortUnique(provider.rerun_packages);
      if (rerun_count != provider.rerun_packages.size() ||
          !std::all_of(provider.rerun_packages.begin(), provider.rerun_packages.end(),
                       validPackage)) {
        return Result<StandardLibraryInventory, ContractError>::failure(error(
            ContractErrorCode::InvalidProvider, "LION-STDLIB-PROVIDER-RERUN",
            "provider rerun package set is invalid or contains duplicates"));
      }
    }
    std::sort(package.providers.begin(), package.providers.end(), [](const auto &left,
                                                                     const auto &right) {
      return std::pair(left.source, providerKindName(left.kind)) <
             std::pair(right.source, providerKindName(right.kind));
    });
    if (!validDigest(package.required_api_digest)) {
      return Result<StandardLibraryInventory, ContractError>::failure(error(
          ContractErrorCode::InvalidDigest, "LION-STDLIB-API-DIGEST",
          "package API digest is not lowercase SHA-256"));
    }
    api_records += package.required_api_records;
    public_api_packages += package.required_api_records != 0 ? 1U : 0U;
    selected_cgo_disabled += package.selected_cgo_disabled ? 1U : 0U;
    selected_cgo_enabled += package.selected_cgo_enabled ? 1U : 0U;
  }
  for (const auto &package : packages) {
    for (const auto &dependency : package.dependencies) {
      if (package_names.find(dependency) == package_names.end()) {
        return Result<StandardLibraryInventory, ContractError>::failure(error(
            ContractErrorCode::UnknownDependency, "LION-STDLIB-UNKNOWN-DEPENDENCY",
            package.import_path + " imports unknown stdlib package " + dependency));
      }
    }
  }
  if (packages.size() != baseline.union_packages ||
      selected_cgo_disabled != baseline.cgo_disabled_packages ||
      selected_cgo_enabled != baseline.cgo_enabled_packages ||
      public_api_packages != baseline.public_api_packages ||
      api_records != baseline.required_api_records) {
    return Result<StandardLibraryInventory, ContractError>::failure(error(
        ContractErrorCode::CountMismatch, "LION-STDLIB-COUNT",
        "stdlib package/API counts do not match the locked baseline"));
  }
  return Result<StandardLibraryInventory, ContractError>::success(
      StandardLibraryInventory(std::move(baseline), std::move(packages)));
}

const PackageInventoryInput *
StandardLibraryInventory::find(std::string_view import_path) const noexcept {
  const auto found = std::lower_bound(
      packages_.begin(), packages_.end(), import_path,
      [](const auto &package, std::string_view value) { return package.import_path < value; });
  return found == packages_.end() || found->import_path != import_path ? nullptr : &*found;
}

std::string StandardLibraryInventory::canonicalDump() const {
  std::ostringstream output;
  output << "lions-stdlib-inventory-v0\n";
  appendField(output, "go-version", baseline_.go_version);
  appendField(output, "go-revision", baseline_.go_revision);
  appendField(output, "target", baseline_.target);
  output << "cgo-disabled-packages=" << baseline_.cgo_disabled_packages << '\n'
         << "cgo-enabled-packages=" << baseline_.cgo_enabled_packages << '\n'
         << "union-packages=" << baseline_.union_packages << '\n'
         << "public-api-packages=" << baseline_.public_api_packages << '\n'
         << "required-api-records=" << baseline_.required_api_records << '\n';
  appendField(output, "union-digest", baseline_.union_digest);
  appendField(output, "api-digest", baseline_.required_api_digest);
  for (const auto &package : packages_) {
    output << "package\n";
    appendField(output, "import", package.import_path);
    output << "cgo-disabled=" << package.selected_cgo_disabled << '\n'
           << "cgo-enabled=" << package.selected_cgo_enabled << '\n'
           << "api-records=" << package.required_api_records << '\n';
    appendField(output, "package-api-digest", package.required_api_digest);
    appendList(output, "go-file", package.go_files);
    appendList(output, "cgo-file", package.cgo_files);
    appendList(output, "test-go-file", package.test_go_files);
    appendList(output, "external-test-go-file", package.external_test_go_files);
    appendList(output, "ignored-file", package.ignored_files);
    appendList(output, "dependency", package.dependencies);
    output << "provider-count=" << package.providers.size() << '\n';
    for (const auto &provider : package.providers) {
      appendField(output, "provider-kind", providerKindName(provider.kind));
      appendField(output, "provider-disposition",
                  providerDispositionName(provider.disposition));
      appendField(output, "provider-source", provider.source);
      appendField(output, "provider-owner", provider.owner);
      appendField(output, "provider-issue", provider.issue);
      appendField(output, "provider-reason", provider.reason);
      appendList(output, "provider-rerun", provider.rerun_packages);
    }
  }
  return output.str();
}

std::string_view bootstrapStageName(BootstrapStage stage) noexcept {
  switch (stage) {
  case BootstrapStage::Builtin: return "builtin";
  case BootstrapStage::InternalABI: return "internal-abi";
  case BootstrapStage::RuntimeFoundation: return "runtime-foundation";
  case BootstrapStage::PortableLeaf: return "portable-leaf";
  case BootstrapStage::OSService: return "os-service";
  case BootstrapStage::TestingTool: return "testing-tool";
  }
  return "unknown";
}

std::string_view
packagePublicationStatusName(PackagePublicationStatus status) noexcept {
  switch (status) {
  case PackagePublicationStatus::PlannedBook10: return "planned/book-10";
  case PackagePublicationStatus::FoundationCompiled: return "foundation-compiled";
  case PackagePublicationStatus::ProviderDeferred: return "provider-deferred";
  case PackagePublicationStatus::PortableBodyBuiltProviderDeferred:
    return "portable-body-built/provider-deferred";
  case PackagePublicationStatus::PortableCompiled: return "portable-compiled";
  }
  return "unknown";
}

std::string providerSetDigest(const PackageInventoryInput &package) {
  std::ostringstream output;
  output << "lions-stdlib-provider-set-v1\n"
         << "provider-count=" << package.providers.size() << '\n';
  for (const auto &provider : package.providers) {
    appendField(output, "kind", providerKindName(provider.kind));
    appendField(output, "disposition", providerDispositionName(provider.disposition));
    appendField(output, "source", provider.source);
    appendField(output, "owner", provider.owner);
    appendField(output, "issue", provider.issue);
    appendField(output, "reason", provider.reason);
    appendList(output, "rerun", provider.rerun_packages);
  }
  return sha256(output.str());
}

Result<PackagePublicationRecord, ContractError>
PackagePublicationRecord::create(const StandardLibraryInventory &inventory,
                                 PackagePublicationInput input) {
  if (input.schema_version != publicationSchemaVersion) {
    return Result<PackagePublicationRecord, ContractError>::failure(error(
        ContractErrorCode::UnsupportedSchema, "LION-STDLIB-PUBLICATION-SCHEMA",
        "unsupported stdlib package publication schema version"));
  }
  const PackageInventoryInput *package = inventory.find(input.import_path);
  if (package == nullptr ||
      static_cast<std::uint8_t>(input.status) >
          static_cast<std::uint8_t>(PackagePublicationStatus::PortableCompiled)) {
    return Result<PackagePublicationRecord, ContractError>::failure(error(
        ContractErrorCode::InvalidPublication, "LION-STDLIB-PUBLICATION-PACKAGE",
        "publication record has an unknown package or status"));
  }
  if (input.provider_count != package->providers.size() ||
      !validDigest(input.provider_set_digest) ||
      input.provider_set_digest != providerSetDigest(*package)) {
    return Result<PackagePublicationRecord, ContractError>::failure(error(
        ContractErrorCode::InvalidPublication, "LION-STDLIB-PUBLICATION-PROVIDER-SET",
        "publication provider count or digest differs from the inventory"));
  }
  if (!input.evidence_id.empty() && !validToken(input.evidence_id)) {
    return Result<PackagePublicationRecord, ContractError>::failure(error(
        ContractErrorCode::InvalidPublication, "LION-STDLIB-PUBLICATION-EVIDENCE",
        "publication evidence identity is invalid"));
  }

  bool valid = false;
  switch (input.status) {
  case PackagePublicationStatus::PlannedBook10:
    valid = package->providers.empty() && input.evidence_id.empty() &&
            !input.archive_built && !input.sdk_publishable;
    break;
  case PackagePublicationStatus::FoundationCompiled:
    valid = package->providers.empty() && !input.evidence_id.empty() &&
            input.archive_built && input.sdk_publishable;
    break;
  case PackagePublicationStatus::ProviderDeferred:
    valid = !package->providers.empty() && input.evidence_id.empty() &&
            !input.archive_built && !input.sdk_publishable;
    break;
  case PackagePublicationStatus::PortableBodyBuiltProviderDeferred:
    valid = !package->providers.empty() &&
            std::all_of(package->providers.begin(), package->providers.end(),
                        [](const auto &provider) {
                          return deferredProvider(provider.disposition);
                        }) &&
            !input.evidence_id.empty() && input.archive_built && !input.sdk_publishable;
    break;
  case PackagePublicationStatus::PortableCompiled:
    valid = package->providers.empty() && !input.evidence_id.empty() &&
            input.archive_built && input.sdk_publishable;
    break;
  }
  if (!valid) {
    return Result<PackagePublicationRecord, ContractError>::failure(error(
        ContractErrorCode::InvalidPublication, "LION-STDLIB-PUBLICATION-STATE",
        "publication state is incomplete or contradicts provider availability"));
  }
  return Result<PackagePublicationRecord, ContractError>::success(
      PackagePublicationRecord(std::move(input)));
}

std::string PackagePublicationRecord::canonicalDump() const {
  std::ostringstream output;
  output << "lions-stdlib-package-publication-v0\n";
  appendField(output, "package", input_.import_path);
  appendField(output, "status", packagePublicationStatusName(input_.status));
  output << "provider-count=" << input_.provider_count << '\n';
  appendField(output, "provider-set-digest", input_.provider_set_digest);
  appendField(output, "evidence", input_.evidence_id);
  output << "archive-built=" << input_.archive_built << '\n'
         << "sdk-publishable=" << input_.sdk_publishable << '\n';
  return output.str();
}

Result<BootstrapPlan, ContractError>
BootstrapPlan::create(std::uint32_t schema_version,
                      const StandardLibraryInventory &inventory,
                      std::vector<BootstrapPackageInput> packages) {
  if (schema_version != bootstrapSchemaVersion) {
    return Result<BootstrapPlan, ContractError>::failure(error(
        ContractErrorCode::UnsupportedSchema, "LION-STDLIB-BOOTSTRAP-SCHEMA",
        "unsupported stdlib bootstrap schema version"));
  }
  std::sort(packages.begin(), packages.end(), [](const auto &left, const auto &right) {
    return left.import_path < right.import_path;
  });
  std::map<std::string, BootstrapStage, std::less<>> stages;
  std::vector<build::GraphNodeInput> graph_nodes;
  for (auto &package : packages) {
    if (inventory.find(package.import_path) == nullptr || !validStage(package.stage) ||
        !stages.emplace(package.import_path, package.stage).second) {
      return Result<BootstrapPlan, ContractError>::failure(error(
          ContractErrorCode::InvalidPackage, "LION-STDLIB-BOOTSTRAP-PACKAGE",
          "bootstrap contains an unknown, duplicate, or invalid package"));
    }
    const std::size_t dependency_count = package.dependencies.size();
    sortUnique(package.dependencies);
    if (dependency_count != package.dependencies.size()) {
      return Result<BootstrapPlan, ContractError>::failure(error(
          ContractErrorCode::UnknownDependency, "LION-STDLIB-BOOTSTRAP-DEPENDENCY",
          "bootstrap package contains duplicate dependencies"));
    }
  }
  for (const auto &package : packages) {
    std::vector<std::string> graph_dependencies;
    for (const auto &dependency : package.dependencies) {
      const auto found = stages.find(dependency);
      if (found == stages.end()) {
        return Result<BootstrapPlan, ContractError>::failure(error(
            ContractErrorCode::UnknownDependency, "LION-STDLIB-BOOTSTRAP-UNKNOWN",
            package.import_path + " has an unknown bootstrap dependency " + dependency));
      }
      if (stageOrdinal(found->second) > stageOrdinal(package.stage)) {
        return Result<BootstrapPlan, ContractError>::failure(error(
            ContractErrorCode::StageViolation, "LION-STDLIB-BOOTSTRAP-STAGE",
            package.import_path + " depends on later-stage package " + dependency));
      }
      graph_dependencies.push_back(bootstrapIdentity(dependency));
    }
    graph_nodes.push_back({bootstrapIdentity(package.import_path),
                           std::move(graph_dependencies)});
  }
  auto graph = build::PackageGraph::create(build::graphSchemaVersion, std::move(graph_nodes));
  if (!graph) {
    const ContractErrorCode code =
        graph.error().code == build::ContractErrorCode::Cycle
            ? ContractErrorCode::BootstrapCycle
            : ContractErrorCode::UnknownDependency;
    return Result<BootstrapPlan, ContractError>::failure(error(
        code, code == ContractErrorCode::BootstrapCycle ? "LION-STDLIB-BOOTSTRAP-CYCLE"
                                                        : "LION-STDLIB-BOOTSTRAP-GRAPH",
        graph.error().message));
  }
  std::vector<std::string> order;
  std::map<std::string, std::string, std::less<>> names_by_identity;
  for (const auto &package : packages) {
    names_by_identity.emplace(bootstrapIdentity(package.import_path), package.import_path);
  }
  for (const auto &identity : graph.value().topologicalOrder()) {
    order.push_back(names_by_identity.at(identity));
  }
  return Result<BootstrapPlan, ContractError>::success(
      BootstrapPlan(std::move(packages), std::move(order)));
}

std::string BootstrapPlan::canonicalDump() const {
  std::ostringstream output;
  output << "lions-stdlib-bootstrap-v0\n";
  appendList(output, "order", order_);
  for (const auto &package : packages_) {
    appendField(output, "package", package.import_path);
    appendField(output, "stage", bootstrapStageName(package.stage));
    appendList(output, "dependency", package.dependencies);
  }
  return output.str();
}

} // namespace lions::stdlib
