// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Stdlib/Contract.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace lions::stdlib;

int failures = 0;
int rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

InventoryBaselineInput baseline() {
  return {inventorySchemaVersion,
          "go1.24.6",
          "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
          "linux/amd64",
          3,
          3,
          3,
          std::string(64, '1'),
          1,
          1,
          std::string(64, '2')};
}

std::vector<PackageInventoryInput> packages() {
  PackageInventoryInput unsafe;
  unsafe.import_path = "unsafe";
  unsafe.selected_cgo_disabled = true;
  unsafe.selected_cgo_enabled = true;
  unsafe.go_files = {"src/unsafe/unsafe.go"};
  unsafe.required_api_records = 1;
  unsafe.required_api_digest = std::string(64, '3');

  PackageInventoryInput byteorder;
  byteorder.import_path = "internal/byteorder";
  byteorder.selected_cgo_disabled = true;
  byteorder.selected_cgo_enabled = true;
  byteorder.go_files = {"src/internal/byteorder/byteorder.go"};
  byteorder.required_api_digest = std::string(64, '4');

  PackageInventoryInput internal_abi;
  internal_abi.import_path = "internal/abi";
  internal_abi.selected_cgo_disabled = true;
  internal_abi.selected_cgo_enabled = true;
  internal_abi.go_files = {"src/internal/abi/abi.go"};
  internal_abi.dependencies = {"unsafe"};
  internal_abi.required_api_digest = std::string(64, '5');
  for (unsigned index = 0; index != 5; ++index) {
    internal_abi.providers.push_back(
        {ProviderKind::GoAssembly, ProviderDisposition::DeferredBook18,
         "src/internal/abi/provider" + std::to_string(index) + ".s", "book-18",
         "R10-PROVIDER-" + std::to_string(index), "locked assembly provider",
         {"internal/abi"}});
  }
  return {std::move(unsafe), std::move(byteorder), std::move(internal_abi)};
}

StandardLibraryInventory inventory() {
  auto created = StandardLibraryInventory::create(baseline(), packages());
  expect(static_cast<bool>(created), created ? "" : created.error().message);
  return std::move(created).value();
}

PackagePublicationInput input(const StandardLibraryInventory &inventory,
                              std::string import_path, PackagePublicationStatus status) {
  const PackageInventoryInput *package = inventory.find(import_path);
  PackagePublicationInput result;
  result.import_path = std::move(import_path);
  result.status = status;
  result.provider_count = static_cast<std::uint32_t>(package->providers.size());
  result.provider_set_digest = providerSetDigest(*package);
  if (status == PackagePublicationStatus::FoundationCompiled) {
    result.evidence_id = "book10.foundation-sdk";
    result.archive_built = true;
    result.sdk_publishable = true;
  } else if (status == PackagePublicationStatus::PortableBodyBuiltProviderDeferred) {
    result.evidence_id = "stdlib.internal-abi-production-probe";
    result.archive_built = true;
  } else if (status == PackagePublicationStatus::PortableCompiled) {
    result.evidence_id = "stdlib.internal-byteorder-production-probe";
    result.archive_built = true;
    result.sdk_publishable = true;
  }
  return result;
}

void expectRejected(const StandardLibraryInventory &inventory,
                    PackagePublicationInput value, ContractErrorCode code,
                    std::string_view message) {
  auto result = PackagePublicationRecord::create(inventory, std::move(value));
  expect(!result && result.error().code == code, message);
  if (!result && result.error().code == code)
    ++rejected;
}

} // namespace

int main() {
  const StandardLibraryInventory value = inventory();
  auto foundation = PackagePublicationRecord::create(
      value, input(value, "unsafe", PackagePublicationStatus::FoundationCompiled));
  auto compiled_leaf = PackagePublicationRecord::create(
      value, input(value, "internal/byteorder", PackagePublicationStatus::PortableCompiled));
  auto deferred = PackagePublicationRecord::create(
      value, input(value, "internal/abi", PackagePublicationStatus::ProviderDeferred));
  auto portable = PackagePublicationRecord::create(
      value, input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred));
  expect(foundation && compiled_leaf && deferred && portable,
         "all canonical publication lifecycle states are accepted");
  expect(value.find("internal/abi") != nullptr &&
             providerSetDigest(*value.find("internal/abi")) ==
                 "a5bdcb8fd1839542c98e499d9fbd5b4e2138a37b91a9e7915555d7350ea021fb",
         "C++ provider fingerprint matches the language-neutral v1 encoding");
  expect(portable.value().canonicalDump().find(
             "portable-body-built/provider-deferred") != std::string::npos &&
             !portable.value().input().sdk_publishable &&
             portable.value().input().provider_count == 5,
         "portable body state preserves provider deferral and denies SDK publication");
  expect(compiled_leaf.value().canonicalDump().find("portable-compiled") !=
                 std::string::npos &&
             compiled_leaf.value().input().archive_built &&
             compiled_leaf.value().input().sdk_publishable &&
             compiled_leaf.value().input().provider_count == 0,
         "compiled portable leaf requires archive evidence and permits SDK publication");

  auto mutation = input(value, "internal/abi",
                        PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.schema_version = 9;
  expectRejected(value, mutation, ContractErrorCode::UnsupportedSchema,
                 "unknown schema is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.import_path = "missing";
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "unknown package is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.status = static_cast<PackagePublicationStatus>(255);
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "unknown status is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  --mutation.provider_count;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "provider count mismatch is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.provider_set_digest = "bad";
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "malformed provider digest is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.provider_set_digest = std::string(64, '0');
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "wrong provider digest is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.evidence_id = "invalid/evidence";
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "invalid evidence identity is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.evidence_id.clear();
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "portable body without evidence is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.archive_built = false;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "portable body without archive is rejected");
  mutation = input(value, "internal/abi",
                   PackagePublicationStatus::PortableBodyBuiltProviderDeferred);
  mutation.sdk_publishable = true;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "deferred provider cannot be SDK-publishable");
  mutation = input(value, "internal/abi", PackagePublicationStatus::ProviderDeferred);
  mutation.archive_built = true;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "plain deferred state cannot claim an archive");
  mutation = input(value, "internal/byteorder", PackagePublicationStatus::PlannedBook10);
  mutation.archive_built = true;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "planned package cannot claim an archive");

  mutation = input(value, "internal/byteorder", PackagePublicationStatus::PortableCompiled);
  mutation.evidence_id.clear();
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "compiled portable leaf without evidence is rejected");
  mutation = input(value, "internal/byteorder", PackagePublicationStatus::PortableCompiled);
  mutation.archive_built = false;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "compiled portable leaf without an archive is rejected");
  mutation = input(value, "internal/byteorder", PackagePublicationStatus::PortableCompiled);
  mutation.sdk_publishable = false;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "compiled provider-free portable leaf must be SDK-publishable");
  mutation = input(value, "internal/abi", PackagePublicationStatus::PortableCompiled);
  mutation.sdk_publishable = true;
  expectRejected(value, mutation, ContractErrorCode::InvalidPublication,
                 "provider-backed package cannot claim compiled portable publication");

  expect(rejected == 16, "all publication mutations are rejected");
  if (failures != 0)
    return 1;
  std::cout << "PASS Book 10 package publication v1: foundation/portable/deferred/portable-body, "
            << rejected << " invalid mutations\n";
  return 0;
}
