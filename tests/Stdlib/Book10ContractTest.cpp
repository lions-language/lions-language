// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Stdlib/Contract.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

using lions::stdlib::BootstrapPackageInput;
using lions::stdlib::BootstrapPlan;
using lions::stdlib::BootstrapStage;
using lions::stdlib::ContractErrorCode;
using lions::stdlib::InventoryBaselineInput;
using lions::stdlib::PackageInventoryInput;
using lions::stdlib::ProviderDisposition;
using lions::stdlib::ProviderKind;
using lions::stdlib::ProviderRequirementInput;
using lions::stdlib::StandardLibraryInventory;

constexpr const char *digestA =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
constexpr const char *digestB =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
constexpr const char *digestC =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

[[noreturn]] void fail(const std::string &message) {
  std::cerr << "FAIL Book 10 stdlib contract: " << message << '\n';
  std::exit(1);
}

void require(bool condition, const std::string &message) {
  if (!condition) {
    fail(message);
  }
}

InventoryBaselineInput baseline() {
  return {lions::stdlib::inventorySchemaVersion,
          "go1.24.6",
          "7f36edc26d4e3becb6d9c9008ff00f260bb19055",
          "linux/amd64",
          3,
          3,
          3,
          digestA,
          2,
          3,
          digestB};
}

std::vector<PackageInventoryInput> packages() {
  ProviderRequirementInput assembly{ProviderKind::GoAssembly,
                                    ProviderDisposition::DeferredBook18,
                                    "src/internal/abi/abi_test.s",
                                    "book-18",
                                    "R10-PROVIDER-ASSEMBLY",
                                    "selected Go assembly has a Book 18 provider",
                                    {"internal/abi"}};
  return {
      {"unsafe", true, true, {"src/unsafe/unsafe.go"}, {}, {}, {}, {}, {}, {}, 1, digestA},
      {"internal/abi",
       true,
       true,
       {"src/internal/abi/abi.go"},
       {},
       {"src/internal/abi/abi_test.go"},
       {},
       {},
       {"unsafe"},
       {assembly},
       0,
       digestB},
      {"errors",
       true,
       true,
       {"src/errors/errors.go", "src/errors/wrap.go"},
       {},
       {"src/errors/errors_test.go"},
       {"src/errors/example_test.go"},
       {},
       {"internal/abi"},
       {},
       2,
       digestC},
  };
}

StandardLibraryInventory validInventory() {
  auto result = StandardLibraryInventory::create(baseline(), packages());
  require(static_cast<bool>(result), result ? "" : result.error().message);
  return std::move(result).value();
}

void expectInventoryFailure(InventoryBaselineInput input,
                            std::vector<PackageInventoryInput> package_inputs,
                            ContractErrorCode code) {
  auto result = StandardLibraryInventory::create(std::move(input), std::move(package_inputs));
  require(!result, "invalid inventory mutation unexpectedly succeeded");
  require(result.error().code == code, "invalid inventory mutation returned wrong error code");
  require(!result.error().stable_code.empty(), "inventory error has no stable code");
}

void expectBootstrapFailure(const StandardLibraryInventory &inventory,
                            std::uint32_t schema,
                            std::vector<BootstrapPackageInput> package_inputs,
                            ContractErrorCode code) {
  auto result = BootstrapPlan::create(schema, inventory, std::move(package_inputs));
  require(!result, "invalid bootstrap mutation unexpectedly succeeded");
  require(result.error().code == code, "invalid bootstrap mutation returned wrong error code");
}

void positive() {
  auto first = StandardLibraryInventory::create(baseline(), packages());
  require(static_cast<bool>(first), first ? "" : first.error().message);
  auto shuffled = packages();
  std::reverse(shuffled.begin(), shuffled.end());
  std::reverse(shuffled.back().go_files.begin(), shuffled.back().go_files.end());
  auto second = StandardLibraryInventory::create(baseline(), std::move(shuffled));
  require(static_cast<bool>(second), second ? "" : second.error().message);
  require(first.value().canonicalDump() == second.value().canonicalDump(),
          "inventory canonicalization depends on insertion order");
  require(first.value().find("errors") != nullptr &&
              first.value().find("missing") == nullptr,
          "inventory lookup is inconsistent");

  std::vector<BootstrapPackageInput> nodes = {
      {"errors", BootstrapStage::PortableLeaf, {"internal/abi"}},
      {"unsafe", BootstrapStage::Builtin, {}},
      {"internal/abi", BootstrapStage::InternalABI, {"unsafe"}},
  };
  auto plan = BootstrapPlan::create(lions::stdlib::bootstrapSchemaVersion,
                                    first.value(), nodes);
  require(static_cast<bool>(plan), plan ? "" : plan.error().message);
  require(plan.value().order() == std::vector<std::string>({"unsafe", "internal/abi", "errors"}),
          "bootstrap topological order is not deterministic");
  std::reverse(nodes.begin(), nodes.end());
  auto reordered = BootstrapPlan::create(lions::stdlib::bootstrapSchemaVersion,
                                         first.value(), std::move(nodes));
  require(static_cast<bool>(reordered), reordered ? "" : reordered.error().message);
  require(plan.value().canonicalDump() == reordered.value().canonicalDump(),
          "bootstrap canonicalization depends on insertion order");
}

unsigned negative() {
  unsigned rejected = 0;
  auto reject = [&](InventoryBaselineInput input,
                    std::vector<PackageInventoryInput> package_inputs,
                    ContractErrorCode code) {
    expectInventoryFailure(std::move(input), std::move(package_inputs), code);
    ++rejected;
  };

  auto input = baseline(); input.schema_version = 99;
  reject(input, packages(), ContractErrorCode::UnsupportedSchema);
  input = baseline(); input.go_version = "go1.25";
  reject(input, packages(), ContractErrorCode::InvalidBaseline);
  input = baseline(); input.go_revision = "not-a-revision";
  reject(input, packages(), ContractErrorCode::InvalidBaseline);
  input = baseline(); input.target = "darwin/amd64";
  reject(input, packages(), ContractErrorCode::InvalidBaseline);
  input = baseline(); input.union_digest = "ABC";
  reject(input, packages(), ContractErrorCode::InvalidDigest);

  auto values = packages(); values[0].import_path = "../unsafe";
  reject(baseline(), values, ContractErrorCode::InvalidPackage);
  values = packages(); values[0].selected_cgo_disabled = false;
  values[0].selected_cgo_enabled = false;
  reject(baseline(), values, ContractErrorCode::InvalidPackage);
  values = packages(); values.push_back(values.front());
  input = baseline(); ++input.union_packages; ++input.cgo_disabled_packages;
  ++input.cgo_enabled_packages; ++input.public_api_packages;
  ++input.required_api_records;
  reject(input, values, ContractErrorCode::DuplicatePackage);
  values = packages(); values[0].go_files[0] = "../unsafe.go";
  reject(baseline(), values, ContractErrorCode::InvalidSource);
  values = packages(); values[2].go_files.push_back(values[2].go_files.front());
  reject(baseline(), values, ContractErrorCode::InvalidSource);
  values = packages(); values[2].dependencies.push_back("../escape");
  reject(baseline(), values, ContractErrorCode::UnknownDependency);
  values = packages(); values[2].dependencies.push_back("internal/abi");
  reject(baseline(), values, ContractErrorCode::UnknownDependency);
  values = packages(); values[2].dependencies = {"not/in/inventory"};
  reject(baseline(), values, ContractErrorCode::UnknownDependency);
  values = packages(); values[1].providers[0].kind = static_cast<ProviderKind>(255);
  reject(baseline(), values, ContractErrorCode::InvalidProvider);
  values = packages(); values[1].providers[0].owner.clear();
  reject(baseline(), values, ContractErrorCode::InvalidProvider);
  values = packages(); values[1].providers[0].rerun_packages.push_back("internal/abi");
  reject(baseline(), values, ContractErrorCode::InvalidProvider);
  values = packages(); values[2].required_api_digest = "bad";
  reject(baseline(), values, ContractErrorCode::InvalidDigest);
  input = baseline(); ++input.union_packages;
  reject(input, packages(), ContractErrorCode::CountMismatch);
  input = baseline(); --input.cgo_disabled_packages;
  reject(input, packages(), ContractErrorCode::CountMismatch);
  input = baseline(); --input.public_api_packages;
  reject(input, packages(), ContractErrorCode::CountMismatch);
  input = baseline(); --input.required_api_records;
  reject(input, packages(), ContractErrorCode::CountMismatch);

  auto inventory = validInventory();
  std::vector<BootstrapPackageInput> nodes = {
      {"unsafe", BootstrapStage::Builtin, {}},
      {"internal/abi", BootstrapStage::InternalABI, {"unsafe"}},
      {"errors", BootstrapStage::PortableLeaf, {"internal/abi"}},
  };
  expectBootstrapFailure(inventory, 99, nodes, ContractErrorCode::UnsupportedSchema); ++rejected;
  auto bad_nodes = nodes; bad_nodes[0].import_path = "missing";
  expectBootstrapFailure(inventory, 0, bad_nodes, ContractErrorCode::InvalidPackage); ++rejected;
  bad_nodes = nodes; bad_nodes.push_back(bad_nodes.front());
  expectBootstrapFailure(inventory, 0, bad_nodes, ContractErrorCode::InvalidPackage); ++rejected;
  bad_nodes = nodes; bad_nodes[2].dependencies.push_back("internal/abi");
  expectBootstrapFailure(inventory, 0, bad_nodes, ContractErrorCode::UnknownDependency); ++rejected;
  bad_nodes = nodes; bad_nodes[2].dependencies = {"missing"};
  expectBootstrapFailure(inventory, 0, bad_nodes, ContractErrorCode::UnknownDependency); ++rejected;
  bad_nodes = nodes; bad_nodes[0].dependencies = {"errors"};
  expectBootstrapFailure(inventory, 0, bad_nodes, ContractErrorCode::StageViolation); ++rejected;
  bad_nodes = nodes; bad_nodes[1].dependencies = {"errors"};
  bad_nodes[2].dependencies = {"internal/abi"};
  bad_nodes[1].stage = BootstrapStage::PortableLeaf;
  expectBootstrapFailure(inventory, 0, bad_nodes, ContractErrorCode::BootstrapCycle); ++rejected;
  return rejected;
}

} // namespace

int main() {
  positive();
  const unsigned rejected = negative();
  require(rejected == 28, "unexpected negative mutation count");
  std::cout << "PASS Book 10 slice 00 contract: inventory/provider/bootstrap canonical, "
            << rejected << " invalid mutations rejected\n";
  return 0;
}
