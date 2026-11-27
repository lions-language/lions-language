// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Stdlib/SDK.h"

#include "lions/Build/ActionIdentity.h"
#include "lions/Build/BuildContract.h"
#include "lions/Build/CommandWorkflow.h"
#include "lions/Build/LocalBuild.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <unistd.h>

namespace lions::stdlib {
namespace {

namespace build = lions::build;

template <typename Value>
Result<Value, SDKError> failure(SDKErrorCode code, std::string stable_code,
                                std::string message) {
  return Result<Value, SDKError>::failure(
      SDKError{code, std::move(stable_code), std::move(message)});
}

std::optional<std::string> readText(const std::filesystem::path &path,
                                    std::uintmax_t maximum = 64U * 1024U * 1024U) {
  std::error_code error;
  const std::uintmax_t size = std::filesystem::file_size(path, error);
  if (error || size > maximum) {
    return std::nullopt;
  }
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  std::string result(static_cast<std::size_t>(size), '\0');
  if (!result.empty()) {
    input.read(&result[0], static_cast<std::streamsize>(result.size()));
  }
  if (!input || input.peek() != std::ifstream::traits_type::eof()) {
    return std::nullopt;
  }
  return result;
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

std::string digest(std::string_view bytes) {
  const auto hashed = llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(
      reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()));
  return hexadecimal(hashed);
}

std::optional<std::string> fileDigest(const std::filesystem::path &path) {
  auto bytes = readText(path, 512U * 1024U * 1024U);
  return bytes ? std::optional<std::string>(digest(*bytes)) : std::nullopt;
}

bool hasPrefix(std::string_view value, std::string_view prefix) {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

struct SourceRecord final {
  std::string path;
  std::string sha256;
  std::vector<std::string> selections;
};

struct PackageRecord final {
  std::string import_path;
  std::vector<std::string> go_files;
  std::vector<std::string> normal_dependencies;
  std::vector<SourceRecord> sources;
  std::size_t provider_count = 0;
};

struct InventoryRecord final {
  std::string packages_digest;
  std::string go_revision;
  std::string target;
  std::map<std::string, PackageRecord, std::less<>> packages;
};

Result<InventoryRecord, SDKError> readInventory(const std::filesystem::path &path) {
  auto text = readText(path, 32U * 1024U * 1024U);
  if (!text) {
    return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                    "LION-STDLIB-INVENTORY-READ",
                                    "cannot read bounded Book 10 inventory");
  }
  auto parsed = llvm::json::parse(*text);
  if (!parsed) {
    return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                    "LION-STDLIB-INVENTORY-JSON",
                                    "Book 10 inventory is not valid JSON");
  }
  llvm::json::Object *root = parsed->getAsObject();
  if (root == nullptr || root->getInteger("schema_version") != 1 ||
      root->getString("id") != "book-10-go1.24.6-linux-amd64-inventory-v1") {
    return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                    "LION-STDLIB-INVENTORY-SCHEMA",
                                    "Book 10 inventory schema or identity is unsupported");
  }
  const llvm::json::Object *baseline = root->getObject("baseline");
  const llvm::json::Object *standard = root->getObject("standard_library");
  const llvm::json::Object *api = root->getObject("public_api");
  const llvm::json::Array *packages = root->getArray("packages");
  const auto packages_digest = root->getString("packages_digest");
  if (baseline == nullptr || standard == nullptr || api == nullptr || packages == nullptr ||
      !packages_digest ||
      *packages_digest != "32195b9389b3c4cbe7456d69c8f205add557bffb180cb3fd4799692cb12198b3" ||
      baseline->getString("go_version") != "go1.24.6" ||
      baseline->getString("go_revision") !=
          "7f36edc26d4e3becb6d9c9008ff00f260bb19055" ||
      baseline->getString("target") != "linux/amd64" ||
      standard->getInteger("cgo_disabled_packages") != 344 ||
      standard->getInteger("cgo_enabled_packages") != 345 ||
      standard->getInteger("union_packages") != 345 || api->getInteger("packages") != 169 ||
      standard->getString("union_digest") !=
          "93197dfcedccdc0fa30431ff4f322a1c73d3bd743c85436e6a38a3bca4bbe8e5" ||
      api->getInteger("required_records") != 18911 ||
      api->getString("required_records_digest") !=
          "e8c09bc020ba7dc8f12899e52d0c7d26304007dd79bf1f8d3256ba9b09a1df29" ||
      packages->size() != 345) {
    return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                    "LION-STDLIB-INVENTORY-BASELINE",
                                    "Book 10 inventory does not match the locked package/API baseline");
  }
  InventoryRecord result;
  result.packages_digest = packages_digest->str();
  result.go_revision = baseline->getString("go_revision")->str();
  result.target = baseline->getString("target")->str();
  for (const llvm::json::Value &value : *packages) {
    const llvm::json::Object *object = value.getAsObject();
    const llvm::json::Array *go_files = object == nullptr ? nullptr : object->getArray("go_files");
    const llvm::json::Array *dependencies =
        object == nullptr ? nullptr : object->getArray("normal_dependencies");
    const llvm::json::Array *sources =
        object == nullptr ? nullptr : object->getArray("source_records");
    const llvm::json::Array *providers =
        object == nullptr ? nullptr : object->getArray("providers");
    const auto import_path = object == nullptr ? std::optional<llvm::StringRef>{}
                                               : object->getString("import_path");
    if (!import_path || import_path->empty() || go_files == nullptr || dependencies == nullptr ||
        sources == nullptr || providers == nullptr) {
      return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                      "LION-STDLIB-INVENTORY-PACKAGE",
                                      "Book 10 inventory contains a malformed package record");
    }
    PackageRecord package;
    package.import_path = import_path->str();
    package.provider_count = providers->size();
    for (const llvm::json::Value &file : *go_files) {
      const auto path_value = file.getAsString();
      if (!path_value) {
        return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                        "LION-STDLIB-INVENTORY-GO-FILE",
                                        "stdlib go_files contains a non-string entry");
      }
      package.go_files.push_back(path_value->str());
    }
    for (const llvm::json::Value &dependency : *dependencies) {
      const auto dependency_value = dependency.getAsString();
      if (!dependency_value) {
        return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                        "LION-STDLIB-INVENTORY-DEPENDENCY",
                                        "stdlib dependency contains a non-string entry");
      }
      package.normal_dependencies.push_back(dependency_value->str());
    }
    for (const llvm::json::Value &source_value : *sources) {
      const llvm::json::Object *source_object = source_value.getAsObject();
      const auto source_path = source_object == nullptr
                                   ? std::optional<llvm::StringRef>{}
                                   : source_object->getString("path");
      const auto source_digest = source_object == nullptr
                                     ? std::optional<llvm::StringRef>{}
                                     : source_object->getString("sha256");
      const llvm::json::Array *selections =
          source_object == nullptr ? nullptr : source_object->getArray("selections");
      if (!source_path || !source_digest || selections == nullptr ||
          !build::Digest256::create(source_digest->str())) {
        return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                        "LION-STDLIB-INVENTORY-SOURCE",
                                        "stdlib source record is malformed");
      }
      SourceRecord source{source_path->str(), source_digest->str(), {}};
      for (const llvm::json::Value &selection : *selections) {
        const auto selection_value = selection.getAsString();
        if (!selection_value) {
          return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                          "LION-STDLIB-INVENTORY-SELECTION",
                                          "stdlib source selection is not a string");
        }
        source.selections.push_back(selection_value->str());
      }
      package.sources.push_back(std::move(source));
    }
    if (!std::is_sorted(package.go_files.begin(), package.go_files.end()) ||
        !std::is_sorted(package.normal_dependencies.begin(),
                        package.normal_dependencies.end()) ||
        !result.packages.emplace(package.import_path, std::move(package)).second) {
      return failure<InventoryRecord>(SDKErrorCode::InventoryInvalid,
                                      "LION-STDLIB-INVENTORY-CANONICAL",
                                      "stdlib package inventory is not canonical");
    }
  }
  return Result<InventoryRecord, SDKError>::success(std::move(result));
}

std::optional<std::filesystem::path>
temporarySibling(const std::filesystem::path &output) {
  const auto parent = output.parent_path().empty() ? std::filesystem::path(".")
                                                   : output.parent_path();
  std::error_code error;
  std::filesystem::create_directories(parent, error);
  if (error) {
    return std::nullopt;
  }
  std::string pattern = (parent / (output.filename().string() + ".tmp-XXXXXX")).string();
  std::vector<char> bytes(pattern.begin(), pattern.end());
  bytes.push_back('\0');
  return ::mkdtemp(bytes.data()) == nullptr
             ? std::nullopt
             : std::optional<std::filesystem::path>(bytes.data());
}

class TemporaryTree final {
public:
  explicit TemporaryTree(std::filesystem::path path) : path_(std::move(path)) {}
  ~TemporaryTree() {
    if (!committed_) {
      std::error_code error;
      std::filesystem::remove_all(path_, error);
    }
  }
  const std::filesystem::path &path() const noexcept { return path_; }
  void commit() noexcept { committed_ = true; }

private:
  std::filesystem::path path_;
  bool committed_ = false;
};

bool writeText(const std::filesystem::path &path, std::string_view text) {
  std::error_code error;
  std::filesystem::create_directories(path.parent_path(), error);
  if (error) {
    return false;
  }
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(text.data(), static_cast<std::streamsize>(text.size()));
  output.flush();
  return static_cast<bool>(output);
}

} // namespace

Result<SDKBootstrapResult, SDKError>
FoundationSDKBootstrap::execute(SDKBootstrapOptions options,
                                std::ostream &diagnostic_output) {
  if (options.schema_version != sdkBootstrapSchemaVersion) {
    return failure<SDKBootstrapResult>(SDKErrorCode::UnsupportedSchema,
                                       "LION-STDLIB-SDK-SCHEMA",
                                       "unsupported stdlib SDK bootstrap schema");
  }
  if (options.inventory_path.empty() || options.go_source_root.empty() ||
      options.output_sdk.empty() || options.linker.empty() || options.timeout_seconds == 0) {
    return failure<SDKBootstrapResult>(SDKErrorCode::InvalidInput,
                                       "LION-STDLIB-SDK-INPUT",
                                       "stdlib SDK bootstrap input is incomplete");
  }
  std::error_code error;
  const auto go_root = std::filesystem::weakly_canonical(options.go_source_root, error);
  if (error || !std::filesystem::is_directory(go_root / "src", error) || error ||
      std::filesystem::exists(options.output_sdk, error) || error) {
    return failure<SDKBootstrapResult>(SDKErrorCode::InvalidInput,
                                       "LION-STDLIB-SDK-PATH",
                                       "Go source root is invalid or SDK output already exists");
  }
  auto version = readText(go_root / "VERSION", 4096);
  if (!version || !hasPrefix(*version, "go1.24.6\n")) {
    return failure<SDKBootstrapResult>(SDKErrorCode::SourceMismatch,
                                       "LION-STDLIB-SDK-GO-VERSION",
                                       "Go source VERSION is not the locked go1.24.6 baseline");
  }
  auto inventory = readInventory(options.inventory_path);
  if (!inventory) {
    return Result<SDKBootstrapResult, SDKError>::failure(std::move(inventory).error());
  }
  static const std::vector<std::string> sdk_packages = {
      "unsafe", "internal/goarch", "internal/goos", "internal/goexperiment",
      "internal/goversion", "internal/unsafeheader", "container/list", "encoding",
      "internal/byteorder", "internal/coverage", "internal/coverage/calloc",
      "internal/coverage/rtcov", "internal/coverage/uleb128", "internal/asan",
      "internal/msan", "internal/godebugs", "internal/itoa", "internal/profilerecord",
      "internal/runtime/math"};
  std::set<std::string, std::less<>> available;
  for (const std::string &name : sdk_packages) {
    const auto found = inventory.value().packages.find(name);
    const bool dependencies_available =
        found != inventory.value().packages.end() &&
        std::all_of(found->second.normal_dependencies.begin(),
                    found->second.normal_dependencies.end(),
                    [&](const std::string &dependency) {
                      return available.find(dependency) != available.end();
                    });
    const bool expected_providers =
        found != inventory.value().packages.end() && found->second.provider_count == 0;
    if (found == inventory.value().packages.end() || !dependencies_available ||
        !expected_providers || found->second.go_files.empty()) {
      return failure<SDKBootstrapResult>(SDKErrorCode::ProviderUnavailable,
                                         "LION-STDLIB-SDK-FOUNDATION",
                                         "SDK package is missing, has an unavailable dependency, or requires a provider: " + name);
    }
    available.insert(name);
  }
  auto temporary = temporarySibling(options.output_sdk);
  if (!temporary) {
    return failure<SDKBootstrapResult>(SDKErrorCode::PublicationFailed,
                                       "LION-STDLIB-SDK-TEMP",
                                       "cannot allocate SDK publication directory");
  }
  TemporaryTree tree(*temporary);
  const auto source_root = tree.path() / "src";
  const auto archive_root = tree.path() / "archives";
  const auto cache_root = tree.path() / ".cache";
  SDKBootstrapResult result;
  result.inventory_digest = inventory.value().packages_digest;
  result.go_revision = inventory.value().go_revision;
  result.target = inventory.value().target;

  for (const std::string &name : sdk_packages) {
    const PackageRecord &package = inventory.value().packages.at(name);
    std::map<std::string, const SourceRecord *, std::less<>> records;
    for (const SourceRecord &source : package.sources) {
      records.emplace(source.path, &source);
    }
    SDKPackageEvidence evidence;
    evidence.import_path = name;
    for (const std::string &source : package.go_files) {
      const auto record = records.find(source);
      if (record == records.end() || !hasPrefix(source, "src/" + name + "/")) {
        return failure<SDKBootstrapResult>(SDKErrorCode::InventoryInvalid,
                                           "LION-STDLIB-SDK-SOURCE-RECORD",
                                           "SDK source is absent from its digest ledger");
      }
      const auto actual_digest = fileDigest(go_root / source);
      if (!actual_digest || *actual_digest != record->second->sha256) {
        return failure<SDKBootstrapResult>(SDKErrorCode::SourceMismatch,
                                           "LION-STDLIB-SDK-SOURCE-DIGEST",
                                           "foundation source digest mismatch: " + source);
      }
      const auto relative = std::filesystem::path(source).lexically_relative("src");
      const auto destination = source_root / relative;
      std::filesystem::create_directories(destination.parent_path(), error);
      if (error || !std::filesystem::copy_file(go_root / source, destination,
                                               std::filesystem::copy_options::none, error) ||
          error) {
        return failure<SDKBootstrapResult>(SDKErrorCode::PublicationFailed,
                                           "LION-STDLIB-SDK-STAGE-SOURCE",
                                           "cannot stage locked SDK source");
      }
      evidence.sources.push_back(source);
    }
    result.packages.push_back(std::move(evidence));
  }

  auto context = build::BuildContext::create(
      {build::persistentIdentitySchemaVersion, "linux", "amd64", "go1.24", "lions",
       {"goexperiment.aliastypeparams", "goexperiment.coverageredesign",
        "goexperiment.regabiargs", "goexperiment.regabiwrappers",
        "goexperiment.spinbitmutex", "goexperiment.swissmap",
        "goexperiment.synchashtriemap"},
       false, "x86_64-unknown-linux-gnu", "release"});
  if (!context) {
    return failure<SDKBootstrapResult>(SDKErrorCode::BuildFailed,
                                       "LION-STDLIB-SDK-CONTEXT", context.error().message);
  }
  for (SDKPackageEvidence &evidence : result.packages) {
    auto plan = build::PackageCommandPlan::loadStandardLibrary(
        {build::commandWorkflowSchemaVersion, source_root, evidence.import_path,
         inventory.value().packages_digest, context.value(), build::PackageVariant::Normal});
    if (!plan) {
      return failure<SDKBootstrapResult>(SDKErrorCode::BuildFailed,
                                         "LION-STDLIB-SDK-PLAN",
                                         plan.error().stable_code + ": " + plan.error().message);
    }
    std::vector<std::string> expected_sources;
    const std::string package_prefix = "src/" + evidence.import_path + "/";
    for (const std::string &source : evidence.sources) {
      if (!hasPrefix(source, package_prefix)) {
        return failure<SDKBootstrapResult>(SDKErrorCode::InventoryInvalid,
                                           "LION-STDLIB-SDK-SOURCE-PREFIX",
                                           "SDK source is outside its package directory");
      }
      expected_sources.push_back(source.substr(package_prefix.size()));
    }
    std::vector<std::string> selected_sources;
    for (const auto &source : plan.value().sources()) {
      selected_sources.push_back(source.relative_path);
    }
    std::sort(expected_sources.begin(), expected_sources.end());
    std::sort(selected_sources.begin(), selected_sources.end());
    if (selected_sources != expected_sources) {
      return failure<SDKBootstrapResult>(SDKErrorCode::SourceMismatch,
                                         "LION-STDLIB-SDK-SELECTION",
                                         "Lions source selection differs from the locked Go inventory: " + evidence.import_path);
    }
    build::LocalBuildOptions build_options;
    build_options.cache_directory = cache_root;
    build_options.output_path = archive_root / (evidence.import_path + ".lia");
    build_options.linker = options.linker;
    build_options.optimization = lions::frontend::OptimizationLevel::O2;
    build_options.timeout_seconds = options.timeout_seconds;
    auto built = build::LocalProductionBuild::execute(
        plan.value(), std::move(build_options), diagnostic_output);
    if (!built) {
      return failure<SDKBootstrapResult>(SDKErrorCode::BuildFailed,
                                         "LION-STDLIB-SDK-BUILD",
                                         built.error().stable_code + ": " + built.error().message);
    }
    const auto package = std::find_if(
        built.value().packages.begin(), built.value().packages.end(),
        [&](const auto &item) { return item.import_path == evidence.import_path; });
    if (package == built.value().packages.end()) {
      return failure<SDKBootstrapResult>(SDKErrorCode::BuildFailed,
                                         "LION-STDLIB-SDK-EVIDENCE",
                                         "SDK build returned no package evidence");
    }
    evidence.action_id = package->action_id;
    evidence.export_abi_digest = package->export_abi_digest;
    evidence.archive_digest = package->archive_content_digest;
    evidence.object_digest = package->object_content_digest;
    evidence.cache_state = package->cache_state;
  }

  std::filesystem::remove_all(cache_root, error);
  if (error) {
    return failure<SDKBootstrapResult>(SDKErrorCode::PublicationFailed,
                                       "LION-STDLIB-SDK-CACHE-CLEANUP",
                                       "cannot remove transient SDK build cache");
  }
  llvm::json::Array package_values;
  for (const SDKPackageEvidence &package : result.packages) {
    llvm::json::Array sources;
    for (const auto &source : package.sources) {
      sources.push_back(source);
    }
    package_values.push_back(llvm::json::Object{
        {"import_path", package.import_path},
        {"stage", package.import_path == "unsafe"
                      ? "builtin"
                  : package.import_path == "container/list" ||
                            package.import_path == "encoding" ||
                            package.import_path == "internal/byteorder" ||
                            package.import_path == "internal/coverage" ||
                            package.import_path == "internal/coverage/calloc" ||
                            package.import_path == "internal/coverage/rtcov" ||
                            package.import_path == "internal/coverage/uleb128" ||
                            package.import_path == "internal/asan" ||
                            package.import_path == "internal/msan" ||
                            package.import_path == "internal/godebugs" ||
                            package.import_path == "internal/itoa" ||
                            package.import_path == "internal/profilerecord"
                        ? "portable-leaf"
                        : "internal-abi"},
        {"sources", std::move(sources)},
        {"action_id", package.action_id},
        {"export_abi_digest", package.export_abi_digest},
        {"archive_digest", package.archive_digest},
        {"object_digest", package.object_digest},
        {"cache_state", package.cache_state},
    });
  }
  llvm::json::Object manifest{
      {"schema_version", 1},
      {"id", "lions-go1.24.6-linux-amd64-sdk-v1"},
      {"go_revision", result.go_revision},
      {"target", result.target},
      {"inventory_digest", result.inventory_digest},
      {"packages", std::move(package_values)},
  };
  std::string manifest_text;
  {
    llvm::raw_string_ostream stream(manifest_text);
    llvm::json::OStream json(stream, 2);
    json.value(llvm::json::Value(std::move(manifest)));
    json.flush();
    stream << '\n';
  }
  if (!writeText(tree.path() / "manifest.json", manifest_text)) {
    return failure<SDKBootstrapResult>(SDKErrorCode::PublicationFailed,
                                       "LION-STDLIB-SDK-MANIFEST",
                                       "cannot write SDK manifest");
  }
  result.manifest_digest = digest(manifest_text);
  result.manifest_path = options.output_sdk / "manifest.json";
  std::filesystem::rename(tree.path(), options.output_sdk, error);
  if (error) {
    return failure<SDKBootstrapResult>(SDKErrorCode::PublicationFailed,
                                       "LION-STDLIB-SDK-PUBLISH",
                                       "cannot atomically publish SDK: " + error.message());
  }
  tree.commit();
  return Result<SDKBootstrapResult, SDKError>::success(std::move(result));
}

} // namespace lions::stdlib
