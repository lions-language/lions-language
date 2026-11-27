// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/LocalBuild.h"

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Basic/TextDiagnostic.h"
#include "lions/Basic/Version.h"
#include "lions/Build/ActionIdentity.h"
#include "lions/Build/LinkUnit.h"
#include "lions/Build/LionsArchive.h"
#include "lions/Build/PackagePlanning.h"
#include "lions/Frontend/ExportMetadata.h"
#include "lions/Frontend/PackageCompilation.h"
#include "lions/Frontend/PackageExport.h"
#include "lions/Frontend/SourcePackageLoader.h"

#include "llvm/Support/Program.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace lions::build {
namespace {

namespace frontend = lions::frontend;

template <typename Value>
Result<Value, LocalBuildError> failure(LocalBuildErrorCode code, std::string stable_code,
                                       std::string message) {
  return Result<Value, LocalBuildError>::failure(
      LocalBuildError{code, std::move(stable_code), std::move(message)});
}

std::string digest(ArrayRef<std::uint8_t> bytes) {
  return contentIdentity(bytes).hexadecimal();
}

std::string digest(std::string_view bytes) {
  return digest(ArrayRef<std::uint8_t>(reinterpret_cast<const std::uint8_t *>(bytes.data()),
                                       bytes.size()));
}

std::optional<std::vector<std::uint8_t>> readBinary(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) {
    return std::nullopt;
  }
  const std::streamoff size = input.tellg();
  if (size < 0 || static_cast<std::uint64_t>(size) > 512U * 1024U * 1024U) {
    return std::nullopt;
  }
  input.seekg(0);
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  if (!bytes.empty()) {
    input.read(reinterpret_cast<char *>(bytes.data()), size);
  }
  return input ? std::optional<std::vector<std::uint8_t>>(std::move(bytes)) : std::nullopt;
}

std::optional<std::filesystem::path> temporaryFile(std::string_view prefix) {
  std::string pattern = std::filesystem::temp_directory_path().generic_string() + "/" +
                        std::string(prefix) + "-XXXXXX";
  std::vector<char> bytes(pattern.begin(), pattern.end());
  bytes.push_back('\0');
  const int descriptor = ::mkstemp(bytes.data());
  if (descriptor < 0) {
    return std::nullopt;
  }
  const bool closed = ::close(descriptor) == 0;
  std::error_code error;
  std::filesystem::remove(bytes.data(), error);
  return closed ? std::optional<std::filesystem::path>(bytes.data()) : std::nullopt;
}

std::optional<std::filesystem::path> temporaryDirectory(std::string_view prefix) {
  std::string pattern = std::filesystem::temp_directory_path().generic_string() + "/" +
                        std::string(prefix) + "-XXXXXX";
  std::vector<char> bytes(pattern.begin(), pattern.end());
  bytes.push_back('\0');
  return ::mkdtemp(bytes.data()) == nullptr
             ? std::nullopt
             : std::optional<std::filesystem::path>(bytes.data());
}

bool publishBytes(const std::filesystem::path &path, ArrayRef<std::uint8_t> bytes,
                  bool executable = false) {
  std::error_code error;
  const auto parent = path.parent_path().empty() ? std::filesystem::path(".") : path.parent_path();
  std::filesystem::create_directories(parent, error);
  if (error) {
    return false;
  }
  std::string pattern = path.string() + ".tmp-XXXXXX";
  std::vector<char> name(pattern.begin(), pattern.end());
  name.push_back('\0');
  const int descriptor = ::mkstemp(name.data());
  if (descriptor < 0) {
    return false;
  }
  bool ok = true;
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const ssize_t written = ::write(descriptor, bytes.data() + offset, bytes.size() - offset);
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      ok = false;
      break;
    }
    offset += static_cast<std::size_t>(written);
  }
  if (ok && executable && ::fchmod(descriptor, 0755) != 0) {
    ok = false;
  }
  if (ok && ::fsync(descriptor) != 0) {
    ok = false;
  }
  if (::close(descriptor) != 0) {
    ok = false;
  }
  if (ok && ::rename(name.data(), path.c_str()) != 0) {
    ok = false;
  }
  if (!ok) {
    std::filesystem::remove(name.data(), error);
  }
  return ok;
}

bool validDigest(std::string_view value) noexcept {
  return value.size() == 64 &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
         });
}

struct ToolFileSnapshot final {
  std::uint64_t device = 0;
  std::uint64_t inode = 0;
  std::uint64_t size = 0;
  std::int64_t modified_seconds = 0;
  std::int64_t modified_nanoseconds = 0;
  std::int64_t changed_seconds = 0;
  std::int64_t changed_nanoseconds = 0;

  friend bool operator==(const ToolFileSnapshot &, const ToolFileSnapshot &) noexcept = default;
};

std::optional<ToolFileSnapshot> toolFileSnapshot(const std::filesystem::path &path) noexcept {
  struct stat status {};
  if (::stat(path.c_str(), &status) != 0 || status.st_size < 0 || !S_ISREG(status.st_mode)) {
    return std::nullopt;
  }
  return ToolFileSnapshot{
      static_cast<std::uint64_t>(status.st_dev),
      static_cast<std::uint64_t>(status.st_ino),
      static_cast<std::uint64_t>(status.st_size),
      static_cast<std::int64_t>(status.st_mtim.tv_sec),
      static_cast<std::int64_t>(status.st_mtim.tv_nsec),
      static_cast<std::int64_t>(status.st_ctim.tv_sec),
      static_cast<std::int64_t>(status.st_ctim.tv_nsec),
  };
}

std::string toolSnapshotKey(const ToolFileSnapshot &snapshot) {
  std::ostringstream stream;
  stream << "lions-tool-digest-memo-v0\n"
         << snapshot.device << '\n' << snapshot.inode << '\n' << snapshot.size << '\n'
         << snapshot.modified_seconds << '\n' << snapshot.modified_nanoseconds << '\n'
         << snapshot.changed_seconds << '\n' << snapshot.changed_nanoseconds << '\n';
  return digest(stream.str());
}

std::optional<std::string> memoizedToolDigest(const std::filesystem::path &cache_directory,
                                              const std::filesystem::path &tool) {
  for (unsigned attempt = 0; attempt < 2; ++attempt) {
    const auto before = toolFileSnapshot(tool);
    if (!before) {
      return std::nullopt;
    }
    const std::string key = toolSnapshotKey(*before);
    const std::filesystem::path memo = cache_directory / "v0" / "tool-digests" /
                                       key.substr(0, 2) / (key + ".memo");
    if (auto bytes = readBinary(memo); bytes && bytes->size() <= 256) {
      const std::string encoded(bytes->begin(), bytes->end());
      std::istringstream input(encoded);
      std::string magic;
      std::string stored_key;
      std::string stored_digest;
      std::string stored_check;
      std::string trailing;
      if (std::getline(input, magic) && std::getline(input, stored_key) &&
          std::getline(input, stored_digest) && std::getline(input, stored_check) &&
          !std::getline(input, trailing) && magic == "LIONTOOLMEMO-v0" && stored_key == key &&
          validDigest(stored_digest) && validDigest(stored_check) &&
          stored_check == digest("lions-tool-digest-check-v0\n" + stored_key + "\n" +
                                 stored_digest + "\n") &&
          toolFileSnapshot(tool) == before) {
        return stored_digest;
      }
    }
    auto tool_bytes = readBinary(tool);
    const auto after = toolFileSnapshot(tool);
    if (!tool_bytes || !after) {
      return std::nullopt;
    }
    if (*before != *after) {
      continue;
    }
    const std::string tool_digest =
        digest(ArrayRef<std::uint8_t>(tool_bytes->data(), tool_bytes->size()));
    const std::string check = digest("lions-tool-digest-check-v0\n" + key + "\n" +
                                     tool_digest + "\n");
    const std::string encoded =
        "LIONTOOLMEMO-v0\n" + key + "\n" + tool_digest + "\n" + check + "\n";
    const std::vector<std::uint8_t> encoded_bytes(encoded.begin(), encoded.end());
    static_cast<void>(publishBytes(
        memo, ArrayRef<std::uint8_t>(encoded_bytes.data(), encoded_bytes.size())));
    return tool_digest;
  }
  return std::nullopt;
}

std::string cacheStateName(CacheComputeState state) {
  switch (state) {
  case CacheComputeState::Hit: return "hit";
  case CacheComputeState::ExecutedStored: return "executed-stored";
  case CacheComputeState::ExecutedUncached: return "executed-uncached";
  case CacheComputeState::RecoveredCorruption: return "recovered-corruption";
  }
  return "unknown";
}

const GraphNodeInput *nodeFor(const PackageGraph &graph, std::string_view identity) {
  const auto found = std::lower_bound(
      graph.nodes().begin(), graph.nodes().end(), identity,
      [](const GraphNodeInput &node, std::string_view key) { return node.identity < key; });
  return found == graph.nodes().end() || found->identity != identity ? nullptr : &*found;
}

const ArchiveMember *memberFor(const DecodedLionsArchive &archive, ArchiveMemberKind kind) {
  const auto found = std::find_if(archive.model.members.begin(), archive.model.members.end(),
                                  [&](const ArchiveMember &member) {
                                    return member.kind == kind;
                                  });
  return found == archive.model.members.end() ? nullptr : &*found;
}

struct BuiltArtifact final {
  DecodedLionsArchive archive;
  frontend::DecodedExportMetadata metadata;
  frontend::LoadedSourcePackagePtr source_package;
  std::vector<std::uint8_t> archive_bytes;
};

std::vector<frontend::ExportDependencyRecord>
exportDependencies(const GraphNodeInput &node,
                   const std::map<std::string, BuiltArtifact, std::less<>> &built) {
  std::vector<frontend::ExportDependencyRecord> result;
  for (const std::string &identity : node.dependencies) {
    const auto dependency = built.find(identity);
    if (dependency != built.end()) {
      result.push_back({identity, dependency->second.archive.model.export_abi_digest});
    }
  }
  return result;
}

std::vector<ArchiveDependencyRecord>
archiveDependencies(const GraphNodeInput &node,
                    const std::map<std::string, BuiltArtifact, std::less<>> &built) {
  std::vector<ArchiveDependencyRecord> result;
  for (const std::string &identity : node.dependencies) {
    const auto dependency = built.find(identity);
    if (dependency != built.end()) {
      result.push_back({identity, dependency->second.archive.model.export_abi_digest});
    }
  }
  return result;
}

std::vector<std::string> initializerSymbols(const PackageBuildPlan &plan) {
  std::map<std::string, std::string, std::less<>> imports;
  for (const PlannedPackageNode &node : plan.nodes()) {
    imports.emplace(node.identity, node.import_path);
  }
  std::vector<std::string> result;
  for (const InitStep &step : plan.initializationSteps()) {
    if (step.kind != InitStepKind::Function) {
      continue;
    }
    const auto package = imports.find(step.package_identity);
    if (package != imports.end()) {
      result.push_back(package->second + ".init$" + step.relative_file + "$" +
                       std::to_string(step.ordinal));
    }
  }
  return result;
}

} // namespace

Result<LocalBuildResult, LocalBuildError>
LocalProductionBuild::execute(const PackageCommandPlan &root, LocalBuildOptions options,
                              std::ostream &diagnostic_output) {
  if (options.schema_version != localBuildSchemaVersion || options.cache_directory.empty() ||
      options.linker.empty() || options.timeout_seconds == 0 ||
      root.identity().variant() != PackageVariant::Normal) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::InvalidInput,
                                     "LION-LOCAL-BUILD-INPUT",
                                     "local production build input is incomplete");
  }

  auto directories = discoverPackageDirectories(root.moduleRoot(), "./...");
  if (!directories) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                     "LION-LOCAL-BUILD-DISCOVERY",
                                     directories.error().message);
  }
  std::map<std::string, PackageCommandPlan, std::less<>> plans;
  for (const std::filesystem::path &directory : directories.value()) {
    Result<PackageCommandPlan, CommandWorkflowError> package =
        root.standardLibrary()
            ? PackageCommandPlan::loadStandardLibrary(
                  {commandWorkflowSchemaVersion, root.moduleRoot(),
                   directory.lexically_relative(root.moduleRoot()).generic_string(),
                   root.manifest().content_digest, root.context(), PackageVariant::Normal,
                   root.allowsDeferredProvidersForProbe()})
            : PackageCommandPlan::load(
                  {commandWorkflowSchemaVersion, directory, root.context(),
                   PackageVariant::Normal});
    if (!package) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                       "LION-LOCAL-BUILD-PACKAGE",
                                       package.error().message);
    }
    if (package.value().moduleRoot() != root.moduleRoot() ||
        package.value().manifest().module_path != root.manifest().module_path) {
      continue;
    }
    const std::string identity = package.value().identity().canonical();
    if (!plans.emplace(identity, std::move(package).value()).second) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                       "LION-LOCAL-BUILD-DUPLICATE",
                                       "local package discovery produced a duplicate identity");
    }
  }
  if (plans.find(root.identity().canonical()) == plans.end()) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                     "LION-LOCAL-BUILD-ROOT",
                                     "root package is absent from local module discovery");
  }

  SelectedPackageSourceProvider provider;
  for (const auto &[identity, package] : plans) {
    (void)identity;
    auto added = provider.addPackage(package.importPath(), package.identity(), package.selection(),
                                     package.entries());
    if (!added) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                       "LION-LOCAL-BUILD-PROVIDER", added.error().message);
    }
  }

  SourceManager sources;
  TextDiagnosticConsumer consumer(diagnostic_output, {});
  DiagnosticEngine diagnostics(sources, consumer);
  frontend::SourcePackageLoader loader(sources, diagnostics, provider);
  auto loaded_root = loader.load(root.importPath());
  if (!loaded_root) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                     "LION-LOCAL-BUILD-LOAD", loaded_root.error().message);
  }
  auto package_plan = PackageBuildPlan::create(loaded_root.value(), provider, sources);
  if (!package_plan) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                     "LION-LOCAL-BUILD-GRAPH", package_plan.error().message);
  }
  if (!package_plan.value().complete()) {
    std::string detail = package_plan.value().canonicalDump();
    for (const sema::PackageModelIssue &issue : loaded_root.value()->model().issues()) {
      detail += "semantic-issue=" + issue.message + "\n";
    }
    return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                     "LION-LOCAL-BUILD-INCOMPLETE",
                                     std::move(detail));
  }

  std::map<std::string, frontend::LoadedSourcePackagePtr, std::less<>> loaded;
  std::vector<frontend::LoadedSourcePackagePtr> pending{loaded_root.value()};
  while (!pending.empty()) {
    auto package = std::move(pending.back());
    pending.pop_back();
    if (!loaded.emplace(package->canonicalIdentity(), package).second) {
      continue;
    }
    for (const auto &dependency : package->imports()) {
      pending.push_back(dependency);
    }
  }

  auto cache = LocalArtifactCache::open(options.cache_directory.string());
  if (!cache) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::CacheFailed,
                                     "LION-LOCAL-BUILD-CACHE", cache.error().message);
  }

  LocalBuildResult result;
  result.root_package_identity = root.identity().canonical();
  result.root_import_path = root.importPath();
  result.package_plan = package_plan.value().canonicalDump();
  result.package_plan_digest = digest(result.package_plan);
  std::map<std::string, BuiltArtifact, std::less<>> built;
  const std::string compiler_fingerprint =
      digest(std::string("lion-") + std::string(getLionsVersion()));
  constexpr std::string_view runtime_fingerprint = "runtime-v0-scalar";
  const std::vector<std::string> root_initializers = initializerSymbols(package_plan.value());

  for (const std::string &identity : package_plan.value().graph().topologicalOrder()) {
    const GraphNodeInput *node = nodeFor(package_plan.value().graph(), identity);
    const auto package = plans.find(identity);
    const auto semantic = loaded.find(identity);
    if (node == nullptr || package == plans.end() || semantic == loaded.end()) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                       "LION-LOCAL-BUILD-PROJECTION",
                                       "local package graph projection is incomplete");
    }
    const auto dependency_exports = exportDependencies(*node, built);
    if (dependency_exports.size() != node->dependencies.size()) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::PlanningFailed,
                                       "LION-LOCAL-BUILD-ORDER",
                                       "package dependency artifact is unavailable");
    }
    auto semantic_artifact = sema::makePackageSemanticArtifact(
        semantic->second->model().key(), sema::SemanticPhase::Finalized, 0, {},
        semantic->second->modelPtr());
    frontend::PackageExportRequest export_request;
    export_request.package_identity = identity;
    export_request.target_fingerprint = root.context().targetTriple();
    export_request.runtime_fingerprint = std::string(runtime_fingerprint);
    export_request.dependencies = dependency_exports;
    const auto semantic_inputs = semantic->second->semanticInputs();
    auto export_model = frontend::PackageExportBuilder::build(
        std::move(export_request), *semantic_artifact,
        ArrayRef<sema::SemanticFileInput>(semantic_inputs.data(), semantic_inputs.size()), sources);
    if (!export_model) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::ExportFailed,
                                       "LION-LOCAL-BUILD-EXPORT", export_model.error().message);
    }
    auto export_bytes = frontend::ExportMetadataCodec::encode(std::move(export_model).value());
    if (!export_bytes) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::ExportFailed,
                                       "LION-LOCAL-BUILD-EXPORT-ENCODE",
                                       export_bytes.error().message);
    }
    frontend::ExportReadOptions export_options;
    export_options.expected_target_fingerprint = root.context().targetTriple();
    export_options.expected_runtime_fingerprint = std::string(runtime_fingerprint);
    export_options.expected_dependencies = dependency_exports;
    auto expected_export = frontend::ExportMetadataCodec::decode(
        ArrayRef<std::uint8_t>(export_bytes.value().data(), export_bytes.value().size()),
        export_options);
    if (!expected_export) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::ExportFailed,
                                       "LION-LOCAL-BUILD-EXPORT-VALIDATE",
                                       expected_export.error().message);
    }

    ActionIdentityInput action_input;
    action_input.kind = ActionKind::CompilePackage;
    action_input.compiler_fingerprint = compiler_fingerprint;
    action_input.package_identity = identity;
    action_input.target_fingerprint = root.context().targetTriple();
    action_input.runtime_fingerprint = std::string(runtime_fingerprint);
    action_input.profile = std::string(frontend::optimizationLevelName(options.optimization));
    for (const frontend::PackageSource &source : package->second.sources()) {
      action_input.sources.push_back({source.relative_path, digest(source.contents)});
    }
    action_input.manifests.push_back(
        {root.manifest().logical_name, root.manifest().content_digest});
    for (const frontend::ExportDependencyRecord &dependency : dependency_exports) {
      action_input.dependencies.push_back({dependency.package_identity, dependency.abi_digest});
    }
    action_input.tools.push_back({"compiler", compiler_fingerprint});
    action_input.options.push_back(
        {"optimization", std::string(frontend::optimizationLevelName(options.optimization))});
    action_input.options.push_back(
        {"entry-wrapper", identity == root.identity().canonical() &&
                                  semantic->second->model().packageName() == "main"
                              ? "1"
                              : "0"});
    action_input.options.push_back(
        {"descriptor-abi", root.identity().module().modulePath() == "stdlib" ? "v1" : "none"});
    auto action = ActionIdentity::create(std::move(action_input));
    if (!action) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::InvalidInput,
                                       "LION-LOCAL-BUILD-ACTION", action.error().message);
    }

    const auto archive_dependencies = archiveDependencies(*node, built);
    auto computed = cache.value()->getOrCompute(
        action.value(), ArtifactKind::Archive,
        [&]() -> Result<std::vector<std::uint8_t>, ArtifactCacheError> {
          auto object_path = temporaryFile("lions-local-package");
          if (!object_path) {
            return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
                {ArtifactCacheErrorCode::ProducerFailed,
                 "cannot allocate package object temporary path"});
          }
          const bool root_main = identity == root.identity().canonical() &&
                                 semantic->second->model().packageName() == "main";
          auto compilation_input = package->second.compilationInput(
              root_main ? frontend::PackageInputMode::BuildSystemExecutable
                        : frontend::PackageInputMode::BuildSystem,
              options.optimization, object_path->string());
          if (!compilation_input) {
            return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
                {ArtifactCacheErrorCode::ProducerFailed, compilation_input.error().message});
          }
          frontend::PackageCompilationContext context;
          if (root_main) {
            context.entry_initializers = root_initializers;
          }
          for (const std::string &dependency_identity : node->dependencies) {
            const BuiltArtifact &dependency = built.at(dependency_identity);
            std::vector<std::string> exported_objects;
            for (const frontend::ExportObjectRecord &object : dependency.metadata.model.objects) {
              if (object.exported) {
                exported_objects.push_back(object.name);
              }
            }
            context.dependencies.push_back(
                {dependency.source_package->importPath(), dependency_identity,
                 dependency.source_package->model().packageName(),
                 dependency.archive.model.export_abi_digest, std::move(exported_objects),
                 dependency.source_package->modelPtr()});
          }
          std::ostringstream dumps;
          auto compilation = frontend::PackageCompiler::compileFinalized(
              compilation_input.value(), *semantic->second, context, sources, diagnostics, 0,
              dumps);
          if (!compilation) {
            std::error_code remove_error;
            std::filesystem::remove(*object_path, remove_error);
            return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
                {ArtifactCacheErrorCode::ProducerFailed, compilation.error().message});
          }
          auto object = readBinary(*object_path);
          std::error_code remove_error;
          std::filesystem::remove(*object_path, remove_error);
          if (!object) {
            return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
                {ArtifactCacheErrorCode::ProducerFailed,
                 "package compiler did not publish a readable object"});
          }
          LionsArchiveModel archive;
          archive.package_identity = identity;
          archive.target_fingerprint = root.context().targetTriple();
          archive.runtime_fingerprint = std::string(runtime_fingerprint);
          archive.export_abi_digest = expected_export.value().abi_digest;
          archive.dependencies = archive_dependencies;
          archive.runtime_features = {"scalar"};
          archive.init_entry_keys = expected_export.value().model.init.entry_keys;
          archive.members = {
              {ArchiveMemberKind::ExportMetadata, "metadata/package.lexp", export_bytes.value(), {}},
              {ArchiveMemberKind::PrimaryObject, "object/primary.o", std::move(*object), {}},
          };
          auto encoded = LionsArchiveCodec::encode(std::move(archive));
          if (!encoded) {
            return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
                {ArtifactCacheErrorCode::ProducerFailed, encoded.error().message});
          }
          return Result<std::vector<std::uint8_t>, ArtifactCacheError>::success(
              std::move(encoded).value());
        });
    if (!computed) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::CacheFailed,
                                       "LION-LOCAL-BUILD-COMPILE", computed.error().message);
    }
    auto archive = LionsArchiveCodec::decode(
        ArrayRef<std::uint8_t>(computed.value().bytes.data(), computed.value().bytes.size()));
    if (!archive) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::ArchiveInvalid,
                                       "LION-LOCAL-BUILD-ARCHIVE", archive.error().message);
    }
    const ArchiveMember *metadata_member = memberFor(archive.value(), ArchiveMemberKind::ExportMetadata);
    const ArchiveMember *object_member = memberFor(archive.value(), ArchiveMemberKind::PrimaryObject);
    auto metadata = metadata_member == nullptr
                        ? frontend::ExportDecodeResult::failure(
                              {frontend::ExportMetadataErrorCode::Malformed,
                               "archive has no export metadata member"})
                        : frontend::ExportMetadataCodec::decode(
                              ArrayRef<std::uint8_t>(metadata_member->bytes.data(),
                                                     metadata_member->bytes.size()),
                              export_options);
    if (archive.value().model.package_identity != identity ||
        archive.value().model.target_fingerprint != root.context().targetTriple() ||
        archive.value().model.runtime_fingerprint != runtime_fingerprint ||
        archive.value().model.export_abi_digest != expected_export.value().abi_digest ||
        archive.value().model.dependencies != archive_dependencies || object_member == nullptr ||
        !metadata || metadata.value().abi_digest != expected_export.value().abi_digest) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::ArchiveInvalid,
                                       "LION-LOCAL-BUILD-ARCHIVE-MISMATCH",
                                       "cached package archive differs from selected source, target, or dependency ABI");
    }
    LocalPackageEvidence evidence;
    evidence.package_identity = identity;
    evidence.import_path = package->second.importPath();
    evidence.dependencies = node->dependencies;
    evidence.action_id = action.value().digest().hexadecimal();
    evidence.cache_state = cacheStateName(computed.value().state);
    evidence.export_abi_digest = archive.value().model.export_abi_digest;
    evidence.archive_content_digest = archive.value().content_digest;
    evidence.object_content_digest = object_member->content_digest;
    result.packages.push_back(std::move(evidence));
    built.emplace(identity, BuiltArtifact{std::move(archive).value(), std::move(metadata).value(),
                                         semantic->second, computed.value().bytes});
  }

  const BuiltArtifact &root_artifact = built.at(root.identity().canonical());
  if (loaded_root.value()->model().packageName() != "main") {
    if (!options.output_path.empty() &&
        !publishBytes(options.output_path,
                      ArrayRef<std::uint8_t>(root_artifact.archive_bytes.data(),
                                             root_artifact.archive_bytes.size()))) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::PublicationFailed,
                                       "LION-LOCAL-BUILD-PUBLISH",
                                       "cannot publish non-main package archive");
    }
    return Result<LocalBuildResult, LocalBuildError>::success(std::move(result));
  }
  if (options.output_path.empty()) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::InvalidInput,
                                     "LION-LOCAL-BUILD-OUTPUT",
                                     "main package build requires an executable output path");
  }

  std::vector<DecodedLionsArchive> archives;
  for (const std::string &identity : package_plan.value().graph().topologicalOrder()) {
    if (identity != root.identity().canonical()) {
      archives.push_back(built.at(identity).archive);
    }
  }
  const ArchiveMember *root_object = memberFor(root_artifact.archive, ArchiveMemberKind::PrimaryObject);
  if (root_object == nullptr) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::ArchiveInvalid,
                                     "LION-LOCAL-BUILD-ROOT-OBJECT",
                                     "root archive has no primary object");
  }
  RootLinkObject root_link;
  root_link.package_identity = root.identity().canonical();
  root_link.target_fingerprint = root.context().targetTriple();
  root_link.runtime_fingerprint = std::string(runtime_fingerprint);
  root_link.dependencies = archiveDependencies(
      *nodeFor(package_plan.value().graph(), root.identity().canonical()), built);
  root_link.runtime_features = root_artifact.archive.model.runtime_features;
  root_link.init_entry_keys = root_artifact.archive.model.init_entry_keys;
  root_link.user_main_entry = root.importPath() + ".main";
  root_link.logical_output = options.output_path.filename().generic_string();
  root_link.object_bytes = root_object->bytes;
  auto link_unit = LinkUnit::create(package_plan.value().graph(), std::move(archives),
                                    std::move(root_link));
  if (!link_unit) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::LinkFailed,
                                     "LION-LOCAL-BUILD-LINK-PLAN", link_unit.error().message);
  }
  std::error_code output_directory_error;
  const std::filesystem::path output_directory = options.output_path.parent_path().empty()
                                                     ? std::filesystem::path(".")
                                                     : options.output_path.parent_path();
  std::filesystem::create_directories(output_directory, output_directory_error);
  if (output_directory_error) {
    return failure<LocalBuildResult>(
        LocalBuildErrorCode::PublicationFailed, "LION-LOCAL-BUILD-OUTPUT-DIRECTORY",
        "cannot create executable output directory: " + output_directory_error.message());
  }

  auto resolved_linker = llvm::sys::findProgramByName(options.linker);
  if (!resolved_linker) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::LinkFailed, "LION-LOCAL-BUILD-LINKER",
                                     "cannot resolve the configured linker driver: " +
                                         resolved_linker.getError().message());
  }
  const std::filesystem::path linker_driver(*resolved_linker);
  std::filesystem::path native_linker = linker_driver.parent_path() / "ld.lld";
  if (!std::filesystem::is_regular_file(native_linker)) {
    auto resolved_native_linker = llvm::sys::findProgramByName("ld.lld");
    if (!resolved_native_linker) {
      return failure<LocalBuildResult>(LocalBuildErrorCode::LinkFailed, "LION-LOCAL-BUILD-LINKER",
                                       "cannot resolve the configured ld.lld: " +
                                           resolved_native_linker.getError().message());
    }
    native_linker = *resolved_native_linker;
  }
  auto linker_driver_digest = memoizedToolDigest(options.cache_directory, linker_driver);
  auto native_linker_digest = memoizedToolDigest(options.cache_directory, native_linker);
  if (!linker_driver_digest || !native_linker_digest) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::LinkFailed,
                                     "LION-LOCAL-BUILD-LINKER-IDENTITY",
                                     "cannot fingerprint the configured clang++/ld.lld toolchain");
  }

  ActionIdentityInput link_action_input;
  link_action_input.kind = ActionKind::Link;
  link_action_input.compiler_fingerprint = compiler_fingerprint;
  link_action_input.package_identity = root.identity().canonical();
  link_action_input.target_fingerprint = root.context().targetTriple();
  link_action_input.runtime_fingerprint = std::string(runtime_fingerprint);
  link_action_input.profile = std::string(frontend::optimizationLevelName(options.optimization));
  link_action_input.manifests.push_back(
      {root.manifest().logical_name, root.manifest().content_digest});
  for (const std::string &identity : package_plan.value().graph().topologicalOrder()) {
    link_action_input.dependencies.push_back({identity, built.at(identity).archive.content_digest});
  }
  link_action_input.tools.push_back({"link-driver", *linker_driver_digest});
  link_action_input.tools.push_back({"native-linker", *native_linker_digest});
  link_action_input.options.push_back({"link-mode", "clang-lld-local-v1-adaptive-threads"});
  constexpr std::array<std::string_view, 5> link_environment = {
      "CGO_ENABLED", "GOAMD64", "GOARM64", "LIONS_RUNTIME_MODE", "SOURCE_DATE_EPOCH"};
  for (const std::string_view name : link_environment) {
    if (const char *value = std::getenv(name.data()); value != nullptr) {
      link_action_input.environment.push_back({std::string(name), value});
    }
  }
  auto link_action = ActionIdentity::create(std::move(link_action_input));
  if (!link_action) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::InvalidInput,
                                     "LION-LOCAL-BUILD-LINK-ACTION", link_action.error().message);
  }

  std::vector<std::string> executed_linker_argv;
  auto computed_link = cache.value()->getOrCompute(
      link_action.value(), ArtifactKind::Executable,
      [&]() -> Result<std::vector<std::uint8_t>, ArtifactCacheError> {
        auto link_directory = temporaryDirectory("lions-local-link");
        if (!link_directory) {
          return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
              {ArtifactCacheErrorCode::ProducerFailed,
               "cannot allocate link materialization directory"});
        }
        auto materialized = link_unit.value().materializeObjects(link_directory->string());
        if (!materialized) {
          std::error_code cleanup_error;
          std::filesystem::remove_all(*link_directory, cleanup_error);
          return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
              {ArtifactCacheErrorCode::ProducerFailed, materialized.error().message});
        }
        auto temporary_output = temporaryFile("lions-local-executable");
        if (!temporary_output) {
          std::error_code cleanup_error;
          std::filesystem::remove_all(*link_directory, cleanup_error);
          return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
              {ArtifactCacheErrorCode::ProducerFailed,
               "cannot allocate linked executable temporary path"});
        }
        auto linked = link_unit.value().link({linkPlanSchemaVersion,
                                              linker_driver.string(),
                                              {},
                                              temporary_output->string(),
                                              options.timeout_seconds},
                                             materialized.value());
        std::error_code cleanup_error;
        std::filesystem::remove_all(*link_directory, cleanup_error);
        if (!linked) {
          std::filesystem::remove(*temporary_output, cleanup_error);
          return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
              {ArtifactCacheErrorCode::ProducerFailed, linked.error().message});
        }
        executed_linker_argv = linked.value().argv;
        auto executable_bytes = readBinary(*temporary_output);
        std::filesystem::remove(*temporary_output, cleanup_error);
        if (!executable_bytes) {
          return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
              {ArtifactCacheErrorCode::ProducerFailed,
               "controlled linker did not publish a readable executable"});
        }
        return Result<std::vector<std::uint8_t>, ArtifactCacheError>::success(
            std::move(*executable_bytes));
      });
  if (!computed_link) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::LinkFailed, "LION-LOCAL-BUILD-LINK",
                                     computed_link.error().message);
  }
  if (!publishBytes(options.output_path,
                    ArrayRef<std::uint8_t>(computed_link.value().bytes.data(),
                                           computed_link.value().bytes.size()),
                    true)) {
    return failure<LocalBuildResult>(LocalBuildErrorCode::PublicationFailed,
                                     "LION-LOCAL-BUILD-EXECUTABLE-PUBLISH",
                                     "cannot publish cached linked executable");
  }
  result.executable = true;
  result.link_plan = link_unit.value().plan().canonicalDump();
  result.link_action_id = link_action.value().digest().hexadecimal();
  result.link_cache_state = cacheStateName(computed_link.value().state);
  result.executable_content_digest = computed_link.value().content_digest;
  result.linker_argv = std::move(executed_linker_argv);
  return Result<LocalBuildResult, LocalBuildError>::success(std::move(result));
}

} // namespace lions::build
