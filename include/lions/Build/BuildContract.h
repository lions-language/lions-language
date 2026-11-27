// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_BUILDCONTRACT_H
#define LIONS_BUILD_BUILDCONTRACT_H

#include "lions/Basic/Result.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t persistentIdentitySchemaVersion = 0;
inline constexpr std::uint32_t graphSchemaVersion = 0;

enum class ContractErrorCode : std::uint8_t {
  UnsupportedSchema,
  InvalidPath,
  InvalidVersion,
  InvalidReplacement,
  InvalidDigest,
  InvalidVariant,
  InvalidContext,
  InvalidNode,
  DuplicateNode,
  UnknownDependency,
  Cycle,
  InvalidArtifact,
};

struct ContractError final {
  ContractErrorCode code;
  std::string message;
};

[[nodiscard]] std::string_view contractErrorCodeName(ContractErrorCode code) noexcept;

class Digest256 final {
public:
  [[nodiscard]] static Result<Digest256, ContractError> create(std::string hexadecimal);

  [[nodiscard]] const std::string &hexadecimal() const noexcept { return hexadecimal_; }
  friend bool operator==(const Digest256 &, const Digest256 &) = default;

private:
  explicit Digest256(std::string hexadecimal) : hexadecimal_(std::move(hexadecimal)) {}
  std::string hexadecimal_;
};

enum class PackageVariant : std::uint8_t {
  Normal,
  InternalTest,
  ExternalTest,
  TestMain,
  Tool,
};

[[nodiscard]] std::string_view packageVariantName(PackageVariant variant) noexcept;

struct ModuleIdentityInput final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  std::string module_path;
  std::string selected_version;
  std::string replacement_identity;
  bool is_main = false;
};

class ModuleIdentity final {
public:
  [[nodiscard]] static Result<ModuleIdentity, ContractError> create(ModuleIdentityInput input);

  [[nodiscard]] const std::string &modulePath() const noexcept { return module_path_; }
  [[nodiscard]] const std::string &selectedVersion() const noexcept { return selected_version_; }
  [[nodiscard]] const std::string &replacementIdentity() const noexcept {
    return replacement_identity_;
  }
  [[nodiscard]] bool isMain() const noexcept { return is_main_; }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  friend bool operator==(const ModuleIdentity &, const ModuleIdentity &) = default;

private:
  ModuleIdentity(std::string module_path, std::string selected_version,
                 std::string replacement_identity, bool is_main, std::string canonical)
      : module_path_(std::move(module_path)), selected_version_(std::move(selected_version)),
        replacement_identity_(std::move(replacement_identity)), is_main_(is_main),
        canonical_(std::move(canonical)) {}

  std::string module_path_;
  std::string selected_version_;
  std::string replacement_identity_;
  bool is_main_;
  std::string canonical_;
};

struct PackageIdentityInput final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  ModuleIdentity module;
  std::string module_relative_path;
  PackageVariant variant = PackageVariant::Normal;
};

class PackageIdentity final {
public:
  [[nodiscard]] static Result<PackageIdentity, ContractError> create(PackageIdentityInput input);

  [[nodiscard]] const ModuleIdentity &module() const noexcept { return module_; }
  [[nodiscard]] const std::string &moduleRelativePath() const noexcept {
    return module_relative_path_;
  }
  [[nodiscard]] PackageVariant variant() const noexcept { return variant_; }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  friend bool operator==(const PackageIdentity &, const PackageIdentity &) = default;

private:
  PackageIdentity(ModuleIdentity module, std::string module_relative_path, PackageVariant variant,
                  std::string canonical)
      : module_(std::move(module)), module_relative_path_(std::move(module_relative_path)),
        variant_(variant), canonical_(std::move(canonical)) {}

  ModuleIdentity module_;
  std::string module_relative_path_;
  PackageVariant variant_;
  std::string canonical_;
};

struct SourceFileIdentityInput final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  PackageIdentity package;
  std::string package_relative_path;
  Digest256 content_digest;
};

class SourceFileIdentity final {
public:
  [[nodiscard]] static Result<SourceFileIdentity, ContractError>
  create(SourceFileIdentityInput input);

  [[nodiscard]] const PackageIdentity &package() const noexcept { return package_; }
  [[nodiscard]] const std::string &packageRelativePath() const noexcept {
    return package_relative_path_;
  }
  [[nodiscard]] const Digest256 &contentDigest() const noexcept { return content_digest_; }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  friend bool operator==(const SourceFileIdentity &, const SourceFileIdentity &) = default;

private:
  SourceFileIdentity(PackageIdentity package, std::string package_relative_path,
                     Digest256 content_digest, std::string canonical)
      : package_(std::move(package)), package_relative_path_(std::move(package_relative_path)),
        content_digest_(std::move(content_digest)), canonical_(std::move(canonical)) {}

  PackageIdentity package_;
  std::string package_relative_path_;
  Digest256 content_digest_;
  std::string canonical_;
};

struct BuildContextInput final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  std::string goos;
  std::string goarch;
  std::string release_tag;
  std::string compiler_tag;
  std::vector<std::string> custom_tags;
  bool cgo_enabled = false;
  std::string target_triple;
  std::string profile;
};

class BuildContext final {
public:
  [[nodiscard]] static Result<BuildContext, ContractError> create(BuildContextInput input);
  [[nodiscard]] const std::string &goos() const noexcept { return goos_; }
  [[nodiscard]] const std::string &goarch() const noexcept { return goarch_; }
  [[nodiscard]] const std::string &releaseTag() const noexcept { return release_tag_; }
  [[nodiscard]] const std::string &compilerTag() const noexcept { return compiler_tag_; }
  [[nodiscard]] bool cgoEnabled() const noexcept { return cgo_enabled_; }
  [[nodiscard]] const std::string &targetTriple() const noexcept { return target_triple_; }
  [[nodiscard]] const std::string &profile() const noexcept { return profile_; }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }
  [[nodiscard]] const std::vector<std::string> &customTags() const noexcept { return custom_tags_; }

private:
  BuildContext(BuildContextInput input, std::string canonical)
      : goos_(std::move(input.goos)), goarch_(std::move(input.goarch)),
        release_tag_(std::move(input.release_tag)), compiler_tag_(std::move(input.compiler_tag)),
        custom_tags_(std::move(input.custom_tags)), cgo_enabled_(input.cgo_enabled),
        target_triple_(std::move(input.target_triple)), profile_(std::move(input.profile)),
        canonical_(std::move(canonical)) {}
  std::string goos_;
  std::string goarch_;
  std::string release_tag_;
  std::string compiler_tag_;
  std::vector<std::string> custom_tags_;
  bool cgo_enabled_;
  std::string target_triple_;
  std::string profile_;
  std::string canonical_;
};

struct GraphNodeInput final {
  std::string identity;
  std::vector<std::string> dependencies;
};

class PackageGraph final {
public:
  [[nodiscard]] static Result<PackageGraph, ContractError>
  create(std::uint32_t schema_version, std::vector<GraphNodeInput> nodes);
  [[nodiscard]] const std::vector<GraphNodeInput> &nodes() const noexcept { return nodes_; }
  [[nodiscard]] const std::vector<std::string> &topologicalOrder() const noexcept {
    return topological_order_;
  }

private:
  PackageGraph(std::vector<GraphNodeInput> nodes, std::vector<std::string> order)
      : nodes_(std::move(nodes)), topological_order_(std::move(order)) {}
  std::vector<GraphNodeInput> nodes_;
  std::vector<std::string> topological_order_;
};

enum class ActionKind : std::uint8_t {
  SourceSelection,
  CompilePackage,
  ExportMetadata,
  Archive,
  Link,
  Test,
  Generate,
};

struct ActionNodeInput final {
  Digest256 action_id;
  ActionKind kind = ActionKind::CompilePackage;
  std::vector<std::string> dependencies;
  std::string logical_output;
};

class ActionGraph final {
public:
  [[nodiscard]] static Result<ActionGraph, ContractError>
  create(std::uint32_t schema_version, std::vector<ActionNodeInput> nodes);
  [[nodiscard]] const std::vector<ActionNodeInput> &nodes() const noexcept { return nodes_; }
  [[nodiscard]] const std::vector<std::string> &topologicalOrder() const noexcept {
    return topological_order_;
  }

private:
  ActionGraph(std::vector<ActionNodeInput> nodes, std::vector<std::string> order)
      : nodes_(std::move(nodes)), topological_order_(std::move(order)) {}
  std::vector<ActionNodeInput> nodes_;
  std::vector<std::string> topological_order_;
};

enum class ArtifactKind : std::uint8_t {
  ExportMetadata,
  Object,
  Archive,
  Executable,
  GraphDump,
  Trace,
};

struct ArtifactRecord final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  ArtifactKind kind = ArtifactKind::Object;
  std::string logical_name;
  Digest256 content_digest;
  Digest256 producer_action;
};

struct FailureRecord final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  Digest256 root_action;
  std::string stable_code;
  std::string message;
  std::vector<std::string> incomplete_dependents;
};

struct TraceEvent final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  std::uint64_t sequence = 0;
  Digest256 action_id;
  std::string event;
  std::string detail;
};

[[nodiscard]] Result<ArtifactRecord, ContractError> validateArtifact(ArtifactRecord record);
[[nodiscard]] Result<FailureRecord, ContractError> validateFailure(FailureRecord record);
[[nodiscard]] Result<TraceEvent, ContractError> validateTraceEvent(TraceEvent event);

} // namespace lions::build

#endif
