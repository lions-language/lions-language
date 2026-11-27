// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_LINKUNIT_H
#define LIONS_BUILD_LINKUNIT_H

#include "lions/Build/BuildContract.h"
#include "lions/Build/LionsArchive.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t linkPlanSchemaVersion = 0;

struct RootLinkObject final {
  std::uint32_t schema_version = linkPlanSchemaVersion;
  std::string package_identity;
  std::string target_fingerprint;
  std::string runtime_fingerprint;
  std::vector<ArchiveDependencyRecord> dependencies;
  std::vector<std::string> runtime_features;
  std::vector<std::string> init_entry_keys;
  std::string user_main_entry;
  std::string logical_output;
  std::vector<std::uint8_t> object_bytes;
};

struct PlannedLinkObject final {
  std::string package_identity;
  ArchiveMemberKind member_kind = ArchiveMemberKind::PrimaryObject;
  std::string member_name;
  std::string content_digest;
  std::string materialized_name;
};

struct PlannedInitEntry final {
  std::string package_identity;
  std::string entry_key;
};

class LinkPlan final {
public:
  [[nodiscard]] std::uint32_t schemaVersion() const noexcept { return schema_version_; }
  [[nodiscard]] const std::string &targetFingerprint() const noexcept {
    return target_fingerprint_;
  }
  [[nodiscard]] const std::string &runtimeFingerprint() const noexcept {
    return runtime_fingerprint_;
  }
  [[nodiscard]] const std::vector<std::string> &orderedPackages() const noexcept {
    return ordered_packages_;
  }
  [[nodiscard]] const std::vector<PlannedLinkObject> &orderedObjects() const noexcept {
    return ordered_objects_;
  }
  [[nodiscard]] const std::vector<PlannedInitEntry> &orderedInitEntries() const noexcept {
    return ordered_init_entries_;
  }
  [[nodiscard]] const std::vector<std::string> &runtimeFeatures() const noexcept {
    return runtime_features_;
  }
  [[nodiscard]] const std::string &userMainEntry() const noexcept { return user_main_entry_; }
  [[nodiscard]] const std::string &logicalOutput() const noexcept { return logical_output_; }
  [[nodiscard]] const std::vector<std::string> &logicalToolArguments() const noexcept {
    return logical_tool_arguments_;
  }
  [[nodiscard]] std::string canonicalDump() const;

private:
  friend class LinkUnit;
  std::uint32_t schema_version_ = linkPlanSchemaVersion;
  std::string target_fingerprint_;
  std::string runtime_fingerprint_;
  std::vector<std::string> ordered_packages_;
  std::vector<PlannedLinkObject> ordered_objects_;
  std::vector<PlannedInitEntry> ordered_init_entries_;
  std::vector<std::string> runtime_features_;
  std::string user_main_entry_;
  std::string logical_output_;
  std::vector<std::string> logical_tool_arguments_;
};

struct MaterializedLinkObject final {
  PlannedLinkObject object;
  std::string path;
};

struct LinkExecutionRequest final {
  std::uint32_t schema_version = linkPlanSchemaVersion;
  std::string tool_path;
  std::string startup_object_path;
  std::string output_path;
  unsigned timeout_seconds = 120;
};

struct LinkExecution final {
  std::string output_path;
  std::string content_digest;
  std::vector<std::string> argv;
  std::size_t linked_objects = 0;
};

enum class LinkUnitErrorCode : std::uint8_t {
  InvalidInput,
  InvalidArchive,
  DuplicatePackage,
  MissingPackage,
  GraphMismatch,
  FingerprintMismatch,
  DependencyMismatch,
  InitMismatch,
  GenericConflict,
  MaterializationFailed,
  ToolFailed,
  PublicationFailed,
};

struct LinkUnitError final {
  LinkUnitErrorCode code = LinkUnitErrorCode::InvalidInput;
  std::string message;
};

using LinkUnitResult = Result<class LinkUnit, LinkUnitError>;
using MaterializedLinkObjectsResult = Result<std::vector<MaterializedLinkObject>, LinkUnitError>;
using LinkExecutionResult = Result<LinkExecution, LinkUnitError>;

class LinkUnit final {
public:
  [[nodiscard]] static LinkUnitResult
  create(const PackageGraph &graph, std::vector<DecodedLionsArchive> archives, RootLinkObject root);

  [[nodiscard]] const LinkPlan &plan() const noexcept { return plan_; }
  [[nodiscard]] MaterializedLinkObjectsResult
  materializeObjects(const std::string &directory) const;
  [[nodiscard]] LinkExecutionResult link(const LinkExecutionRequest &request,
                                         const std::vector<MaterializedLinkObject> &objects) const;

private:
  LinkUnit(LinkPlan plan, std::vector<ArchiveMember> object_members)
      : plan_(std::move(plan)), object_members_(std::move(object_members)) {}

  LinkPlan plan_;
  std::vector<ArchiveMember> object_members_;
};

} // namespace lions::build

#endif
