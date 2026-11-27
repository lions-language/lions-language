// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/LinkUnit.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Program.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/ToolOutputFile.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <unistd.h>

namespace lions::build {
namespace {

LinkUnitError linkError(LinkUnitErrorCode code, std::string message) {
  return LinkUnitError{code, std::move(message)};
}

template <typename Value>
Result<Value, LinkUnitError> failure(LinkUnitErrorCode code, std::string message) {
  return Result<Value, LinkUnitError>::failure(linkError(code, std::move(message)));
}

bool validDigest(std::string_view digest) {
  return digest.size() == 64 && std::all_of(digest.begin(), digest.end(), [](unsigned char byte) {
           return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
         });
}

bool validStableEntry(std::string_view value) {
  return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char byte) {
    return byte > 0x20U && byte != 0x7fU;
  });
}

bool validLogicalPath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.back() == '/' ||
      path.find('\\') != std::string_view::npos) {
    return false;
  }
  for (std::size_t begin = 0; begin < path.size();) {
    const std::size_t end = path.find('/', begin);
    const std::string_view component =
        path.substr(begin, end == std::string_view::npos ? path.size() - begin : end - begin);
    if (component.empty() || component == "." || component == ".." ||
        !validStableEntry(component)) {
      return false;
    }
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  return true;
}

bool hasELFMagic(ArrayRef<std::uint8_t> bytes) noexcept {
  return bytes.size() >= 4 && bytes[0] == 0x7fU && bytes[1] == 'E' && bytes[2] == 'L' &&
         bytes[3] == 'F';
}

std::string hexadecimal(const std::array<std::uint8_t, 32> &digest) {
  std::ostringstream stream;
  stream << std::hex << std::setfill('0');
  for (std::uint8_t byte : digest) {
    stream << std::setw(2) << static_cast<unsigned>(byte);
  }
  return stream.str();
}

std::string hashBytes(ArrayRef<std::uint8_t> bytes) {
  return hexadecimal(llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size())));
}

std::string escaped(std::string_view value) {
  constexpr std::string_view hexadecimal_digits = "0123456789abcdef";
  std::string result;
  result.reserve(value.size() + 2);
  result.push_back('"');
  for (const unsigned char byte : value) {
    if (byte == '\\' || byte == '"') {
      result.push_back('\\');
      result.push_back(static_cast<char>(byte));
    } else if (byte >= 0x20U && byte < 0x7fU) {
      result.push_back(static_cast<char>(byte));
    } else {
      result += "\\x";
      result.push_back(hexadecimal_digits[byte >> 4U]);
      result.push_back(hexadecimal_digits[byte & 0x0fU]);
    }
  }
  result.push_back('"');
  return result;
}

bool validDependencyTable(std::vector<ArchiveDependencyRecord> &dependencies) {
  for (const ArchiveDependencyRecord &dependency : dependencies) {
    if (dependency.package_identity.empty() || !validDigest(dependency.export_abi_digest)) {
      return false;
    }
  }
  std::sort(dependencies.begin(), dependencies.end(), [](const auto &left, const auto &right) {
    return left.package_identity < right.package_identity;
  });
  return std::adjacent_find(dependencies.begin(), dependencies.end(),
                            [](const auto &left, const auto &right) {
                              return left.package_identity == right.package_identity;
                            }) == dependencies.end();
}

bool canonicalizeStableSet(std::vector<std::string> &values) {
  if (!std::all_of(values.begin(), values.end(), validStableEntry)) {
    return false;
  }
  std::sort(values.begin(), values.end());
  return std::adjacent_find(values.begin(), values.end()) == values.end();
}

bool validOrderedEntries(const std::vector<std::string> &values) {
  std::set<std::string, std::less<>> unique;
  return std::all_of(values.begin(), values.end(), [&](const std::string &value) {
    return validStableEntry(value) && unique.insert(value).second;
  });
}

const GraphNodeInput *findNode(const PackageGraph &graph, std::string_view identity) {
  const auto found = std::lower_bound(
      graph.nodes().begin(), graph.nodes().end(), identity,
      [](const GraphNodeInput &node, std::string_view key) { return node.identity < key; });
  return found == graph.nodes().end() || found->identity != identity ? nullptr : &*found;
}

std::vector<std::string>
dependencyIdentities(const std::vector<ArchiveDependencyRecord> &dependencies) {
  std::vector<std::string> result;
  result.reserve(dependencies.size());
  for (const ArchiveDependencyRecord &dependency : dependencies) {
    result.push_back(dependency.package_identity);
  }
  return result;
}

bool preferSerialLink(const std::vector<ArchiveMember> &objects) noexcept {
  constexpr std::size_t maximum_serial_objects = 64;
  constexpr std::size_t maximum_serial_bytes = 8U * 1024U * 1024U;
  if (objects.size() > maximum_serial_objects) {
    return false;
  }
  std::size_t total = 0;
  for (const ArchiveMember &object : objects) {
    if (object.bytes.size() > maximum_serial_bytes - total) {
      return false;
    }
    total += object.bytes.size();
  }
  return true;
}

bool archiveModelMatches(const DecodedLionsArchive &left, const DecodedLionsArchive &right) {
  return left.manifest_digest == right.manifest_digest &&
         left.content_digest == right.content_digest &&
         left.model.schema_version == right.model.schema_version &&
         left.model.package_identity == right.model.package_identity &&
         left.model.target_fingerprint == right.model.target_fingerprint &&
         left.model.runtime_fingerprint == right.model.runtime_fingerprint &&
         left.model.export_abi_digest == right.model.export_abi_digest &&
         left.model.dependencies == right.model.dependencies &&
         left.model.runtime_features == right.model.runtime_features &&
         left.model.init_entry_keys == right.model.init_entry_keys &&
         left.model.members == right.model.members;
}

Result<bool, LinkUnitError> publishObject(const std::filesystem::path &path,
                                          ArrayRef<std::uint8_t> bytes) {
  int descriptor = -1;
  llvm::SmallString<256> temporary;
  const std::error_code create_error =
      llvm::sys::fs::createUniqueFile(path.string() + ".tmp-%%%%%%", descriptor, temporary);
  if (create_error) {
    return failure<bool>(LinkUnitErrorCode::MaterializationFailed,
                         "cannot create temporary link object: " + create_error.message());
  }
  {
    llvm::ToolOutputFile output(temporary, descriptor);
    output.os().write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    output.os().flush();
    if (output.os().has_error()) {
      output.os().clear_error();
      return failure<bool>(LinkUnitErrorCode::MaterializationFailed,
                           "cannot write temporary link object");
    }
    if (::fsync(descriptor) != 0) {
      return failure<bool>(LinkUnitErrorCode::MaterializationFailed,
                           "cannot synchronize temporary link object: " +
                               std::string(std::strerror(errno)));
    }
    output.keep();
  }
  const std::error_code rename_error = llvm::sys::fs::rename(temporary, path.string());
  if (rename_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<bool>(LinkUnitErrorCode::MaterializationFailed,
                         "cannot publish materialized link object: " + rename_error.message());
  }
  return Result<bool, LinkUnitError>::success(true);
}

Result<std::vector<std::uint8_t>, LinkUnitError> readObjectFile(const std::string &path,
                                                                LinkUnitErrorCode code) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) {
    return failure<std::vector<std::uint8_t>>(code, "cannot open link object '" + path + "'");
  }
  const std::streamoff size = input.tellg();
  if (size < 0 || static_cast<std::uint64_t>(size) > 512U * 1024U * 1024U) {
    return failure<std::vector<std::uint8_t>>(code, "link object has an invalid size");
  }
  input.seekg(0);
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  if (!bytes.empty()) {
    input.read(reinterpret_cast<char *>(bytes.data()), size);
  }
  if (!input) {
    return failure<std::vector<std::uint8_t>>(code, "cannot read link object '" + path + "'");
  }
  return Result<std::vector<std::uint8_t>, LinkUnitError>::success(std::move(bytes));
}

} // namespace

std::string LinkPlan::canonicalDump() const {
  std::ostringstream stream;
  stream << "link-plan-v0 target=" << escaped(target_fingerprint_)
         << " runtime=" << escaped(runtime_fingerprint_) << '\n';
  for (const std::string &package : ordered_packages_) {
    stream << "package identity=" << escaped(package) << '\n';
  }
  for (const PlannedLinkObject &object : ordered_objects_) {
    stream << "object package=" << escaped(object.package_identity)
           << " kind=" << static_cast<unsigned>(object.member_kind)
           << " member=" << escaped(object.member_name) << " sha256=" << object.content_digest
           << " materialized=" << object.materialized_name << '\n';
  }
  for (const PlannedInitEntry &entry : ordered_init_entries_) {
    stream << "init package=" << escaped(entry.package_identity)
           << " key=" << escaped(entry.entry_key) << '\n';
  }
  for (const std::string &feature : runtime_features_) {
    stream << "runtime-feature name=" << escaped(feature) << '\n';
  }
  stream << "user-main key=" << escaped(user_main_entry_) << '\n';
  stream << "output logical=" << escaped(logical_output_) << '\n';
  for (const std::string &argument : logical_tool_arguments_) {
    stream << "tool-arg value=" << escaped(argument) << '\n';
  }
  return stream.str();
}

LinkUnitResult LinkUnit::create(const PackageGraph &graph,
                                std::vector<DecodedLionsArchive> archives, RootLinkObject root) {
  if (root.schema_version != linkPlanSchemaVersion || root.package_identity.empty() ||
      root.target_fingerprint.empty() || root.runtime_fingerprint.empty() ||
      !validStableEntry(root.user_main_entry) || root.object_bytes.empty() ||
      !validLogicalPath(root.logical_output) ||
      !hasELFMagic(ArrayRef<std::uint8_t>(root.object_bytes.data(), root.object_bytes.size())) ||
      !validDependencyTable(root.dependencies) || !canonicalizeStableSet(root.runtime_features) ||
      !validOrderedEntries(root.init_entry_keys)) {
    return failure<LinkUnit>(LinkUnitErrorCode::InvalidInput,
                             "root link object identity, metadata, or ELF payload is invalid");
  }
  const GraphNodeInput *root_node = findNode(graph, root.package_identity);
  if (root_node == nullptr) {
    return failure<LinkUnit>(LinkUnitErrorCode::MissingPackage,
                             "root link package is absent from the package graph");
  }
  if (dependencyIdentities(root.dependencies) != root_node->dependencies) {
    return failure<LinkUnit>(LinkUnitErrorCode::GraphMismatch,
                             "root link dependencies differ from the package graph");
  }

  std::map<std::string, DecodedLionsArchive, std::less<>> archive_by_package;
  for (DecodedLionsArchive &archive : archives) {
    auto encoded = LionsArchiveCodec::encode(archive.model);
    auto checked = encoded ? LionsArchiveCodec::decode(ArrayRef<std::uint8_t>(
                                 encoded.value().data(), encoded.value().size()))
                           : LionsArchiveDecodeResult::failure(encoded.error());
    if (!checked || !archiveModelMatches(archive, checked.value())) {
      return failure<LinkUnit>(LinkUnitErrorCode::InvalidArchive,
                               "LinkUnit requires a fully validated canonical Lions archive");
    }
    if (archive.model.package_identity == root.package_identity ||
        !archive_by_package.emplace(archive.model.package_identity, std::move(archive)).second) {
      return failure<LinkUnit>(LinkUnitErrorCode::DuplicatePackage,
                               "LinkUnit package inputs are duplicated");
    }
  }
  if (archive_by_package.size() + 1 != graph.nodes().size()) {
    return failure<LinkUnit>(LinkUnitErrorCode::MissingPackage,
                             "LinkUnit does not have exactly one artifact for every graph node");
  }

  std::set<std::string, std::less<>> reachable;
  std::vector<std::string> pending{root.package_identity};
  while (!pending.empty()) {
    std::string identity = std::move(pending.back());
    pending.pop_back();
    if (!reachable.insert(identity).second) {
      continue;
    }
    const GraphNodeInput *node = findNode(graph, identity);
    if (node == nullptr) {
      return failure<LinkUnit>(LinkUnitErrorCode::GraphMismatch,
                               "LinkUnit graph traversal found an unknown package");
    }
    pending.insert(pending.end(), node->dependencies.begin(), node->dependencies.end());
  }
  if (reachable.size() != graph.nodes().size()) {
    return failure<LinkUnit>(LinkUnitErrorCode::GraphMismatch,
                             "package graph contains nodes unreachable from the root link package");
  }

  LinkPlan plan;
  plan.target_fingerprint_ = root.target_fingerprint;
  plan.runtime_fingerprint_ = root.runtime_fingerprint;
  plan.ordered_packages_ = graph.topologicalOrder();
  plan.runtime_features_ = root.runtime_features;
  plan.user_main_entry_ = root.user_main_entry;
  plan.logical_output_ = root.logical_output;
  std::vector<ArchiveMember> object_members;
  std::map<std::string, std::string, std::less<>> generic_digests;
  std::set<std::string, std::less<>> global_init_entries;

  for (const std::string &identity : graph.topologicalOrder()) {
    if (identity == root.package_identity) {
      for (const std::string &entry : root.init_entry_keys) {
        if (!global_init_entries.insert(entry).second) {
          return failure<LinkUnit>(LinkUnitErrorCode::InitMismatch,
                                   "LinkUnit init entry identity is not globally unique");
        }
        plan.ordered_init_entries_.push_back({identity, entry});
      }
      ArchiveMember root_member{
          ArchiveMemberKind::PrimaryObject, "root/main.o", std::move(root.object_bytes), {}};
      root_member.content_digest =
          hashBytes(ArrayRef<std::uint8_t>(root_member.bytes.data(), root_member.bytes.size()));
      plan.ordered_objects_.push_back({identity, root_member.kind, root_member.name,
                                       root_member.content_digest,
                                       root_member.content_digest + ".o"});
      object_members.push_back(std::move(root_member));
      continue;
    }
    const auto found = archive_by_package.find(identity);
    if (found == archive_by_package.end()) {
      return failure<LinkUnit>(LinkUnitErrorCode::MissingPackage,
                               "LinkUnit archive is missing for a package graph node");
    }
    const DecodedLionsArchive &archive = found->second;
    if (archive.model.target_fingerprint != root.target_fingerprint ||
        archive.model.runtime_fingerprint != root.runtime_fingerprint) {
      return failure<LinkUnit>(LinkUnitErrorCode::FingerprintMismatch,
                               "LinkUnit package target/runtime fingerprints differ");
    }
    const GraphNodeInput *node = findNode(graph, identity);
    if (node == nullptr || dependencyIdentities(archive.model.dependencies) != node->dependencies) {
      return failure<LinkUnit>(LinkUnitErrorCode::GraphMismatch,
                               "archive dependency identities differ from the package graph");
    }
    for (const ArchiveDependencyRecord &dependency : archive.model.dependencies) {
      const auto dependency_archive = archive_by_package.find(dependency.package_identity);
      if (dependency_archive == archive_by_package.end() ||
          dependency_archive->second.model.export_abi_digest != dependency.export_abi_digest) {
        return failure<LinkUnit>(LinkUnitErrorCode::DependencyMismatch,
                                 "archive dependency ABI does not match the selected package");
      }
    }
    plan.runtime_features_.insert(plan.runtime_features_.end(),
                                  archive.model.runtime_features.begin(),
                                  archive.model.runtime_features.end());
    for (const std::string &entry : archive.model.init_entry_keys) {
      if (!global_init_entries.insert(entry).second) {
        return failure<LinkUnit>(LinkUnitErrorCode::InitMismatch,
                                 "LinkUnit init entry identity is not globally unique");
      }
      plan.ordered_init_entries_.push_back({identity, entry});
    }
    for (const ArchiveMember &member : archive.model.members) {
      if (member.kind == ArchiveMemberKind::ExportMetadata) {
        continue;
      }
      if (member.kind == ArchiveMemberKind::GenericObject) {
        const auto [generic, inserted] =
            generic_digests.emplace(member.name, member.content_digest);
        if (!inserted && generic->second != member.content_digest) {
          return failure<LinkUnit>(LinkUnitErrorCode::GenericConflict,
                                   "one generic instance name has different object content");
        }
      }
      plan.ordered_objects_.push_back({identity, member.kind, member.name, member.content_digest,
                                       member.content_digest + ".o"});
      object_members.push_back(member);
    }
  }
  std::sort(plan.runtime_features_.begin(), plan.runtime_features_.end());
  plan.runtime_features_.erase(
      std::unique(plan.runtime_features_.begin(), plan.runtime_features_.end()),
      plan.runtime_features_.end());
  plan.logical_tool_arguments_ = {"clang++", "-fuse-ld=lld", "startup-provider.o"};
  if (preferSerialLink(object_members)) {
    plan.logical_tool_arguments_.insert(plan.logical_tool_arguments_.begin() + 2,
                                        "-Wl,--threads=1");
  }
  for (const PlannedLinkObject &object : plan.ordered_objects_) {
    plan.logical_tool_arguments_.push_back(object.materialized_name);
  }
  plan.logical_tool_arguments_.push_back("-o");
  plan.logical_tool_arguments_.push_back(plan.logical_output_);

  for (const ArchiveDependencyRecord &dependency : root.dependencies) {
    const auto found = archive_by_package.find(dependency.package_identity);
    if (found == archive_by_package.end() ||
        found->second.model.export_abi_digest != dependency.export_abi_digest) {
      return failure<LinkUnit>(LinkUnitErrorCode::DependencyMismatch,
                               "root dependency ABI does not match the selected archive");
    }
  }
  if (plan.ordered_objects_.size() != object_members.size()) {
    return failure<LinkUnit>(LinkUnitErrorCode::InvalidInput,
                             "LinkUnit object projection is incomplete");
  }
  return LinkUnitResult::success(LinkUnit(std::move(plan), std::move(object_members)));
}

MaterializedLinkObjectsResult LinkUnit::materializeObjects(const std::string &directory) const {
  if (directory.empty() || plan_.ordered_objects_.size() != object_members_.size()) {
    return failure<std::vector<MaterializedLinkObject>>(
        LinkUnitErrorCode::InvalidInput,
        "LinkUnit materialization requires an explicit directory and complete plan");
  }
  std::error_code directory_error;
  std::filesystem::create_directories(directory, directory_error);
  if (directory_error || !std::filesystem::is_directory(directory)) {
    return failure<std::vector<MaterializedLinkObject>>(
        LinkUnitErrorCode::MaterializationFailed,
        "cannot create LinkUnit materialization directory: " + directory_error.message());
  }
  std::map<std::string, std::string, std::less<>> materialized_by_digest;
  std::vector<MaterializedLinkObject> result;
  result.reserve(plan_.ordered_objects_.size());
  for (std::size_t index = 0; index < plan_.ordered_objects_.size(); ++index) {
    const PlannedLinkObject &planned = plan_.ordered_objects_[index];
    const ArchiveMember &member = object_members_[index];
    if (planned.content_digest != member.content_digest || !validDigest(member.content_digest) ||
        hashBytes(ArrayRef<std::uint8_t>(member.bytes.data(), member.bytes.size())) !=
            member.content_digest) {
      return failure<std::vector<MaterializedLinkObject>>(
          LinkUnitErrorCode::InvalidArchive,
          "LinkUnit object bytes changed after archive validation");
    }
    const std::filesystem::path path = std::filesystem::path(directory) / planned.materialized_name;
    const auto prior = materialized_by_digest.find(member.content_digest);
    if (prior == materialized_by_digest.end()) {
      auto published =
          publishObject(path, ArrayRef<std::uint8_t>(member.bytes.data(), member.bytes.size()));
      if (!published) {
        return MaterializedLinkObjectsResult::failure(published.error());
      }
      materialized_by_digest.emplace(member.content_digest, path.string());
    }
    result.push_back({planned, materialized_by_digest.at(member.content_digest)});
  }
  return MaterializedLinkObjectsResult::success(std::move(result));
}

LinkExecutionResult LinkUnit::link(const LinkExecutionRequest &request,
                                   const std::vector<MaterializedLinkObject> &objects) const {
  if (request.schema_version != linkPlanSchemaVersion || request.tool_path.empty() ||
      request.output_path.empty() || request.timeout_seconds == 0 ||
      objects.size() != plan_.ordered_objects_.size()) {
    return failure<LinkExecution>(LinkUnitErrorCode::InvalidInput,
                                  "link execution request is invalid or incomplete");
  }
  if (!request.startup_object_path.empty()) {
    auto startup = readObjectFile(request.startup_object_path, LinkUnitErrorCode::InvalidInput);
    if (!startup ||
        !hasELFMagic(ArrayRef<std::uint8_t>(startup.value().data(), startup.value().size()))) {
      return failure<LinkExecution>(LinkUnitErrorCode::InvalidInput,
                                    "link startup input is not a readable ELF object");
    }
  }
  for (std::size_t index = 0; index < objects.size(); ++index) {
    const MaterializedLinkObject &object = objects[index];
    const PlannedLinkObject &planned = plan_.ordered_objects_[index];
    if (object.object.package_identity != planned.package_identity ||
        object.object.member_kind != planned.member_kind ||
        object.object.member_name != planned.member_name ||
        object.object.content_digest != planned.content_digest ||
        object.object.materialized_name != planned.materialized_name || object.path.empty()) {
      return failure<LinkExecution>(LinkUnitErrorCode::InvalidInput,
                                    "materialized link inputs do not match the LinkPlan order");
    }
    auto bytes = readObjectFile(object.path, LinkUnitErrorCode::MaterializationFailed);
    if (!bytes ||
        !hasELFMagic(ArrayRef<std::uint8_t>(bytes.value().data(), bytes.value().size())) ||
        hashBytes(ArrayRef<std::uint8_t>(bytes.value().data(), bytes.value().size())) !=
            planned.content_digest) {
      return failure<LinkExecution>(LinkUnitErrorCode::MaterializationFailed,
                                    "materialized link object fails its planned digest");
    }
  }

  int temporary_descriptor = -1;
  llvm::SmallString<256> temporary;
  const std::error_code temporary_error = llvm::sys::fs::createUniqueFile(
      request.output_path + ".tmp-%%%%%%", temporary_descriptor, temporary);
  if (temporary_error) {
    return failure<LinkExecution>(LinkUnitErrorCode::PublicationFailed,
                                  "cannot create temporary executable: " +
                                      temporary_error.message());
  }
  const std::error_code close_error = llvm::sys::fs::closeFile(temporary_descriptor);
  if (close_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<LinkExecution>(LinkUnitErrorCode::PublicationFailed,
                                  "cannot close temporary executable: " + close_error.message());
  }

  std::vector<std::string> arguments;
  arguments.reserve(objects.size() + 6);
  arguments.push_back(request.tool_path);
  arguments.push_back("-fuse-ld=lld");
  if (preferSerialLink(object_members_)) {
    arguments.push_back("-Wl,--threads=1");
  }
  if (!request.startup_object_path.empty()) {
    arguments.push_back(request.startup_object_path);
  }
  for (const MaterializedLinkObject &object : objects) {
    arguments.push_back(object.path);
  }
  arguments.push_back("-o");
  arguments.push_back(temporary.str().str());
  std::vector<llvm::StringRef> argument_refs;
  argument_refs.reserve(arguments.size());
  for (const std::string &argument : arguments) {
    argument_refs.emplace_back(argument);
  }
  const std::string tool_stdout = temporary.str().str() + ".stdout";
  const std::string tool_stderr = temporary.str().str() + ".stderr";
  const std::array<std::optional<llvm::StringRef>, 3> redirects{
      std::nullopt, llvm::StringRef(tool_stdout), llvm::StringRef(tool_stderr)};
  std::string execution_error;
  bool execution_failed = false;
  const int exit_code =
      llvm::sys::ExecuteAndWait(request.tool_path, argument_refs, std::nullopt, redirects,
                                request.timeout_seconds, 0, &execution_error, &execution_failed);
  if (execution_failed || exit_code != 0) {
    std::string diagnostic;
    if (auto bytes = readObjectFile(tool_stderr, LinkUnitErrorCode::ToolFailed); bytes) {
      diagnostic.assign(bytes.value().begin(), bytes.value().end());
    }
    static_cast<void>(llvm::sys::fs::remove(temporary));
    static_cast<void>(llvm::sys::fs::remove(tool_stdout));
    static_cast<void>(llvm::sys::fs::remove(tool_stderr));
    return failure<LinkExecution>(
        LinkUnitErrorCode::ToolFailed,
        "controlled linker failed with exit code " + std::to_string(exit_code) +
            (execution_error.empty() ? std::string() : ": " + execution_error) +
            (diagnostic.empty() ? std::string() : ": " + diagnostic));
  }
  static_cast<void>(llvm::sys::fs::remove(tool_stdout));
  static_cast<void>(llvm::sys::fs::remove(tool_stderr));
  auto executable = readObjectFile(temporary.str().str(), LinkUnitErrorCode::PublicationFailed);
  if (!executable ||
      !hasELFMagic(ArrayRef<std::uint8_t>(executable.value().data(), executable.value().size()))) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<LinkExecution>(LinkUnitErrorCode::PublicationFailed,
                                  "controlled linker did not produce a valid ELF executable");
  }
  int executable_descriptor = -1;
  const std::error_code open_error =
      llvm::sys::fs::openFileForRead(temporary, executable_descriptor, llvm::sys::fs::OF_None);
  if (open_error || ::fsync(executable_descriptor) != 0) {
    if (executable_descriptor >= 0) {
      static_cast<void>(llvm::sys::fs::closeFile(executable_descriptor));
    }
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<LinkExecution>(LinkUnitErrorCode::PublicationFailed,
                                  "cannot synchronize linked executable");
  }
  const std::error_code executable_close_error = llvm::sys::fs::closeFile(executable_descriptor);
  if (executable_close_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<LinkExecution>(LinkUnitErrorCode::PublicationFailed,
                                  "cannot close linked executable after synchronization");
  }
  const std::error_code rename_error = llvm::sys::fs::rename(temporary, request.output_path);
  if (rename_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<LinkExecution>(LinkUnitErrorCode::PublicationFailed,
                                  "cannot publish linked executable: " + rename_error.message());
  }
  return LinkExecutionResult::success(LinkExecution{
      request.output_path,
      hashBytes(ArrayRef<std::uint8_t>(executable.value().data(), executable.value().size())),
      std::move(arguments), objects.size()});
}

} // namespace lions::build
