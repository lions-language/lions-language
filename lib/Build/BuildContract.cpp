// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/BuildContract.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <queue>
#include <set>
#include <sstream>
#include <utility>

namespace lions::build {
namespace {

ContractError error(ContractErrorCode code, std::string message) {
  return ContractError{code, std::move(message)};
}

bool hasPrefix(std::string_view value, std::string_view prefix) {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

bool validSchema(std::uint32_t version) { return version == persistentIdentitySchemaVersion; }

bool validPathCharacter(unsigned char value) {
  return std::isalnum(value) != 0 || value == '-' || value == '_' || value == '.' || value == '~';
}

bool validRelativePath(std::string_view path, bool allow_root) {
  if (path.empty() || path.front() == '/' || path.back() == '/' ||
      path.find('\\') != std::string_view::npos) {
    return false;
  }
  if (allow_root && path == ".") {
    return true;
  }
  std::size_t start = 0;
  while (start < path.size()) {
    const std::size_t slash = path.find('/', start);
    const std::size_t end = slash == std::string_view::npos ? path.size() : slash;
    const std::string_view segment = path.substr(start, end - start);
    if (segment.empty() || segment == "." || segment == ".." ||
        !std::all_of(segment.begin(), segment.end(), [](char character) {
          return validPathCharacter(static_cast<unsigned char>(character));
        })) {
      return false;
    }
    if (slash == std::string_view::npos) {
      break;
    }
    start = slash + 1;
  }
  return true;
}

bool validToken(std::string_view token) {
  return !token.empty() && std::all_of(token.begin(), token.end(), [](char character) {
    const auto value = static_cast<unsigned char>(character);
    return std::isalnum(value) != 0 || value == '-' || value == '_' || value == '.';
  });
}

bool validVersion(std::string_view version) {
  return version.size() >= 2 && version.front() == 'v' &&
         std::isdigit(static_cast<unsigned char>(version[1])) != 0 &&
         std::all_of(version.begin() + 1, version.end(), [](char character) {
           const auto value = static_cast<unsigned char>(character);
           return std::isalnum(value) != 0 || value == '.' || value == '-' || value == '+';
         });
}

bool validReplacement(std::string_view replacement) {
  if (replacement.empty()) {
    return true;
  }
  constexpr std::string_view local_prefix = "local-sha256:";
  constexpr std::string_view module_prefix = "module:";
  if (hasPrefix(replacement, local_prefix)) {
    const std::string_view digest = replacement.substr(local_prefix.size());
    return digest.size() == 64 && std::all_of(digest.begin(), digest.end(), [](char character) {
             return std::isdigit(static_cast<unsigned char>(character)) != 0 ||
                    (character >= 'a' && character <= 'f');
           });
  }
  if (hasPrefix(replacement, module_prefix)) {
    const std::string_view value = replacement.substr(module_prefix.size());
    const std::size_t separator = value.rfind('@');
    return separator != std::string_view::npos && separator != 0 &&
           validRelativePath(value.substr(0, separator), false) &&
           validVersion(value.substr(separator + 1));
  }
  return false;
}

void appendField(std::string &output, std::string_view name, std::string_view value) {
  output.append(name);
  output.push_back('=');
  output.append(std::to_string(value.size()));
  output.push_back(':');
  output.append(value);
  output.push_back('\n');
}

bool validPackageVariant(PackageVariant variant) {
  return variant == PackageVariant::Normal || variant == PackageVariant::InternalTest ||
         variant == PackageVariant::ExternalTest || variant == PackageVariant::TestMain ||
         variant == PackageVariant::Tool;
}

bool validActionKind(ActionKind kind) {
  return kind == ActionKind::SourceSelection || kind == ActionKind::CompilePackage ||
         kind == ActionKind::ExportMetadata || kind == ActionKind::Archive ||
         kind == ActionKind::Link || kind == ActionKind::Test || kind == ActionKind::Generate;
}

bool validArtifactKind(ArtifactKind kind) {
  return kind == ArtifactKind::ExportMetadata || kind == ArtifactKind::Object ||
         kind == ArtifactKind::Archive || kind == ArtifactKind::Executable ||
         kind == ArtifactKind::GraphDump || kind == ArtifactKind::Trace;
}

struct ValidatedGraph final {
  std::vector<GraphNodeInput> nodes;
  std::vector<std::string> order;
};

Result<ValidatedGraph, ContractError> validateGraph(std::uint32_t schema_version,
                                                    std::vector<GraphNodeInput> nodes,
                                                    std::string_view required_prefix) {
  if (schema_version != graphSchemaVersion) {
    return Result<ValidatedGraph, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported graph schema version"));
  }
  std::sort(nodes.begin(), nodes.end(),
            [](const auto &left, const auto &right) { return left.identity < right.identity; });
  std::map<std::string, std::size_t> positions;
  for (std::size_t index = 0; index < nodes.size(); ++index) {
    auto &node = nodes[index];
    if (node.identity.empty() || !hasPrefix(node.identity, required_prefix)) {
      return Result<ValidatedGraph, ContractError>::failure(
          error(ContractErrorCode::InvalidNode, "graph node has invalid persistent identity"));
    }
    if (!positions.emplace(node.identity, index).second) {
      return Result<ValidatedGraph, ContractError>::failure(
          error(ContractErrorCode::DuplicateNode, "duplicate graph node: " + node.identity));
    }
    std::sort(node.dependencies.begin(), node.dependencies.end());
    if (std::adjacent_find(node.dependencies.begin(), node.dependencies.end()) !=
        node.dependencies.end()) {
      return Result<ValidatedGraph, ContractError>::failure(error(
          ContractErrorCode::InvalidNode, "graph node has duplicate dependency: " + node.identity));
    }
  }

  std::vector<std::size_t> indegree(nodes.size(), 0);
  std::vector<std::vector<std::size_t>> dependents(nodes.size());
  for (std::size_t index = 0; index < nodes.size(); ++index) {
    for (const auto &dependency : nodes[index].dependencies) {
      const auto found = positions.find(dependency);
      if (found == positions.end()) {
        return Result<ValidatedGraph, ContractError>::failure(
            error(ContractErrorCode::UnknownDependency,
                  "unknown dependency " + dependency + " required by " + nodes[index].identity));
      }
      ++indegree[index];
      dependents[found->second].push_back(index);
    }
  }

  std::priority_queue<std::string, std::vector<std::string>, std::greater<>> ready;
  for (std::size_t index = 0; index < nodes.size(); ++index) {
    if (indegree[index] == 0) {
      ready.push(nodes[index].identity);
    }
  }
  std::vector<std::string> order;
  order.reserve(nodes.size());
  while (!ready.empty()) {
    std::string identity = ready.top();
    ready.pop();
    order.push_back(identity);
    const std::size_t position = positions.at(identity);
    for (const std::size_t dependent : dependents[position]) {
      --indegree[dependent];
      if (indegree[dependent] == 0) {
        ready.push(nodes[dependent].identity);
      }
    }
  }
  if (order.size() != nodes.size()) {
    std::ostringstream message;
    message << "graph contains cycle among:";
    for (std::size_t index = 0; index < nodes.size(); ++index) {
      if (indegree[index] != 0) {
        message << ' ' << nodes[index].identity;
      }
    }
    return Result<ValidatedGraph, ContractError>::failure(
        error(ContractErrorCode::Cycle, message.str()));
  }
  return Result<ValidatedGraph, ContractError>::success(
      ValidatedGraph{std::move(nodes), std::move(order)});
}

} // namespace

std::string_view contractErrorCodeName(ContractErrorCode code) noexcept {
  switch (code) {
  case ContractErrorCode::UnsupportedSchema:
    return "unsupported-schema";
  case ContractErrorCode::InvalidPath:
    return "invalid-path";
  case ContractErrorCode::InvalidVersion:
    return "invalid-version";
  case ContractErrorCode::InvalidReplacement:
    return "invalid-replacement";
  case ContractErrorCode::InvalidDigest:
    return "invalid-digest";
  case ContractErrorCode::InvalidVariant:
    return "invalid-variant";
  case ContractErrorCode::InvalidContext:
    return "invalid-context";
  case ContractErrorCode::InvalidNode:
    return "invalid-node";
  case ContractErrorCode::DuplicateNode:
    return "duplicate-node";
  case ContractErrorCode::UnknownDependency:
    return "unknown-dependency";
  case ContractErrorCode::Cycle:
    return "cycle";
  case ContractErrorCode::InvalidArtifact:
    return "invalid-artifact";
  }
  return "unknown";
}

Result<Digest256, ContractError> Digest256::create(std::string hexadecimal) {
  const bool valid = hexadecimal.size() == 64 &&
                     std::all_of(hexadecimal.begin(), hexadecimal.end(), [](char character) {
                       return std::isdigit(static_cast<unsigned char>(character)) != 0 ||
                              (character >= 'a' && character <= 'f');
                     });
  if (!valid) {
    return Result<Digest256, ContractError>::failure(
        error(ContractErrorCode::InvalidDigest, "digest must be 64 lowercase SHA-256 hex digits"));
  }
  return Result<Digest256, ContractError>::success(Digest256(std::move(hexadecimal)));
}

std::string_view packageVariantName(PackageVariant variant) noexcept {
  switch (variant) {
  case PackageVariant::Normal:
    return "normal";
  case PackageVariant::InternalTest:
    return "internal-test";
  case PackageVariant::ExternalTest:
    return "external-test";
  case PackageVariant::TestMain:
    return "test-main";
  case PackageVariant::Tool:
    return "tool";
  }
  return "unknown";
}

Result<ModuleIdentity, ContractError> ModuleIdentity::create(ModuleIdentityInput input) {
  if (!validSchema(input.schema_version)) {
    return Result<ModuleIdentity, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported module identity schema version"));
  }
  if (!validRelativePath(input.module_path, false)) {
    return Result<ModuleIdentity, ContractError>::failure(
        error(ContractErrorCode::InvalidPath, "module path is not canonical"));
  }
  if ((input.is_main && !input.selected_version.empty()) ||
      (!input.is_main && !validVersion(input.selected_version))) {
    return Result<ModuleIdentity, ContractError>::failure(
        error(ContractErrorCode::InvalidVersion,
              input.is_main ? "main module must not have a selected version"
                            : "dependency module requires a canonical selected version"));
  }
  if (!validReplacement(input.replacement_identity)) {
    return Result<ModuleIdentity, ContractError>::failure(
        error(ContractErrorCode::InvalidReplacement, "replacement identity is not canonical"));
  }
  std::string canonical = "module-v0\n";
  appendField(canonical, "path", input.module_path);
  appendField(canonical, "version", input.selected_version);
  appendField(canonical, "replacement", input.replacement_identity);
  appendField(canonical, "main", input.is_main ? "1" : "0");
  return Result<ModuleIdentity, ContractError>::success(
      ModuleIdentity(std::move(input.module_path), std::move(input.selected_version),
                     std::move(input.replacement_identity), input.is_main, std::move(canonical)));
}

Result<PackageIdentity, ContractError> PackageIdentity::create(PackageIdentityInput input) {
  if (!validSchema(input.schema_version)) {
    return Result<PackageIdentity, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported package identity schema version"));
  }
  if (!validRelativePath(input.module_relative_path, true)) {
    return Result<PackageIdentity, ContractError>::failure(error(
        ContractErrorCode::InvalidPath, "package path is not module-relative canonical form"));
  }
  if (!validPackageVariant(input.variant)) {
    return Result<PackageIdentity, ContractError>::failure(
        error(ContractErrorCode::InvalidVariant, "unknown package variant"));
  }
  std::string canonical = "package-v0\n";
  appendField(canonical, "module", input.module.canonical());
  appendField(canonical, "path", input.module_relative_path);
  appendField(canonical, "variant", packageVariantName(input.variant));
  return Result<PackageIdentity, ContractError>::success(
      PackageIdentity(std::move(input.module), std::move(input.module_relative_path), input.variant,
                      std::move(canonical)));
}

Result<SourceFileIdentity, ContractError>
SourceFileIdentity::create(SourceFileIdentityInput input) {
  if (!validSchema(input.schema_version)) {
    return Result<SourceFileIdentity, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported source identity schema version"));
  }
  if (!validRelativePath(input.package_relative_path, false)) {
    return Result<SourceFileIdentity, ContractError>::failure(error(
        ContractErrorCode::InvalidPath, "source path is not package-relative canonical form"));
  }
  std::string canonical = "source-file-v0\n";
  appendField(canonical, "package", input.package.canonical());
  appendField(canonical, "path", input.package_relative_path);
  appendField(canonical, "sha256", input.content_digest.hexadecimal());
  return Result<SourceFileIdentity, ContractError>::success(
      SourceFileIdentity(std::move(input.package), std::move(input.package_relative_path),
                         std::move(input.content_digest), std::move(canonical)));
}

Result<BuildContext, ContractError> BuildContext::create(BuildContextInput input) {
  if (!validSchema(input.schema_version)) {
    return Result<BuildContext, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported build context schema version"));
  }
  if (!validToken(input.goos) || !validToken(input.goarch) || !validToken(input.release_tag) ||
      !validToken(input.compiler_tag) || !validToken(input.target_triple) ||
      !validToken(input.profile) ||
      !std::all_of(input.custom_tags.begin(), input.custom_tags.end(), validToken)) {
    return Result<BuildContext, ContractError>::failure(
        error(ContractErrorCode::InvalidContext, "build context contains an invalid token"));
  }
  std::sort(input.custom_tags.begin(), input.custom_tags.end());
  input.custom_tags.erase(std::unique(input.custom_tags.begin(), input.custom_tags.end()),
                          input.custom_tags.end());
  std::string canonical = "build-context-v0\n";
  appendField(canonical, "goos", input.goos);
  appendField(canonical, "goarch", input.goarch);
  appendField(canonical, "release", input.release_tag);
  appendField(canonical, "compiler", input.compiler_tag);
  appendField(canonical, "cgo", input.cgo_enabled ? "1" : "0");
  appendField(canonical, "target", input.target_triple);
  appendField(canonical, "profile", input.profile);
  for (const auto &tag : input.custom_tags) {
    appendField(canonical, "tag", tag);
  }
  return Result<BuildContext, ContractError>::success(
      BuildContext(std::move(input), std::move(canonical)));
}

Result<PackageGraph, ContractError> PackageGraph::create(std::uint32_t schema_version,
                                                         std::vector<GraphNodeInput> nodes) {
  auto result = validateGraph(schema_version, std::move(nodes), "package-v0\n");
  if (!result) {
    return Result<PackageGraph, ContractError>::failure(std::move(result).error());
  }
  ValidatedGraph graph = std::move(result).value();
  return Result<PackageGraph, ContractError>::success(
      PackageGraph(std::move(graph.nodes), std::move(graph.order)));
}

Result<ActionGraph, ContractError> ActionGraph::create(std::uint32_t schema_version,
                                                       std::vector<ActionNodeInput> nodes) {
  for (const auto &node : nodes) {
    if (!validActionKind(node.kind) || node.logical_output.empty() ||
        node.logical_output.front() == '/' || node.logical_output.find("..") != std::string::npos) {
      return Result<ActionGraph, ContractError>::failure(
          error(ContractErrorCode::InvalidNode, "action node kind or logical output is invalid"));
    }
  }
  std::sort(nodes.begin(), nodes.end(), [](const auto &left, const auto &right) {
    return left.action_id.hexadecimal() < right.action_id.hexadecimal();
  });
  std::vector<GraphNodeInput> projected;
  projected.reserve(nodes.size());
  for (const auto &node : nodes) {
    projected.push_back(
        GraphNodeInput{"action-sha256:" + node.action_id.hexadecimal(), node.dependencies});
  }
  auto result = validateGraph(schema_version, std::move(projected), "action-sha256:");
  if (!result) {
    return Result<ActionGraph, ContractError>::failure(std::move(result).error());
  }
  ValidatedGraph graph = std::move(result).value();
  return Result<ActionGraph, ContractError>::success(
      ActionGraph(std::move(nodes), std::move(graph.order)));
}

Result<ArtifactRecord, ContractError> validateArtifact(ArtifactRecord record) {
  if (!validSchema(record.schema_version)) {
    return Result<ArtifactRecord, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported artifact schema version"));
  }
  if (!validArtifactKind(record.kind) || record.logical_name.empty() ||
      record.logical_name.front() == '/' || record.logical_name.find("..") != std::string::npos) {
    return Result<ArtifactRecord, ContractError>::failure(
        error(ContractErrorCode::InvalidArtifact, "artifact kind or logical name is invalid"));
  }
  return Result<ArtifactRecord, ContractError>::success(std::move(record));
}

Result<FailureRecord, ContractError> validateFailure(FailureRecord record) {
  if (!validSchema(record.schema_version)) {
    return Result<FailureRecord, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported failure schema version"));
  }
  if (!validToken(record.stable_code) || record.message.empty()) {
    return Result<FailureRecord, ContractError>::failure(
        error(ContractErrorCode::InvalidArtifact, "failure code or message is invalid"));
  }
  std::sort(record.incomplete_dependents.begin(), record.incomplete_dependents.end());
  if (std::adjacent_find(record.incomplete_dependents.begin(),
                         record.incomplete_dependents.end()) !=
      record.incomplete_dependents.end()) {
    return Result<FailureRecord, ContractError>::failure(
        error(ContractErrorCode::InvalidArtifact, "failure record repeats a dependent"));
  }
  return Result<FailureRecord, ContractError>::success(std::move(record));
}

Result<TraceEvent, ContractError> validateTraceEvent(TraceEvent event) {
  if (!validSchema(event.schema_version)) {
    return Result<TraceEvent, ContractError>::failure(
        error(ContractErrorCode::UnsupportedSchema, "unsupported trace schema version"));
  }
  if (event.sequence == 0 || !validToken(event.event)) {
    return Result<TraceEvent, ContractError>::failure(
        error(ContractErrorCode::InvalidArtifact, "trace sequence or event is invalid"));
  }
  return Result<TraceEvent, ContractError>::success(std::move(event));
}

} // namespace lions::build
