// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/ModuleResolution.h"

#include "lions/Build/ActionIdentity.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

namespace lions::build {
namespace {

ModuleResolutionError resolutionError(ModuleResolutionErrorCode code, std::string module,
                                      std::string stable_code, std::string message) {
  return ModuleResolutionError{code, std::move(module), std::move(stable_code),
                               std::move(message)};
}

template <typename Value>
Result<Value, ModuleResolutionError> failure(ModuleResolutionErrorCode code, std::string module,
                                             std::string stable_code, std::string message) {
  return Result<Value, ModuleResolutionError>::failure(
      resolutionError(code, std::move(module), std::move(stable_code), std::move(message)));
}

std::string moduleKey(const ModuleVersion &module) {
  return module.path + "@" + module.version;
}

std::string lowerASCII(std::string_view value) {
  std::string result(value);
  std::transform(result.begin(), result.end(), result.begin(),
                 [](unsigned char byte) { return static_cast<char>(std::tolower(byte)); });
  return result;
}

bool validDigest(std::string_view value) {
  return static_cast<bool>(Digest256::create(std::string(value)));
}

bool startsWith(std::string_view value, std::string_view prefix) {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

bool endsWith(std::string_view value, std::string_view suffix) {
  return value.size() >= suffix.size() &&
         value.substr(value.size() - suffix.size()) == suffix;
}

std::string rawDigest(std::string_view value) {
  return contentIdentity(ArrayRef<std::uint8_t>(
                             reinterpret_cast<const std::uint8_t *>(value.data()), value.size()))
      .hexadecimal();
}

std::vector<std::string_view> split(std::string_view value, char delimiter) {
  std::vector<std::string_view> result;
  for (std::size_t begin = 0; begin <= value.size();) {
    const std::size_t end = value.find(delimiter, begin);
    result.push_back(value.substr(
        begin, end == std::string_view::npos ? value.size() - begin : end - begin));
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  return result;
}

std::string_view trim(std::string_view value) {
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
    value.remove_prefix(1);
  }
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
    value.remove_suffix(1);
  }
  return value;
}

bool decimalLess(std::string_view left, std::string_view right) {
  while (left.size() > 1 && left.front() == '0') {
    left.remove_prefix(1);
  }
  while (right.size() > 1 && right.front() == '0') {
    right.remove_prefix(1);
  }
  return left.size() != right.size() ? left.size() < right.size() : left < right;
}

int compareDecimal(std::string_view left, std::string_view right) {
  if (left == right) {
    return 0;
  }
  return decimalLess(left, right) ? -1 : 1;
}

struct SemanticVersion final {
  std::array<std::string_view, 3> core;
  std::vector<std::string_view> prerelease;
};

std::optional<SemanticVersion> parseSemanticVersion(std::string_view value) {
  if (!isValidModuleVersion(value)) {
    return std::nullopt;
  }
  value.remove_prefix(1);
  if (const std::size_t plus = value.find('+'); plus != std::string_view::npos) {
    value = value.substr(0, plus);
  }
  const std::size_t dash = value.find('-');
  const std::string_view core = value.substr(0, dash);
  SemanticVersion parsed;
  const auto components = split(core, '.');
  if (components.size() != 3) {
    return std::nullopt;
  }
  std::copy(components.begin(), components.end(), parsed.core.begin());
  if (dash != std::string_view::npos) {
    parsed.prerelease = split(value.substr(dash + 1), '.');
  }
  return parsed;
}

bool numericIdentifier(std::string_view value) {
  return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return std::isdigit(byte) != 0;
         });
}

int compareGoVersion(std::string_view left, std::string_view right) {
  const auto parse = [](std::string_view value) {
    std::array<unsigned, 3> result{};
    const auto parts = split(value, '.');
    for (std::size_t index = 0; index < std::min(parts.size(), result.size()); ++index) {
      const auto converted = std::from_chars(parts[index].data(),
                                             parts[index].data() + parts[index].size(),
                                             result[index]);
      if (converted.ec != std::errc{}) {
        return std::array<unsigned, 3>{};
      }
    }
    return result;
  };
  const auto l = parse(left);
  const auto r = parse(right);
  if (l == r) {
    return 0;
  }
  return l < r ? -1 : 1;
}

bool validMetadata(const ModuleRequirementMetadata &metadata, const ModuleVersion &requested,
                   bool local) {
  if (metadata.schema_version != moduleResolutionSchemaVersion ||
      metadata.module != requested || !validDigest(metadata.provenance_digest) ||
      metadata.requirements.size() > 100000U) {
    return false;
  }
  if ((!local && (!isValidModulePath(requested.path) ||
                  !isValidModuleVersion(requested.version))) || requested.path.empty()) {
    return false;
  }
  for (const auto &requirement : metadata.requirements) {
    if (!isValidModulePath(requirement.path) || !isValidModuleVersion(requirement.version)) {
      return false;
    }
  }
  for (const auto &range : metadata.retractions) {
    if (!isValidModuleVersion(range.low) || !isValidModuleVersion(range.high) ||
        compareModuleVersions(range.low, range.high) > 0) {
      return false;
    }
  }
  return true;
}

const ModuleReplacementRecord *replacementFor(const CanonicalModuleGraph &graph,
                                               const ModuleVersion &module) {
  const ModuleReplacementRecord *wildcard = nullptr;
  for (const auto &replacement : graph.replacements()) {
    if (replacement.old_path != module.path) {
      continue;
    }
    if (replacement.old_version == module.version) {
      return &replacement;
    }
    if (replacement.old_version.empty()) {
      wildcard = &replacement;
    }
  }
  return wildcard;
}

bool excluded(const CanonicalModuleGraph &graph, const ModuleVersion &module) {
  return std::any_of(graph.exclusions().begin(), graph.exclusions().end(),
                     [&](const auto &record) {
                       return record.path == module.path && record.version == module.version;
                     });
}

bool inRetractionRange(std::string_view version, const ModuleRetractionRecord &range) {
  return compareModuleVersions(version, range.low) >= 0 &&
         compareModuleVersions(version, range.high) <= 0;
}

bool globMatch(std::string_view pattern, std::string_view value) {
  std::size_t p = 0;
  std::size_t v = 0;
  std::size_t star = std::string_view::npos;
  std::size_t retry = 0;
  while (v < value.size()) {
    if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == value[v])) {
      ++p;
      ++v;
    } else if (p < pattern.size() && pattern[p] == '*') {
      star = p++;
      retry = v;
    } else if (star != std::string_view::npos) {
      p = star + 1;
      v = ++retry;
    } else {
      return false;
    }
  }
  while (p < pattern.size() && pattern[p] == '*') {
    ++p;
  }
  return p == pattern.size();
}

bool matchesPrefixPatterns(std::string_view patterns, std::string_view module_path) {
  for (std::string_view pattern : split(patterns, ',')) {
    pattern = trim(pattern);
    if (pattern.empty() || pattern == "none") {
      continue;
    }
    for (std::size_t end = module_path.size();;) {
      if (globMatch(pattern, module_path.substr(0, end))) {
        return true;
      }
      if (end == 0) {
        break;
      }
      const std::size_t slash = module_path.rfind('/', end - 1);
      if (slash == std::string_view::npos) {
        break;
      }
      end = slash;
    }
  }
  return false;
}

bool safeEnvironmentValue(std::string_view value) {
  return value.size() <= 1024U * 1024U && value.find('\0') == std::string_view::npos &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return byte == '\t' || (byte >= 0x20U && byte != 0x7fU);
         });
}

std::string redactEndpoint(std::string_view endpoint) {
  const std::size_t scheme = endpoint.find("://");
  if (scheme == std::string_view::npos) {
    return std::string(endpoint);
  }
  const std::size_t authority_begin = scheme + 3;
  const std::size_t authority_end = endpoint.find('/', authority_begin);
  const std::size_t at = endpoint.find('@', authority_begin);
  if (at == std::string_view::npos ||
      (authority_end != std::string_view::npos && at > authority_end)) {
    return std::string(endpoint);
  }
  return std::string(endpoint.substr(0, authority_begin)) + "***@" +
         std::string(endpoint.substr(at + 1));
}

std::string redactProxyList(std::string_view value) {
  std::string result;
  for (std::size_t begin = 0; begin < value.size();) {
    const std::size_t separator = value.find_first_of(",|", begin);
    const std::string_view token = value.substr(
        begin, separator == std::string_view::npos ? value.size() - begin : separator - begin);
    result += redactEndpoint(token);
    if (separator == std::string_view::npos) {
      break;
    }
    result.push_back(value[separator]);
    begin = separator + 1;
  }
  return result;
}

bool validProxyEndpoint(std::string_view endpoint) {
  if (endpoint == "direct" || endpoint == "off") {
    return true;
  }
  if (!(startsWith(endpoint, "http://") || startsWith(endpoint, "https://") ||
        startsWith(endpoint, "file://")) ||
      endpoint.find_first_of("?#\r\n\0") != std::string_view::npos ||
      endpoint.find(' ') != std::string_view::npos) {
    return false;
  }
  const std::size_t scheme = endpoint.find("://");
  return scheme != std::string_view::npos && scheme + 3 < endpoint.size();
}

std::string appendProxyURL(std::string endpoint, const ModuleVersion &module) {
  while (!endpoint.empty() && endpoint.back() == '/') {
    endpoint.pop_back();
  }
  return endpoint + "/" + module.path + "/@v/" + module.version + ".zip";
}

} // namespace

std::string_view moduleResolutionErrorCodeName(ModuleResolutionErrorCode code) noexcept {
  switch (code) {
  case ModuleResolutionErrorCode::UnsupportedSchema: return "unsupported-schema";
  case ModuleResolutionErrorCode::InvalidInput: return "invalid-input";
  case ModuleResolutionErrorCode::InvalidVersion: return "invalid-version";
  case ModuleResolutionErrorCode::Duplicate: return "duplicate";
  case ModuleResolutionErrorCode::ResourceLimit: return "resource-limit";
  case ModuleResolutionErrorCode::MissingMetadata: return "missing-metadata";
  case ModuleResolutionErrorCode::ExcludedVersion: return "excluded-version";
  case ModuleResolutionErrorCode::AmbiguousReplacement: return "ambiguous-replacement";
  case ModuleResolutionErrorCode::OfflineMiss: return "offline-miss";
  case ModuleResolutionErrorCode::NetworkDisabled: return "network-disabled";
  case ModuleResolutionErrorCode::FetchNotFound: return "fetch-not-found";
  case ModuleResolutionErrorCode::FetchFailed: return "fetch-failed";
  case ModuleResolutionErrorCode::MissingChecksum: return "missing-checksum";
  case ModuleResolutionErrorCode::ChecksumMismatch: return "checksum-mismatch";
  case ModuleResolutionErrorCode::InvalidArchive: return "invalid-archive";
  case ModuleResolutionErrorCode::CorruptStore: return "corrupt-store";
  case ModuleResolutionErrorCode::PublicationFailed: return "publication-failed";
  case ModuleResolutionErrorCode::InvalidVendorManifest: return "invalid-vendor-manifest";
  case ModuleResolutionErrorCode::InconsistentVendor: return "inconsistent-vendor";
  }
  return "unknown";
}

int compareModuleVersions(std::string_view left, std::string_view right) noexcept {
  if (left == right) {
    return 0;
  }
  if (left == "none") {
    return -1;
  }
  if (right == "none") {
    return 1;
  }
  if (left.empty()) {
    return 1;
  }
  if (right.empty()) {
    return -1;
  }
  const auto l = parseSemanticVersion(left);
  const auto r = parseSemanticVersion(right);
  if (!l || !r) {
    return left < right ? -1 : 1;
  }
  for (std::size_t index = 0; index < 3; ++index) {
    const int compared = compareDecimal(l->core[index], r->core[index]);
    if (compared != 0) {
      return compared;
    }
  }
  if (l->prerelease.empty() != r->prerelease.empty()) {
    return l->prerelease.empty() ? 1 : -1;
  }
  for (std::size_t index = 0;
       index < std::min(l->prerelease.size(), r->prerelease.size()); ++index) {
    const auto lp = l->prerelease[index];
    const auto rp = r->prerelease[index];
    if (lp == rp) {
      continue;
    }
    const bool ln = numericIdentifier(lp);
    const bool rn = numericIdentifier(rp);
    if (ln != rn) {
      return ln ? -1 : 1;
    }
    if (ln) {
      return compareDecimal(lp, rp);
    }
    return lp < rp ? -1 : 1;
  }
  if (l->prerelease.size() == r->prerelease.size()) {
    return 0;
  }
  return l->prerelease.size() < r->prerelease.size() ? -1 : 1;
}

Result<ResolvedModuleGraph, ModuleResolutionError>
ModuleResolver::resolve(const CanonicalModuleGraph &graph, ModuleRequirementProvider &provider,
                        ModuleResolverOptions options) {
  if (options.schema_version != moduleResolutionSchemaVersion) {
    return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::UnsupportedSchema, {},
                                        "LION-MOD-RESOLVE-SCHEMA",
                                        "unsupported module resolver schema");
  }
  if (options.maximum_modules == 0 || options.maximum_requirements == 0 ||
      static_cast<std::uint8_t>(options.pruning) >
          static_cast<std::uint8_t>(ModulePruningMode::Workspace)) {
    return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::InvalidInput, {},
                                        "LION-MOD-RESOLVE-OPTIONS",
                                        "module resolver options are invalid");
  }

  std::map<std::string, std::string, std::less<>> selected;
  std::set<std::string, std::less<>> main_paths;
  std::set<std::string, std::less<>> direct_paths;
  std::map<std::string, std::string, std::less<>> provenance;
  std::map<std::string, std::vector<ModuleRetractionRecord>, std::less<>> retractions;
  for (const auto &root : graph.roots()) {
    selected[root.module_path] = "";
    main_paths.insert(root.module_path);
    provenance[root.module_path] = root.manifest_digest;
  }
  for (const auto &requirement : graph.requirements()) {
    if (!requirement.indirect) {
      direct_paths.insert(requirement.path);
    }
  }

  std::vector<ModuleVersion> queue;
  queue.reserve(graph.requirements().size());
  for (const auto &requirement : graph.requirements()) {
    queue.push_back({requirement.path, requirement.version});
  }
  std::set<std::pair<std::string, std::string>> loaded;
  std::size_t requirement_count = queue.size();
  std::size_t provider_loads = 0;
  for (std::size_t cursor = 0; cursor < queue.size(); ++cursor) {
    const ModuleVersion requested = queue[cursor];
    if (!isValidModulePath(requested.path) || !isValidModuleVersion(requested.version)) {
      return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::InvalidVersion,
                                          moduleKey(requested), "LION-MOD-INVALID-VERSION",
                                          "resolver received invalid module identity");
    }
    if (main_paths.find(requested.path) != main_paths.end()) {
      continue;
    }
    if (excluded(graph, requested)) {
      return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::ExcludedVersion,
                                          moduleKey(requested), "LION-MOD-EXCLUDED",
                                          "required module version is excluded");
    }
    auto existing = selected.find(requested.path);
    if (existing == selected.end() || compareModuleVersions(existing->second, requested.version) < 0) {
      selected[requested.path] = requested.version;
    }
    if (!loaded.emplace(requested.path, requested.version).second) {
      continue;
    }
    if (loaded.size() > options.maximum_modules) {
      return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::ResourceLimit,
                                          moduleKey(requested), "LION-MOD-MODULE-LIMIT",
                                          "module graph exceeds module limit");
    }

    ModuleVersion effective = requested;
    bool local = false;
    if (const auto *replacement = replacementFor(graph, requested)) {
      local = replacement->local;
      effective = {replacement->new_path, replacement->new_version};
      if ((!local && (!isValidModulePath(effective.path) ||
                      !isValidModuleVersion(effective.version))) ||
          (local && effective.path.empty())) {
        return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::AmbiguousReplacement,
                                            moduleKey(requested),
                                            "LION-MOD-INVALID-REPLACEMENT",
                                            "selected replacement is invalid");
      }
    }
    auto metadata_result = provider.load(requested, effective, local);
    ++provider_loads;
    if (!metadata_result) {
      return Result<ResolvedModuleGraph, ModuleResolutionError>::failure(
          std::move(metadata_result).error());
    }
    ModuleRequirementMetadata metadata = std::move(metadata_result).value();
    if (!validMetadata(metadata, requested, false)) {
      return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::MissingMetadata,
                                          moduleKey(requested), "LION-MOD-METADATA-INVALID",
                                          "requirement provider returned invalid metadata");
    }
    provenance[moduleKey(requested)] = metadata.provenance_digest;
    retractions[requested.path].insert(retractions[requested.path].end(),
                                       metadata.retractions.begin(), metadata.retractions.end());

    const bool expand = options.pruning == ModulePruningMode::Unpruned ||
                        metadata.go_version.empty() ||
                        compareGoVersion(metadata.go_version, "1.17") < 0;
    if (expand) {
      requirement_count += metadata.requirements.size();
      if (requirement_count > options.maximum_requirements) {
        return failure<ResolvedModuleGraph>(ModuleResolutionErrorCode::ResourceLimit,
                                            moduleKey(requested),
                                            "LION-MOD-REQUIREMENT-LIMIT",
                                            "module graph exceeds requirement limit");
      }
      queue.insert(queue.end(), metadata.requirements.begin(), metadata.requirements.end());
    }
  }

  ResolvedModuleGraph result;
  result.provider_loads_ = provider_loads;
  for (const auto &[path, version] : selected) {
    ResolvedModule module;
    module.selected = {path, version};
    module.effective = module.selected;
    module.main = main_paths.find(path) != main_paths.end();
    module.direct = direct_paths.find(path) != direct_paths.end();
    if (!module.main) {
      if (const auto *replacement = replacementFor(graph, module.selected)) {
        module.local_replacement = replacement->local;
        module.effective = {replacement->new_path, replacement->new_version};
      }
      auto found = provenance.find(moduleKey(module.selected));
      if (found != provenance.end()) {
        module.provenance_digest = found->second;
      }
      auto ranges = retractions.find(path);
      if (ranges != retractions.end()) {
        module.retracted = std::any_of(ranges->second.begin(), ranges->second.end(),
                                       [&](const auto &range) {
                                         return inRetractionRange(version, range);
                                       });
      }
    } else {
      module.provenance_digest = provenance[path];
    }
    result.modules_.push_back(std::move(module));
  }
  std::stable_sort(result.modules_.begin(), result.modules_.end(),
                   [](const auto &left, const auto &right) {
                     if (left.main != right.main) {
                       return left.main;
                     }
                     return left.selected.path < right.selected.path;
                   });
  result.canonical_ = "module-resolution-v0\n";
  result.canonical_ += "input=" + graph.digest() + "\n";
  result.canonical_ += "pruning=" + std::to_string(static_cast<unsigned>(options.pruning)) + "\n";
  for (const auto &module : result.modules_) {
    result.canonical_ += "module=" + moduleKey(module.selected) + "=>" +
                         moduleKey(module.effective) + "|main=" +
                         (module.main ? "1" : "0") + "|direct=" +
                         (module.direct ? "1" : "0") + "|local=" +
                         (module.local_replacement ? "1" : "0") + "|retracted=" +
                         (module.retracted ? "1" : "0") + "|provenance=" +
                         module.provenance_digest + "\n";
  }
  result.digest_ = rawDigest(result.canonical_);
  return Result<ResolvedModuleGraph, ModuleResolutionError>::success(std::move(result));
}

Result<ModuleNetworkPolicy, ModuleResolutionError>
ModuleNetworkPolicy::create(std::vector<ModuleEnvironmentRecord> environment, bool offline) {
  static const std::set<std::string, std::less<>> allowed = {
      "GONOPROXY", "GONOSUMDB", "GOPRIVATE", "GOPROXY", "GOSUMDB"};
  std::sort(environment.begin(), environment.end(),
            [](const auto &left, const auto &right) { return left.name < right.name; });
  for (std::size_t index = 0; index < environment.size(); ++index) {
    if (allowed.find(environment[index].name) == allowed.end() ||
        !safeEnvironmentValue(environment[index].value) ||
        (index != 0 && environment[index - 1].name == environment[index].name)) {
      return failure<ModuleNetworkPolicy>(ModuleResolutionErrorCode::InvalidInput, {},
                                          "LION-MOD-ENVIRONMENT",
                                          "module environment is duplicated or not whitelisted");
    }
  }
  ModuleNetworkPolicy policy;
  policy.offline_ = offline;
  policy.goproxy_ = "off";
  policy.gosumdb_ = "off";
  for (const auto &record : environment) {
    if (record.name == "GOPROXY") policy.goproxy_ = record.value;
    else if (record.name == "GONOPROXY") policy.gonoproxy_ = record.value;
    else if (record.name == "GOPRIVATE") policy.goprivate_ = record.value;
    else if (record.name == "GOSUMDB") policy.gosumdb_ = record.value;
    else if (record.name == "GONOSUMDB") policy.gonosumdb_ = record.value;
  }
  if (policy.gonoproxy_.empty()) policy.gonoproxy_ = policy.goprivate_;
  if (policy.gonosumdb_.empty()) policy.gonosumdb_ = policy.goprivate_;
  if (policy.goproxy_.empty()) {
    return failure<ModuleNetworkPolicy>(ModuleResolutionErrorCode::InvalidInput, {},
                                        "LION-MOD-EMPTY-PROXY", "GOPROXY is empty");
  }
  policy.canonical_ = "module-network-policy-v0\n";
  policy.canonical_ += std::string("offline=") + (offline ? "1\n" : "0\n");
  policy.canonical_ += "goproxy=" + redactProxyList(policy.goproxy_) + "\n";
  policy.canonical_ += "gonoproxy=" + policy.gonoproxy_ + "\n";
  policy.canonical_ += "goprivate=" + policy.goprivate_ + "\n";
  policy.canonical_ += "gosumdb=" + redactEndpoint(policy.gosumdb_) + "\n";
  policy.canonical_ += "gonosumdb=" + policy.gonosumdb_ + "\n";
  return Result<ModuleNetworkPolicy, ModuleResolutionError>::success(std::move(policy));
}

bool ModuleNetworkPolicy::privateModule(std::string_view module_path) const noexcept {
  return matchesPrefixPatterns(goprivate_, module_path);
}

bool ModuleNetworkPolicy::checksumRequired(std::string_view module_path) const noexcept {
  return gosumdb_ != "off" && !matchesPrefixPatterns(gonosumdb_, module_path);
}

Result<std::vector<ModuleFetchAttempt>, ModuleResolutionError>
ModuleNetworkPolicy::attemptsFor(std::string_view module_path) const {
  if (!isValidModulePath(module_path)) {
    return failure<std::vector<ModuleFetchAttempt>>(ModuleResolutionErrorCode::InvalidInput,
                                                    std::string(module_path),
                                                    "LION-MOD-FETCH-PATH",
                                                    "invalid module path for fetch policy");
  }
  if (offline_) {
    return Result<std::vector<ModuleFetchAttempt>, ModuleResolutionError>::success(
        {{ModuleFetchAttemptKind::Disabled, "off", "off", false}});
  }
  if (matchesPrefixPatterns(gonoproxy_, module_path)) {
    return Result<std::vector<ModuleFetchAttempt>, ModuleResolutionError>::success(
        {{ModuleFetchAttemptKind::Direct, "direct", "direct", false}});
  }
  std::vector<ModuleFetchAttempt> result;
  for (std::size_t begin = 0; begin < goproxy_.size();) {
    const std::size_t separator = goproxy_.find_first_of(",|", begin);
    const std::string_view token = trim(std::string_view(goproxy_).substr(
        begin, separator == std::string::npos ? goproxy_.size() - begin : separator - begin));
    const bool fallback_any = separator != std::string::npos && goproxy_[separator] == '|';
    if (!token.empty()) {
      if (!validProxyEndpoint(token)) {
        return failure<std::vector<ModuleFetchAttempt>>(
            ModuleResolutionErrorCode::InvalidInput, std::string(module_path),
            "LION-MOD-PROXY-URL", "GOPROXY contains an invalid endpoint");
      }
      if (token == "off") {
        result.push_back({ModuleFetchAttemptKind::Disabled, "off", "off", false});
        break;
      }
      if (token == "direct") {
        result.push_back({ModuleFetchAttemptKind::Direct, "direct", "direct", false});
        break;
      }
      result.push_back({ModuleFetchAttemptKind::Proxy, std::string(token),
                        redactEndpoint(token), fallback_any});
    }
    if (separator == std::string::npos) {
      break;
    }
    begin = separator + 1;
  }
  if (result.empty()) {
    return failure<std::vector<ModuleFetchAttempt>>(ModuleResolutionErrorCode::InvalidInput,
                                                    std::string(module_path),
                                                    "LION-MOD-PROXY-LIST",
                                                    "GOPROXY contains no usable entries");
  }
  return Result<std::vector<ModuleFetchAttempt>, ModuleResolutionError>::success(
      std::move(result));
}

namespace {

std::optional<std::uint16_t> little16(ArrayRef<std::uint8_t> bytes, std::size_t offset) {
  if (offset > bytes.size() || bytes.size() - offset < 2) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(bytes[offset]) |
         static_cast<std::uint16_t>(bytes[offset + 1] << 8U);
}

std::optional<std::uint32_t> little32(ArrayRef<std::uint8_t> bytes, std::size_t offset) {
  if (offset > bytes.size() || bytes.size() - offset < 4) {
    return std::nullopt;
  }
  return static_cast<std::uint32_t>(bytes[offset]) |
         (static_cast<std::uint32_t>(bytes[offset + 1]) << 8U) |
         (static_cast<std::uint32_t>(bytes[offset + 2]) << 16U) |
         (static_cast<std::uint32_t>(bytes[offset + 3]) << 24U);
}

std::string hexadecimal(const std::array<std::uint8_t, 32> &digest) {
  std::ostringstream output;
  output << std::hex << std::setfill('0');
  for (const std::uint8_t byte : digest) {
    output << std::setw(2) << static_cast<unsigned>(byte);
  }
  return output.str();
}

std::string base64(ArrayRef<std::uint8_t> bytes) {
  static constexpr std::string_view alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string result;
  result.reserve(((bytes.size() + 2) / 3) * 4);
  for (std::size_t offset = 0; offset < bytes.size(); offset += 3) {
    const std::uint32_t first = bytes[offset];
    const std::uint32_t second = offset + 1 < bytes.size() ? bytes[offset + 1] : 0;
    const std::uint32_t third = offset + 2 < bytes.size() ? bytes[offset + 2] : 0;
    const std::uint32_t value = (first << 16U) | (second << 8U) | third;
    result.push_back(alphabet[(value >> 18U) & 0x3fU]);
    result.push_back(alphabet[(value >> 12U) & 0x3fU]);
    result.push_back(offset + 1 < bytes.size() ? alphabet[(value >> 6U) & 0x3fU] : '=');
    result.push_back(offset + 2 < bytes.size() ? alphabet[value & 0x3fU] : '=');
  }
  return result;
}

bool validArchivePath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.find('\\') != std::string_view::npos ||
      path.find('\0') != std::string_view::npos || path.find('\n') != std::string_view::npos) {
    return false;
  }
  if (path.back() == '/') {
    path.remove_suffix(1);
  }
  if (path.empty()) {
    return false;
  }
  for (std::string_view component : split(path, '/')) {
    if (component.empty() || component == "." || component == "..") {
      return false;
    }
  }
  return true;
}

struct ZipEntry final {
  std::string name;
  std::uint16_t flags = 0;
  std::uint16_t method = 0;
  std::uint32_t crc = 0;
  std::uint32_t compressed_size = 0;
  std::uint32_t uncompressed_size = 0;
  std::uint32_t local_offset = 0;
  std::uint32_t external_attributes = 0;
};

Result<std::vector<std::uint8_t>, ModuleResolutionError>
extractEntry(ArrayRef<std::uint8_t> archive, const ZipEntry &entry, std::size_t central_offset) {
  const auto signature = little32(archive, entry.local_offset);
  const auto flags = little16(archive, static_cast<std::size_t>(entry.local_offset) + 6);
  const auto method = little16(archive, static_cast<std::size_t>(entry.local_offset) + 8);
  const auto name_length = little16(archive, static_cast<std::size_t>(entry.local_offset) + 26);
  const auto extra_length = little16(archive, static_cast<std::size_t>(entry.local_offset) + 28);
  if (!signature || *signature != 0x04034b50U || !flags || !method || !name_length ||
      !extra_length || *flags != entry.flags || *method != entry.method) {
    return failure<std::vector<std::uint8_t>>(
        ModuleResolutionErrorCode::InvalidArchive, entry.name, "LION-MOD-ZIP-LOCAL",
        "module zip local header is missing or disagrees with central directory");
  }
  const std::size_t name_offset = static_cast<std::size_t>(entry.local_offset) + 30;
  if (name_offset > archive.size() ||
      static_cast<std::size_t>(*name_length) + static_cast<std::size_t>(*extra_length) >
          archive.size() - name_offset) {
    return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                              entry.name, "LION-MOD-ZIP-LOCAL-BOUNDS",
                                              "module zip local header exceeds archive");
  }
  const std::string local_name(reinterpret_cast<const char *>(archive.data() + name_offset),
                               *name_length);
  if (local_name != entry.name) {
    return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                              entry.name, "LION-MOD-ZIP-NAME-MISMATCH",
                                              "module zip local and central names differ");
  }
  const std::size_t data_offset = name_offset + *name_length + *extra_length;
  if (data_offset > central_offset || entry.compressed_size > central_offset - data_offset) {
    return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                              entry.name, "LION-MOD-ZIP-DATA-BOUNDS",
                                              "module zip entry overlaps central directory");
  }
  std::vector<std::uint8_t> output(entry.uncompressed_size);
  if (entry.method == 0) {
    if (entry.compressed_size != entry.uncompressed_size) {
      return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                                entry.name, "LION-MOD-ZIP-STORED-SIZE",
                                                "stored zip entry sizes disagree");
    }
    std::copy_n(archive.data() + data_offset, entry.compressed_size, output.data());
  } else if (entry.method == 8) {
    z_stream stream{};
    stream.next_in = const_cast<Bytef *>(
        reinterpret_cast<const Bytef *>(archive.data() + data_offset));
    stream.avail_in = entry.compressed_size;
    stream.next_out = reinterpret_cast<Bytef *>(output.data());
    stream.avail_out = entry.uncompressed_size;
    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) {
      return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                                entry.name, "LION-MOD-ZIP-INFLATE-INIT",
                                                "cannot initialize module zip inflater");
    }
    const int status = inflate(&stream, Z_FINISH);
    const bool exact = status == Z_STREAM_END && stream.total_out == entry.uncompressed_size &&
                       stream.total_in == entry.compressed_size;
    inflateEnd(&stream);
    if (!exact) {
      return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                                entry.name, "LION-MOD-ZIP-INFLATE",
                                                "module zip deflate stream is invalid");
    }
  } else {
    return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                              entry.name, "LION-MOD-ZIP-COMPRESSION",
                                              "module zip compression method is unsupported");
  }
  const uLong crc = crc32(0L, Z_NULL, 0);
  const uLong actual = crc32(crc, reinterpret_cast<const Bytef *>(output.data()),
                             static_cast<uInt>(output.size()));
  if (static_cast<std::uint32_t>(actual) != entry.crc) {
    return failure<std::vector<std::uint8_t>>(ModuleResolutionErrorCode::InvalidArchive,
                                              entry.name, "LION-MOD-ZIP-CRC",
                                              "module zip entry CRC mismatch");
  }
  return Result<std::vector<std::uint8_t>, ModuleResolutionError>::success(std::move(output));
}

bool validH1(std::string_view checksum) {
  return startsWith(checksum, "h1:") && checksum.size() >= 7 &&
         std::all_of(checksum.begin() + 3, checksum.end(), [](unsigned char byte) {
           return std::isalnum(byte) != 0 || byte == '+' || byte == '/' || byte == '=';
         });
}

std::string h1For(const std::vector<std::pair<std::string, std::vector<std::uint8_t>>> &files) {
  std::string summary;
  for (const auto &[name, contents] : files) {
    const auto digest = llvm::SHA256::hash(
        llvm::ArrayRef<std::uint8_t>(contents.data(), contents.size()));
    summary += hexadecimal(digest) + "  " + name + "\n";
  }
  const auto digest = llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(
      reinterpret_cast<const std::uint8_t *>(summary.data()), summary.size()));
  return "h1:" + base64(ArrayRef<std::uint8_t>(digest.data(), digest.size()));
}

} // namespace

Result<ValidatedModuleArchive, ModuleResolutionError>
ModuleArchiveValidator::validate(ModuleVersion module, ArrayRef<std::uint8_t> bytes,
                                 ModuleArchiveLimits limits) {
  if (limits.schema_version != moduleFetchSchemaVersion) {
    return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::UnsupportedSchema,
                                           moduleKey(module), "LION-MOD-ZIP-SCHEMA",
                                           "unsupported module archive schema");
  }
  if (!isValidModulePath(module.path) || !isValidModuleVersion(module.version) ||
      limits.maximum_files == 0 || limits.maximum_file_bytes == 0 ||
      limits.maximum_uncompressed_bytes == 0 || bytes.size() > limits.maximum_zip_bytes ||
      bytes.size() < 22) {
    return failure<ValidatedModuleArchive>(
        bytes.size() > limits.maximum_zip_bytes ? ModuleResolutionErrorCode::ResourceLimit
                                                : ModuleResolutionErrorCode::InvalidArchive,
        moduleKey(module), "LION-MOD-ZIP-INPUT", "module zip identity, limits, or size is invalid");
  }

  std::optional<std::size_t> eocd;
  const std::size_t lower = bytes.size() > 65557U ? bytes.size() - 65557U : 0;
  for (std::size_t offset = bytes.size() - 22;; --offset) {
    if (little32(bytes, offset) == 0x06054b50U) {
      eocd = offset;
      break;
    }
    if (offset == lower) {
      break;
    }
  }
  if (!eocd) {
    return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive,
                                           moduleKey(module), "LION-MOD-ZIP-EOCD",
                                           "module zip has no end-of-central-directory record");
  }
  const auto disk = little16(bytes, *eocd + 4);
  const auto central_disk = little16(bytes, *eocd + 6);
  const auto disk_entries = little16(bytes, *eocd + 8);
  const auto total_entries = little16(bytes, *eocd + 10);
  const auto central_size = little32(bytes, *eocd + 12);
  const auto central_offset = little32(bytes, *eocd + 16);
  const auto comment_size = little16(bytes, *eocd + 20);
  if (!disk || !central_disk || !disk_entries || !total_entries || !central_size ||
      !central_offset || !comment_size || *disk != 0 || *central_disk != 0 ||
      *disk_entries != *total_entries || *total_entries > limits.maximum_files ||
      *central_offset > *eocd || *central_size > *eocd - *central_offset ||
      *eocd + 22U + *comment_size != bytes.size()) {
    return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive,
                                           moduleKey(module), "LION-MOD-ZIP-CENTRAL",
                                           "module zip central directory is invalid or unsupported");
  }

  const std::string prefix = module.path + "@" + module.version + "/";
  std::vector<ZipEntry> entries;
  entries.reserve(*total_entries);
  std::set<std::string, std::less<>> names;
  std::set<std::string, std::less<>> folded_names;
  std::size_t total_uncompressed = 0;
  std::size_t cursor = *central_offset;
  for (std::size_t index = 0; index < *total_entries; ++index) {
    const auto signature = little32(bytes, cursor);
    const auto flags = little16(bytes, cursor + 8);
    const auto method = little16(bytes, cursor + 10);
    const auto crc = little32(bytes, cursor + 16);
    const auto compressed_size = little32(bytes, cursor + 20);
    const auto uncompressed_size = little32(bytes, cursor + 24);
    const auto name_size = little16(bytes, cursor + 28);
    const auto extra_size = little16(bytes, cursor + 30);
    const auto entry_comment_size = little16(bytes, cursor + 32);
    const auto disk_start = little16(bytes, cursor + 34);
    const auto external_attributes = little32(bytes, cursor + 38);
    const auto local_offset = little32(bytes, cursor + 42);
    if (!signature || *signature != 0x02014b50U || !flags || !method || !crc ||
        !compressed_size || !uncompressed_size || !name_size || !extra_size ||
        !entry_comment_size || !disk_start || !external_attributes || !local_offset ||
        *disk_start != 0 || (*flags & 1U) != 0 || (*method != 0 && *method != 8) ||
        *compressed_size == std::numeric_limits<std::uint32_t>::max() ||
        *uncompressed_size == std::numeric_limits<std::uint32_t>::max()) {
      return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive,
                                             moduleKey(module), "LION-MOD-ZIP-ENTRY",
                                             "module zip central entry is invalid");
    }
    const std::size_t record_size = 46U + *name_size + *extra_size + *entry_comment_size;
    if (cursor > *eocd || record_size > *eocd - cursor) {
      return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive,
                                             moduleKey(module), "LION-MOD-ZIP-ENTRY-BOUNDS",
                                             "module zip central entry exceeds directory");
    }
    const std::string name(reinterpret_cast<const char *>(bytes.data() + cursor + 46),
                           *name_size);
    if (!startsWith(name, prefix) || !validArchivePath(name) ||
        !names.insert(name).second || !folded_names.insert(lowerASCII(name)).second) {
      return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive, name,
                                             "LION-MOD-ZIP-PATH",
                                             "module zip path/prefix/case identity is invalid");
    }
    std::string_view relative(name);
    relative.remove_prefix(prefix.size());
    const bool directory = endsWith(relative, "/");
    if (directory) {
      relative.remove_suffix(1);
    }
    if (!directory && relative.find('/') != std::string_view::npos &&
        lowerASCII(relative.substr(relative.rfind('/') + 1)) == "go.mod") {
      return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive, name,
                                             "LION-MOD-ZIP-NESTED-GOMOD",
                                             "module zip contains a nested go.mod");
    }
    const std::uint32_t mode = *external_attributes >> 16U;
    if ((mode & S_IFMT) == S_IFLNK) {
      return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive, name,
                                             "LION-MOD-ZIP-SYMLINK",
                                             "module zip contains a symlink");
    }
    if (*uncompressed_size > limits.maximum_file_bytes ||
        total_uncompressed > limits.maximum_uncompressed_bytes - *uncompressed_size) {
      return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::ResourceLimit, name,
                                             "LION-MOD-ZIP-SIZE",
                                             "module zip uncompressed size limit exceeded");
    }
    total_uncompressed += *uncompressed_size;
    entries.push_back({name, *flags, *method, *crc, *compressed_size, *uncompressed_size,
                       *local_offset, *external_attributes});
    cursor += record_size;
  }
  if (cursor != static_cast<std::size_t>(*central_offset) + *central_size) {
    return failure<ValidatedModuleArchive>(ModuleResolutionErrorCode::InvalidArchive,
                                           moduleKey(module), "LION-MOD-ZIP-CENTRAL-SIZE",
                                           "module zip central directory size disagrees");
  }

  std::vector<std::pair<std::string, std::vector<std::uint8_t>>> contents;
  contents.reserve(entries.size());
  for (const auto &entry : entries) {
    auto extracted = extractEntry(bytes, entry, *central_offset);
    if (!extracted) {
      return Result<ValidatedModuleArchive, ModuleResolutionError>::failure(
          std::move(extracted).error());
    }
    contents.emplace_back(entry.name, std::move(extracted).value());
  }
  std::sort(contents.begin(), contents.end(),
            [](const auto &left, const auto &right) { return left.first < right.first; });
  ValidatedModuleArchive result;
  result.module_ = std::move(module);
  result.content_digest_ = contentIdentity(bytes).hexadecimal();
  result.h1_checksum_ = h1For(contents);
  for (const auto &[name, ignored] : contents) {
    (void)ignored;
    result.files_.push_back(name);
  }
  result.bytes_.assign(bytes.begin(), bytes.end());
  return Result<ValidatedModuleArchive, ModuleResolutionError>::success(std::move(result));
}

namespace {

std::optional<std::vector<std::uint8_t>> readFile(const std::filesystem::path &path,
                                                  std::size_t maximum) {
  std::error_code error;
  const std::uintmax_t size = std::filesystem::file_size(path, error);
  if (error || size > maximum || size > std::numeric_limits<std::size_t>::max()) {
    return std::nullopt;
  }
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  if (!bytes.empty()) {
    input.read(reinterpret_cast<char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
  if (!input || input.peek() != std::ifstream::traits_type::eof()) {
    return std::nullopt;
  }
  return bytes;
}

enum class AtomicWriteResult : std::uint8_t { Created, Exists, Failed };

AtomicWriteResult writeAtomic(const std::filesystem::path &target, ArrayRef<std::uint8_t> bytes) {
  static std::atomic<std::uint64_t> sequence{0};
  const std::filesystem::path temporary =
      target.string() + ".tmp-" + std::to_string(static_cast<unsigned long long>(::getpid())) +
      "-" + std::to_string(sequence.fetch_add(1, std::memory_order_relaxed));
  const int descriptor =
      ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (descriptor < 0) {
    return AtomicWriteResult::Failed;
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
  if (ok && ::fsync(descriptor) != 0) {
    ok = false;
  }
  if (::close(descriptor) != 0) {
    ok = false;
  }
  if (!ok) {
    std::error_code ignored;
    std::filesystem::remove(temporary, ignored);
    return AtomicWriteResult::Failed;
  }
  if (::link(temporary.c_str(), target.c_str()) != 0) {
    const int link_error = errno;
    std::error_code ignored;
    std::filesystem::remove(temporary, ignored);
    return link_error == EEXIST ? AtomicWriteResult::Exists : AtomicWriteResult::Failed;
  }
  std::error_code ignored;
  std::filesystem::remove(temporary, ignored);
  const int directory = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory < 0 || ::fsync(directory) != 0 || ::close(directory) != 0) {
    return AtomicWriteResult::Failed;
  }
  return AtomicWriteResult::Created;
}

std::filesystem::path indexPath(std::string_view root, const ModuleVersion &module) {
  return std::filesystem::path(root) / "index" / (rawDigest(moduleKey(module)) + ".idx");
}

std::filesystem::path contentPath(std::string_view root, std::string_view digest) {
  return std::filesystem::path(root) / "content" / (std::string(digest) + ".zip");
}

} // namespace

Result<std::unique_ptr<ModuleContentStore>, ModuleResolutionError>
ModuleContentStore::open(std::string root, ModuleStoreOptions options) {
  if (options.schema_version != moduleFetchSchemaVersion) {
    return failure<std::unique_ptr<ModuleContentStore>>(
        ModuleResolutionErrorCode::UnsupportedSchema, {}, "LION-MOD-STORE-SCHEMA",
        "unsupported module content store schema");
  }
  if (root.empty() || root.find('\0') != std::string::npos || options.maximum_entry_bytes == 0) {
    return failure<std::unique_ptr<ModuleContentStore>>(ModuleResolutionErrorCode::InvalidInput, {},
                                                       "LION-MOD-STORE-PATH",
                                                       "module content store path is invalid");
  }
  std::error_code error;
  if (!options.read_only) {
    std::filesystem::create_directories(std::filesystem::path(root) / "index", error);
    if (!error) {
      std::filesystem::create_directories(std::filesystem::path(root) / "content", error);
    }
  }
  if (error || !std::filesystem::is_directory(std::filesystem::path(root) / "index", error) ||
      error || !std::filesystem::is_directory(std::filesystem::path(root) / "content", error)) {
    return failure<std::unique_ptr<ModuleContentStore>>(
        ModuleResolutionErrorCode::PublicationFailed, {}, "LION-MOD-STORE-OPEN",
        "module content store directories are unavailable");
  }
  return Result<std::unique_ptr<ModuleContentStore>, ModuleResolutionError>::success(
      std::unique_ptr<ModuleContentStore>(new ModuleContentStore(std::move(root), options)));
}

Result<bool, ModuleResolutionError>
ModuleContentStore::publish(const ValidatedModuleArchive &archive) {
  if (options_.read_only || archive.bytes().size() > options_.maximum_entry_bytes ||
      !validDigest(archive.contentDigest())) {
    return failure<bool>(options_.read_only ? ModuleResolutionErrorCode::PublicationFailed
                                           : ModuleResolutionErrorCode::ResourceLimit,
                         moduleKey(archive.module()), "LION-MOD-STORE-READONLY",
                         "module store is read-only or entry exceeds limit");
  }
  const std::filesystem::path content = contentPath(root_, archive.contentDigest());
  const AtomicWriteResult content_write = writeAtomic(content, archive.bytes());
  if (content_write == AtomicWriteResult::Failed) {
    return failure<bool>(ModuleResolutionErrorCode::PublicationFailed,
                         moduleKey(archive.module()), "LION-MOD-STORE-CONTENT-WRITE",
                         "cannot atomically publish module content");
  }
  if (content_write == AtomicWriteResult::Exists) {
    auto existing = readFile(content, options_.maximum_entry_bytes);
    if (!existing || contentIdentity(ArrayRef<std::uint8_t>(existing->data(), existing->size()))
                             .hexadecimal() != archive.contentDigest()) {
      return failure<bool>(ModuleResolutionErrorCode::CorruptStore, moduleKey(archive.module()),
                           "LION-MOD-STORE-CONTENT-CORRUPT",
                           "existing module content is corrupt");
    }
  }
  const std::string index = archive.contentDigest() + "\n" + archive.h1Checksum() + "\n";
  const ArrayRef<std::uint8_t> index_bytes(
      reinterpret_cast<const std::uint8_t *>(index.data()), index.size());
  const std::filesystem::path index_file = indexPath(root_, archive.module());
  const AtomicWriteResult index_write = writeAtomic(index_file, index_bytes);
  if (index_write == AtomicWriteResult::Failed) {
    return failure<bool>(ModuleResolutionErrorCode::PublicationFailed,
                         moduleKey(archive.module()), "LION-MOD-STORE-INDEX-WRITE",
                         "cannot atomically publish module index");
  }
  if (index_write == AtomicWriteResult::Exists) {
    auto existing = readFile(index_file, 1024);
    if (!existing || std::string(existing->begin(), existing->end()) != index) {
      return failure<bool>(ModuleResolutionErrorCode::CorruptStore, moduleKey(archive.module()),
                           "LION-MOD-STORE-INDEX-CONFLICT",
                           "module version maps to conflicting content");
    }
  }
  return Result<bool, ModuleResolutionError>::success(
      content_write == AtomicWriteResult::Created || index_write == AtomicWriteResult::Created);
}

Result<std::optional<std::vector<std::uint8_t>>, ModuleResolutionError>
ModuleContentStore::lookup(const ModuleVersion &module) {
  if (!isValidModulePath(module.path) || !isValidModuleVersion(module.version)) {
    return failure<std::optional<std::vector<std::uint8_t>>>(
        ModuleResolutionErrorCode::InvalidInput, moduleKey(module), "LION-MOD-STORE-LOOKUP",
        "invalid module identity for content lookup");
  }
  const std::filesystem::path index_file = indexPath(root_, module);
  std::error_code exists_error;
  if (!std::filesystem::exists(index_file, exists_error)) {
    if (exists_error) {
      return failure<std::optional<std::vector<std::uint8_t>>>(
          ModuleResolutionErrorCode::CorruptStore, moduleKey(module),
          "LION-MOD-STORE-INDEX-STAT", "cannot inspect module store index");
    }
    return Result<std::optional<std::vector<std::uint8_t>>, ModuleResolutionError>::success(
        std::nullopt);
  }
  auto index = readFile(index_file, 1024);
  if (!index) {
    return failure<std::optional<std::vector<std::uint8_t>>>(
        ModuleResolutionErrorCode::CorruptStore, moduleKey(module),
        "LION-MOD-STORE-INDEX-READ", "module store index is unreadable");
  }
  const std::string index_text(index->begin(), index->end());
  const std::size_t newline = index_text.find('\n');
  if (newline != 64 || !validDigest(index_text.substr(0, newline))) {
    return failure<std::optional<std::vector<std::uint8_t>>>(
        ModuleResolutionErrorCode::CorruptStore, moduleKey(module),
        "LION-MOD-STORE-INDEX-FORMAT", "module store index is corrupt");
  }
  const std::string digest = index_text.substr(0, newline);
  auto content = readFile(contentPath(root_, digest), options_.maximum_entry_bytes);
  if (!content || contentIdentity(ArrayRef<std::uint8_t>(content->data(), content->size()))
                           .hexadecimal() != digest) {
    return failure<std::optional<std::vector<std::uint8_t>>>(
        ModuleResolutionErrorCode::CorruptStore, moduleKey(module),
        "LION-MOD-STORE-CONTENT-READ", "module store content is missing or corrupt");
  }
  ModuleArchiveLimits limits;
  limits.maximum_zip_bytes = options_.maximum_entry_bytes;
  auto validated = ModuleArchiveValidator::validate(
      module, ArrayRef<std::uint8_t>(content->data(), content->size()), limits);
  if (!validated) {
    return failure<std::optional<std::vector<std::uint8_t>>>(
        ModuleResolutionErrorCode::CorruptStore, moduleKey(module),
        "LION-MOD-STORE-CONTENT-INVALID", "stored module archive no longer validates");
  }
  return Result<std::optional<std::vector<std::uint8_t>>, ModuleResolutionError>::success(
      std::move(*content));
}

Result<ModuleFetchResult, ModuleResolutionError>
ModuleFetchCoordinator::fetch(const ModuleVersion &module,
                              std::optional<std::string> expected_h1,
                              const ModuleNetworkPolicy &policy, ModuleTransport &transport,
                              ModuleContentStore &store, ModuleArchiveLimits limits) {
  if (!isValidModulePath(module.path) || !isValidModuleVersion(module.version) ||
      (expected_h1 && !validH1(*expected_h1))) {
    return failure<ModuleFetchResult>(ModuleResolutionErrorCode::InvalidInput, moduleKey(module),
                                      "LION-MOD-FETCH-INPUT",
                                      "module fetch identity or checksum is invalid");
  }
  auto cached = store.lookup(module);
  if (!cached) {
    return Result<ModuleFetchResult, ModuleResolutionError>::failure(std::move(cached).error());
  }
  if (cached.value()) {
    auto archive = ModuleArchiveValidator::validate(
        module, ArrayRef<std::uint8_t>(cached.value()->data(), cached.value()->size()), limits);
    if (!archive) {
      return failure<ModuleFetchResult>(ModuleResolutionErrorCode::CorruptStore,
                                        moduleKey(module), "LION-MOD-CACHE-INVALID",
                                        "cached module archive failed validation");
    }
    if (expected_h1 && archive.value().h1Checksum() != *expected_h1) {
      return failure<ModuleFetchResult>(ModuleResolutionErrorCode::ChecksumMismatch,
                                        moduleKey(module), "LION-MOD-CACHE-CHECKSUM",
                                        "cached module checksum differs from manifest");
    }
    return Result<ModuleFetchResult, ModuleResolutionError>::success(
        {module, archive.value().contentDigest(), archive.value().h1Checksum(), true, {}});
  }
  if (policy.offline()) {
    return failure<ModuleFetchResult>(ModuleResolutionErrorCode::OfflineMiss, moduleKey(module),
                                      "LION-MOD-OFFLINE-MISS",
                                      "module is absent from offline content store");
  }
  if (policy.checksumRequired(module.path) && !expected_h1) {
    return failure<ModuleFetchResult>(ModuleResolutionErrorCode::MissingChecksum,
                                      moduleKey(module), "LION-MOD-CHECKSUM-MISSING",
                                      "public module has no trusted checksum");
  }
  auto attempts_result = policy.attemptsFor(module.path);
  if (!attempts_result) {
    return Result<ModuleFetchResult, ModuleResolutionError>::failure(
        std::move(attempts_result).error());
  }
  ModuleFetchResult result;
  result.module = module;
  ModuleFetchStatus last_status = ModuleFetchStatus::Denied;
  for (const auto &attempt : attempts_result.value()) {
    if (attempt.kind == ModuleFetchAttemptKind::Disabled) {
      return failure<ModuleFetchResult>(ModuleResolutionErrorCode::NetworkDisabled,
                                        moduleKey(module), "LION-MOD-NETWORK-DISABLED",
                                        "module network policy is disabled");
    }
    ModuleFetchRequest request;
    request.module = module;
    request.attempt_kind = attempt.kind;
    request.endpoint = attempt.kind == ModuleFetchAttemptKind::Proxy
                           ? appendProxyURL(attempt.endpoint, module)
                           : "direct";
    request.redacted_endpoint = attempt.kind == ModuleFetchAttemptKind::Proxy
                                    ? appendProxyURL(attempt.redacted_endpoint, module)
                                    : "direct";
    if (attempt.kind == ModuleFetchAttemptKind::Direct) {
      request.argv = {"git", "fetch-module", moduleKey(module)};
    }
    ModuleFetchResponse response = transport.fetch(request);
    last_status = response.status;
    result.trace.push_back({result.trace.size(), attempt.kind, request.redacted_endpoint,
                            response.status, "LION-MOD-FETCH-ATTEMPT"});
    if (response.status == ModuleFetchStatus::Success) {
      auto archive = ModuleArchiveValidator::validate(
          module, ArrayRef<std::uint8_t>(response.bytes.data(), response.bytes.size()), limits);
      if (!archive) {
        return Result<ModuleFetchResult, ModuleResolutionError>::failure(
            std::move(archive).error());
      }
      if (expected_h1 && archive.value().h1Checksum() != *expected_h1) {
        return failure<ModuleFetchResult>(ModuleResolutionErrorCode::ChecksumMismatch,
                                          moduleKey(module), "LION-MOD-CHECKSUM-MISMATCH",
                                          "downloaded module checksum mismatch");
      }
      auto published = store.publish(archive.value());
      if (!published) {
        return Result<ModuleFetchResult, ModuleResolutionError>::failure(
            std::move(published).error());
      }
      result.content_digest = archive.value().contentDigest();
      result.h1_checksum = archive.value().h1Checksum();
      return Result<ModuleFetchResult, ModuleResolutionError>::success(std::move(result));
    }
    const bool not_found = response.status == ModuleFetchStatus::NotFound ||
                           response.status == ModuleFetchStatus::Gone;
    if (!not_found && !attempt.fallback_on_any_error) {
      break;
    }
  }
  return failure<ModuleFetchResult>(
      last_status == ModuleFetchStatus::NotFound || last_status == ModuleFetchStatus::Gone
          ? ModuleResolutionErrorCode::FetchNotFound
          : ModuleResolutionErrorCode::FetchFailed,
      moduleKey(module), "LION-MOD-FETCH-EXHAUSTED",
      "all permitted module fetch attempts failed");
}

namespace {

std::vector<std::string_view> whitespaceTokens(std::string_view line) {
  std::vector<std::string_view> tokens;
  for (std::size_t cursor = 0; cursor < line.size();) {
    while (cursor < line.size() &&
           std::isspace(static_cast<unsigned char>(line[cursor])) != 0) {
      ++cursor;
    }
    if (cursor == line.size()) {
      break;
    }
    const std::size_t begin = cursor;
    while (cursor < line.size() &&
           std::isspace(static_cast<unsigned char>(line[cursor])) == 0) {
      ++cursor;
    }
    tokens.push_back(line.substr(begin, cursor - begin));
  }
  return tokens;
}

bool validVendorPackage(std::string_view path, std::string_view module) {
  return !path.empty() && (path == module || startsWith(path, std::string(module) + "/")) &&
         path.find('\0') == std::string_view::npos && path.find('\\') == std::string_view::npos &&
         std::all_of(path.begin(), path.end(), [](unsigned char byte) {
           return byte > 0x20U && byte != 0x7fU;
         });
}

} // namespace

Result<VendorManifest, ModuleResolutionError>
VendorManifestParser::parse(ArrayRef<std::uint8_t> bytes, std::uint32_t schema_version) {
  if (schema_version != vendorManifestSchemaVersion) {
    return failure<VendorManifest>(ModuleResolutionErrorCode::UnsupportedSchema, {},
                                   "LION-MOD-VENDOR-SCHEMA",
                                   "unsupported vendor manifest schema");
  }
  if (bytes.size() > 16U * 1024U * 1024U ||
      std::find(bytes.begin(), bytes.end(), std::uint8_t{0}) != bytes.end()) {
    return failure<VendorManifest>(ModuleResolutionErrorCode::ResourceLimit, {},
                                   "LION-MOD-VENDOR-SIZE",
                                   "vendor manifest exceeds limit or contains NUL");
  }
  const std::string_view input(reinterpret_cast<const char *>(bytes.data()), bytes.size());
  VendorManifest result;
  VendorModuleRecord *current = nullptr;
  for (std::size_t begin = 0, line_number = 1; begin <= input.size(); ++line_number) {
    const std::size_t end = input.find('\n', begin);
    std::string_view line = input.substr(
        begin, end == std::string_view::npos ? input.size() - begin : end - begin);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (startsWith(line, "# ")) {
      const auto tokens = whitespaceTokens(line.substr(2));
      if (tokens.size() != 2 && tokens.size() != 4) {
        return failure<VendorManifest>(ModuleResolutionErrorCode::InvalidVendorManifest,
                                       "line:" + std::to_string(line_number),
                                       "LION-MOD-VENDOR-HEADER",
                                       "vendor module header has invalid arity");
      }
      if (!isValidModulePath(tokens[0]) || !isValidModuleVersion(tokens[1]) ||
          (tokens.size() == 4 && tokens[2] != "=>")) {
        return failure<VendorManifest>(ModuleResolutionErrorCode::InvalidVendorManifest,
                                       "line:" + std::to_string(line_number),
                                       "LION-MOD-VENDOR-MODULE",
                                       "vendor module identity or replacement is invalid");
      }
      VendorModuleRecord record;
      record.module = {std::string(tokens[0]), std::string(tokens[1])};
      if (tokens.size() == 4) {
        const bool local = tokens[3] == "." || tokens[3] == ".." ||
                           startsWith(tokens[3], "./") || startsWith(tokens[3], "../");
        if ((!local && !isValidModulePath(tokens[3])) ||
            (local && (tokens[3].find('\\') != std::string_view::npos ||
                       tokens[3].find("/../") != std::string_view::npos))) {
          return failure<VendorManifest>(ModuleResolutionErrorCode::InvalidVendorManifest,
                                         moduleKey(record.module),
                                         "LION-MOD-VENDOR-REPLACEMENT",
                                         "vendor replacement path is invalid");
        }
        record.replacement = ModuleVersion{std::string(tokens[3]), ""};
        record.local_replacement = local;
      }
      result.modules_.push_back(std::move(record));
      current = &result.modules_.back();
    } else if (startsWith(line, "## ")) {
      if (current == nullptr) {
        return failure<VendorManifest>(ModuleResolutionErrorCode::InvalidVendorManifest,
                                       "line:" + std::to_string(line_number),
                                       "LION-MOD-VENDOR-METADATA-OWNER",
                                       "vendor metadata has no module header");
      }
      for (std::string_view item : split(line.substr(3), ';')) {
        item = trim(item);
        if (item == "explicit") {
          if (current->explicit_requirement) {
            return failure<VendorManifest>(ModuleResolutionErrorCode::Duplicate,
                                           moduleKey(current->module),
                                           "LION-MOD-VENDOR-EXPLICIT-DUP",
                                           "vendor explicit marker is duplicated");
          }
          current->explicit_requirement = true;
        } else if (startsWith(item, "go ")) {
          const std::string_view version = trim(item.substr(3));
          if (version.empty() ||
              !std::all_of(version.begin(), version.end(), [](unsigned char byte) {
                return std::isdigit(byte) != 0 || byte == '.';
              })) {
            return failure<VendorManifest>(ModuleResolutionErrorCode::InvalidVendorManifest,
                                           moduleKey(current->module),
                                           "LION-MOD-VENDOR-GO",
                                           "vendor Go version metadata is invalid");
          }
        } else {
          return failure<VendorManifest>(ModuleResolutionErrorCode::InvalidVendorManifest,
                                         moduleKey(current->module),
                                         "LION-MOD-VENDOR-METADATA",
                                         "vendor metadata field is unknown");
        }
      }
    } else if (!trim(line).empty()) {
      if (current == nullptr || trim(line) != line ||
          !validVendorPackage(line, current->module.path)) {
        return failure<VendorManifest>(ModuleResolutionErrorCode::InvalidVendorManifest,
                                       "line:" + std::to_string(line_number),
                                       "LION-MOD-VENDOR-PACKAGE",
                                       "vendor package line is invalid or has no owner");
      }
      current->packages.emplace_back(line);
    }
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  std::sort(result.modules_.begin(), result.modules_.end(), [](const auto &left, const auto &right) {
    return std::tie(left.module.path, left.module.version) <
           std::tie(right.module.path, right.module.version);
  });
  std::set<std::string, std::less<>> folded;
  for (std::size_t index = 0; index < result.modules_.size(); ++index) {
    auto &module = result.modules_[index];
    std::sort(module.packages.begin(), module.packages.end());
    if (std::adjacent_find(module.packages.begin(), module.packages.end()) !=
            module.packages.end() ||
        (index != 0 && result.modules_[index - 1].module == module.module) ||
        !folded.insert(lowerASCII(module.module.path)).second) {
      return failure<VendorManifest>(ModuleResolutionErrorCode::Duplicate,
                                     moduleKey(module.module), "LION-MOD-VENDOR-DUPLICATE",
                                     "vendor manifest contains duplicate/case-colliding records");
    }
  }
  result.canonical_ = "vendor-manifest-v0\n";
  for (const auto &module : result.modules_) {
    result.canonical_ += "module=" + moduleKey(module.module) + "|explicit=" +
                         (module.explicit_requirement ? "1" : "0");
    if (module.replacement) {
      result.canonical_ += "|replace=" + moduleKey(*module.replacement) + "|local=" +
                           (module.local_replacement ? "1" : "0");
    }
    result.canonical_ += "\n";
    for (const auto &package : module.packages) {
      result.canonical_ += "package=" + package + "\n";
    }
  }
  result.digest_ = rawDigest(result.canonical_);
  return Result<VendorManifest, ModuleResolutionError>::success(std::move(result));
}

Result<bool, ModuleResolutionError>
VendorManifestParser::validate(const VendorManifest &vendor,
                               const CanonicalModuleGraph &graph) {
  if (!validDigest(vendor.digest()) || vendor.digest() != rawDigest(vendor.canonical())) {
    return failure<bool>(ModuleResolutionErrorCode::InvalidVendorManifest, {},
                         "LION-MOD-VENDOR-FORGED",
                         "vendor manifest canonical identity is invalid");
  }
  std::map<std::string, std::string, std::less<>> direct;
  for (const auto &requirement : graph.requirements()) {
    if (requirement.indirect) {
      continue;
    }
    auto found = direct.find(requirement.path);
    if (found == direct.end() || compareModuleVersions(found->second, requirement.version) < 0) {
      direct[requirement.path] = requirement.version;
    }
  }
  std::map<std::string, const VendorModuleRecord *, std::less<>> records;
  for (const auto &record : vendor.modules()) {
    records.emplace(record.module.path, &record);
    if (record.explicit_requirement && direct.find(record.module.path) == direct.end()) {
      return failure<bool>(ModuleResolutionErrorCode::InconsistentVendor,
                           moduleKey(record.module), "LION-MOD-VENDOR-EXTRA-EXPLICIT",
                           "vendor marks a non-root requirement explicit");
    }
  }
  for (const auto &[path, version] : direct) {
    auto found = records.find(path);
    if (found == records.end() || !found->second->explicit_requirement ||
        found->second->module.version != version) {
      return failure<bool>(ModuleResolutionErrorCode::InconsistentVendor, path + "@" + version,
                           "LION-MOD-VENDOR-REQUIREMENT",
                           "direct requirement is absent, implicit, or version-mismatched in vendor");
    }
  }
  for (const auto &[path, record] : records) {
    const ModuleReplacementRecord *expected = replacementFor(graph, record->module);
    if ((expected == nullptr) != !record->replacement.has_value()) {
      return failure<bool>(ModuleResolutionErrorCode::InconsistentVendor,
                           moduleKey(record->module), "LION-MOD-VENDOR-REPLACE-PRESENCE",
                           "vendor replacement presence differs from module graph");
    }
    if (expected != nullptr &&
        (record->replacement->path != expected->new_path ||
         record->replacement->version != expected->new_version ||
         record->local_replacement != expected->local)) {
      return failure<bool>(ModuleResolutionErrorCode::InconsistentVendor,
                           moduleKey(record->module), "LION-MOD-VENDOR-REPLACE-MISMATCH",
                           "vendor replacement differs from module graph");
    }
    (void)path;
  }
  return Result<bool, ModuleResolutionError>::success(true);
}

} // namespace lions::build
