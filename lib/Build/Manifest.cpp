// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/Manifest.h"

#include "lions/Build/ActionIdentity.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace lions::build {
namespace {

ManifestError error(ManifestErrorCode code, std::string logical_name, std::size_t line,
                    std::size_t column, std::string message) {
  return ManifestError{code, std::move(logical_name), line, column, std::move(message)};
}

template <typename Value>
Result<Value, ManifestError> failure(ManifestErrorCode code, std::string logical_name,
                                     std::size_t line, std::size_t column, std::string message) {
  return Result<Value, ManifestError>::failure(
      error(code, std::move(logical_name), line, column, std::move(message)));
}

bool validLogicalName(std::string_view name) {
  if (name.empty() || name.front() == '/' || name.back() == '/' ||
      name.find('\\') != std::string_view::npos || name.find('\0') != std::string_view::npos) {
    return false;
  }
  for (std::size_t begin = 0; begin < name.size();) {
    const std::size_t end = name.find('/', begin);
    const std::string_view component =
        name.substr(begin, end == std::string_view::npos ? name.size() - begin : end - begin);
    if (component.empty() || component == "." || component == "..") {
      return false;
    }
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  return true;
}

bool validGoVersion(std::string_view version) {
  static const std::regex pattern(R"((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?)");
  return std::regex_match(version.begin(), version.end(), pattern);
}

bool startsWith(std::string_view value, std::string_view prefix) {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

bool endsWith(std::string_view value, std::string_view suffix) {
  return value.size() >= suffix.size() && value.substr(value.size() - suffix.size()) == suffix;
}

bool validLionsVersion(std::string_view version) {
  static const std::regex pattern(
      R"((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?)");
  return std::regex_match(version.begin(), version.end(), pattern);
}

bool validToolchain(std::string_view toolchain) {
  if (toolchain == "default") {
    return true;
  }
  if (startsWith(toolchain, "go")) {
    return validGoVersion(toolchain.substr(2));
  }
  if (startsWith(toolchain, "lions")) {
    return validLionsVersion(toolchain.substr(5));
  }
  return false;
}

bool validChecksum(std::string_view checksum) {
  return startsWith(checksum, "h1:") && checksum.size() > 3 &&
         std::all_of(checksum.begin() + 3, checksum.end(), [](unsigned char byte) {
           return std::isalnum(byte) != 0 || byte == '+' || byte == '/' || byte == '=' ||
                  byte == '-' || byte == '_';
         });
}

std::optional<std::string> normalizeLocalPath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.find('\\') != std::string_view::npos ||
      path.find('\0') != std::string_view::npos || path.find(':') != std::string_view::npos ||
      !(path == "." || path == ".." || startsWith(path, "./") || startsWith(path, "../"))) {
    return std::nullopt;
  }
  std::string normalized = std::filesystem::path(path).lexically_normal().generic_string();
  if (normalized.empty() || normalized.front() == '/') {
    return std::nullopt;
  }
  return normalized;
}

std::string lowerASCII(std::string_view value) {
  std::string result(value);
  std::transform(result.begin(), result.end(), result.begin(),
                 [](unsigned char byte) { return static_cast<char>(std::tolower(byte)); });
  return result;
}

std::string directoryOf(std::string_view logical_name) {
  const std::size_t slash = logical_name.rfind('/');
  return slash == std::string_view::npos ? "." : std::string(logical_name.substr(0, slash));
}

std::optional<std::string> resolveLogicalDirectory(std::string_view base,
                                                   std::string_view relative) {
  if (relative.empty() || relative.front() == '/' ||
      relative.find('\\') != std::string_view::npos ||
      relative.find('\0') != std::string_view::npos) {
    return std::nullopt;
  }
  const std::string normalized =
      std::filesystem::path(relative).lexically_normal().generic_string();
  if (normalized.empty() || normalized != relative) {
    return std::nullopt;
  }
  std::filesystem::path resolved =
      (base == "." ? std::filesystem::path(normalized) : std::filesystem::path(base) / normalized)
          .lexically_normal();
  const std::string result = resolved.generic_string();
  if (result.empty() || result == ".." || startsWith(result, "../") || result.front() == '/') {
    return std::nullopt;
  }
  return result == "." ? std::optional<std::string>(".") : std::optional<std::string>(result);
}

struct TokenizedLine final {
  std::vector<std::string> tokens;
  std::size_t column = 1;
  std::string comment;
};

Result<TokenizedLine, ManifestError> tokenize(std::string_view logical_name, std::string_view line,
                                              std::size_t line_number,
                                              std::size_t maximum_token_bytes) {
  TokenizedLine result;
  std::size_t index = 0;
  while (index < line.size()) {
    while (index < line.size() &&
           (line[index] == ' ' || line[index] == '\t' || line[index] == '\r')) {
      ++index;
    }
    if (index == line.size() ||
        (line[index] == '/' && index + 1 < line.size() && line[index + 1] == '/')) {
      if (index < line.size()) {
        result.comment = std::string(line.substr(index + 2));
      }
      break;
    }
    if (result.tokens.empty()) {
      result.column = index + 1;
    }
    std::string token;
    if (line[index] == '"' || line[index] == '`') {
      const char delimiter = line[index++];
      bool closed = false;
      while (index < line.size()) {
        const char byte = line[index++];
        if (byte == delimiter) {
          closed = true;
          break;
        }
        if (delimiter == '"' && byte == '\\') {
          if (index == line.size()) {
            break;
          }
          const char escaped = line[index++];
          switch (escaped) {
          case 'n':
            token.push_back('\n');
            break;
          case 'r':
            token.push_back('\r');
            break;
          case 't':
            token.push_back('\t');
            break;
          case '\\':
          case '"':
            token.push_back(escaped);
            break;
          default:
            return failure<TokenizedLine>(ManifestErrorCode::Syntax, std::string(logical_name),
                                          line_number, index, "unsupported quoted token escape");
          }
        } else {
          token.push_back(byte);
        }
      }
      if (!closed) {
        return failure<TokenizedLine>(ManifestErrorCode::Syntax, std::string(logical_name),
                                      line_number, result.column,
                                      "unterminated quoted manifest token");
      }
      if (index < line.size() && line[index] != ' ' && line[index] != '\t' && line[index] != '\r' &&
          !(line[index] == '/' && index + 1 < line.size() && line[index + 1] == '/')) {
        return failure<TokenizedLine>(ManifestErrorCode::Syntax, std::string(logical_name),
                                      line_number, index + 1,
                                      "quoted token is not followed by whitespace");
      }
    } else {
      const std::size_t begin = index;
      while (index < line.size() && line[index] != ' ' && line[index] != '\t' &&
             line[index] != '\r') {
        if (line[index] == '/' && index + 1 < line.size() && line[index + 1] == '/') {
          break;
        }
        ++index;
      }
      token = std::string(line.substr(begin, index - begin));
      if (index < line.size() && line[index] == '/' && index + 1 < line.size() &&
          line[index + 1] == '/') {
        result.comment = std::string(line.substr(index + 2));
        index = line.size();
      }
    }
    if (token.empty() || token.size() > maximum_token_bytes ||
        token.find('\0') != std::string::npos) {
      return failure<TokenizedLine>(ManifestErrorCode::ResourceLimit, std::string(logical_name),
                                    line_number, result.column,
                                    "manifest token is empty, contains NUL, or exceeds limit");
    }
    result.tokens.push_back(std::move(token));
  }
  return Result<TokenizedLine, ManifestError>::success(std::move(result));
}

std::string_view formatName(ManifestFormat format) {
  switch (format) {
  case ManifestFormat::LionsModule:
    return "lions-module";
  case ManifestFormat::GoModule:
    return "go-module";
  case ManifestFormat::GoWorkspace:
    return "go-workspace";
  case ManifestFormat::GoChecksum:
    return "go-checksum";
  }
  return "unknown";
}

bool directiveAllowed(ManifestFormat format, std::string_view directive) {
  switch (format) {
  case ManifestFormat::LionsModule:
    return directive == "module" || directive == "language" || directive == "go" ||
           directive == "toolchain" || directive == "require" || directive == "replace" ||
           directive == "exclude" || directive == "retract" || directive == "use";
  case ManifestFormat::GoModule:
    return directive == "module" || directive == "go" || directive == "toolchain" ||
           directive == "require" || directive == "replace" || directive == "exclude" ||
           directive == "retract" || directive == "godebug" || directive == "tool";
  case ManifestFormat::GoWorkspace:
    return directive == "go" || directive == "toolchain" || directive == "use" ||
           directive == "replace" || directive == "godebug";
  case ManifestFormat::GoChecksum:
    return false;
  }
  return false;
}

bool blockAllowed(std::string_view directive) {
  return directive == "require" || directive == "replace" || directive == "exclude" ||
         directive == "retract" || directive == "use" || directive == "godebug" ||
         directive == "tool";
}

ManifestLocation location(const ManifestModel &model, std::size_t line, std::size_t column) {
  return ManifestLocation{model.logical_name, line, column};
}

ManifestError at(const ManifestModel &model, ManifestErrorCode code, std::size_t line,
                 std::size_t column, std::string message) {
  return error(code, model.logical_name, line, column, std::move(message));
}

Result<bool, ManifestError> addDirective(ManifestModel &model, std::string_view directive,
                                         const TokenizedLine &line, std::size_t line_number) {
  const std::vector<std::string> &tokens = line.tokens;
  const std::size_t column = line.column;
  const auto invalid = [&](ManifestErrorCode code, std::string message) {
    return Result<bool, ManifestError>::failure(
        at(model, code, line_number, column, std::move(message)));
  };
  if (directive == "module") {
    if (tokens.size() != 2 || !model.module_path.empty()) {
      return invalid(tokens.size() == 2 ? ManifestErrorCode::Duplicate
                                        : ManifestErrorCode::InvalidDirective,
                     "module directive must appear exactly once with one path");
    }
    if (!isValidModulePath(tokens[1])) {
      return invalid(ManifestErrorCode::InvalidModulePath, "invalid module path");
    }
    model.module_path = tokens[1];
  } else if (directive == "language") {
    if (tokens.size() != 2 || !model.language_version.empty() ||
        !validLionsVersion(tokens.size() == 2 ? tokens[1] : "")) {
      return invalid(model.language_version.empty() ? ManifestErrorCode::InvalidVersion
                                                    : ManifestErrorCode::Duplicate,
                     "language directive requires one canonical Lions version");
    }
    model.language_version = tokens[1];
  } else if (directive == "go") {
    if (tokens.size() != 2 || !model.go_version.empty() ||
        !validGoVersion(tokens.size() == 2 ? tokens[1] : "")) {
      return invalid(model.go_version.empty() ? ManifestErrorCode::InvalidVersion
                                              : ManifestErrorCode::Duplicate,
                     "go directive requires one canonical language version");
    }
    model.go_version = tokens[1];
  } else if (directive == "toolchain") {
    if (tokens.size() != 2 || !model.toolchain.empty() ||
        !validToolchain(tokens.size() == 2 ? tokens[1] : "")) {
      return invalid(model.toolchain.empty() ? ManifestErrorCode::InvalidVersion
                                             : ManifestErrorCode::Duplicate,
                     "toolchain directive is invalid or duplicated");
    }
    model.toolchain = tokens[1];
  } else if (directive == "require" || directive == "exclude") {
    if (tokens.size() != 3 || !isValidModulePath(tokens[1]) || !isValidModuleVersion(tokens[2])) {
      return invalid(tokens.size() == 3 ? ManifestErrorCode::InvalidVersion
                                        : ManifestErrorCode::InvalidDirective,
                     std::string(directive) + " requires module path and canonical version");
    }
    if (directive == "require") {
      const bool indirect = line.comment.find("indirect") != std::string::npos;
      model.requirements.push_back(
          {tokens[1], tokens[2], indirect, location(model, line_number, column)});
    } else {
      model.exclusions.push_back({tokens[1], tokens[2], location(model, line_number, column)});
    }
  } else if (directive == "replace") {
    auto arrow = std::find(tokens.begin() + 1, tokens.end(), "=>");
    if (arrow == tokens.end()) {
      return invalid(ManifestErrorCode::InvalidDirective, "replace directive lacks =>");
    }
    const std::size_t arrow_index = static_cast<std::size_t>(arrow - tokens.begin());
    if ((arrow_index != 2 && arrow_index != 3) ||
        (tokens.size() != arrow_index + 2 && tokens.size() != arrow_index + 3) ||
        !isValidModulePath(tokens[1])) {
      return invalid(ManifestErrorCode::InvalidDirective, "invalid replace directive shape");
    }
    const std::string old_version = arrow_index == 3 ? tokens[2] : "";
    if (!old_version.empty() && !isValidModuleVersion(old_version)) {
      return invalid(ManifestErrorCode::InvalidVersion, "invalid replaced module version");
    }
    const std::string &new_path = tokens[arrow_index + 1];
    const bool local = new_path == "." || new_path == ".." || startsWith(new_path, "./") ||
                       startsWith(new_path, "../");
    std::string normalized_new_path = new_path;
    std::string new_version;
    if (local) {
      if (tokens.size() != arrow_index + 2) {
        return invalid(ManifestErrorCode::InvalidLocalPath,
                       "local replacement cannot carry a module version");
      }
      auto normalized = normalizeLocalPath(new_path);
      if (!normalized) {
        return invalid(ManifestErrorCode::InvalidLocalPath,
                       "replacement local path is not canonicalizable");
      }
      normalized_new_path = *normalized;
    } else {
      if (!isValidModulePath(new_path) || tokens.size() != arrow_index + 3 ||
          !isValidModuleVersion(tokens[arrow_index + 2])) {
        return invalid(ManifestErrorCode::InvalidVersion,
                       "module replacement requires path and canonical version");
      }
      new_version = tokens[arrow_index + 2];
    }
    model.replacements.push_back({tokens[1], old_version, normalized_new_path, new_version, local,
                                  location(model, line_number, column)});
  } else if (directive == "retract") {
    if (tokens.size() != 2) {
      return invalid(ManifestErrorCode::InvalidDirective,
                     "retract requires one version or compact closed interval");
    }
    std::string low = tokens[1];
    std::string high = tokens[1];
    if (tokens[1].size() >= 5 && tokens[1].front() == '[' && tokens[1].back() == ']') {
      const std::string_view interval(tokens[1].data() + 1, tokens[1].size() - 2);
      const std::size_t comma = interval.find(',');
      if (comma == std::string_view::npos) {
        return invalid(ManifestErrorCode::InvalidDirective, "invalid retract interval");
      }
      low = std::string(interval.substr(0, comma));
      high = std::string(interval.substr(comma + 1));
    }
    if (!isValidModuleVersion(low) || !isValidModuleVersion(high)) {
      return invalid(ManifestErrorCode::InvalidVersion, "invalid retract version interval");
    }
    model.retractions.push_back(
        {std::move(low), std::move(high), location(model, line_number, column)});
  } else if (directive == "use") {
    if (tokens.size() != 2) {
      return invalid(ManifestErrorCode::InvalidDirective, "use requires one local path");
    }
    auto normalized = normalizeLocalPath(tokens[1]);
    if (!normalized) {
      return invalid(ManifestErrorCode::InvalidLocalPath, "invalid workspace use path");
    }
    model.uses.push_back({*normalized, location(model, line_number, column)});
  } else if (directive == "godebug") {
    if (tokens.size() != 2) {
      return invalid(ManifestErrorCode::InvalidDirective, "godebug requires key=value");
    }
    const std::size_t equal = tokens[1].find('=');
    if (equal == 0 || equal == std::string::npos || equal + 1 == tokens[1].size()) {
      return invalid(ManifestErrorCode::InvalidDirective, "invalid godebug key=value");
    }
    model.options.push_back({"godebug", tokens[1].substr(0, equal), tokens[1].substr(equal + 1),
                             location(model, line_number, column)});
  } else if (directive == "tool") {
    if (tokens.size() != 2 || tokens[1].empty()) {
      return invalid(ManifestErrorCode::InvalidDirective, "tool requires one package path");
    }
    model.options.push_back({"tool", tokens[1], "", location(model, line_number, column)});
  } else {
    return invalid(ManifestErrorCode::UnknownDirective, "unknown manifest directive");
  }
  return Result<bool, ManifestError>::success(true);
}

template <typename Record, typename Key, typename Equal>
std::optional<ManifestError> canonicalizeRecords(std::vector<Record> &records, Key key, Equal equal,
                                                 const ManifestModel &model,
                                                 std::string_view description) {
  std::sort(records.begin(), records.end(),
            [&](const Record &left, const Record &right) { return key(left) < key(right); });
  std::vector<Record> canonical;
  canonical.reserve(records.size());
  for (Record &record : records) {
    if (!canonical.empty() && key(canonical.back()) == key(record)) {
      if (!equal(canonical.back(), record)) {
        return at(model, ManifestErrorCode::Duplicate, record.location.line, record.location.column,
                  "conflicting duplicate " + std::string(description));
      }
      continue;
    }
    canonical.push_back(std::move(record));
  }
  records = std::move(canonical);
  return std::nullopt;
}

void field(std::string &output, std::string_view name, std::string_view value) {
  output.append(name);
  output.push_back('=');
  output.append(std::to_string(value.size()));
  output.push_back(':');
  output.append(value);
  output.push_back('\n');
}

std::optional<ManifestError> canonicalize(ManifestModel &model) {
  if ((model.format == ManifestFormat::LionsModule || model.format == ManifestFormat::GoModule) &&
      model.module_path.empty()) {
    return at(model, ManifestErrorCode::InvalidDirective, 0, 0,
              "module manifest is missing module directive");
  }
  if (model.format == ManifestFormat::LionsModule && model.language_version.empty()) {
    return at(model, ManifestErrorCode::InvalidDirective, 0, 0,
              "lion.mod is missing language directive");
  }
  if (model.format == ManifestFormat::GoWorkspace && model.go_version.empty()) {
    return at(model, ManifestErrorCode::InvalidDirective, 0, 0, "go.work is missing go directive");
  }
  if (auto duplicate = canonicalizeRecords(
          model.requirements, [](const auto &record) { return record.path; },
          [](const auto &left, const auto &right) {
            return left.version == right.version && left.indirect == right.indirect;
          },
          model, "require directive")) {
    return duplicate;
  }
  if (auto duplicate = canonicalizeRecords(
          model.replacements,
          [](const auto &record) { return std::tie(record.old_path, record.old_version); },
          [](const auto &left, const auto &right) {
            return left.new_path == right.new_path && left.new_version == right.new_version &&
                   left.local == right.local;
          },
          model, "replace directive")) {
    return duplicate;
  }
  if (auto duplicate = canonicalizeRecords(
          model.exclusions,
          [](const auto &record) { return std::tie(record.path, record.version); },
          [](const auto &, const auto &) { return true; }, model, "exclude directive")) {
    return duplicate;
  }
  if (auto duplicate = canonicalizeRecords(
          model.retractions, [](const auto &record) { return std::tie(record.low, record.high); },
          [](const auto &, const auto &) { return true; }, model, "retract directive")) {
    return duplicate;
  }
  if (auto duplicate = canonicalizeRecords(
          model.uses, [](const auto &record) { return lowerASCII(record.path); },
          [](const auto &left, const auto &right) { return left.path == right.path; }, model,
          "workspace use path")) {
    return duplicate;
  }
  if (auto duplicate = canonicalizeRecords(
          model.checksums,
          [](const auto &record) { return std::tuple(record.path, record.version, record.go_mod); },
          [](const auto &left, const auto &right) { return left.checksum == right.checksum; },
          model, "module checksum")) {
    return duplicate;
  }
  if (auto duplicate = canonicalizeRecords(
          model.options, [](const auto &record) { return std::tie(record.directive, record.key); },
          [](const auto &left, const auto &right) { return left.value == right.value; }, model,
          "manifest option")) {
    return duplicate;
  }

  std::string canonical = "manifest-v0\n";
  field(canonical, "format", formatName(model.format));
  field(canonical, "logical", model.logical_name);
  field(canonical, "module", model.module_path);
  field(canonical, "language", model.language_version);
  field(canonical, "go", model.go_version);
  field(canonical, "toolchain", model.toolchain);
  for (const auto &record : model.requirements) {
    field(canonical, "require",
          record.path + "@" + record.version + (record.indirect ? ":indirect" : ":direct"));
  }
  for (const auto &record : model.replacements) {
    field(canonical, "replace",
          record.old_path + "@" + record.old_version + "=>" + record.new_path + "@" +
              record.new_version + (record.local ? ":local" : ":module"));
  }
  for (const auto &record : model.exclusions) {
    field(canonical, "exclude", record.path + "@" + record.version);
  }
  for (const auto &record : model.retractions) {
    field(canonical, "retract", record.low + ".." + record.high);
  }
  for (const auto &record : model.uses) {
    field(canonical, "use", record.path);
  }
  for (const auto &record : model.checksums) {
    field(canonical, "checksum",
          record.path + "@" + record.version + (record.go_mod ? "/go.mod=" : "=") +
              record.checksum);
  }
  for (const auto &record : model.options) {
    field(canonical, "option", record.directive + ":" + record.key + "=" + record.value);
  }
  model.canonical = std::move(canonical);
  return std::nullopt;
}

ManifestParseResult parseChecksums(std::string logical_name, ArrayRef<std::uint8_t> bytes,
                                   ManifestParseOptions options) {
  ManifestModel model;
  model.format = ManifestFormat::GoChecksum;
  model.logical_name = std::move(logical_name);
  std::string_view input(reinterpret_cast<const char *>(bytes.data()), bytes.size());
  std::size_t line_number = 1;
  for (std::size_t begin = 0; begin <= input.size(); ++line_number) {
    const std::size_t end = input.find('\n', begin);
    const std::string_view text =
        input.substr(begin, end == std::string_view::npos ? input.size() - begin : end - begin);
    auto parsed = tokenize(model.logical_name, text, line_number, options.maximum_token_bytes);
    if (!parsed) {
      return ManifestParseResult::failure(std::move(parsed).error());
    }
    if (!parsed.value().tokens.empty()) {
      const auto &tokens = parsed.value().tokens;
      if (tokens.size() != 3 || !isValidModulePath(tokens[0]) || !validChecksum(tokens[2])) {
        return failure<ManifestModel>(ManifestErrorCode::InvalidDirective, model.logical_name,
                                      line_number, parsed.value().column, "invalid go.sum record");
      }
      std::string version = tokens[1];
      bool go_mod = false;
      if (endsWith(version, "/go.mod")) {
        version.resize(version.size() - 7);
        go_mod = true;
      }
      if (!isValidModuleVersion(version)) {
        return failure<ManifestModel>(ManifestErrorCode::InvalidVersion, model.logical_name,
                                      line_number, parsed.value().column,
                                      "invalid go.sum module version");
      }
      model.checksums.push_back({tokens[0], std::move(version), go_mod, tokens[2],
                                 location(model, line_number, parsed.value().column)});
      if (model.checksums.size() > options.maximum_records) {
        return failure<ManifestModel>(ManifestErrorCode::ResourceLimit, model.logical_name,
                                      line_number, parsed.value().column,
                                      "go.sum record limit exceeded");
      }
    }
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  if (auto invalid = canonicalize(model)) {
    return ManifestParseResult::failure(std::move(*invalid));
  }
  model.content_digest = contentIdentity(bytes).hexadecimal();
  return ManifestParseResult::success(std::move(model));
}

std::string rootKey(const CanonicalModuleRoot &root) { return root.logical_directory; }

} // namespace

std::string_view manifestErrorCodeName(ManifestErrorCode code) noexcept {
  switch (code) {
  case ManifestErrorCode::UnsupportedSchema:
    return "unsupported-schema";
  case ManifestErrorCode::InvalidInput:
    return "invalid-input";
  case ManifestErrorCode::ResourceLimit:
    return "resource-limit";
  case ManifestErrorCode::Syntax:
    return "syntax";
  case ManifestErrorCode::UnknownDirective:
    return "unknown-directive";
  case ManifestErrorCode::InvalidDirective:
    return "invalid-directive";
  case ManifestErrorCode::InvalidModulePath:
    return "invalid-module-path";
  case ManifestErrorCode::InvalidVersion:
    return "invalid-version";
  case ManifestErrorCode::InvalidLocalPath:
    return "invalid-local-path";
  case ManifestErrorCode::Duplicate:
    return "duplicate";
  case ManifestErrorCode::AuthorityConflict:
    return "authority-conflict";
  case ManifestErrorCode::MissingRoot:
    return "missing-root";
  case ManifestErrorCode::UnknownWorkspaceRoot:
    return "unknown-workspace-root";
  }
  return "unknown";
}

bool isValidModulePath(std::string_view path) noexcept {
  if (path.empty() || path.front() == '/' || path.back() == '/' ||
      path.find("//") != std::string_view::npos || path.find('\0') != std::string_view::npos ||
      path.find('\\') != std::string_view::npos) {
    return false;
  }
  const std::size_t first_end = path.find('/');
  const std::string_view first = path.substr(0, first_end);
  if (first.find('.') == std::string_view::npos || first.front() == '-' ||
      !std::all_of(first.begin(), first.end(), [](unsigned char byte) {
        return (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') || byte == '.' ||
               byte == '-';
      })) {
    return false;
  }
  for (std::size_t begin = 0; begin < path.size();) {
    const std::size_t end = path.find('/', begin);
    const std::string_view component =
        path.substr(begin, end == std::string_view::npos ? path.size() - begin : end - begin);
    if (component.empty() || component.front() == '.' || component.back() == '.' ||
        component.find("..") != std::string_view::npos ||
        !std::all_of(component.begin(), component.end(), [](unsigned char byte) {
          return std::isalnum(byte) != 0 || byte == '-' || byte == '.' || byte == '_' ||
                 byte == '~';
        })) {
      return false;
    }
    if (end == std::string_view::npos) {
      if (component.size() > 1 && component.front() == 'v' &&
          std::all_of(component.begin() + 1, component.end(),
                      [](unsigned char byte) { return std::isdigit(byte) != 0; })) {
        unsigned major = 0;
        const auto converted =
            std::from_chars(component.data() + 1, component.data() + component.size(), major);
        if (converted.ec != std::errc{} || major <= 1 || component[1] == '0') {
          return false;
        }
      }
      break;
    }
    begin = end + 1;
  }
  return true;
}

bool isValidModuleVersion(std::string_view version) noexcept {
  static const std::regex pattern(
      R"(v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)");
  return std::regex_match(version.begin(), version.end(), pattern);
}

ManifestParseResult ManifestParser::parse(ManifestFormat format, std::string logical_name,
                                          ArrayRef<std::uint8_t> bytes,
                                          ManifestParseOptions options) {
  if (options.schema_version != manifestSchemaVersion) {
    return failure<ManifestModel>(ManifestErrorCode::UnsupportedSchema, std::move(logical_name), 0,
                                  0, "unsupported manifest parser schema");
  }
  if (!validLogicalName(logical_name) || bytes.size() > options.maximum_bytes ||
      options.maximum_records == 0 || options.maximum_token_bytes == 0) {
    return failure<ManifestModel>(
        bytes.size() > options.maximum_bytes ? ManifestErrorCode::ResourceLimit
                                             : ManifestErrorCode::InvalidInput,
        std::move(logical_name), 0, 0, "manifest logical name, bytes, or limits are invalid");
  }
  if (format == ManifestFormat::GoChecksum) {
    return parseChecksums(std::move(logical_name), bytes, options);
  }
  if (static_cast<std::uint8_t>(format) > static_cast<std::uint8_t>(ManifestFormat::GoChecksum)) {
    return failure<ManifestModel>(ManifestErrorCode::InvalidInput, std::move(logical_name), 0, 0,
                                  "unknown manifest format");
  }

  ManifestModel model;
  model.format = format;
  model.logical_name = std::move(logical_name);
  std::string_view input(reinterpret_cast<const char *>(bytes.data()), bytes.size());
  std::optional<std::string> block;
  std::size_t record_count = 0;
  std::size_t line_number = 1;
  for (std::size_t begin = 0; begin <= input.size(); ++line_number) {
    const std::size_t end = input.find('\n', begin);
    const std::string_view text =
        input.substr(begin, end == std::string_view::npos ? input.size() - begin : end - begin);
    auto parsed = tokenize(model.logical_name, text, line_number, options.maximum_token_bytes);
    if (!parsed) {
      return ManifestParseResult::failure(std::move(parsed).error());
    }
    TokenizedLine tokenized = std::move(parsed).value();
    if (!tokenized.tokens.empty()) {
      if (tokenized.tokens.size() == 1 && tokenized.tokens[0] == ")") {
        if (!block) {
          return failure<ManifestModel>(ManifestErrorCode::Syntax, model.logical_name, line_number,
                                        tokenized.column, "manifest closes no active block");
        }
        block.reset();
      } else if (tokenized.tokens.size() == 2 && tokenized.tokens[1] == "(") {
        if (block || !directiveAllowed(format, tokenized.tokens[0]) ||
            !blockAllowed(tokenized.tokens[0])) {
          return failure<ManifestModel>(ManifestErrorCode::UnknownDirective, model.logical_name,
                                        line_number, tokenized.column,
                                        "unknown, nested, or non-block manifest directive");
        }
        block = tokenized.tokens[0];
      } else {
        std::string directive;
        if (block) {
          directive = *block;
          tokenized.tokens.insert(tokenized.tokens.begin(), directive);
        } else {
          directive = tokenized.tokens.front();
        }
        if (!directiveAllowed(format, directive)) {
          return failure<ManifestModel>(ManifestErrorCode::UnknownDirective, model.logical_name,
                                        line_number, tokenized.column,
                                        "unknown directive for manifest format");
        }
        auto added = addDirective(model, directive, tokenized, line_number);
        if (!added) {
          return ManifestParseResult::failure(std::move(added).error());
        }
        if (++record_count > options.maximum_records) {
          return failure<ManifestModel>(ManifestErrorCode::ResourceLimit, model.logical_name,
                                        line_number, tokenized.column,
                                        "manifest record limit exceeded");
        }
      }
    }
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  if (block) {
    return failure<ManifestModel>(ManifestErrorCode::Syntax, model.logical_name, line_number, 1,
                                  "unterminated manifest directive block");
  }
  if (auto invalid = canonicalize(model)) {
    return ManifestParseResult::failure(std::move(*invalid));
  }
  model.content_digest = contentIdentity(bytes).hexadecimal();
  return ManifestParseResult::success(std::move(model));
}

Result<CanonicalModuleGraph, ManifestError> CanonicalModuleGraph::create(ModuleGraphInput input) {
  if (input.schema_version != moduleGraphInputSchemaVersion) {
    return failure<CanonicalModuleGraph>(ManifestErrorCode::UnsupportedSchema, "", 0, 0,
                                         "unsupported ModuleGraph input schema");
  }
  const auto validFormat = [](const ManifestModel &model, ManifestFormat format) {
    if (model.schema_version != manifestSchemaVersion || model.format != format ||
        !validLogicalName(model.logical_name) || !Digest256::create(model.content_digest)) {
      return false;
    }
    ManifestModel canonical = model;
    const auto invalid = canonicalize(canonical);
    return !invalid && canonical.canonical == model.canonical;
  };
  if ((input.lions_module && !validFormat(*input.lions_module, ManifestFormat::LionsModule)) ||
      (input.go_workspace && !validFormat(*input.go_workspace, ManifestFormat::GoWorkspace)) ||
      (input.go_checksums && !validFormat(*input.go_checksums, ManifestFormat::GoChecksum)) ||
      !std::all_of(input.go_modules.begin(), input.go_modules.end(), [&](const auto &model) {
        return validFormat(model, ManifestFormat::GoModule);
      })) {
    return failure<CanonicalModuleGraph>(ManifestErrorCode::InvalidInput, "", 0, 0,
                                         "ModuleGraph received unvalidated manifest model");
  }

  CanonicalModuleGraph graph;
  std::vector<const ManifestModel *> roots;
  if (input.lions_module) {
    graph.authority_ = ManifestAuthority::Lions;
    const std::string directory = directoryOf(input.lions_module->logical_name);
    for (const ManifestModel &go_module : input.go_modules) {
      if (directoryOf(go_module.logical_name) == directory &&
          (go_module.module_path != input.lions_module->module_path ||
           (!input.lions_module->go_version.empty() && !go_module.go_version.empty() &&
            go_module.go_version != input.lions_module->go_version))) {
        return failure<CanonicalModuleGraph>(
            ManifestErrorCode::AuthorityConflict, input.lions_module->logical_name, 0, 0,
            "lion.mod authority conflicts with co-located go.mod identity or Go baseline");
      }
    }
    roots.push_back(&*input.lions_module);
  } else if (input.go_workspace) {
    graph.authority_ = ManifestAuthority::GoWorkspace;
    const std::string workspace_directory = directoryOf(input.go_workspace->logical_name);
    std::map<std::string, const ManifestModel *, std::less<>> modules;
    for (const ManifestModel &module : input.go_modules) {
      if (!modules.emplace(directoryOf(module.logical_name), &module).second) {
        return failure<CanonicalModuleGraph>(ManifestErrorCode::Duplicate, module.logical_name, 0,
                                             0, "two go.mod files have one logical directory");
      }
    }
    for (const WorkspaceUseRecord &use : input.go_workspace->uses) {
      auto resolved = resolveLogicalDirectory(workspace_directory, use.path);
      if (!resolved) {
        return failure<CanonicalModuleGraph>(
            ManifestErrorCode::InvalidLocalPath, use.location.logical_name, use.location.line,
            use.location.column, "workspace use escapes logical repository root");
      }
      auto module = modules.find(*resolved);
      if (module == modules.end()) {
        return failure<CanonicalModuleGraph>(
            ManifestErrorCode::UnknownWorkspaceRoot, use.location.logical_name, use.location.line,
            use.location.column, "workspace use has no supplied go.mod");
      }
      roots.push_back(module->second);
    }
    if (roots.empty()) {
      return failure<CanonicalModuleGraph>(ManifestErrorCode::MissingRoot,
                                           input.go_workspace->logical_name, 0, 0,
                                           "go.work selects no module roots");
    }
  } else {
    graph.authority_ = ManifestAuthority::GoModule;
    if (input.go_modules.size() != 1) {
      return failure<CanonicalModuleGraph>(ManifestErrorCode::MissingRoot, "", 0, 0,
                                           "non-workspace graph requires exactly one go.mod");
    }
    roots.push_back(&input.go_modules.front());
  }

  std::set<std::string, std::less<>> module_paths;
  for (const ManifestModel *root : roots) {
    const std::string directory = directoryOf(root->logical_name);
    if (!module_paths.insert(root->module_path).second) {
      return failure<CanonicalModuleGraph>(ManifestErrorCode::Duplicate, root->logical_name, 0, 0,
                                           "workspace roots duplicate a module path");
    }
    graph.roots_.push_back({directory, root->module_path, root->go_version, root->content_digest});
    graph.requirements_.insert(graph.requirements_.end(), root->requirements.begin(),
                               root->requirements.end());
    graph.replacements_.insert(graph.replacements_.end(), root->replacements.begin(),
                               root->replacements.end());
    graph.exclusions_.insert(graph.exclusions_.end(), root->exclusions.begin(),
                             root->exclusions.end());
    graph.retractions_.insert(graph.retractions_.end(), root->retractions.begin(),
                              root->retractions.end());
  }
  std::sort(graph.roots_.begin(), graph.roots_.end(),
            [](const auto &left, const auto &right) { return rootKey(left) < rootKey(right); });

  if (input.go_workspace) {
    for (const ModuleReplacementRecord &workspace_replace : input.go_workspace->replacements) {
      graph.replacements_.erase(
          std::remove_if(graph.replacements_.begin(), graph.replacements_.end(),
                         [&](const auto &candidate) {
                           return candidate.old_path == workspace_replace.old_path &&
                                  candidate.old_version == workspace_replace.old_version;
                         }),
          graph.replacements_.end());
      graph.replacements_.push_back(workspace_replace);
    }
  }
  if (input.go_checksums) {
    graph.checksums_ = input.go_checksums->checksums;
  }

  std::sort(graph.requirements_.begin(), graph.requirements_.end(),
            [](const auto &left, const auto &right) {
              return std::tie(left.path, left.version, left.indirect) <
                     std::tie(right.path, right.version, right.indirect);
            });
  graph.requirements_.erase(std::unique(graph.requirements_.begin(), graph.requirements_.end(),
                                        [](const auto &left, const auto &right) {
                                          return left.path == right.path &&
                                                 left.version == right.version &&
                                                 left.indirect == right.indirect;
                                        }),
                            graph.requirements_.end());
  std::sort(graph.replacements_.begin(), graph.replacements_.end(),
            [](const auto &left, const auto &right) {
              return std::tie(left.old_path, left.old_version, left.new_path, left.new_version) <
                     std::tie(right.old_path, right.old_version, right.new_path, right.new_version);
            });
  for (std::size_t index = 1; index < graph.replacements_.size(); ++index) {
    const auto &left = graph.replacements_[index - 1];
    const auto &right = graph.replacements_[index];
    if (left.old_path == right.old_path && left.old_version == right.old_version &&
        (left.new_path != right.new_path || left.new_version != right.new_version ||
         left.local != right.local)) {
      return failure<CanonicalModuleGraph>(
          ManifestErrorCode::Duplicate, right.location.logical_name, right.location.line,
          right.location.column, "root manifests contain conflicting replacements");
    }
  }
  graph.replacements_.erase(std::unique(graph.replacements_.begin(), graph.replacements_.end(),
                                        [](const auto &left, const auto &right) {
                                          return left.old_path == right.old_path &&
                                                 left.old_version == right.old_version &&
                                                 left.new_path == right.new_path &&
                                                 left.new_version == right.new_version &&
                                                 left.local == right.local;
                                        }),
                            graph.replacements_.end());
  std::sort(graph.exclusions_.begin(), graph.exclusions_.end(),
            [](const auto &left, const auto &right) {
              return std::tie(left.path, left.version) < std::tie(right.path, right.version);
            });
  graph.exclusions_.erase(std::unique(graph.exclusions_.begin(), graph.exclusions_.end(),
                                      [](const auto &left, const auto &right) {
                                        return left.path == right.path &&
                                               left.version == right.version;
                                      }),
                          graph.exclusions_.end());
  std::sort(graph.retractions_.begin(), graph.retractions_.end(),
            [](const auto &left, const auto &right) {
              return std::tie(left.low, left.high) < std::tie(right.low, right.high);
            });

  std::string canonical = "module-graph-input-v0\n";
  field(canonical, "authority",
        graph.authority_ == ManifestAuthority::Lions         ? "lions"
        : graph.authority_ == ManifestAuthority::GoWorkspace ? "go-workspace"
                                                             : "go-module");
  for (const auto &root : graph.roots_) {
    field(canonical, "root",
          root.logical_directory + "|" + root.module_path + "|" + root.go_version + "|" +
              root.manifest_digest);
  }
  for (const auto &record : graph.requirements_) {
    field(canonical, "require",
          record.path + "@" + record.version + (record.indirect ? ":indirect" : ":direct"));
  }
  for (const auto &record : graph.replacements_) {
    field(canonical, "replace",
          record.old_path + "@" + record.old_version + "=>" + record.new_path + "@" +
              record.new_version + (record.local ? ":local" : ":module"));
  }
  for (const auto &record : graph.exclusions_) {
    field(canonical, "exclude", record.path + "@" + record.version);
  }
  for (const auto &record : graph.retractions_) {
    field(canonical, "retract", record.low + ".." + record.high);
  }
  for (const auto &record : graph.checksums_) {
    field(canonical, "checksum",
          record.path + "@" + record.version + (record.go_mod ? "/go.mod=" : "=") +
              record.checksum);
  }
  graph.canonical_ = std::move(canonical);
  graph.digest_ =
      contentIdentity(
          ArrayRef<std::uint8_t>(reinterpret_cast<const std::uint8_t *>(graph.canonical_.data()),
                                 graph.canonical_.size()))
          .hexadecimal();
  return Result<CanonicalModuleGraph, ManifestError>::success(std::move(graph));
}

} // namespace lions::build
