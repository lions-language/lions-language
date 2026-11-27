// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/SourceSelection.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <system_error>
#include <tuple>
#include <utility>

namespace lions::build {
namespace {

constexpr std::array<std::string_view, 16> knownOperatingSystems = {
    "aix", "android", "darwin", "dragonfly", "freebsd", "hurd",  "illumos", "ios",
    "js",  "linux",   "nacl",   "netbsd",    "openbsd", "plan9", "solaris", "windows",
};

constexpr std::array<std::string_view, 15> knownArchitectures = {
    "386",      "amd64",  "amd64p32", "arm",     "arm64",   "loong64", "mips", "mips64",
    "mips64le", "mipsle", "ppc64",    "ppc64le", "riscv64", "s390x",   "wasm",
};

ContractError sourceError(ContractErrorCode code, std::string message) {
  return ContractError{code, std::move(message)};
}

bool contains(std::string_view value, const auto &values) {
  return std::find(values.begin(), values.end(), value) != values.end();
}

bool validRelativePath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.back() == '/' ||
      path.find('\\') != std::string_view::npos) {
    return false;
  }
  for (std::size_t start = 0; start < path.size();) {
    const std::size_t slash = path.find('/', start);
    const std::size_t end = slash == std::string_view::npos ? path.size() : slash;
    const std::string_view element = path.substr(start, end - start);
    if (element.empty() || element == "." || element == "..") {
      return false;
    }
    for (const unsigned char byte : element) {
      if (byte < 0x20U || byte == 0x7fU || byte == ':' || byte == '\0') {
        return false;
      }
    }
    if (slash == std::string_view::npos) {
      break;
    }
    start = slash + 1;
  }
  return true;
}

bool pathBelow(const std::filesystem::path &root, const std::filesystem::path &candidate) {
  auto root_iterator = root.begin();
  auto candidate_iterator = candidate.begin();
  for (; root_iterator != root.end(); ++root_iterator, ++candidate_iterator) {
    if (candidate_iterator == candidate.end() || *root_iterator != *candidate_iterator) {
      return false;
    }
  }
  return true;
}

std::string lowerASCII(std::string_view value) {
  std::string result;
  result.reserve(value.size());
  for (const unsigned char byte : value) {
    result.push_back(static_cast<char>(std::tolower(byte)));
  }
  return result;
}

std::string_view baseName(std::string_view path) {
  const std::size_t slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

std::string_view extension(std::string_view path) {
  const std::string_view base = baseName(path);
  const std::size_t dot = base.rfind('.');
  return dot == std::string_view::npos ? std::string_view{} : base.substr(dot);
}

bool rootFile(std::string_view path) { return path.find('/') == std::string_view::npos; }

Digest256 digestContents(std::string_view contents) {
  llvm::SHA256 hasher;
  hasher.update(llvm::StringRef(contents.data(), contents.size()));
  const auto bytes = hasher.final();
  std::ostringstream hexadecimal;
  hexadecimal << std::hex << std::setfill('0');
  for (const std::uint8_t byte : bytes) {
    hexadecimal << std::setw(2) << static_cast<unsigned>(byte);
  }
  auto digest = Digest256::create(hexadecimal.str());
  return digest.value();
}

bool generatedSource(std::string_view contents) {
  constexpr std::string_view marker = "Code generated ";
  constexpr std::string_view suffix = " DO NOT EDIT.";
  const std::size_t line_end = contents.find('\n');
  const std::string_view first_line = contents.substr(0, line_end);
  const std::size_t marker_position = first_line.find(marker);
  return marker_position != std::string_view::npos &&
         first_line.find(suffix) != std::string_view::npos;
}

std::optional<unsigned> goReleaseMinor(std::string_view tag) {
  constexpr std::string_view prefix = "go1.";
  if (tag.size() <= prefix.size() || tag.substr(0, prefix.size()) != prefix) {
    return std::nullopt;
  }
  unsigned value = 0;
  for (const char character : tag.substr(prefix.size())) {
    if (!std::isdigit(static_cast<unsigned char>(character))) {
      return std::nullopt;
    }
    value = value * 10U + static_cast<unsigned>(character - '0');
  }
  return value;
}

bool unixOS(std::string_view goos) {
  constexpr std::array<std::string_view, 12> values = {
      "aix",     "android", "darwin", "dragonfly", "freebsd", "hurd",
      "illumos", "ios",     "linux",  "netbsd",    "openbsd", "solaris",
  };
  return contains(goos, values);
}

bool matchesTag(std::string_view tag, const BuildContext &context) {
  if (tag == context.goos() || tag == context.goarch() || tag == context.compilerTag() ||
      (tag == "cgo" && context.cgoEnabled()) || (tag == "unix" && unixOS(context.goos()))) {
    return true;
  }
  if ((context.goos() == "android" && tag == "linux") ||
      (context.goos() == "illumos" && tag == "solaris") ||
      (context.goos() == "ios" && tag == "darwin")) {
    return true;
  }
  const auto requested_release = goReleaseMinor(tag);
  const auto current_release = goReleaseMinor(context.releaseTag());
  if (requested_release && current_release && *requested_release <= *current_release) {
    return true;
  }
  return std::binary_search(context.customTags().begin(), context.customTags().end(),
                            std::string(tag));
}

enum class ConstraintTokenKind : std::uint8_t {
  Identifier,
  Not,
  And,
  Or,
  LeftParen,
  RightParen,
  End,
  Invalid,
};

struct ConstraintToken final {
  ConstraintTokenKind kind;
  std::string_view spelling;
};

class ConstraintParser final {
public:
  ConstraintParser(std::string_view input, const BuildContext &context)
      : input_(input), context_(context) {
    consume();
  }

  std::optional<bool> parse() {
    auto result = parseOr();
    if (!result || current_.kind != ConstraintTokenKind::End) {
      return std::nullopt;
    }
    return result;
  }

private:
  ConstraintToken lex() {
    while (position_ < input_.size() &&
           std::isspace(static_cast<unsigned char>(input_[position_]))) {
      ++position_;
    }
    if (position_ == input_.size()) {
      return {ConstraintTokenKind::End, {}};
    }
    const std::size_t start = position_;
    const char character = input_[position_++];
    if (character == '!') {
      return {ConstraintTokenKind::Not, input_.substr(start, 1)};
    }
    if (character == '(') {
      return {ConstraintTokenKind::LeftParen, input_.substr(start, 1)};
    }
    if (character == ')') {
      return {ConstraintTokenKind::RightParen, input_.substr(start, 1)};
    }
    if (character == '&' && position_ < input_.size() && input_[position_] == '&') {
      ++position_;
      return {ConstraintTokenKind::And, input_.substr(start, 2)};
    }
    if (character == '|' && position_ < input_.size() && input_[position_] == '|') {
      ++position_;
      return {ConstraintTokenKind::Or, input_.substr(start, 2)};
    }
    const auto is_tag_character = [](char value) {
      const auto byte = static_cast<unsigned char>(value);
      return std::isalnum(byte) != 0 || value == '_' || value == '.';
    };
    if (is_tag_character(character)) {
      while (position_ < input_.size() && is_tag_character(input_[position_])) {
        ++position_;
      }
      return {ConstraintTokenKind::Identifier, input_.substr(start, position_ - start)};
    }
    return {ConstraintTokenKind::Invalid, input_.substr(start, 1)};
  }

  void consume() { current_ = lex(); }

  std::optional<bool> parseOr() {
    auto result = parseAnd();
    while (result && current_.kind == ConstraintTokenKind::Or) {
      consume();
      auto right = parseAnd();
      if (!right) {
        return std::nullopt;
      }
      result = *result || *right;
    }
    return result;
  }

  std::optional<bool> parseAnd() {
    auto result = parseUnary();
    while (result && current_.kind == ConstraintTokenKind::And) {
      consume();
      auto right = parseUnary();
      if (!right) {
        return std::nullopt;
      }
      result = *result && *right;
    }
    return result;
  }

  std::optional<bool> parseUnary() {
    if (current_.kind == ConstraintTokenKind::Not) {
      consume();
      auto value = parseUnary();
      return value ? std::optional<bool>(!*value) : std::nullopt;
    }
    if (current_.kind == ConstraintTokenKind::Identifier) {
      const bool result = matchesTag(current_.spelling, context_);
      consume();
      return result;
    }
    if (current_.kind == ConstraintTokenKind::LeftParen) {
      consume();
      auto value = parseOr();
      if (!value || current_.kind != ConstraintTokenKind::RightParen) {
        return std::nullopt;
      }
      consume();
      return value;
    }
    return std::nullopt;
  }

  std::string_view input_;
  const BuildContext &context_;
  std::size_t position_ = 0;
  ConstraintToken current_{ConstraintTokenKind::Invalid, {}};
};

struct ConstraintResult final {
  bool valid = true;
  bool matches = true;
  std::string error;
};

std::optional<bool> evaluateLegacyLine(std::string_view expression, const BuildContext &context) {
  bool any_option = false;
  bool line_matches = false;
  for (std::size_t start = 0; start < expression.size();) {
    while (start < expression.size() &&
           std::isspace(static_cast<unsigned char>(expression[start]))) {
      ++start;
    }
    if (start == expression.size()) {
      break;
    }
    const std::size_t end = expression.find_first_of(" \t\r", start);
    const std::string_view option = expression.substr(
        start, end == std::string_view::npos ? expression.size() - start : end - start);
    bool option_matches = true;
    std::size_t tag_start = 0;
    while (tag_start <= option.size()) {
      const std::size_t comma = option.find(',', tag_start);
      std::string_view tag =
          option.substr(tag_start, comma == std::string_view::npos ? option.size() - tag_start
                                                                   : comma - tag_start);
      bool negated = !tag.empty() && tag.front() == '!';
      if (negated) {
        tag.remove_prefix(1);
      }
      if (tag.empty() || !std::all_of(tag.begin(), tag.end(), [](char character) {
            const auto byte = static_cast<unsigned char>(character);
            return std::isalnum(byte) != 0 || character == '_' || character == '.';
          })) {
        return std::nullopt;
      }
      const bool value = matchesTag(tag, context);
      option_matches = option_matches && (negated ? !value : value);
      if (comma == std::string_view::npos) {
        break;
      }
      tag_start = comma + 1;
    }
    any_option = true;
    line_matches = line_matches || option_matches;
    if (end == std::string_view::npos) {
      break;
    }
    start = end + 1;
  }
  return any_option ? std::optional<bool>(line_matches) : std::nullopt;
}

ConstraintResult evaluateConstraints(std::string_view contents, const BuildContext &context) {
  std::optional<std::string> modern;
  std::vector<std::string> legacy;
  bool leading = true;
  for (std::size_t start = 0; start <= contents.size();) {
    const std::size_t newline = contents.find('\n', start);
    std::string_view line = contents.substr(
        start, newline == std::string_view::npos ? contents.size() - start : newline - start);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    std::size_t first = 0;
    while (first < line.size() && std::isspace(static_cast<unsigned char>(line[first]))) {
      ++first;
    }
    const std::string_view trimmed = line.substr(first);
    if (leading && trimmed.size() >= 10 && trimmed.substr(0, 10) == "//go:build" &&
        (trimmed.size() == 10 || std::isspace(static_cast<unsigned char>(trimmed[10])))) {
      if (modern) {
        return {false, false, "multiple-go-build"};
      }
      modern = std::string(trimmed.substr(10));
    } else if (leading && trimmed.size() >= 9 && trimmed.substr(0, 9) == "// +build" &&
               (trimmed.size() == 9 || std::isspace(static_cast<unsigned char>(trimmed[9])))) {
      legacy.emplace_back(trimmed.substr(9));
    } else if (!trimmed.empty() && trimmed.substr(0, 2) != "//") {
      leading = false;
    }
    if (newline == std::string_view::npos) {
      break;
    }
    start = newline + 1;
  }

  std::optional<bool> modern_value;
  if (modern) {
    modern_value = ConstraintParser(*modern, context).parse();
    if (!modern_value) {
      return {false, false, "invalid-go-build-expression"};
    }
  }
  std::optional<bool> legacy_value;
  for (const auto &line : legacy) {
    auto line_value = evaluateLegacyLine(line, context);
    if (!line_value) {
      return {false, false, "invalid-plus-build-expression"};
    }
    legacy_value = legacy_value ? (*legacy_value && *line_value) : *line_value;
  }
  if (modern_value && legacy_value && *modern_value != *legacy_value) {
    return {false, false, "build-constraint-mismatch"};
  }
  return {true, modern_value.value_or(legacy_value.value_or(true)), {}};
}

bool suffixMatches(std::string_view path, const BuildContext &context) {
  std::string_view name = baseName(path);
  const std::size_t dot = name.find('.');
  name = name.substr(0, dot);
  const std::size_t first_underscore = name.find('_');
  if (first_underscore == std::string_view::npos) {
    return true;
  }
  name.remove_prefix(first_underscore + 1);
  std::vector<std::string_view> parts;
  for (std::size_t start = 0; start <= name.size();) {
    const std::size_t separator = name.find('_', start);
    parts.push_back(name.substr(start, separator == std::string_view::npos ? name.size() - start
                                                                           : separator - start));
    if (separator == std::string_view::npos) {
      break;
    }
    start = separator + 1;
  }
  if (!parts.empty() && parts.back() == "test") {
    parts.pop_back();
  }
  const auto match_os = [&context](std::string_view value) {
    return value == context.goos() || (context.goos() == "android" && value == "linux") ||
           (context.goos() == "illumos" && value == "solaris") ||
           (context.goos() == "ios" && value == "darwin");
  };
  if (parts.size() >= 2 && contains(parts[parts.size() - 2], knownOperatingSystems) &&
      contains(parts.back(), knownArchitectures)) {
    return match_os(parts[parts.size() - 2]) && parts.back() == context.goarch();
  }
  if (!parts.empty() && contains(parts.back(), knownOperatingSystems)) {
    return match_os(parts.back());
  }
  if (!parts.empty() && contains(parts.back(), knownArchitectures)) {
    return parts.back() == context.goarch();
  }
  return true;
}

std::optional<std::string> declaredPackageName(std::string_view contents) {
  enum class State { Code, SlashComment, BlockComment, String, Rune, Raw };
  State state = State::Code;
  bool want_name = false;
  for (std::size_t index = 0; index < contents.size();) {
    const char character = contents[index];
    if (state == State::SlashComment) {
      if (character == '\n') {
        state = State::Code;
      }
      ++index;
      continue;
    }
    if (state == State::BlockComment) {
      if (character == '*' && index + 1 < contents.size() && contents[index + 1] == '/') {
        state = State::Code;
        index += 2;
      } else {
        ++index;
      }
      continue;
    }
    if (state == State::String || state == State::Rune) {
      const char terminator = state == State::String ? '"' : '\'';
      if (character == '\\' && index + 1 < contents.size()) {
        index += 2;
      } else {
        ++index;
        if (character == terminator) {
          state = State::Code;
        }
      }
      continue;
    }
    if (state == State::Raw) {
      ++index;
      if (character == '`') {
        state = State::Code;
      }
      continue;
    }
    if (std::isspace(static_cast<unsigned char>(character))) {
      ++index;
      continue;
    }
    if (character == '/' && index + 1 < contents.size()) {
      if (contents[index + 1] == '/') {
        state = State::SlashComment;
        index += 2;
        continue;
      }
      if (contents[index + 1] == '*') {
        state = State::BlockComment;
        index += 2;
        continue;
      }
    }
    if (character == '"') {
      state = State::String;
      ++index;
      continue;
    }
    if (character == '\'') {
      state = State::Rune;
      ++index;
      continue;
    }
    if (character == '`') {
      state = State::Raw;
      ++index;
      continue;
    }
    if (std::isalpha(static_cast<unsigned char>(character)) || character == '_') {
      const std::size_t start = index++;
      while (
          index < contents.size() &&
          (std::isalnum(static_cast<unsigned char>(contents[index])) || contents[index] == '_')) {
        ++index;
      }
      const std::string_view identifier = contents.substr(start, index - start);
      if (want_name) {
        return std::string(identifier);
      }
      want_name = identifier == "package";
      continue;
    }
    want_name = false;
    ++index;
  }
  return std::nullopt;
}

bool importsC(std::string_view contents) {
  const std::size_t package_position = contents.find("package");
  const std::size_t body_position = contents.find_first_of("{}", package_position);
  const std::string_view header =
      contents.substr(0, body_position == std::string_view::npos ? contents.size() : body_position);
  return header.find("\"C\"") != std::string_view::npos ||
         header.find("`C`") != std::string_view::npos;
}

std::vector<std::string> embedPatterns(std::string_view contents) {
  std::vector<std::string> patterns;
  for (std::size_t position = 0; position < contents.size();) {
    const std::size_t found = contents.find("//go:embed", position);
    if (found == std::string_view::npos) {
      break;
    }
    const std::size_t line_end = contents.find('\n', found);
    std::string_view line = contents.substr(found + 10, line_end == std::string_view::npos
                                                            ? contents.size() - found - 10
                                                            : line_end - found - 10);
    for (std::size_t start = 0; start < line.size();) {
      while (start < line.size() && std::isspace(static_cast<unsigned char>(line[start]))) {
        ++start;
      }
      if (start == line.size()) {
        break;
      }
      char terminator = 0;
      if (line[start] == '"' || line[start] == '`') {
        terminator = line[start++];
      }
      const std::size_t end =
          terminator == 0 ? line.find_first_of(" \t\r", start) : line.find(terminator, start);
      if (end == std::string_view::npos) {
        patterns.emplace_back(line.substr(start));
        break;
      }
      patterns.emplace_back(line.substr(start, end - start));
      start = end + (terminator == 0 ? 1 : 1);
    }
    if (line_end == std::string_view::npos) {
      break;
    }
    position = line_end + 1;
  }
  return patterns;
}

bool validEmbedPattern(std::string_view pattern) {
  if (pattern.substr(0, 4) == "all:") {
    pattern.remove_prefix(4);
  }
  return validRelativePath(pattern) && pattern.front() != '.' &&
         pattern.find("//") == std::string_view::npos;
}

bool globMatch(std::string_view pattern, std::string_view path) {
  std::size_t pattern_position = 0;
  std::size_t path_position = 0;
  std::size_t star = std::string_view::npos;
  std::size_t star_path = 0;
  while (path_position < path.size()) {
    if (pattern_position < pattern.size() && pattern[pattern_position] == '?' &&
        path[path_position] != '/') {
      ++pattern_position;
      ++path_position;
    } else if (pattern_position < pattern.size() &&
               pattern[pattern_position] == path[path_position]) {
      ++pattern_position;
      ++path_position;
    } else if (pattern_position < pattern.size() && pattern[pattern_position] == '*') {
      star = pattern_position++;
      star_path = path_position;
    } else if (star != std::string_view::npos && star_path < path.size() &&
               path[star_path] != '/') {
      pattern_position = star + 1;
      path_position = ++star_path;
    } else {
      return false;
    }
  }
  while (pattern_position < pattern.size() && pattern[pattern_position] == '*') {
    ++pattern_position;
  }
  return pattern_position == pattern.size();
}

bool hiddenEmbedElement(std::string_view path) {
  for (std::size_t start = 0; start < path.size();) {
    const std::size_t slash = path.find('/', start);
    const std::string_view element =
        path.substr(start, slash == std::string_view::npos ? path.size() - start : slash - start);
    if (!element.empty() && (element.front() == '.' || element.front() == '_')) {
      return true;
    }
    if (slash == std::string_view::npos) {
      break;
    }
    start = slash + 1;
  }
  return false;
}

std::optional<std::tuple<SourceClass, ProviderOwner, std::string>>
providerClass(std::string_view file_extension) {
  if (file_extension == ".s" || file_extension == ".S" || file_extension == ".sx") {
    return std::make_tuple(SourceClass::Assembly, ProviderOwner::Book12Assembly,
                           "provider-unavailable/book-12");
  }
  if (file_extension == ".syso") {
    return std::make_tuple(SourceClass::Syso, ProviderOwner::Book12Assembly,
                           "provider-unavailable/book-12");
  }
  if (file_extension == ".c") {
    return std::make_tuple(SourceClass::C, ProviderOwner::Book11Cgo,
                           "provider-unavailable/book-11");
  }
  if (file_extension == ".cc" || file_extension == ".cpp" || file_extension == ".cxx") {
    return std::make_tuple(SourceClass::CXX, ProviderOwner::Book11Cgo,
                           "provider-unavailable/book-11");
  }
  if (file_extension == ".m") {
    return std::make_tuple(SourceClass::ObjectiveC, ProviderOwner::Book11Cgo,
                           "provider-unavailable/book-11");
  }
  if (file_extension == ".f" || file_extension == ".F" || file_extension == ".for" ||
      file_extension == ".f90") {
    return std::make_tuple(SourceClass::Fortran, ProviderOwner::Book11Cgo,
                           "provider-unavailable/book-11");
  }
  if (file_extension == ".h" || file_extension == ".hh" || file_extension == ".hpp" ||
      file_extension == ".hxx") {
    return std::make_tuple(SourceClass::Header, ProviderOwner::Book11Cgo,
                           "provider-unavailable/book-11");
  }
  return std::nullopt;
}

template <typename Value> void sortByPath(std::vector<Value> &values) {
  std::sort(values.begin(), values.end(), [](const auto &left, const auto &right) {
    return left.relative_path < right.relative_path;
  });
}

} // namespace

std::string_view sourceClassName(SourceClass value) noexcept {
  switch (value) {
  case SourceClass::Go:
    return "go";
  case SourceClass::GeneratedGo:
    return "generated-go";
  case SourceClass::CgoGo:
    return "cgo-go";
  case SourceClass::Assembly:
    return "assembly";
  case SourceClass::C:
    return "c";
  case SourceClass::CXX:
    return "cxx";
  case SourceClass::ObjectiveC:
    return "objective-c";
  case SourceClass::Fortran:
    return "fortran";
  case SourceClass::Header:
    return "header";
  case SourceClass::Syso:
    return "syso";
  case SourceClass::EmbedAsset:
    return "embed-asset";
  }
  return "unknown";
}

std::string_view providerOwnerName(ProviderOwner value) noexcept {
  switch (value) {
  case ProviderOwner::Native:
    return "native";
  case ProviderOwner::Book10Stdlib:
    return "book-10-stdlib";
  case ProviderOwner::Book11Cgo:
    return "book-11-cgo";
  case ProviderOwner::Book12Assembly:
    return "book-12-assembly";
  }
  return "unknown";
}

Result<SourceSelection, ContractError> SourceSelection::create(SourceSelectionInput input) {
  if (input.schema_version != persistentIdentitySchemaVersion) {
    return Result<SourceSelection, ContractError>::failure(sourceError(
        ContractErrorCode::UnsupportedSchema, "unsupported source selection schema version"));
  }
  std::sort(input.entries.begin(), input.entries.end(), [](const auto &left, const auto &right) {
    return left.relative_path < right.relative_path;
  });

  std::vector<SelectedSource> normal;
  std::vector<SelectedSource> internal_tests;
  std::vector<SelectedSource> external_tests;
  std::vector<ProviderInput> providers;
  std::vector<IgnoredSource> ignored;
  std::vector<InvalidSource> invalid;
  std::vector<EmbedMatch> embeds;
  struct PendingTest final {
    SelectedSource source;
    std::string declared_package;
  };
  std::vector<PendingTest> pending_tests;
  std::map<std::string, std::string> case_owners;
  std::set<std::string> invalid_paths;
  std::string package_name;
  std::vector<std::pair<std::string, std::string>> pending_embeds;

  for (std::size_t index = 0; index < input.entries.size(); ++index) {
    const auto &entry = input.entries[index];
    if (!validRelativePath(entry.relative_path)) {
      invalid.push_back({entry.relative_path, "invalid-path", "source path is not canonical"});
      invalid_paths.insert(entry.relative_path);
      continue;
    }
    if (index != 0 && input.entries[index - 1].relative_path == entry.relative_path) {
      invalid.push_back({entry.relative_path, "duplicate-path", "source path is repeated"});
      invalid_paths.insert(entry.relative_path);
      continue;
    }
    const std::string folded = lowerASCII(entry.relative_path);
    const auto [owner, inserted] = case_owners.emplace(folded, entry.relative_path);
    if (!inserted && owner->second != entry.relative_path) {
      invalid.push_back(
          {owner->second, "case-collision", "source paths collide under ASCII case folding"});
      invalid.push_back(
          {entry.relative_path, "case-collision", "source paths collide under ASCII case folding"});
      invalid_paths.insert(owner->second);
      invalid_paths.insert(entry.relative_path);
    }
    if (entry.kind == SourceEntryKind::Symlink) {
      const std::filesystem::path target(entry.symlink_target);
      const std::filesystem::path combined =
          (std::filesystem::path(entry.relative_path).parent_path() / target).lexically_normal();
      if (target.is_absolute() || combined.empty() || *combined.begin() == "..") {
        invalid.push_back(
            {entry.relative_path, "symlink-escape", "source symlink escapes the package root"});
        invalid_paths.insert(entry.relative_path);
      }
    }
  }

  for (const auto &entry : input.entries) {
    if (invalid_paths.count(entry.relative_path) != 0) {
      continue;
    }
    if (entry.kind == SourceEntryKind::Directory) {
      continue;
    }
    const std::string_view base = baseName(entry.relative_path);
    if (rootFile(entry.relative_path) && !base.empty() &&
        (base.front() == '.' || base.front() == '_')) {
      ignored.push_back({entry.relative_path, "hidden-or-underscore"});
      continue;
    }
    if (!rootFile(entry.relative_path)) {
      continue;
    }
    const std::string_view file_extension = extension(entry.relative_path);
    if (file_extension != ".go" && !providerClass(file_extension)) {
      ignored.push_back({entry.relative_path, "unsupported-extension"});
      continue;
    }
    if (!suffixMatches(entry.relative_path, input.context)) {
      ignored.push_back({entry.relative_path, "filename-constraint"});
      continue;
    }
    if (entry.contents.find('\0') != std::string::npos) {
      invalid.push_back({entry.relative_path, "binary-source", "source file contains NUL"});
      continue;
    }
    const ConstraintResult constraint = evaluateConstraints(entry.contents, input.context);
    if (!constraint.valid) {
      invalid.push_back({entry.relative_path, constraint.error,
                         "source file has an invalid or inconsistent build constraint"});
      continue;
    }
    if (!constraint.matches) {
      ignored.push_back({entry.relative_path, "build-constraint"});
      continue;
    }
    const Digest256 digest = digestContents(entry.contents);
    if (file_extension != ".go") {
      const auto classification = *providerClass(file_extension);
      providers.push_back({entry.relative_path, std::get<0>(classification),
                           std::get<1>(classification), std::get<2>(classification), digest});
      continue;
    }
    const auto declared_package = declaredPackageName(entry.contents);
    if (!declared_package || declared_package->empty() || *declared_package == "_") {
      invalid.push_back({entry.relative_path, "missing-package",
                         "selected Go source has no valid package clause"});
      continue;
    }
    const bool test_file = base.size() >= 8 && base.substr(base.size() - 8) == "_test.go";
    const bool cgo = importsC(entry.contents);
    if (cgo && !input.context.cgoEnabled()) {
      ignored.push_back({entry.relative_path, "cgo-disabled"});
      continue;
    }
    const SourceClass source_class =
        cgo ? SourceClass::CgoGo
            : ((entry.generated || generatedSource(entry.contents)) ? SourceClass::GeneratedGo
                                                                    : SourceClass::Go);
    SelectedSource selected{entry.relative_path, source_class, digest};
    if (!test_file) {
      if (package_name.empty()) {
        package_name = *declared_package;
      } else if (package_name != *declared_package) {
        invalid.push_back({entry.relative_path, "multiple-package",
                           "normal source files declare different package names"});
        continue;
      }
      normal.push_back(selected);
    } else {
      pending_tests.push_back({selected, *declared_package});
    }
    if (cgo) {
      providers.push_back({entry.relative_path, SourceClass::CgoGo, ProviderOwner::Book11Cgo,
                           "provider-unavailable/book-11", digest});
    }
    for (const auto &pattern : embedPatterns(entry.contents)) {
      pending_embeds.emplace_back(entry.relative_path, pattern);
    }
  }

  for (auto &pending : pending_tests) {
    if (package_name.empty()) {
      invalid.push_back({pending.source.relative_path, "missing-normal-package",
                         "test source requires a selected normal package"});
    } else if (pending.declared_package == package_name) {
      internal_tests.push_back(std::move(pending.source));
    } else if (pending.declared_package == package_name + "_test") {
      external_tests.push_back(std::move(pending.source));
    } else {
      invalid.push_back({pending.source.relative_path, "wrong-test-package",
                         "test source must use the package name or package_test"});
    }
  }

  std::set<std::string> embedded_paths;
  for (const auto &[source_file, original_pattern] : pending_embeds) {
    if (!validEmbedPattern(original_pattern)) {
      invalid.push_back({source_file, "invalid-embed-pattern",
                         "embed pattern is absolute, empty, or escapes the package"});
      continue;
    }
    std::string_view pattern = original_pattern;
    bool include_hidden = false;
    if (pattern.substr(0, 4) == "all:") {
      include_hidden = true;
      pattern.remove_prefix(4);
    }
    EmbedMatch match{source_file, original_pattern, {}};
    for (const auto &entry : input.entries) {
      if (entry.kind == SourceEntryKind::Directory ||
          invalid_paths.count(entry.relative_path) != 0 ||
          (!include_hidden && hiddenEmbedElement(entry.relative_path)) ||
          !globMatch(pattern, entry.relative_path)) {
        continue;
      }
      match.assets.push_back(
          {entry.relative_path, SourceClass::EmbedAsset, digestContents(entry.contents)});
      embedded_paths.insert(entry.relative_path);
    }
    sortByPath(match.assets);
    if (match.assets.empty()) {
      invalid.push_back({source_file, "embed-no-match", "embed pattern matches no files"});
      continue;
    }
    embeds.push_back(std::move(match));
  }

  for (const auto &entry : input.entries) {
    if (entry.kind != SourceEntryKind::Directory && !rootFile(entry.relative_path) &&
        embedded_paths.count(entry.relative_path) == 0 &&
        invalid_paths.count(entry.relative_path) == 0) {
      ignored.push_back({entry.relative_path, "not-source-or-embed"});
    }
  }

  sortByPath(normal);
  sortByPath(internal_tests);
  sortByPath(external_tests);
  sortByPath(providers);
  sortByPath(ignored);
  std::sort(invalid.begin(), invalid.end(), [](const auto &left, const auto &right) {
    return std::tie(left.relative_path, left.code, left.message) <
           std::tie(right.relative_path, right.code, right.message);
  });
  std::sort(embeds.begin(), embeds.end(), [](const auto &left, const auto &right) {
    return std::tie(left.source_file, left.pattern) < std::tie(right.source_file, right.pattern);
  });
  return Result<SourceSelection, ContractError>::success(
      SourceSelection(std::move(input.package), std::move(package_name), std::move(normal),
                      std::move(internal_tests), std::move(external_tests), std::move(providers),
                      std::move(ignored), std::move(invalid), std::move(embeds)));
}

std::string SourceSelection::canonicalDump() const {
  std::ostringstream output;
  output << "source-selection-v0\npackage=" << package_.canonical().size() << ':'
         << package_.canonical() << "name=" << package_name_ << '\n';
  const auto selected = [&output](std::string_view category, const auto &values) {
    for (const auto &value : values) {
      output << category << ' ' << value.relative_path << ' ';
      if constexpr (requires { value.source_class; }) {
        output << sourceClassName(value.source_class) << ' ';
      }
      output << value.content_digest.hexadecimal() << '\n';
    }
  };
  selected("normal", normal_files_);
  selected("internal-test", internal_test_files_);
  selected("external-test", external_test_files_);
  for (const auto &value : provider_inputs_) {
    output << "provider " << value.relative_path << ' ' << sourceClassName(value.source_class)
           << ' ' << providerOwnerName(value.owner) << ' ' << value.unavailable_code << ' '
           << value.content_digest.hexadecimal() << '\n';
  }
  for (const auto &value : ignored_files_) {
    output << "ignored " << value.relative_path << ' ' << value.reason << '\n';
  }
  for (const auto &value : invalid_files_) {
    output << "invalid " << value.relative_path << ' ' << value.code << ' ' << value.message
           << '\n';
  }
  for (const auto &match : embed_matches_) {
    output << "embed " << match.source_file << ' ' << match.pattern << '\n';
    for (const auto &asset : match.assets) {
      output << "embed-asset " << asset.relative_path << ' ' << asset.content_digest.hexadecimal()
             << '\n';
    }
  }
  return output.str();
}

bool SourceSelection::providersAvailable() const noexcept {
  return std::all_of(
      provider_inputs_.begin(), provider_inputs_.end(),
      [](const ProviderInput &input) { return input.owner == ProviderOwner::Native; });
}

Result<std::vector<SourceEntry>, ContractError>
readSourceDirectory(const std::filesystem::path &directory) {
  std::error_code filesystem_error;
  const std::filesystem::path root = std::filesystem::weakly_canonical(directory, filesystem_error);
  if (filesystem_error || !std::filesystem::is_directory(root, filesystem_error) ||
      filesystem_error) {
    return Result<std::vector<SourceEntry>, ContractError>::failure(
        sourceError(ContractErrorCode::InvalidPath, "source directory cannot be canonicalized"));
  }
  std::vector<SourceEntry> entries;
  for (std::filesystem::recursive_directory_iterator iterator(
           root, std::filesystem::directory_options::skip_permission_denied, filesystem_error),
       end;
       !filesystem_error && iterator != end; iterator.increment(filesystem_error)) {
    const std::filesystem::path relative = iterator->path().lexically_relative(root);
    const std::string relative_name = relative.generic_string();
    std::error_code entry_error;
    const auto status = iterator->symlink_status(entry_error);
    if (entry_error) {
      return Result<std::vector<SourceEntry>, ContractError>::failure(sourceError(
          ContractErrorCode::InvalidPath, "source directory entry cannot be inspected"));
    }
    if (std::filesystem::is_directory(status)) {
      entries.push_back({relative_name, SourceEntryKind::Directory, {}, {}, false});
      continue;
    }
    SourceEntry entry(relative_name);
    std::filesystem::path read_path = iterator->path();
    if (std::filesystem::is_symlink(status)) {
      iterator.disable_recursion_pending();
      entry.kind = SourceEntryKind::Symlink;
      const std::filesystem::path target =
          std::filesystem::read_symlink(iterator->path(), entry_error);
      if (entry_error) {
        return Result<std::vector<SourceEntry>, ContractError>::failure(
            sourceError(ContractErrorCode::InvalidPath, "source symlink cannot be read"));
      }
      entry.symlink_target = target.generic_string();
      read_path = std::filesystem::weakly_canonical(iterator->path(), entry_error);
      if (entry_error || !pathBelow(root, read_path) ||
          !std::filesystem::is_regular_file(read_path, entry_error) || entry_error) {
        entries.push_back(std::move(entry));
        continue;
      }
    } else if (!std::filesystem::is_regular_file(status)) {
      continue;
    }
    std::ifstream stream(read_path, std::ios::binary);
    if (!stream) {
      return Result<std::vector<SourceEntry>, ContractError>::failure(
          sourceError(ContractErrorCode::InvalidPath, "source file cannot be opened"));
    }
    entry.contents.assign(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
    if (stream.bad()) {
      return Result<std::vector<SourceEntry>, ContractError>::failure(
          sourceError(ContractErrorCode::InvalidPath, "source file cannot be read"));
    }
    entries.push_back(std::move(entry));
  }
  if (filesystem_error) {
    return Result<std::vector<SourceEntry>, ContractError>::failure(
        sourceError(ContractErrorCode::InvalidPath, "source directory cannot be enumerated"));
  }
  std::sort(entries.begin(), entries.end(), [](const auto &left, const auto &right) {
    return left.relative_path < right.relative_path;
  });
  return Result<std::vector<SourceEntry>, ContractError>::success(std::move(entries));
}

} // namespace lions::build
