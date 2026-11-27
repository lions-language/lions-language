// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/ActionIdentity.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::build {
namespace {

ContractError actionError(ContractErrorCode code, std::string message) {
  return ContractError{code, std::move(message)};
}

template <typename Value>
Result<Value, ContractError> failure(ContractErrorCode code, std::string message) {
  return Result<Value, ContractError>::failure(actionError(code, std::move(message)));
}

bool validActionKind(ActionKind kind) noexcept {
  return static_cast<std::uint8_t>(kind) <= static_cast<std::uint8_t>(ActionKind::Generate);
}

bool validStableToken(std::string_view value) {
  return !value.empty() && value.size() <= 1024U * 1024U &&
         std::all_of(value.begin(), value.end(),
                     [](unsigned char byte) { return byte > 0x20U && byte != 0x7fU; });
}

bool validFramedValue(std::string_view value) {
  return !value.empty() && value.size() <= 1024U * 1024U &&
         value.find('\0') == std::string_view::npos;
}

bool validPrintableValue(std::string_view value) {
  return value.size() <= 1024U * 1024U &&
         std::all_of(value.begin(), value.end(),
                     [](unsigned char byte) { return byte >= 0x20U && byte != 0x7fU; });
}

bool validRelativePath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.back() == '/' ||
      path.find('\\') != std::string_view::npos) {
    return false;
  }
  for (std::size_t begin = 0; begin < path.size();) {
    const std::size_t end = path.find('/', begin);
    const std::string_view component =
        path.substr(begin, end == std::string_view::npos ? path.size() - begin : end - begin);
    if (component.empty() || component == "." || component == ".." ||
        !validStableToken(component)) {
      return false;
    }
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  return true;
}

std::string hexadecimal(const std::array<std::uint8_t, 32> &digest) {
  std::ostringstream stream;
  stream << std::hex << std::setfill('0');
  for (std::uint8_t byte : digest) {
    stream << std::setw(2) << static_cast<unsigned>(byte);
  }
  return stream.str();
}

class Writer final {
public:
  void literal(std::string_view value) { bytes_.insert(bytes_.end(), value.begin(), value.end()); }

  void byte(std::uint8_t value) { bytes_.push_back(value); }

  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
      byte(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }

  void string(std::string_view value) {
    u32(static_cast<std::uint32_t>(value.size()));
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }

  void digest(std::string_view value) { string(value); }

  [[nodiscard]] std::vector<std::uint8_t> take() { return std::move(bytes_); }

private:
  std::vector<std::uint8_t> bytes_;
};

template <typename Record, typename NameValidator>
bool canonicalizeDigestTable(std::vector<Record> &records, NameValidator valid_name) {
  if (records.size() > 100000U) {
    return false;
  }
  for (const Record &record : records) {
    if (!valid_name(record.name) || !Digest256::create(record.digest)) {
      return false;
    }
  }
  std::sort(records.begin(), records.end(),
            [](const auto &left, const auto &right) { return left.name < right.name; });
  return std::adjacent_find(records.begin(), records.end(),
                            [](const auto &left, const auto &right) {
                              return left.name == right.name;
                            }) == records.end();
}

template <typename Validator>
bool canonicalizeValueTable(std::vector<NamedValueInput> &records, Validator valid_name) {
  if (records.size() > 100000U) {
    return false;
  }
  for (const NamedValueInput &record : records) {
    if (!valid_name(record.name) || !validPrintableValue(record.value)) {
      return false;
    }
  }
  std::sort(records.begin(), records.end(),
            [](const auto &left, const auto &right) { return left.name < right.name; });
  return std::adjacent_find(records.begin(), records.end(),
                            [](const auto &left, const auto &right) {
                              return left.name == right.name;
                            }) == records.end();
}

void writeDigestTable(Writer &writer, std::string_view label,
                      const std::vector<NamedDigestInput> &records) {
  writer.string(label);
  writer.u32(static_cast<std::uint32_t>(records.size()));
  for (const NamedDigestInput &record : records) {
    writer.string(record.name);
    writer.digest(record.digest);
  }
}

void writeValueTable(Writer &writer, std::string_view label,
                     const std::vector<NamedValueInput> &records) {
  writer.string(label);
  writer.u32(static_cast<std::uint32_t>(records.size()));
  for (const NamedValueInput &record : records) {
    writer.string(record.name);
    writer.string(record.value);
  }
}

} // namespace

bool isWhitelistedActionEnvironment(std::string_view name) noexcept {
  constexpr std::array<std::string_view, 5> whitelist = {"CGO_ENABLED", "GOAMD64", "GOARM64",
                                                         "LIONS_RUNTIME_MODE", "SOURCE_DATE_EPOCH"};
  return std::find(whitelist.begin(), whitelist.end(), name) != whitelist.end();
}

Result<ActionIdentity, ContractError> ActionIdentity::create(ActionIdentityInput input) {
  if (input.schema_version != actionIdentitySchemaVersion) {
    return failure<ActionIdentity>(ContractErrorCode::UnsupportedSchema,
                                   "unsupported ActionID schema version");
  }
  if (!validActionKind(input.kind) || !Digest256::create(input.compiler_fingerprint) ||
      !validFramedValue(input.package_identity) || !validStableToken(input.target_fingerprint) ||
      !validStableToken(input.runtime_fingerprint) || !validStableToken(input.profile)) {
    return failure<ActionIdentity>(ContractErrorCode::InvalidContext,
                                   "ActionID core identity/fingerprint is invalid");
  }
  const auto relative = [](std::string_view name) { return validRelativePath(name); };
  const auto dependency = [](std::string_view name) { return validFramedValue(name); };
  const auto token = [](std::string_view name) { return validStableToken(name); };
  if (!canonicalizeDigestTable(input.sources, relative) ||
      !canonicalizeDigestTable(input.embeds, relative) ||
      !canonicalizeDigestTable(input.manifests, relative) ||
      !canonicalizeDigestTable(input.dependencies, dependency) ||
      !canonicalizeDigestTable(input.tools, token) ||
      !canonicalizeValueTable(input.options, token) ||
      !canonicalizeValueTable(input.environment, [](std::string_view name) {
        return validStableToken(name) && isWhitelistedActionEnvironment(name);
      })) {
    return failure<ActionIdentity>(ContractErrorCode::InvalidContext,
                                   "ActionID table is non-canonical, duplicated, or unsafe");
  }

  Writer writer;
  writer.literal(std::string_view("LION-ACTION-ID\0", 15));
  writer.u32(actionIdentitySchemaVersion);
  writer.byte(static_cast<std::uint8_t>(input.kind));
  writer.string(input.compiler_fingerprint);
  writer.string(input.package_identity);
  writer.string(input.target_fingerprint);
  writer.string(input.runtime_fingerprint);
  writer.string(input.profile);
  writeDigestTable(writer, "source", input.sources);
  writeDigestTable(writer, "embed", input.embeds);
  writeDigestTable(writer, "manifest", input.manifests);
  writeDigestTable(writer, "dependency", input.dependencies);
  writeDigestTable(writer, "tool", input.tools);
  writeValueTable(writer, "option", input.options);
  writeValueTable(writer, "environment", input.environment);
  std::vector<std::uint8_t> canonical_bytes = writer.take();
  const std::string digest_hex = hexadecimal(llvm::SHA256::hash(
      llvm::ArrayRef<std::uint8_t>(canonical_bytes.data(), canonical_bytes.size())));
  auto digest_result = Digest256::create(digest_hex);
  if (!digest_result) {
    return Result<ActionIdentity, ContractError>::failure(digest_result.error());
  }
  return Result<ActionIdentity, ContractError>::success(
      ActionIdentity(input.kind, std::move(digest_result).value(), std::move(canonical_bytes),
                     "action-sha256:" + digest_hex));
}

Digest256 contentIdentity(ArrayRef<std::uint8_t> bytes) {
  const std::string digest_hex =
      hexadecimal(llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size())));
  return Digest256::create(digest_hex).value();
}

} // namespace lions::build
