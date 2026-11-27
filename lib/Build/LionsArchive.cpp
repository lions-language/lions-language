// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/LionsArchive.h"

#include "lions/Frontend/ExportMetadata.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/ToolOutputFile.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <limits>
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

constexpr std::array<std::uint8_t, 8> kMagic = {'L', 'I', 'O', 'N', 'L', 'I', 'A', 0};
constexpr std::uint32_t kHeaderSize = 96;

LionsArchiveError error(LionsArchiveErrorCode code, std::string message) {
  return LionsArchiveError{code, std::move(message)};
}

template <typename Value>
Result<Value, LionsArchiveError> failure(LionsArchiveErrorCode code, std::string message) {
  return Result<Value, LionsArchiveError>::failure(error(code, std::move(message)));
}

bool validDigest(std::string_view digest) {
  return digest.size() == 64 && std::all_of(digest.begin(), digest.end(), [](unsigned char byte) {
           return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
         });
}

bool validRelativePath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.back() == '/' ||
      path.find('\\') != std::string_view::npos || path.find('\0') != std::string_view::npos) {
    return false;
  }
  if (std::any_of(path.begin(), path.end(),
                  [](unsigned char byte) { return byte < 0x20U || byte == 0x7fU; })) {
    return false;
  }
  for (std::size_t begin = 0; begin < path.size();) {
    const std::size_t end = path.find('/', begin);
    const std::string_view component =
        path.substr(begin, end == std::string_view::npos ? path.size() - begin : end - begin);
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

bool validStableEntry(std::string_view value) {
  return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char byte) {
    return byte > 0x20U && byte != 0x7fU;
  });
}

std::string hexadecimal(const std::array<std::uint8_t, 32> &digest) {
  std::ostringstream stream;
  stream << std::hex << std::setfill('0');
  for (std::uint8_t byte : digest) {
    stream << std::setw(2) << static_cast<unsigned>(byte);
  }
  return stream.str();
}

std::array<std::uint8_t, 32> hashBytes(ArrayRef<std::uint8_t> bytes) {
  return llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size()));
}

std::string escaped(std::string_view value) {
  constexpr std::string_view digits = "0123456789abcdef";
  std::string result = "\"";
  for (const unsigned char byte : value) {
    if (byte == '\\' || byte == '"') {
      result.push_back('\\');
      result.push_back(static_cast<char>(byte));
    } else if (byte >= 0x20U && byte < 0x7fU) {
      result.push_back(static_cast<char>(byte));
    } else {
      result += "\\x";
      result.push_back(digits[byte >> 4U]);
      result.push_back(digits[byte & 0x0fU]);
    }
  }
  result.push_back('"');
  return result;
}

class Writer final {
public:
  void byte(std::uint8_t value) { bytes_.push_back(value); }

  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
      byte(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }

  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift < 64; shift += 8) {
      byte(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }

  void string(std::string_view value) {
    u32(static_cast<std::uint32_t>(value.size()));
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }

  void digest(const std::array<std::uint8_t, 32> &value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }

  void append(ArrayRef<std::uint8_t> bytes) {
    bytes_.insert(bytes_.end(), bytes.begin(), bytes.end());
  }

  [[nodiscard]] const std::vector<std::uint8_t> &bytes() const noexcept { return bytes_; }
  [[nodiscard]] std::vector<std::uint8_t> take() { return std::move(bytes_); }

private:
  std::vector<std::uint8_t> bytes_;
};

class Reader final {
public:
  Reader(ArrayRef<std::uint8_t> bytes, LionsArchiveLimits limits)
      : bytes_(bytes), limits_(limits) {}

  Result<std::uint8_t, LionsArchiveError> byte() {
    auto value = fixed(1);
    if (!value) {
      return Result<std::uint8_t, LionsArchiveError>::failure(value.error());
    }
    return Result<std::uint8_t, LionsArchiveError>::success(value.value().front());
  }

  Result<std::uint32_t, LionsArchiveError> u32() {
    auto value = fixed(4);
    if (!value) {
      return Result<std::uint32_t, LionsArchiveError>::failure(value.error());
    }
    std::uint32_t result = 0;
    for (std::size_t index = 0; index < 4; ++index) {
      result |= static_cast<std::uint32_t>(value.value()[index]) << (index * 8U);
    }
    return Result<std::uint32_t, LionsArchiveError>::success(result);
  }

  Result<std::uint64_t, LionsArchiveError> u64() {
    auto value = fixed(8);
    if (!value) {
      return Result<std::uint64_t, LionsArchiveError>::failure(value.error());
    }
    std::uint64_t result = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      result |= static_cast<std::uint64_t>(value.value()[index]) << (index * 8U);
    }
    return Result<std::uint64_t, LionsArchiveError>::success(result);
  }

  Result<std::string, LionsArchiveError> string() {
    auto size = u32();
    if (!size) {
      return Result<std::string, LionsArchiveError>::failure(size.error());
    }
    if (size.value() > limits_.maximum_string_bytes) {
      return failure<std::string>(LionsArchiveErrorCode::ResourceLimit,
                                  "Lions archive string exceeds the configured limit");
    }
    auto value = fixed(size.value());
    if (!value) {
      return Result<std::string, LionsArchiveError>::failure(value.error());
    }
    return Result<std::string, LionsArchiveError>::success(
        std::string(reinterpret_cast<const char *>(value.value().data()), value.value().size()));
  }

  Result<std::uint32_t, LionsArchiveError> count(std::string_view table) {
    auto value = u32();
    if (!value) {
      return value;
    }
    if (value.value() > limits_.maximum_records_per_table) {
      return failure<std::uint32_t>(LionsArchiveErrorCode::ResourceLimit,
                                    "Lions archive " + std::string(table) +
                                        " count exceeds the configured limit");
    }
    return value;
  }

  Result<ArrayRef<std::uint8_t>, LionsArchiveError> fixed(std::size_t size) {
    if (size > bytes_.size() - offset_) {
      return failure<ArrayRef<std::uint8_t>>(LionsArchiveErrorCode::Truncated,
                                             "Lions archive record is truncated");
    }
    ArrayRef<std::uint8_t> result(bytes_.data() + offset_, size);
    offset_ += size;
    return Result<ArrayRef<std::uint8_t>, LionsArchiveError>::success(result);
  }

  [[nodiscard]] bool finished() const noexcept { return offset_ == bytes_.size(); }

private:
  ArrayRef<std::uint8_t> bytes_;
  LionsArchiveLimits limits_;
  std::size_t offset_ = 0;
};

bool isObjectKind(ArchiveMemberKind kind) noexcept {
  return kind == ArchiveMemberKind::PrimaryObject || kind == ArchiveMemberKind::GenericObject ||
         kind == ArchiveMemberKind::AuxiliaryObject;
}

bool hasELFMagic(ArrayRef<std::uint8_t> bytes) noexcept {
  return bytes.size() >= 4 && bytes[0] == 0x7fU && bytes[1] == 'E' && bytes[2] == 'L' &&
         bytes[3] == 'F';
}

Result<LionsArchiveModel, LionsArchiveError> canonicalize(LionsArchiveModel model,
                                                          const LionsArchiveLimits &limits) {
  const auto validString = [&](std::string_view value) {
    return value.size() <= limits.maximum_string_bytes &&
           value.size() <= std::numeric_limits<std::uint32_t>::max();
  };
  const auto validCount = [&](std::size_t count) {
    return count <= limits.maximum_records_per_table &&
           count <= std::numeric_limits<std::uint32_t>::max();
  };
  if (model.schema_version != lionsArchiveSchemaVersion || model.package_identity.empty() ||
      model.target_fingerprint.empty() || model.runtime_fingerprint.empty() ||
      !validStableEntry(model.target_fingerprint) || !validStableEntry(model.runtime_fingerprint) ||
      !validDigest(model.export_abi_digest) || !validString(model.package_identity) ||
      !validString(model.target_fingerprint) || !validString(model.runtime_fingerprint) ||
      !validString(model.export_abi_digest)) {
    return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                      "Lions archive identity/fingerprint is invalid");
  }
  if (!validCount(model.dependencies.size()) || !validCount(model.runtime_features.size()) ||
      !validCount(model.init_entry_keys.size()) || !validCount(model.members.size())) {
    return failure<LionsArchiveModel>(LionsArchiveErrorCode::ResourceLimit,
                                      "Lions archive table exceeds the configured limit");
  }
  for (const ArchiveDependencyRecord &dependency : model.dependencies) {
    if (dependency.package_identity.empty() || !validString(dependency.package_identity) ||
        !validString(dependency.export_abi_digest) || !validDigest(dependency.export_abi_digest)) {
      return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                        "Lions archive dependency is invalid");
    }
  }
  std::sort(model.dependencies.begin(), model.dependencies.end(),
            [](const auto &left, const auto &right) {
              return left.package_identity < right.package_identity;
            });
  if (std::adjacent_find(model.dependencies.begin(), model.dependencies.end(),
                         [](const auto &left, const auto &right) {
                           return left.package_identity == right.package_identity;
                         }) != model.dependencies.end()) {
    return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                      "Lions archive has a duplicate dependency");
  }
  for (const std::string &feature : model.runtime_features) {
    if (!validStableEntry(feature) || !validString(feature)) {
      return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                        "Lions archive runtime feature is invalid");
    }
  }
  std::sort(model.runtime_features.begin(), model.runtime_features.end());
  if (std::adjacent_find(model.runtime_features.begin(), model.runtime_features.end()) !=
      model.runtime_features.end()) {
    return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                      "Lions archive has a duplicate runtime feature");
  }
  std::set<std::string, std::less<>> init_entries;
  for (const std::string &entry : model.init_entry_keys) {
    if (!validStableEntry(entry) || !validString(entry) || !init_entries.insert(entry).second) {
      return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                        "Lions archive init entry is invalid or duplicate");
    }
  }
  for (ArchiveMember &member : model.members) {
    if (static_cast<std::uint8_t>(member.kind) >
            static_cast<std::uint8_t>(ArchiveMemberKind::AuxiliaryObject) ||
        !validString(member.name) || !validRelativePath(member.name) || member.bytes.empty()) {
      return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                        "Lions archive member is invalid");
    }
    if (member.bytes.size() > limits.maximum_member_bytes) {
      return failure<LionsArchiveModel>(LionsArchiveErrorCode::ResourceLimit,
                                        "Lions archive member exceeds the configured limit");
    }
    member.content_digest =
        hexadecimal(hashBytes(ArrayRef<std::uint8_t>(member.bytes.data(), member.bytes.size())));
  }
  std::sort(model.members.begin(), model.members.end(), [](const auto &left, const auto &right) {
    return std::tie(left.kind, left.name) < std::tie(right.kind, right.name);
  });
  if (std::adjacent_find(model.members.begin(), model.members.end(),
                         [](const auto &left, const auto &right) {
                           return left.kind == right.kind && left.name == right.name;
                         }) != model.members.end()) {
    return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                      "Lions archive has a duplicate member");
  }
  const auto metadata = std::find_if(model.members.begin(), model.members.end(), [](const auto &m) {
    return m.kind == ArchiveMemberKind::ExportMetadata;
  });
  const std::size_t metadata_count = static_cast<std::size_t>(
      std::count_if(model.members.begin(), model.members.end(), [](const auto &member) {
        return member.kind == ArchiveMemberKind::ExportMetadata;
      }));
  const std::size_t primary_count = static_cast<std::size_t>(
      std::count_if(model.members.begin(), model.members.end(), [](const auto &member) {
        return member.kind == ArchiveMemberKind::PrimaryObject;
      }));
  if (metadata_count != 1 || primary_count != 1) {
    return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                      "Lions archive requires one metadata and one primary object");
  }
  for (const ArchiveMember &member : model.members) {
    if (isObjectKind(member.kind) &&
        !hasELFMagic(ArrayRef<std::uint8_t>(member.bytes.data(), member.bytes.size()))) {
      return failure<LionsArchiveModel>(LionsArchiveErrorCode::InvalidInput,
                                        "Lions archive object member is not ELF");
    }
  }
  auto decoded_metadata = frontend::ExportMetadataCodec::decode(
      ArrayRef<std::uint8_t>(metadata->bytes.data(), metadata->bytes.size()));
  if (!decoded_metadata) {
    return failure<LionsArchiveModel>(LionsArchiveErrorCode::MetadataMismatch,
                                      "Lions archive contains invalid export metadata: " +
                                          decoded_metadata.error().message);
  }
  std::vector<ArchiveDependencyRecord> metadata_dependencies;
  for (const frontend::ExportDependencyRecord &dependency :
       decoded_metadata.value().model.dependencies) {
    metadata_dependencies.push_back({dependency.package_identity, dependency.abi_digest});
  }
  if (decoded_metadata.value().model.package_identity != model.package_identity ||
      decoded_metadata.value().model.target_fingerprint != model.target_fingerprint ||
      decoded_metadata.value().model.runtime_fingerprint != model.runtime_fingerprint ||
      decoded_metadata.value().abi_digest != model.export_abi_digest ||
      metadata_dependencies != model.dependencies ||
      decoded_metadata.value().model.init.entry_keys != model.init_entry_keys) {
    return failure<LionsArchiveModel>(
        LionsArchiveErrorCode::MetadataMismatch,
        "Lions archive manifest does not match its embedded export metadata");
  }
  return Result<LionsArchiveModel, LionsArchiveError>::success(std::move(model));
}

std::vector<std::uint8_t> manifestBytes(const LionsArchiveModel &model) {
  Writer writer;
  writer.string(model.package_identity);
  writer.string(model.target_fingerprint);
  writer.string(model.runtime_fingerprint);
  writer.string(model.export_abi_digest);
  writer.u32(static_cast<std::uint32_t>(model.dependencies.size()));
  for (const ArchiveDependencyRecord &dependency : model.dependencies) {
    writer.string(dependency.package_identity);
    writer.string(dependency.export_abi_digest);
  }
  writer.u32(static_cast<std::uint32_t>(model.runtime_features.size()));
  for (const std::string &feature : model.runtime_features) {
    writer.string(feature);
  }
  writer.u32(static_cast<std::uint32_t>(model.init_entry_keys.size()));
  for (const std::string &entry : model.init_entry_keys) {
    writer.string(entry);
  }
  writer.u32(static_cast<std::uint32_t>(model.members.size()));
  for (const ArchiveMember &member : model.members) {
    writer.byte(static_cast<std::uint8_t>(member.kind));
    writer.string(member.name);
    writer.u64(member.bytes.size());
    writer.string(member.content_digest);
  }
  return writer.take();
}

LionsArchiveBytesResult archiveBytes(LionsArchiveModel model, const LionsArchiveLimits &limits) {
  const std::vector<std::uint8_t> manifest = manifestBytes(model);
  if (manifest.size() > limits.maximum_manifest_bytes) {
    return failure<std::vector<std::uint8_t>>(LionsArchiveErrorCode::ResourceLimit,
                                              "Lions archive manifest exceeds the limit");
  }
  std::size_t content_size = manifest.size();
  for (const ArchiveMember &member : model.members) {
    if (content_size > limits.maximum_archive_bytes ||
        member.bytes.size() > limits.maximum_archive_bytes - content_size) {
      return failure<std::vector<std::uint8_t>>(LionsArchiveErrorCode::ResourceLimit,
                                                "Lions archive content size overflows");
    }
    content_size += member.bytes.size();
  }
  if (limits.maximum_archive_bytes < kHeaderSize ||
      content_size > limits.maximum_archive_bytes - kHeaderSize) {
    return failure<std::vector<std::uint8_t>>(LionsArchiveErrorCode::ResourceLimit,
                                              "Lions archive exceeds the configured limit");
  }
  Writer content;
  content.append(ArrayRef<std::uint8_t>(manifest.data(), manifest.size()));
  for (const ArchiveMember &member : model.members) {
    content.append(ArrayRef<std::uint8_t>(member.bytes.data(), member.bytes.size()));
  }
  const auto manifest_digest = hashBytes(ArrayRef<std::uint8_t>(manifest.data(), manifest.size()));
  const auto content_digest =
      hashBytes(ArrayRef<std::uint8_t>(content.bytes().data(), content.bytes().size()));
  Writer writer;
  writer.append(ArrayRef<std::uint8_t>(kMagic.data(), kMagic.size()));
  writer.u32(lionsArchiveSchemaVersion);
  writer.u32(kHeaderSize);
  writer.u64(kHeaderSize + content.bytes().size());
  writer.u64(manifest.size());
  writer.digest(manifest_digest);
  writer.digest(content_digest);
  writer.append(ArrayRef<std::uint8_t>(content.bytes().data(), content.bytes().size()));
  return LionsArchiveBytesResult::success(writer.take());
}

} // namespace

LionsArchiveBytesResult LionsArchiveCodec::encode(LionsArchiveModel model,
                                                  LionsArchiveLimits limits) {
  auto canonical = canonicalize(std::move(model), limits);
  if (!canonical) {
    return LionsArchiveBytesResult::failure(canonical.error());
  }
  return archiveBytes(std::move(canonical).value(), limits);
}

LionsArchiveDecodeResult LionsArchiveCodec::decode(ArrayRef<std::uint8_t> bytes,
                                                   LionsArchiveLimits limits) {
  if (bytes.size() > limits.maximum_archive_bytes) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::ResourceLimit,
                                        "Lions archive exceeds the configured limit");
  }
  if (bytes.size() < kHeaderSize) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Truncated,
                                        "Lions archive header is truncated");
  }
  Reader header(bytes, limits);
  auto magic = header.fixed(kMagic.size());
  if (!magic || !std::equal(kMagic.begin(), kMagic.end(), magic.value().begin())) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::InvalidMagic,
                                        "Lions archive magic is invalid");
  }
  auto version = header.u32();
  auto header_size = header.u32();
  auto total_size = header.u64();
  auto manifest_size = header.u64();
  auto manifest_digest = header.fixed(32);
  auto content_digest = header.fixed(32);
  if (!version || !header_size || !total_size || !manifest_size || !manifest_digest ||
      !content_digest) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Truncated,
                                        "Lions archive header fields are truncated");
  }
  if (version.value() != lionsArchiveSchemaVersion) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::UnsupportedVersion,
                                        "Lions archive schema version is unsupported");
  }
  if (header_size.value() != kHeaderSize || total_size.value() != bytes.size() ||
      manifest_size.value() > limits.maximum_manifest_bytes ||
      manifest_size.value() > bytes.size() - kHeaderSize) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Malformed,
                                        "Lions archive size fields are inconsistent");
  }
  ArrayRef<std::uint8_t> manifest(bytes.data() + kHeaderSize,
                                  static_cast<std::size_t>(manifest_size.value()));
  ArrayRef<std::uint8_t> content(bytes.data() + kHeaderSize, bytes.size() - kHeaderSize);
  const auto actual_manifest_digest = hashBytes(manifest);
  const auto actual_content_digest = hashBytes(content);
  if (!std::equal(actual_manifest_digest.begin(), actual_manifest_digest.end(),
                  manifest_digest.value().begin()) ||
      !std::equal(actual_content_digest.begin(), actual_content_digest.end(),
                  content_digest.value().begin())) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::HashMismatch,
                                        "Lions archive manifest/content digest does not match");
  }

  Reader reader(manifest, limits);
  LionsArchiveModel model;
  auto package_identity = reader.string();
  auto target = reader.string();
  auto runtime = reader.string();
  auto export_abi = reader.string();
  if (!package_identity) {
    return LionsArchiveDecodeResult::failure(package_identity.error());
  }
  if (!target) {
    return LionsArchiveDecodeResult::failure(target.error());
  }
  if (!runtime) {
    return LionsArchiveDecodeResult::failure(runtime.error());
  }
  if (!export_abi) {
    return LionsArchiveDecodeResult::failure(export_abi.error());
  }
  model.package_identity = std::move(package_identity).value();
  model.target_fingerprint = std::move(target).value();
  model.runtime_fingerprint = std::move(runtime).value();
  model.export_abi_digest = std::move(export_abi).value();
  auto dependency_count = reader.count("dependency");
  if (!dependency_count) {
    return LionsArchiveDecodeResult::failure(dependency_count.error());
  }
  for (std::uint32_t index = 0; index < dependency_count.value(); ++index) {
    auto identity = reader.string();
    auto abi = reader.string();
    if (!identity) {
      return LionsArchiveDecodeResult::failure(identity.error());
    }
    if (!abi) {
      return LionsArchiveDecodeResult::failure(abi.error());
    }
    model.dependencies.push_back({std::move(identity).value(), std::move(abi).value()});
  }
  auto feature_count = reader.count("runtime-feature");
  if (!feature_count) {
    return LionsArchiveDecodeResult::failure(feature_count.error());
  }
  for (std::uint32_t index = 0; index < feature_count.value(); ++index) {
    auto feature = reader.string();
    if (!feature) {
      return LionsArchiveDecodeResult::failure(feature.error());
    }
    model.runtime_features.push_back(std::move(feature).value());
  }
  auto init_count = reader.count("init-entry");
  if (!init_count) {
    return LionsArchiveDecodeResult::failure(init_count.error());
  }
  for (std::uint32_t index = 0; index < init_count.value(); ++index) {
    auto entry = reader.string();
    if (!entry) {
      return LionsArchiveDecodeResult::failure(entry.error());
    }
    model.init_entry_keys.push_back(std::move(entry).value());
  }
  struct DirectoryEntry final {
    ArchiveMemberKind kind;
    std::string name;
    std::size_t size;
    std::string digest;
  };
  std::vector<DirectoryEntry> directory;
  auto member_count = reader.count("member");
  if (!member_count) {
    return LionsArchiveDecodeResult::failure(member_count.error());
  }
  directory.reserve(member_count.value());
  for (std::uint32_t index = 0; index < member_count.value(); ++index) {
    auto kind = reader.byte();
    auto name = reader.string();
    auto size = reader.u64();
    auto digest = reader.string();
    if (!kind) {
      return LionsArchiveDecodeResult::failure(kind.error());
    }
    if (!name) {
      return LionsArchiveDecodeResult::failure(name.error());
    }
    if (!size) {
      return LionsArchiveDecodeResult::failure(size.error());
    }
    if (!digest) {
      return LionsArchiveDecodeResult::failure(digest.error());
    }
    if (size.value() > limits.maximum_member_bytes) {
      return failure<DecodedLionsArchive>(LionsArchiveErrorCode::ResourceLimit,
                                          "Lions archive member exceeds the configured limit");
    }
    if (kind.value() > static_cast<std::uint8_t>(ArchiveMemberKind::AuxiliaryObject) ||
        size.value() > std::numeric_limits<std::size_t>::max()) {
      return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Malformed,
                                          "Lions archive member directory is malformed");
    }
    directory.push_back({static_cast<ArchiveMemberKind>(kind.value()), std::move(name).value(),
                         static_cast<std::size_t>(size.value()), std::move(digest).value()});
  }
  if (!reader.finished()) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Malformed,
                                        "Lions archive manifest has trailing bytes");
  }
  std::size_t member_offset = kHeaderSize + manifest.size();
  for (DirectoryEntry &entry : directory) {
    if (entry.size > bytes.size() - member_offset) {
      return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Truncated,
                                          "Lions archive member is truncated");
    }
    ArrayRef<std::uint8_t> member(bytes.data() + member_offset, entry.size);
    const std::string actual_digest = hexadecimal(hashBytes(member));
    if (!validDigest(entry.digest) || actual_digest != entry.digest) {
      return failure<DecodedLionsArchive>(LionsArchiveErrorCode::HashMismatch,
                                          "Lions archive member digest does not match");
    }
    model.members.push_back({entry.kind, std::move(entry.name),
                             std::vector<std::uint8_t>(member.begin(), member.end()),
                             std::move(entry.digest)});
    member_offset += entry.size;
  }
  if (member_offset != bytes.size()) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Malformed,
                                        "Lions archive has trailing member bytes");
  }
  auto canonical = canonicalize(std::move(model), limits);
  if (!canonical) {
    return LionsArchiveDecodeResult::failure(canonical.error());
  }
  auto reencoded = archiveBytes(canonical.value(), limits);
  if (!reencoded || reencoded.value().size() != bytes.size() ||
      !std::equal(reencoded.value().begin(), reencoded.value().end(), bytes.begin())) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::Malformed,
                                        "Lions archive bytes are not canonical");
  }
  return LionsArchiveDecodeResult::success(DecodedLionsArchive{std::move(canonical).value(),
                                                               hexadecimal(actual_manifest_digest),
                                                               hexadecimal(actual_content_digest)});
}

LionsArchiveDecodeResult LionsArchiveCodec::readFile(const std::string &path,
                                                     LionsArchiveLimits limits) {
  if (path.empty()) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::InvalidInput,
                                        "Lions archive input path is empty");
  }
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::FileReadFailed,
                                        "cannot open Lions archive '" + path + "'");
  }
  const std::streamoff size = input.tellg();
  if (size < 0 || static_cast<std::uint64_t>(size) > limits.maximum_archive_bytes) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::ResourceLimit,
                                        "Lions archive file exceeds the configured limit");
  }
  input.seekg(0);
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  if (!bytes.empty()) {
    input.read(reinterpret_cast<char *>(bytes.data()), size);
  }
  if (!input) {
    return failure<DecodedLionsArchive>(LionsArchiveErrorCode::FileReadFailed,
                                        "cannot read Lions archive '" + path + "'");
  }
  return decode(ArrayRef<std::uint8_t>(bytes.data(), bytes.size()), limits);
}

LionsArchivePublicationResult LionsArchiveCodec::writeFile(const std::string &path,
                                                           LionsArchiveModel model,
                                                           LionsArchiveLimits limits) {
  if (path.empty()) {
    return failure<ArchivePublication>(LionsArchiveErrorCode::InvalidInput,
                                       "Lions archive output path is empty");
  }
  auto encoded = encode(std::move(model), limits);
  if (!encoded) {
    return LionsArchivePublicationResult::failure(encoded.error());
  }
  auto checked =
      decode(ArrayRef<std::uint8_t>(encoded.value().data(), encoded.value().size()), limits);
  if (!checked) {
    return LionsArchivePublicationResult::failure(checked.error());
  }
  int descriptor = -1;
  llvm::SmallString<256> temporary;
  const std::error_code create_error =
      llvm::sys::fs::createUniqueFile(path + ".tmp-%%%%%%", descriptor, temporary);
  if (create_error) {
    return failure<ArchivePublication>(LionsArchiveErrorCode::PublicationFailed,
                                       "cannot create temporary Lions archive beside '" + path +
                                           "': " + create_error.message());
  }
  {
    llvm::ToolOutputFile output(temporary, descriptor);
    output.os().write(reinterpret_cast<const char *>(encoded.value().data()),
                      encoded.value().size());
    output.os().flush();
    if (output.os().has_error()) {
      output.os().clear_error();
      return failure<ArchivePublication>(LionsArchiveErrorCode::PublicationFailed,
                                         "cannot write temporary Lions archive for '" + path + "'");
    }
    if (::fsync(descriptor) != 0) {
      const std::string reason = std::strerror(errno);
      return failure<ArchivePublication>(LionsArchiveErrorCode::PublicationFailed,
                                         "cannot synchronize temporary Lions archive for '" + path +
                                             "': " + reason);
    }
    output.keep();
  }
  const std::error_code rename_error = llvm::sys::fs::rename(temporary, path);
  if (rename_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<ArchivePublication>(LionsArchiveErrorCode::PublicationFailed,
                                       "cannot publish Lions archive '" + path +
                                           "': " + rename_error.message());
  }
  return LionsArchivePublicationResult::success(
      ArchivePublication{path, checked.value().content_digest, encoded.value().size(),
                         checked.value().model.members.size()});
}

void LionsArchiveCodec::inspect(const DecodedLionsArchive &archive, std::ostream &stream) {
  stream << "lions-archive-v0 package=" << escaped(archive.model.package_identity)
         << " target=" << escaped(archive.model.target_fingerprint)
         << " runtime=" << escaped(archive.model.runtime_fingerprint)
         << " export-abi=" << archive.model.export_abi_digest
         << " content=" << archive.content_digest << '\n';
  for (const ArchiveDependencyRecord &dependency : archive.model.dependencies) {
    stream << "dependency package=" << escaped(dependency.package_identity)
           << " abi=" << dependency.export_abi_digest << '\n';
  }
  for (std::size_t index = 0; index < archive.model.init_entry_keys.size(); ++index) {
    stream << "init ordinal=" << index << " key=" << escaped(archive.model.init_entry_keys[index])
           << '\n';
  }
  for (const std::string &feature : archive.model.runtime_features) {
    stream << "runtime-feature name=" << escaped(feature) << '\n';
  }
  for (const ArchiveMember &member : archive.model.members) {
    stream << "member kind=" << static_cast<unsigned>(member.kind)
           << " name=" << escaped(member.name) << " size=" << member.bytes.size()
           << " sha256=" << member.content_digest << '\n';
  }
}

} // namespace lions::build
