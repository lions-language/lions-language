// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_LIONSARCHIVE_H
#define LIONS_BUILD_LIONSARCHIVE_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t lionsArchiveSchemaVersion = 0;

enum class ArchiveMemberKind : std::uint8_t {
  ExportMetadata,
  PrimaryObject,
  GenericObject,
  AuxiliaryObject,
};

struct ArchiveDependencyRecord final {
  std::string package_identity;
  std::string export_abi_digest;

  friend bool operator==(const ArchiveDependencyRecord &,
                         const ArchiveDependencyRecord &) noexcept = default;
};

struct ArchiveMember final {
  ArchiveMemberKind kind = ArchiveMemberKind::AuxiliaryObject;
  std::string name;
  std::vector<std::uint8_t> bytes;
  std::string content_digest;

  friend bool operator==(const ArchiveMember &, const ArchiveMember &) noexcept = default;
};

struct LionsArchiveModel final {
  std::uint32_t schema_version = lionsArchiveSchemaVersion;
  std::string package_identity;
  std::string target_fingerprint;
  std::string runtime_fingerprint;
  std::string export_abi_digest;
  std::vector<ArchiveDependencyRecord> dependencies;
  std::vector<std::string> runtime_features;
  std::vector<std::string> init_entry_keys;
  std::vector<ArchiveMember> members;
};

struct LionsArchiveLimits final {
  std::size_t maximum_archive_bytes = 512U * 1024U * 1024U;
  std::size_t maximum_manifest_bytes = 16U * 1024U * 1024U;
  std::size_t maximum_member_bytes = 256U * 1024U * 1024U;
  std::size_t maximum_string_bytes = 1024U * 1024U;
  std::size_t maximum_records_per_table = 100000U;
};

enum class LionsArchiveErrorCode : std::uint8_t {
  InvalidInput,
  InvalidMagic,
  UnsupportedVersion,
  Truncated,
  Malformed,
  ResourceLimit,
  HashMismatch,
  MetadataMismatch,
  FileReadFailed,
  PublicationFailed,
};

struct LionsArchiveError final {
  LionsArchiveErrorCode code = LionsArchiveErrorCode::InvalidInput;
  std::string message;
};

struct DecodedLionsArchive final {
  LionsArchiveModel model;
  std::string manifest_digest;
  std::string content_digest;
};

struct ArchivePublication final {
  std::string path;
  std::string content_digest;
  std::size_t archive_bytes = 0;
  std::size_t member_count = 0;
};

using LionsArchiveBytesResult = Result<std::vector<std::uint8_t>, LionsArchiveError>;
using LionsArchiveDecodeResult = Result<DecodedLionsArchive, LionsArchiveError>;
using LionsArchivePublicationResult = Result<ArchivePublication, LionsArchiveError>;

class LionsArchiveCodec final {
public:
  [[nodiscard]] static LionsArchiveBytesResult encode(LionsArchiveModel model,
                                                      LionsArchiveLimits limits = {});
  [[nodiscard]] static LionsArchiveDecodeResult decode(ArrayRef<std::uint8_t> bytes,
                                                       LionsArchiveLimits limits = {});
  [[nodiscard]] static LionsArchiveDecodeResult readFile(const std::string &path,
                                                         LionsArchiveLimits limits = {});
  [[nodiscard]] static LionsArchivePublicationResult
  writeFile(const std::string &path, LionsArchiveModel model, LionsArchiveLimits limits = {});

  static void inspect(const DecodedLionsArchive &archive, std::ostream &stream);
};

} // namespace lions::build

#endif
