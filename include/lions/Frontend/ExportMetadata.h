// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_EXPORTMETADATA_H
#define LIONS_FRONTEND_EXPORTMETADATA_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace lions::frontend {

inline constexpr std::uint32_t exportMetadataSchemaVersion = 0;

enum class ExportTypeKind : std::uint8_t {
  Basic,
  Named,
  Alias,
  TypeParameter,
  Pointer,
  Array,
  Slice,
  Map,
  Channel,
  Tuple,
  Signature,
  Structure,
  Interface,
};

enum class ExportObjectKind : std::uint8_t {
  Constant,
  Variable,
  Function,
  Type,
};

struct ExportSourceRecord final {
  std::string relative_path;
  std::string content_digest;
};

struct ExportDependencyRecord final {
  std::string package_identity;
  std::string abi_digest;

  friend bool operator==(const ExportDependencyRecord &,
                         const ExportDependencyRecord &) noexcept = default;
};

struct ExportFieldRecord final {
  std::string name;
  std::string package_identity;
  std::string type_key;
  std::string tag;
  bool embedded = false;
};

struct ExportMethodRecord final {
  std::string name;
  std::string package_identity;
  std::string signature_type_key;
};

struct ExportTypeRecord final {
  std::string key;
  ExportTypeKind kind = ExportTypeKind::Basic;
  std::string definition_key;
  std::uint16_t basic_code = 0;
  std::uint32_t binder_depth = 0;
  std::uint32_t binder_index = 0;
  std::uint64_t array_length = 0;
  std::uint8_t channel_direction = 0;
  std::vector<std::string> element_type_keys;
  std::vector<ExportFieldRecord> fields;
  std::vector<ExportMethodRecord> methods;
  std::uint32_t result_count = 0;
  bool variadic = false;
};

struct ExportObjectRecord final {
  std::string definition_key;
  std::string name;
  ExportObjectKind kind = ExportObjectKind::Variable;
  std::string type_key;
  std::string constant_value;
  bool exported = false;
};

struct ExportGenericRecord final {
  std::string definition_key;
  std::vector<std::string> parameter_type_keys;
  std::vector<std::string> constraint_type_keys;
  std::string portable_body;
  std::string body_digest;
  std::vector<std::string> private_definition_keys;
  std::string source_path;
};

struct ExportInitSummary final {
  bool has_package_globals = false;
  bool has_init_functions = false;
  std::vector<std::string> entry_keys;
};

struct ExportPackageModel final {
  std::uint32_t schema_version = exportMetadataSchemaVersion;
  std::string package_identity;
  std::string package_path;
  std::string target_fingerprint;
  std::string runtime_fingerprint;
  std::vector<ExportDependencyRecord> dependencies;
  std::vector<ExportSourceRecord> sources;
  std::vector<ExportTypeRecord> types;
  std::vector<ExportObjectRecord> objects;
  std::vector<ExportGenericRecord> generics;
  ExportInitSummary init;
};

struct ExportMetadataLimits final {
  std::size_t maximum_artifact_bytes = 256U * 1024U * 1024U;
  std::size_t maximum_string_bytes = 1024U * 1024U;
  std::size_t maximum_records_per_table = 1000000U;
  std::size_t maximum_type_depth = 256U;
};

struct ExportReadOptions final {
  std::string expected_target_fingerprint;
  std::string expected_runtime_fingerprint;
  std::vector<ExportDependencyRecord> expected_dependencies;
  ExportMetadataLimits limits;
};

enum class ExportMetadataErrorCode : std::uint8_t {
  InvalidInput,
  InvalidMagic,
  UnsupportedVersion,
  Truncated,
  Malformed,
  ResourceLimit,
  HashMismatch,
  FingerprintMismatch,
  DependencyMismatch,
};

struct ExportMetadataError final {
  ExportMetadataErrorCode code = ExportMetadataErrorCode::InvalidInput;
  std::string message;
};

struct DecodedExportMetadata final {
  ExportPackageModel model;
  std::string payload_digest;
  std::string abi_digest;
};

using ExportBytesResult = Result<std::vector<std::uint8_t>, ExportMetadataError>;
using ExportDecodeResult = Result<DecodedExportMetadata, ExportMetadataError>;

class ExportMetadataCodec final {
public:
  [[nodiscard]] static ExportBytesResult encode(ExportPackageModel model);
  [[nodiscard]] static ExportDecodeResult decode(ArrayRef<std::uint8_t> bytes,
                                                 ExportReadOptions options = {});

  [[nodiscard]] static std::string definitionKey(std::string_view package_identity,
                                                 ExportObjectKind kind, std::string_view name,
                                                 std::string_view receiver_key = {});
  [[nodiscard]] static std::string typeKey(const ExportTypeRecord &type);
  [[nodiscard]] static std::string bodyDigest(std::string_view portable_body);
  [[nodiscard]] static std::string instanceKey(std::string_view generic_definition_key,
                                               std::string_view defining_abi_digest,
                                               ArrayRef<std::string> receiver_type_keys,
                                               ArrayRef<std::string> type_argument_keys);
};

} // namespace lions::frontend

#endif
