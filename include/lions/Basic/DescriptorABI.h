// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_DESCRIPTOR_ABI_H
#define LIONS_BASIC_DESCRIPTOR_ABI_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lions::descriptor::v1 {

inline constexpr std::uint32_t schemaVersion = 1;

enum class TypeKind : std::uint8_t {
  Invalid,
  Bool,
  Int,
  Uint,
  Float,
  Complex,
  Array,
  Channel,
  Function,
  Interface,
  Map,
  Pointer,
  Slice,
  String,
  Struct,
  Tuple,
  UnsafePointer,
  TypeParameter,
};

enum TypeFlag : std::uint32_t {
  Comparable = 1U << 0U,
  DirectInterface = 1U << 1U,
  RegularMemory = 1U << 2U,
  Named = 1U << 3U,
};

struct FieldRecord final {
  std::string name;
  std::string package_path;
  std::string type_identity;
  std::uint64_t offset = 0;
  std::uint32_t flags = 0;

  friend bool operator==(const FieldRecord &, const FieldRecord &) noexcept = default;
};

struct MethodRecord final {
  std::string name;
  std::string package_path;
  std::string signature_identity;
  std::uint32_t flags = 0;

  friend bool operator==(const MethodRecord &, const MethodRecord &) noexcept = default;
};

struct TypeRecord final {
  std::string identity;
  TypeKind kind = TypeKind::Invalid;
  std::uint32_t flags = 0;
  std::uint64_t size = 0;
  std::uint32_t alignment = 0;
  std::uint64_t pointer_bytes = 0;
  // One canonical 0/1 byte per pointer-sized word in [0, pointer_bytes).
  std::vector<std::uint8_t> pointer_bitmap;
  std::string name;
  std::string package_path;
  std::string element_identity;
  std::string key_identity;
  std::string signature_identity;
  std::uint64_t array_length = 0;
  std::vector<FieldRecord> fields;
  std::vector<MethodRecord> methods;

  friend bool operator==(const TypeRecord &, const TypeRecord &) noexcept = default;
};

struct SignatureRecord final {
  std::string identity;
  std::string receiver_identity;
  std::vector<std::string> parameter_identities;
  std::vector<std::string> result_identities;
  bool variadic = false;

  friend bool operator==(const SignatureRecord &, const SignatureRecord &) noexcept = default;
};

enum class LocationKind : std::uint8_t {
  Register,
  Stack,
  Indirect,
};

enum class RegisterClass : std::uint8_t {
  Integer,
  Float,
};

struct ValueLocation final {
  std::string type_identity;
  LocationKind kind = LocationKind::Stack;
  RegisterClass register_class = RegisterClass::Integer;
  std::uint32_t index = 0;
  std::uint64_t offset = 0;
  std::uint64_t size = 0;
  std::uint32_t alignment = 0;

  friend bool operator==(const ValueLocation &, const ValueLocation &) noexcept = default;
};

enum class PanicBoundary : std::uint8_t {
  Status,
  Propagate,
  RecoverToStatus,
};

struct CallPlanRecord final {
  std::string signature_identity;
  std::uint64_t stack_bytes = 0;
  bool uses_sret = false;
  PanicBoundary panic_boundary = PanicBoundary::Status;
  std::vector<ValueLocation> parameters;
  std::vector<ValueLocation> results;
  std::vector<std::uint8_t> stack_pointer_bitmap;
  std::vector<std::uint8_t> input_register_pointer_bitmap;
  std::vector<std::uint8_t> output_register_pointer_bitmap;

  friend bool operator==(const CallPlanRecord &, const CallPlanRecord &) noexcept = default;
};

struct Bundle final {
  std::uint32_t schema_version = schemaVersion;
  std::string package_identity;
  std::string target_fingerprint;
  std::uint32_t pointer_size = 0;
  std::vector<TypeRecord> types;
  std::vector<SignatureRecord> signatures;
  std::vector<CallPlanRecord> call_plans;
  std::string fingerprint;

  friend bool operator==(const Bundle &, const Bundle &) noexcept = default;
};

struct Limits final {
  std::size_t maximum_bytes = 64U * 1024U * 1024U;
  std::size_t maximum_string_bytes = 1024U * 1024U;
  std::size_t maximum_records_per_table = 100000U;
  std::size_t maximum_bitmap_bytes = 16U * 1024U * 1024U;
};

struct ReadOptions final {
  std::string expected_package_identity;
  std::string expected_target_fingerprint;
  std::string expected_fingerprint;
  Limits limits;
};

enum class ErrorCode : std::uint8_t {
  InvalidInput,
  InvalidMagic,
  UnsupportedVersion,
  Truncated,
  Malformed,
  ResourceLimit,
  DigestMismatch,
  FingerprintMismatch,
  DuplicateRecord,
  DanglingReference,
  InvalidLayout,
  InvalidCallPlan,
  NonCanonical,
};

struct Error final {
  ErrorCode code = ErrorCode::InvalidInput;
  std::string message;
};

struct EncodedBundle final {
  std::vector<std::uint8_t> bytes;
  std::string fingerprint;
};

using EncodeResult = Result<EncodedBundle, Error>;
using DecodeResult = Result<Bundle, Error>;

class Codec final {
public:
  [[nodiscard]] static EncodeResult encode(Bundle bundle, Limits limits = {});
  [[nodiscard]] static DecodeResult decode(ArrayRef<std::uint8_t> bytes, ReadOptions options = {});
};

} // namespace lions::descriptor::v1

#endif
