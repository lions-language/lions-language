// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/DescriptorABI.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace lions::descriptor::v1 {
namespace {

constexpr std::array<std::uint8_t, 8> kMagic = {'L', 'I', 'O', 'N', 'D', 'S', 'C', '1'};
constexpr std::uint32_t kHeaderSize = 88;
constexpr std::string_view kFingerprintDomain = "lions-descriptor-abi-v1\0";

template <typename Value> Result<Value, Error> failure(ErrorCode code, std::string message) {
  return Result<Value, Error>::failure(Error{code, std::move(message)});
}

std::string hexadecimal(const std::array<std::uint8_t, 32> &digest) {
  constexpr std::string_view digits = "0123456789abcdef";
  std::string result(64, '0');
  for (std::size_t index = 0; index < digest.size(); ++index) {
    result[index * 2U] = digits[digest[index] >> 4U];
    result[index * 2U + 1U] = digits[digest[index] & 0x0fU];
  }
  return result;
}

std::array<std::uint8_t, 32> hash(ArrayRef<std::uint8_t> bytes) {
  return llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size()));
}

std::string fingerprint(ArrayRef<std::uint8_t> payload) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(kFingerprintDomain.size() + payload.size());
  bytes.insert(bytes.end(), kFingerprintDomain.begin(), kFingerprintDomain.end());
  bytes.insert(bytes.end(), payload.begin(), payload.end());
  return hexadecimal(hash(ArrayRef<std::uint8_t>(bytes.data(), bytes.size())));
}

bool validIdentity(std::string_view value) {
  return value.size() == 64U && std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
         });
}

bool validStableString(std::string_view value, const Limits &limits, bool allow_empty = true) {
  return (allow_empty || !value.empty()) && value.size() <= limits.maximum_string_bytes &&
         value.size() <= std::numeric_limits<std::uint32_t>::max() &&
         std::none_of(value.begin(), value.end(), [](unsigned char byte) {
           return byte == 0 || byte < 0x20U || byte == 0x7fU;
         });
}

bool validPackageIdentity(std::string_view value, const Limits &limits) {
  return !value.empty() && value.size() <= limits.maximum_string_bytes &&
         value.size() <= std::numeric_limits<std::uint32_t>::max() &&
         value.find('\0') == std::string_view::npos && value.find('\r') == std::string_view::npos;
}

bool powerOfTwo(std::uint32_t value) noexcept {
  return value != 0U && (value & (value - 1U)) == 0U;
}

bool validBitmap(const std::vector<std::uint8_t> &bitmap, std::size_t maximum) {
  return bitmap.size() <= maximum &&
         std::all_of(bitmap.begin(), bitmap.end(),
                     [](std::uint8_t value) { return value == 0U || value == 1U; });
}

class Writer final {
public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
      u8(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift < 64; shift += 8) {
      u8(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }
  void boolean(bool value) { u8(value ? 1U : 0U); }
  void string(std::string_view value) {
    u32(static_cast<std::uint32_t>(value.size()));
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void bitmap(const std::vector<std::uint8_t> &value) {
    u32(static_cast<std::uint32_t>(value.size()));
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void fixed(ArrayRef<std::uint8_t> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] const std::vector<std::uint8_t> &bytes() const noexcept { return bytes_; }
  [[nodiscard]] std::vector<std::uint8_t> take() { return std::move(bytes_); }

private:
  std::vector<std::uint8_t> bytes_;
};

class Reader final {
public:
  Reader(ArrayRef<std::uint8_t> bytes, Limits limits) : bytes_(bytes), limits_(limits) {}

  Result<ArrayRef<std::uint8_t>, Error> fixed(std::size_t size) {
    if (offset_ > bytes_.size() || size > bytes_.size() - offset_) {
      return failure<ArrayRef<std::uint8_t>>(ErrorCode::Truncated,
                                             "descriptor record is truncated");
    }
    ArrayRef<std::uint8_t> result(bytes_.data() + offset_, size);
    offset_ += size;
    return Result<ArrayRef<std::uint8_t>, Error>::success(result);
  }
  Result<std::uint8_t, Error> u8() {
    auto value = fixed(1);
    return value ? Result<std::uint8_t, Error>::success(value.value().front())
                 : Result<std::uint8_t, Error>::failure(value.error());
  }
  Result<std::uint32_t, Error> u32() {
    auto value = fixed(4);
    if (!value)
      return Result<std::uint32_t, Error>::failure(value.error());
    std::uint32_t result = 0;
    for (std::size_t index = 0; index < 4; ++index) {
      result |= static_cast<std::uint32_t>(value.value()[index]) << (index * 8U);
    }
    return Result<std::uint32_t, Error>::success(result);
  }
  Result<std::uint64_t, Error> u64() {
    auto value = fixed(8);
    if (!value)
      return Result<std::uint64_t, Error>::failure(value.error());
    std::uint64_t result = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      result |= static_cast<std::uint64_t>(value.value()[index]) << (index * 8U);
    }
    return Result<std::uint64_t, Error>::success(result);
  }
  Result<bool, Error> boolean() {
    auto value = u8();
    if (!value)
      return Result<bool, Error>::failure(value.error());
    if (value.value() > 1U) {
      return failure<bool>(ErrorCode::Malformed, "descriptor boolean is not canonical");
    }
    return Result<bool, Error>::success(value.value() != 0U);
  }
  Result<std::uint32_t, Error> count(std::string_view table) {
    auto value = u32();
    if (!value)
      return value;
    if (value.value() > limits_.maximum_records_per_table) {
      return failure<std::uint32_t>(ErrorCode::ResourceLimit,
                                    "descriptor " + std::string(table) +
                                        " table exceeds the configured limit");
    }
    return value;
  }
  Result<std::string, Error> string() {
    auto size = u32();
    if (!size)
      return Result<std::string, Error>::failure(size.error());
    if (size.value() > limits_.maximum_string_bytes) {
      return failure<std::string>(ErrorCode::ResourceLimit,
                                  "descriptor string exceeds the configured limit");
    }
    auto value = fixed(size.value());
    if (!value)
      return Result<std::string, Error>::failure(value.error());
    return Result<std::string, Error>::success(
        std::string(reinterpret_cast<const char *>(value.value().data()), value.value().size()));
  }
  Result<std::vector<std::uint8_t>, Error> bitmap() {
    auto size = u32();
    if (!size)
      return Result<std::vector<std::uint8_t>, Error>::failure(size.error());
    if (size.value() > limits_.maximum_bitmap_bytes) {
      return failure<std::vector<std::uint8_t>>(ErrorCode::ResourceLimit,
                                                "descriptor bitmap exceeds the configured limit");
    }
    auto value = fixed(size.value());
    if (!value)
      return Result<std::vector<std::uint8_t>, Error>::failure(value.error());
    return Result<std::vector<std::uint8_t>, Error>::success(
        std::vector<std::uint8_t>(value.value().begin(), value.value().end()));
  }
  [[nodiscard]] bool finished() const noexcept { return offset_ == bytes_.size(); }

private:
  ArrayRef<std::uint8_t> bytes_;
  Limits limits_;
  std::size_t offset_ = 0;
};

using TypeMap = std::map<std::string, const TypeRecord *, std::less<>>;
using SignatureMap = std::map<std::string, const SignatureRecord *, std::less<>>;

Error validateAndCanonicalize(Bundle &bundle, const Limits &limits) {
  if (bundle.schema_version != schemaVersion ||
      !validPackageIdentity(bundle.package_identity, limits) ||
      !validStableString(bundle.target_fingerprint, limits, false) ||
      (bundle.pointer_size != 4U && bundle.pointer_size != 8U)) {
    return {ErrorCode::InvalidInput,
            "descriptor bundle identity, target, or pointer size is invalid"};
  }
  if (bundle.types.empty() || bundle.types.size() > limits.maximum_records_per_table ||
      bundle.signatures.size() > limits.maximum_records_per_table ||
      bundle.call_plans.size() > limits.maximum_records_per_table) {
    return {ErrorCode::ResourceLimit, "descriptor top-level table is empty or exceeds the limit"};
  }
  std::sort(bundle.types.begin(), bundle.types.end(),
            [](const auto &left, const auto &right) { return left.identity < right.identity; });
  std::sort(bundle.signatures.begin(), bundle.signatures.end(),
            [](const auto &left, const auto &right) { return left.identity < right.identity; });
  std::sort(bundle.call_plans.begin(), bundle.call_plans.end(),
            [](const auto &left, const auto &right) {
              return left.signature_identity < right.signature_identity;
            });
  TypeMap types;
  for (const TypeRecord &type : bundle.types) {
    if (!validIdentity(type.identity) || !types.emplace(type.identity, &type).second) {
      return {ErrorCode::DuplicateRecord, "descriptor type identity is invalid or duplicated"};
    }
  }
  SignatureMap signatures;
  for (const SignatureRecord &signature : bundle.signatures) {
    if (!validIdentity(signature.identity) ||
        !signatures.emplace(signature.identity, &signature).second) {
      return {ErrorCode::DuplicateRecord, "descriptor signature identity is invalid or duplicated"};
    }
  }
  const auto typeExists = [&](std::string_view identity) {
    return !identity.empty() && types.find(identity) != types.end();
  };
  const auto signatureExists = [&](std::string_view identity) {
    return !identity.empty() && signatures.find(identity) != signatures.end();
  };
  for (const TypeRecord &type : bundle.types) {
    if (type.kind == TypeKind::Invalid ||
        static_cast<std::uint8_t>(type.kind) > static_cast<std::uint8_t>(TypeKind::TypeParameter) ||
        !powerOfTwo(type.alignment) || type.alignment > (1U << 20U) ||
        (type.size != 0U && type.size % type.alignment != 0U) || type.pointer_bytes > type.size ||
        (type.pointer_bytes != 0U && type.pointer_bytes % bundle.pointer_size != 0U) ||
        type.pointer_bitmap.size() != type.pointer_bytes / bundle.pointer_size ||
        !validBitmap(type.pointer_bitmap, limits.maximum_bitmap_bytes) ||
        (type.pointer_bytes != 0U && type.pointer_bitmap.back() != 1U) ||
        !validStableString(type.name, limits) || !validStableString(type.package_path, limits) ||
        type.fields.size() > limits.maximum_records_per_table ||
        type.methods.size() > limits.maximum_records_per_table) {
      return {ErrorCode::InvalidLayout, "descriptor type layout or bitmap is invalid"};
    }
    const bool needs_element = type.kind == TypeKind::Array || type.kind == TypeKind::Channel ||
                               type.kind == TypeKind::Pointer || type.kind == TypeKind::Slice;
    const bool needs_key = type.kind == TypeKind::Map;
    const bool needs_signature = type.kind == TypeKind::Function;
    if ((needs_element && !typeExists(type.element_identity)) ||
        (needs_key && (!typeExists(type.key_identity) || !typeExists(type.element_identity))) ||
        (needs_signature && !signatureExists(type.signature_identity)) ||
        (!type.element_identity.empty() && !typeExists(type.element_identity)) ||
        (!type.key_identity.empty() && !typeExists(type.key_identity)) ||
        (!type.signature_identity.empty() && !signatureExists(type.signature_identity))) {
      return {ErrorCode::DanglingReference, "descriptor type has a dangling type/signature edge"};
    }
    if (type.kind != TypeKind::Array && type.array_length != 0U) {
      return {ErrorCode::InvalidLayout, "descriptor array length is inconsistent with its kind"};
    }
    if (type.kind != TypeKind::Struct && type.kind != TypeKind::Tuple && !type.fields.empty()) {
      return {ErrorCode::InvalidLayout, "descriptor non-aggregate type has fields"};
    }
    std::set<std::tuple<std::string, std::string>, std::less<>> field_names;
    for (const FieldRecord &field : type.fields) {
      const auto referenced = types.find(field.type_identity);
      const bool tuple_field = type.kind == TypeKind::Tuple;
      const bool invalid_tuple_name =
          tuple_field && (!field.name.empty() || !field.package_path.empty());
      const bool duplicated_named_field =
          !tuple_field && field.name != "_" &&
          !field_names.emplace(field.package_path, field.name).second;
      if (!validStableString(field.name, limits) ||
          !validStableString(field.package_path, limits) || referenced == types.end() ||
          field.offset > type.size || referenced->second->size > type.size - field.offset ||
          invalid_tuple_name || duplicated_named_field) {
        return {referenced == types.end() ? ErrorCode::DanglingReference : ErrorCode::InvalidLayout,
                "descriptor field is invalid, duplicated, dangling, or outside its type"};
      }
    }
    std::set<std::tuple<std::string, std::string>, std::less<>> method_names;
    for (const MethodRecord &method : type.methods) {
      if (!validStableString(method.name, limits, false) ||
          !validStableString(method.package_path, limits) ||
          !signatureExists(method.signature_identity) ||
          !method_names.emplace(method.package_path, method.name).second) {
        return {signatureExists(method.signature_identity) ? ErrorCode::DuplicateRecord
                                                           : ErrorCode::DanglingReference,
                "descriptor method is invalid, duplicated, or has a dangling signature"};
      }
    }
  }
  for (const SignatureRecord &signature : bundle.signatures) {
    if ((!signature.receiver_identity.empty() && !typeExists(signature.receiver_identity)) ||
        signature.parameter_identities.size() > limits.maximum_records_per_table ||
        signature.result_identities.size() > limits.maximum_records_per_table ||
        std::any_of(signature.parameter_identities.begin(), signature.parameter_identities.end(),
                    [&](const std::string &type) { return !typeExists(type); }) ||
        std::any_of(signature.result_identities.begin(), signature.result_identities.end(),
                    [&](const std::string &type) { return !typeExists(type); })) {
      return {ErrorCode::DanglingReference, "descriptor signature has a dangling type edge"};
    }
    if (signature.variadic && signature.parameter_identities.empty()) {
      return {ErrorCode::InvalidCallPlan, "variadic descriptor signature has no final parameter"};
    }
  }
  std::set<std::string, std::less<>> plans;
  for (const CallPlanRecord &plan : bundle.call_plans) {
    const auto signature = signatures.find(plan.signature_identity);
    if (signature == signatures.end()) {
      return {ErrorCode::DanglingReference, "dynamic-call plan has a dangling signature"};
    }
    if (!plans.insert(plan.signature_identity).second) {
      return {ErrorCode::DuplicateRecord, "dynamic-call plan signature is duplicated"};
    }
    if (plan.stack_bytes % 16U != 0U ||
        plan.parameters.size() != signature->second->parameter_identities.size() +
                                      (signature->second->receiver_identity.empty() ? 0U : 1U) ||
        plan.results.size() != signature->second->result_identities.size() ||
        plan.stack_pointer_bitmap.size() != plan.stack_bytes / bundle.pointer_size ||
        !validBitmap(plan.stack_pointer_bitmap, limits.maximum_bitmap_bytes) ||
        !validBitmap(plan.input_register_pointer_bitmap, 64U) ||
        !validBitmap(plan.output_register_pointer_bitmap, 64U) ||
        static_cast<std::uint8_t>(plan.panic_boundary) >
            static_cast<std::uint8_t>(PanicBoundary::RecoverToStatus)) {
      return {ErrorCode::InvalidCallPlan, "dynamic-call plan shape or pointer bitmap is invalid"};
    }
    std::vector<std::string> expected_parameters;
    if (!signature->second->receiver_identity.empty()) {
      expected_parameters.push_back(signature->second->receiver_identity);
    }
    expected_parameters.insert(expected_parameters.end(),
                               signature->second->parameter_identities.begin(),
                               signature->second->parameter_identities.end());
    const auto validateLocations = [&](const std::vector<ValueLocation> &locations,
                                       const std::vector<std::string> &expected) {
      for (std::size_t index = 0; index < locations.size(); ++index) {
        const ValueLocation &location = locations[index];
        const auto type = types.find(location.type_identity);
        if (location.type_identity != expected[index] || type == types.end() ||
            static_cast<std::uint8_t>(location.kind) >
                static_cast<std::uint8_t>(LocationKind::Indirect) ||
            static_cast<std::uint8_t>(location.register_class) >
                static_cast<std::uint8_t>(RegisterClass::Float) ||
            !powerOfTwo(location.alignment) || location.size == 0U || location.index > 64U) {
          return false;
        }
        const bool valid_size =
            location.kind == LocationKind::Indirect
                ? location.size == bundle.pointer_size || location.size == type->second->size
                : location.size == type->second->size;
        if (!valid_size || (location.kind == LocationKind::Stack &&
                            (location.offset > plan.stack_bytes ||
                             location.size > plan.stack_bytes - location.offset))) {
          return false;
        }
      }
      return true;
    };
    if (!validateLocations(plan.parameters, expected_parameters) ||
        !validateLocations(plan.results, signature->second->result_identities)) {
      return {ErrorCode::InvalidCallPlan,
              "dynamic-call value location disagrees with the referenced signature/type"};
    }
  }
  return {};
}

void writeLocation(Writer &writer, const ValueLocation &location) {
  writer.string(location.type_identity);
  writer.u8(static_cast<std::uint8_t>(location.kind));
  writer.u8(static_cast<std::uint8_t>(location.register_class));
  writer.u32(location.index);
  writer.u64(location.offset);
  writer.u64(location.size);
  writer.u32(location.alignment);
}

std::vector<std::uint8_t> payloadBytes(const Bundle &bundle) {
  Writer writer;
  writer.string(bundle.package_identity);
  writer.string(bundle.target_fingerprint);
  writer.u32(bundle.pointer_size);
  writer.u32(static_cast<std::uint32_t>(bundle.types.size()));
  for (const TypeRecord &type : bundle.types) {
    writer.string(type.identity);
    writer.u8(static_cast<std::uint8_t>(type.kind));
    writer.u32(type.flags);
    writer.u64(type.size);
    writer.u32(type.alignment);
    writer.u64(type.pointer_bytes);
    writer.bitmap(type.pointer_bitmap);
    writer.string(type.name);
    writer.string(type.package_path);
    writer.string(type.element_identity);
    writer.string(type.key_identity);
    writer.string(type.signature_identity);
    writer.u64(type.array_length);
    writer.u32(static_cast<std::uint32_t>(type.fields.size()));
    for (const FieldRecord &field : type.fields) {
      writer.string(field.name);
      writer.string(field.package_path);
      writer.string(field.type_identity);
      writer.u64(field.offset);
      writer.u32(field.flags);
    }
    writer.u32(static_cast<std::uint32_t>(type.methods.size()));
    for (const MethodRecord &method : type.methods) {
      writer.string(method.name);
      writer.string(method.package_path);
      writer.string(method.signature_identity);
      writer.u32(method.flags);
    }
  }
  writer.u32(static_cast<std::uint32_t>(bundle.signatures.size()));
  for (const SignatureRecord &signature : bundle.signatures) {
    writer.string(signature.identity);
    writer.string(signature.receiver_identity);
    writer.boolean(signature.variadic);
    writer.u32(static_cast<std::uint32_t>(signature.parameter_identities.size()));
    for (const std::string &type : signature.parameter_identities)
      writer.string(type);
    writer.u32(static_cast<std::uint32_t>(signature.result_identities.size()));
    for (const std::string &type : signature.result_identities)
      writer.string(type);
  }
  writer.u32(static_cast<std::uint32_t>(bundle.call_plans.size()));
  for (const CallPlanRecord &plan : bundle.call_plans) {
    writer.string(plan.signature_identity);
    writer.u64(plan.stack_bytes);
    writer.boolean(plan.uses_sret);
    writer.u8(static_cast<std::uint8_t>(plan.panic_boundary));
    writer.u32(static_cast<std::uint32_t>(plan.parameters.size()));
    for (const ValueLocation &location : plan.parameters)
      writeLocation(writer, location);
    writer.u32(static_cast<std::uint32_t>(plan.results.size()));
    for (const ValueLocation &location : plan.results)
      writeLocation(writer, location);
    writer.bitmap(plan.stack_pointer_bitmap);
    writer.bitmap(plan.input_register_pointer_bitmap);
    writer.bitmap(plan.output_register_pointer_bitmap);
  }
  return writer.take();
}

template <typename Enum>
Result<Enum, Error> readEnum(Reader &reader, Enum maximum, std::string_view name) {
  auto value = reader.u8();
  if (!value)
    return Result<Enum, Error>::failure(value.error());
  if (value.value() > static_cast<std::uint8_t>(maximum)) {
    return failure<Enum>(ErrorCode::Malformed,
                         "descriptor " + std::string(name) + " enum is unknown");
  }
  return Result<Enum, Error>::success(static_cast<Enum>(value.value()));
}

Result<ValueLocation, Error> readLocation(Reader &reader) {
  auto type = reader.string();
  auto kind = readEnum(reader, LocationKind::Indirect, "location-kind");
  auto register_class = readEnum(reader, RegisterClass::Float, "register-class");
  auto index = reader.u32();
  auto offset = reader.u64();
  auto size = reader.u64();
  auto alignment = reader.u32();
  if (!type)
    return Result<ValueLocation, Error>::failure(type.error());
  if (!kind)
    return Result<ValueLocation, Error>::failure(kind.error());
  if (!register_class)
    return Result<ValueLocation, Error>::failure(register_class.error());
  if (!index)
    return Result<ValueLocation, Error>::failure(index.error());
  if (!offset)
    return Result<ValueLocation, Error>::failure(offset.error());
  if (!size)
    return Result<ValueLocation, Error>::failure(size.error());
  if (!alignment)
    return Result<ValueLocation, Error>::failure(alignment.error());
  return Result<ValueLocation, Error>::success({std::move(type).value(), kind.value(),
                                                register_class.value(), index.value(),
                                                offset.value(), size.value(), alignment.value()});
}

DecodeResult parsePayload(ArrayRef<std::uint8_t> payload, const Limits &limits) {
  Reader reader(payload, limits);
  Bundle bundle;
  auto package = reader.string();
  auto target = reader.string();
  auto pointer_size = reader.u32();
  if (!package)
    return DecodeResult::failure(package.error());
  if (!target)
    return DecodeResult::failure(target.error());
  if (!pointer_size)
    return DecodeResult::failure(pointer_size.error());
  bundle.package_identity = std::move(package).value();
  bundle.target_fingerprint = std::move(target).value();
  bundle.pointer_size = pointer_size.value();
  auto type_count = reader.count("type");
  if (!type_count)
    return DecodeResult::failure(type_count.error());
  bundle.types.reserve(type_count.value());
  for (std::uint32_t type_index = 0; type_index < type_count.value(); ++type_index) {
    TypeRecord type;
    auto identity = reader.string();
    auto kind = readEnum(reader, TypeKind::TypeParameter, "type-kind");
    auto flags = reader.u32();
    auto size = reader.u64();
    auto alignment = reader.u32();
    auto pointer_bytes = reader.u64();
    auto bitmap = reader.bitmap();
    auto name = reader.string();
    auto package_path = reader.string();
    auto element = reader.string();
    auto key = reader.string();
    auto signature = reader.string();
    auto array_length = reader.u64();
    if (!identity)
      return DecodeResult::failure(identity.error());
    if (!kind)
      return DecodeResult::failure(kind.error());
    if (!flags)
      return DecodeResult::failure(flags.error());
    if (!size)
      return DecodeResult::failure(size.error());
    if (!alignment)
      return DecodeResult::failure(alignment.error());
    if (!pointer_bytes)
      return DecodeResult::failure(pointer_bytes.error());
    if (!bitmap)
      return DecodeResult::failure(bitmap.error());
    if (!name)
      return DecodeResult::failure(name.error());
    if (!package_path)
      return DecodeResult::failure(package_path.error());
    if (!element)
      return DecodeResult::failure(element.error());
    if (!key)
      return DecodeResult::failure(key.error());
    if (!signature)
      return DecodeResult::failure(signature.error());
    if (!array_length)
      return DecodeResult::failure(array_length.error());
    type.identity = std::move(identity).value();
    type.kind = kind.value();
    type.flags = flags.value();
    type.size = size.value();
    type.alignment = alignment.value();
    type.pointer_bytes = pointer_bytes.value();
    type.pointer_bitmap = std::move(bitmap).value();
    type.name = std::move(name).value();
    type.package_path = std::move(package_path).value();
    type.element_identity = std::move(element).value();
    type.key_identity = std::move(key).value();
    type.signature_identity = std::move(signature).value();
    type.array_length = array_length.value();
    auto field_count = reader.count("field");
    if (!field_count)
      return DecodeResult::failure(field_count.error());
    for (std::uint32_t field_index = 0; field_index < field_count.value(); ++field_index) {
      auto field_name = reader.string();
      auto field_package = reader.string();
      auto field_type = reader.string();
      auto field_offset = reader.u64();
      auto field_flags = reader.u32();
      if (!field_name)
        return DecodeResult::failure(field_name.error());
      if (!field_package)
        return DecodeResult::failure(field_package.error());
      if (!field_type)
        return DecodeResult::failure(field_type.error());
      if (!field_offset)
        return DecodeResult::failure(field_offset.error());
      if (!field_flags)
        return DecodeResult::failure(field_flags.error());
      type.fields.push_back({std::move(field_name).value(), std::move(field_package).value(),
                             std::move(field_type).value(), field_offset.value(),
                             field_flags.value()});
    }
    auto method_count = reader.count("method");
    if (!method_count)
      return DecodeResult::failure(method_count.error());
    for (std::uint32_t method_index = 0; method_index < method_count.value(); ++method_index) {
      auto method_name = reader.string();
      auto method_package = reader.string();
      auto method_signature = reader.string();
      auto method_flags = reader.u32();
      if (!method_name)
        return DecodeResult::failure(method_name.error());
      if (!method_package)
        return DecodeResult::failure(method_package.error());
      if (!method_signature)
        return DecodeResult::failure(method_signature.error());
      if (!method_flags)
        return DecodeResult::failure(method_flags.error());
      type.methods.push_back({std::move(method_name).value(), std::move(method_package).value(),
                              std::move(method_signature).value(), method_flags.value()});
    }
    bundle.types.push_back(std::move(type));
  }
  auto signature_count = reader.count("signature");
  if (!signature_count)
    return DecodeResult::failure(signature_count.error());
  bundle.signatures.reserve(signature_count.value());
  for (std::uint32_t index = 0; index < signature_count.value(); ++index) {
    SignatureRecord signature;
    auto identity = reader.string();
    auto receiver = reader.string();
    auto variadic = reader.boolean();
    if (!identity)
      return DecodeResult::failure(identity.error());
    if (!receiver)
      return DecodeResult::failure(receiver.error());
    if (!variadic)
      return DecodeResult::failure(variadic.error());
    signature.identity = std::move(identity).value();
    signature.receiver_identity = std::move(receiver).value();
    signature.variadic = variadic.value();
    auto parameter_count = reader.count("signature-parameter");
    if (!parameter_count)
      return DecodeResult::failure(parameter_count.error());
    for (std::uint32_t parameter = 0; parameter < parameter_count.value(); ++parameter) {
      auto type = reader.string();
      if (!type)
        return DecodeResult::failure(type.error());
      signature.parameter_identities.push_back(std::move(type).value());
    }
    auto result_count = reader.count("signature-result");
    if (!result_count)
      return DecodeResult::failure(result_count.error());
    for (std::uint32_t result = 0; result < result_count.value(); ++result) {
      auto type = reader.string();
      if (!type)
        return DecodeResult::failure(type.error());
      signature.result_identities.push_back(std::move(type).value());
    }
    bundle.signatures.push_back(std::move(signature));
  }
  auto plan_count = reader.count("call-plan");
  if (!plan_count)
    return DecodeResult::failure(plan_count.error());
  bundle.call_plans.reserve(plan_count.value());
  for (std::uint32_t index = 0; index < plan_count.value(); ++index) {
    CallPlanRecord plan;
    auto signature = reader.string();
    auto stack_bytes = reader.u64();
    auto sret = reader.boolean();
    auto panic = readEnum(reader, PanicBoundary::RecoverToStatus, "panic-boundary");
    if (!signature)
      return DecodeResult::failure(signature.error());
    if (!stack_bytes)
      return DecodeResult::failure(stack_bytes.error());
    if (!sret)
      return DecodeResult::failure(sret.error());
    if (!panic)
      return DecodeResult::failure(panic.error());
    plan.signature_identity = std::move(signature).value();
    plan.stack_bytes = stack_bytes.value();
    plan.uses_sret = sret.value();
    plan.panic_boundary = panic.value();
    auto parameter_count = reader.count("call-parameter");
    if (!parameter_count)
      return DecodeResult::failure(parameter_count.error());
    for (std::uint32_t parameter = 0; parameter < parameter_count.value(); ++parameter) {
      auto location = readLocation(reader);
      if (!location)
        return DecodeResult::failure(location.error());
      plan.parameters.push_back(std::move(location).value());
    }
    auto result_count = reader.count("call-result");
    if (!result_count)
      return DecodeResult::failure(result_count.error());
    for (std::uint32_t result = 0; result < result_count.value(); ++result) {
      auto location = readLocation(reader);
      if (!location)
        return DecodeResult::failure(location.error());
      plan.results.push_back(std::move(location).value());
    }
    auto stack_bitmap = reader.bitmap();
    auto input_bitmap = reader.bitmap();
    auto output_bitmap = reader.bitmap();
    if (!stack_bitmap)
      return DecodeResult::failure(stack_bitmap.error());
    if (!input_bitmap)
      return DecodeResult::failure(input_bitmap.error());
    if (!output_bitmap)
      return DecodeResult::failure(output_bitmap.error());
    plan.stack_pointer_bitmap = std::move(stack_bitmap).value();
    plan.input_register_pointer_bitmap = std::move(input_bitmap).value();
    plan.output_register_pointer_bitmap = std::move(output_bitmap).value();
    bundle.call_plans.push_back(std::move(plan));
  }
  if (!reader.finished()) {
    return failure<Bundle>(ErrorCode::Malformed, "descriptor payload has trailing bytes");
  }
  return DecodeResult::success(std::move(bundle));
}

} // namespace

EncodeResult Codec::encode(Bundle bundle, Limits limits) {
  const Error validation = validateAndCanonicalize(bundle, limits);
  if (!validation.message.empty()) {
    return EncodeResult::failure(validation);
  }
  std::vector<std::uint8_t> payload = payloadBytes(bundle);
  if (payload.size() > limits.maximum_bytes ||
      payload.size() > std::numeric_limits<std::uint64_t>::max() - kHeaderSize) {
    return failure<EncodedBundle>(ErrorCode::ResourceLimit,
                                  "descriptor payload exceeds the configured limit");
  }
  const ArrayRef<std::uint8_t> payload_ref(payload.data(), payload.size());
  const auto payload_digest = hash(payload_ref);
  const std::string semantic_fingerprint = fingerprint(payload_ref);
  std::array<std::uint8_t, 32> fingerprint_bytes{};
  for (std::size_t index = 0; index < fingerprint_bytes.size(); ++index) {
    const auto nibble = [](char value) -> std::uint8_t {
      return value <= '9' ? static_cast<std::uint8_t>(value - '0')
                          : static_cast<std::uint8_t>(value - 'a' + 10);
    };
    fingerprint_bytes[index] =
        static_cast<std::uint8_t>((nibble(semantic_fingerprint[index * 2U]) << 4U) |
                                  nibble(semantic_fingerprint[index * 2U + 1U]));
  }
  Writer writer;
  writer.fixed(ArrayRef<std::uint8_t>(kMagic.data(), kMagic.size()));
  writer.u32(schemaVersion);
  writer.u32(kHeaderSize);
  writer.u64(kHeaderSize + payload.size());
  writer.fixed(ArrayRef<std::uint8_t>(payload_digest.data(), payload_digest.size()));
  writer.fixed(ArrayRef<std::uint8_t>(fingerprint_bytes.data(), fingerprint_bytes.size()));
  writer.fixed(payload_ref);
  return EncodeResult::success({writer.take(), semantic_fingerprint});
}

DecodeResult Codec::decode(ArrayRef<std::uint8_t> bytes, ReadOptions options) {
  if (bytes.size() > options.limits.maximum_bytes) {
    return failure<Bundle>(ErrorCode::ResourceLimit,
                           "descriptor bundle exceeds the configured limit");
  }
  if (bytes.size() < kHeaderSize) {
    return failure<Bundle>(ErrorCode::Truncated, "descriptor envelope is truncated");
  }
  Reader header(bytes.subspan(0, kHeaderSize), options.limits);
  auto magic = header.fixed(kMagic.size());
  auto version = header.u32();
  auto header_size = header.u32();
  auto total_size = header.u64();
  auto payload_digest = header.fixed(32);
  auto recorded_fingerprint = header.fixed(32);
  if (!magic || !std::equal(kMagic.begin(), kMagic.end(), magic.value().begin())) {
    return failure<Bundle>(ErrorCode::InvalidMagic, "descriptor envelope magic is invalid");
  }
  if (!version || !header_size || !total_size || !payload_digest || !recorded_fingerprint) {
    return failure<Bundle>(ErrorCode::Truncated, "descriptor envelope fields are truncated");
  }
  if (version.value() != schemaVersion) {
    return failure<Bundle>(ErrorCode::UnsupportedVersion,
                           "descriptor envelope version is unsupported");
  }
  if (header_size.value() != kHeaderSize || total_size.value() != bytes.size()) {
    return failure<Bundle>(ErrorCode::Malformed,
                           "descriptor envelope size fields are inconsistent");
  }
  const ArrayRef<std::uint8_t> payload(bytes.data() + kHeaderSize, bytes.size() - kHeaderSize);
  const auto actual_digest = hash(payload);
  if (!std::equal(actual_digest.begin(), actual_digest.end(), payload_digest.value().begin())) {
    return failure<Bundle>(ErrorCode::DigestMismatch, "descriptor payload digest does not match");
  }
  const std::string actual_fingerprint = fingerprint(payload);
  std::string recorded = hexadecimal([&] {
    std::array<std::uint8_t, 32> value{};
    std::copy(recorded_fingerprint.value().begin(), recorded_fingerprint.value().end(),
              value.begin());
    return value;
  }());
  if (recorded != actual_fingerprint || (!options.expected_fingerprint.empty() &&
                                         options.expected_fingerprint != actual_fingerprint)) {
    return failure<Bundle>(ErrorCode::FingerprintMismatch,
                           "descriptor semantic fingerprint does not match");
  }
  auto parsed = parsePayload(payload, options.limits);
  if (!parsed)
    return parsed;
  Bundle bundle = std::move(parsed).value();
  bundle.fingerprint = actual_fingerprint;
  if ((!options.expected_package_identity.empty() &&
       bundle.package_identity != options.expected_package_identity) ||
      (!options.expected_target_fingerprint.empty() &&
       bundle.target_fingerprint != options.expected_target_fingerprint)) {
    return failure<Bundle>(ErrorCode::FingerprintMismatch,
                           "descriptor package or target fingerprint does not match");
  }
  const Error validation = validateAndCanonicalize(bundle, options.limits);
  if (!validation.message.empty())
    return DecodeResult::failure(validation);
  auto canonical = encode(bundle, options.limits);
  if (!canonical || canonical.value().bytes.size() != bytes.size() ||
      !std::equal(canonical.value().bytes.begin(), canonical.value().bytes.end(), bytes.begin())) {
    return failure<Bundle>(ErrorCode::NonCanonical,
                           "descriptor bytes are valid-shaped but not canonical");
  }
  bundle.fingerprint = actual_fingerprint;
  return DecodeResult::success(std::move(bundle));
}

} // namespace lions::descriptor::v1
