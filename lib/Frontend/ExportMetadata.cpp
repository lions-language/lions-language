// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/ExportMetadata.h"
#include "lions/Frontend/PortableGenericBody.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::frontend {
namespace {

constexpr std::array<std::uint8_t, 8> kMagic = {'L', 'I', 'O', 'N', 'E', 'X', 'P', 'T'};
constexpr std::uint32_t kHeaderSize = 88;

ExportMetadataError error(ExportMetadataErrorCode code, std::string message) {
  return ExportMetadataError{code, std::move(message)};
}

template <typename Value>
Result<Value, ExportMetadataError> failure(ExportMetadataErrorCode code, std::string message) {
  return Result<Value, ExportMetadataError>::failure(error(code, std::move(message)));
}

bool validDigest(std::string_view digest) {
  return digest.size() == 64 && std::all_of(digest.begin(), digest.end(), [](unsigned char byte) {
           return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
         });
}

bool validRelativePath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.back() == '/' || path.find('\\') != path.npos ||
      path.find('\0') != path.npos) {
    return false;
  }
  for (std::size_t begin = 0; begin < path.size();) {
    const std::size_t end = path.find('/', begin);
    const std::string_view part =
        path.substr(begin, end == std::string_view::npos ? path.size() - begin : end - begin);
    if (part.empty() || part == "." || part == "..") {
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

std::array<std::uint8_t, 32> hashBytes(ArrayRef<std::uint8_t> bytes) {
  return llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size()));
}

class KeyHasher final {
public:
  explicit KeyHasher(std::string_view domain) { field(domain); }

  void integer(std::uint64_t value) {
    std::array<std::uint8_t, 8> bytes{};
    for (std::size_t index = 0; index < bytes.size(); ++index) {
      bytes[index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
    }
    hasher_.update(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size()));
  }

  void field(std::string_view value) {
    integer(value.size());
    hasher_.update(llvm::StringRef(value.data(), value.size()));
  }

  std::string finish(std::string_view prefix) {
    return std::string(prefix) + hexadecimal(hasher_.final());
  }

private:
  llvm::SHA256 hasher_;
};

class Writer final {
public:
  void byte(std::uint8_t value) { bytes_.push_back(value); }

  void u16(std::uint16_t value) {
    byte(static_cast<std::uint8_t>(value & 0xffU));
    byte(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
  }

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

  void append(ArrayRef<std::uint8_t> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }

  [[nodiscard]] const std::vector<std::uint8_t> &bytes() const noexcept { return bytes_; }
  [[nodiscard]] std::vector<std::uint8_t> take() { return std::move(bytes_); }

private:
  std::vector<std::uint8_t> bytes_;
};

class Reader final {
public:
  Reader(ArrayRef<std::uint8_t> bytes, ExportMetadataLimits limits)
      : bytes_(bytes), limits_(limits) {}

  Result<std::uint8_t, ExportMetadataError> byte() {
    if (offset_ >= bytes_.size()) {
      return failure<std::uint8_t>(ExportMetadataErrorCode::Truncated,
                                   "export metadata ended while reading a byte");
    }
    return Result<std::uint8_t, ExportMetadataError>::success(bytes_[offset_++]);
  }

  Result<std::uint16_t, ExportMetadataError> u16() {
    auto bytes = fixed(2);
    if (!bytes) {
      return Result<std::uint16_t, ExportMetadataError>::failure(bytes.error());
    }
    return Result<std::uint16_t, ExportMetadataError>::success(
        static_cast<std::uint16_t>(bytes.value()[0]) |
        (static_cast<std::uint16_t>(bytes.value()[1]) << 8U));
  }

  Result<std::uint32_t, ExportMetadataError> u32() {
    auto bytes = fixed(4);
    if (!bytes) {
      return Result<std::uint32_t, ExportMetadataError>::failure(bytes.error());
    }
    std::uint32_t value = 0;
    for (std::size_t index = 0; index < 4; ++index) {
      value |= static_cast<std::uint32_t>(bytes.value()[index]) << (index * 8U);
    }
    return Result<std::uint32_t, ExportMetadataError>::success(value);
  }

  Result<std::uint64_t, ExportMetadataError> u64() {
    auto bytes = fixed(8);
    if (!bytes) {
      return Result<std::uint64_t, ExportMetadataError>::failure(bytes.error());
    }
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      value |= static_cast<std::uint64_t>(bytes.value()[index]) << (index * 8U);
    }
    return Result<std::uint64_t, ExportMetadataError>::success(value);
  }

  Result<std::string, ExportMetadataError> string() {
    auto size = u32();
    if (!size) {
      return Result<std::string, ExportMetadataError>::failure(size.error());
    }
    if (size.value() > limits_.maximum_string_bytes) {
      return failure<std::string>(ExportMetadataErrorCode::ResourceLimit,
                                  "export metadata string exceeds the configured limit");
    }
    auto bytes = fixed(size.value());
    if (!bytes) {
      return Result<std::string, ExportMetadataError>::failure(bytes.error());
    }
    return Result<std::string, ExportMetadataError>::success(
        std::string(reinterpret_cast<const char *>(bytes.value().data()), bytes.value().size()));
  }

  Result<std::uint32_t, ExportMetadataError> count(std::string_view table) {
    auto result = u32();
    if (!result) {
      return result;
    }
    if (result.value() > limits_.maximum_records_per_table) {
      return failure<std::uint32_t>(ExportMetadataErrorCode::ResourceLimit,
                                    "export metadata " + std::string(table) +
                                        " count exceeds the configured limit");
    }
    return result;
  }

  Result<ArrayRef<std::uint8_t>, ExportMetadataError> fixed(std::size_t size) {
    if (size > bytes_.size() - offset_) {
      return failure<ArrayRef<std::uint8_t>>(
          ExportMetadataErrorCode::Truncated,
          "export metadata ended while reading a fixed-size field");
    }
    ArrayRef<std::uint8_t> result(bytes_.data() + offset_, size);
    offset_ += size;
    return Result<ArrayRef<std::uint8_t>, ExportMetadataError>::success(result);
  }

  [[nodiscard]] bool finished() const noexcept { return offset_ == bytes_.size(); }

private:
  ArrayRef<std::uint8_t> bytes_;
  ExportMetadataLimits limits_;
  std::size_t offset_ = 0;
};

template <typename Record, typename Key> bool sortUnique(std::vector<Record> &records, Key key) {
  std::sort(records.begin(), records.end(),
            [&](const Record &left, const Record &right) { return key(left) < key(right); });
  return std::adjacent_find(records.begin(), records.end(),
                            [&](const Record &left, const Record &right) {
                              return key(left) == key(right);
                            }) == records.end();
}

void canonicalizeType(ExportTypeRecord &type) {
  std::sort(type.methods.begin(), type.methods.end(), [](const auto &left, const auto &right) {
    return std::tie(left.package_identity, left.name, left.signature_type_key) <
           std::tie(right.package_identity, right.name, right.signature_type_key);
  });
}

Result<ExportPackageModel, ExportMetadataError> canonicalize(ExportPackageModel model,
                                                             const ExportMetadataLimits &limits) {
  if (model.schema_version != exportMetadataSchemaVersion || model.package_identity.empty() ||
      model.package_path.empty() || model.target_fingerprint.empty() ||
      model.runtime_fingerprint.empty()) {
    return failure<ExportPackageModel>(
        ExportMetadataErrorCode::InvalidInput,
        "export model requires schema, package, target, and runtime identity");
  }
  const auto recordLimit = [&](std::size_t size) {
    return size <= limits.maximum_records_per_table &&
           size <= std::numeric_limits<std::uint32_t>::max();
  };
  if (!recordLimit(model.dependencies.size()) || !recordLimit(model.sources.size()) ||
      !recordLimit(model.types.size()) || !recordLimit(model.objects.size()) ||
      !recordLimit(model.generics.size()) || !recordLimit(model.init.entry_keys.size())) {
    return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                       "export model table exceeds the configured limit");
  }
  const auto validString = [&](std::string_view value) {
    return value.size() <= limits.maximum_string_bytes &&
           value.size() <= std::numeric_limits<std::uint32_t>::max();
  };
  for (const std::string_view value :
       {std::string_view(model.package_identity), std::string_view(model.package_path),
        std::string_view(model.target_fingerprint), std::string_view(model.runtime_fingerprint)}) {
    if (!validString(value)) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                         "export model string exceeds the configured limit");
    }
  }
  for (ExportDependencyRecord &dependency : model.dependencies) {
    if (dependency.package_identity.empty() || !validString(dependency.package_identity) ||
        !validString(dependency.abi_digest) || !validDigest(dependency.abi_digest)) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                         "export dependency identity/digest is invalid");
    }
  }
  if (!sortUnique(model.dependencies, [](const auto &record) { return record.package_identity; })) {
    return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                       "export dependencies contain a duplicate identity");
  }
  for (ExportSourceRecord &source : model.sources) {
    if (!validString(source.relative_path) || !validString(source.content_digest) ||
        !validRelativePath(source.relative_path) || !validDigest(source.content_digest)) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                         "export source path/digest is invalid");
    }
  }
  if (!sortUnique(model.sources, [](const auto &record) { return record.relative_path; })) {
    return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                       "export sources contain a duplicate path");
  }
  for (ExportTypeRecord &type : model.types) {
    if (!validString(type.key) || !validString(type.definition_key) ||
        !recordLimit(type.element_type_keys.size()) || !recordLimit(type.fields.size()) ||
        !recordLimit(type.methods.size())) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                         "export type record exceeds the configured limit");
    }
    for (const std::string &element : type.element_type_keys) {
      if (!validString(element)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                           "export type key exceeds the configured limit");
      }
    }
    for (const ExportFieldRecord &field : type.fields) {
      if (!validString(field.name) || !validString(field.package_identity) ||
          !validString(field.type_key) || !validString(field.tag)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                           "export field record exceeds the configured limit");
      }
    }
    for (const ExportMethodRecord &method : type.methods) {
      if (!validString(method.name) || !validString(method.package_identity) ||
          !validString(method.signature_type_key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                           "export method record exceeds the configured limit");
      }
    }
    canonicalizeType(type);
    const std::string expected = ExportMetadataCodec::typeKey(type);
    if (type.key.empty()) {
      type.key = expected;
    } else if (type.key != expected) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                         "export type key does not match canonical content");
    }
  }
  if (!sortUnique(model.types, [](const auto &record) { return record.key; })) {
    return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                       "export types contain a duplicate key");
  }
  const std::set<std::string, std::less<>> type_keys = [&] {
    std::set<std::string, std::less<>> result;
    for (const ExportTypeRecord &type : model.types) {
      result.insert(type.key);
    }
    return result;
  }();
  const auto knownType = [&](std::string_view key) {
    return type_keys.find(key) != type_keys.end();
  };
  for (const ExportTypeRecord &type : model.types) {
    if (static_cast<std::uint8_t>(type.kind) >
            static_cast<std::uint8_t>(ExportTypeKind::Interface) ||
        (type.kind == ExportTypeKind::Basic && type.basic_code == 0) ||
        ((type.kind == ExportTypeKind::Named || type.kind == ExportTypeKind::Alias ||
          type.kind == ExportTypeKind::TypeParameter) &&
         type.definition_key.empty()) ||
        (type.kind == ExportTypeKind::Array && type.element_type_keys.size() != 1) ||
        ((type.kind == ExportTypeKind::Pointer || type.kind == ExportTypeKind::Slice ||
          type.kind == ExportTypeKind::Channel) &&
         type.element_type_keys.size() != 1) ||
        (type.kind == ExportTypeKind::Map && type.element_type_keys.size() != 2) ||
        (type.kind == ExportTypeKind::Signature &&
         type.result_count > type.element_type_keys.size()) ||
        (type.kind == ExportTypeKind::Channel && type.channel_direction > 2)) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                         "export type shape is invalid");
    }
    for (const std::string &reference : type.element_type_keys) {
      if (!knownType(reference)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "export type has a dangling element reference");
      }
    }
    for (const ExportFieldRecord &field : type.fields) {
      if (!knownType(field.type_key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "export field has a dangling type reference");
      }
    }
    for (const ExportMethodRecord &method : type.methods) {
      if (method.name.empty() || !knownType(method.signature_type_key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "export method identity/type is invalid");
      }
    }
  }
  for (const ExportObjectRecord &object : model.objects) {
    if (!validString(object.definition_key) || !validString(object.name) ||
        !validString(object.type_key) || !validString(object.constant_value)) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                         "export object record exceeds the configured limit");
    }
    if (static_cast<std::uint8_t>(object.kind) >
            static_cast<std::uint8_t>(ExportObjectKind::Type) ||
        object.definition_key.empty() || object.name.empty() || !knownType(object.type_key)) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                         "export object identity/type is invalid");
    }
  }
  if (!sortUnique(model.objects, [](const auto &record) { return record.definition_key; })) {
    return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                       "export objects contain a duplicate definition key");
  }
  const std::set<std::string, std::less<>> definition_keys = [&] {
    std::set<std::string, std::less<>> result;
    for (const ExportObjectRecord &object : model.objects) {
      result.insert(object.definition_key);
    }
    return result;
  }();
  std::map<std::string, const ExportObjectRecord *, std::less<>> definition_records;
  for (const ExportObjectRecord &object : model.objects) {
    definition_records.emplace(object.definition_key, &object);
  }
  for (ExportGenericRecord &generic : model.generics) {
    if (!validString(generic.definition_key) || !validString(generic.portable_body) ||
        !validString(generic.body_digest) || !validString(generic.source_path) ||
        !recordLimit(generic.parameter_type_keys.size()) ||
        !recordLimit(generic.constraint_type_keys.size()) ||
        !recordLimit(generic.private_definition_keys.size())) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                         "export generic record exceeds the configured limit");
    }
    for (const std::string &key : generic.parameter_type_keys) {
      if (!validString(key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                           "export generic key exceeds the configured limit");
      }
    }
    for (const std::string &key : generic.constraint_type_keys) {
      if (!validString(key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                           "export generic key exceeds the configured limit");
      }
    }
    for (const std::string &key : generic.private_definition_keys) {
      if (!validString(key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                           "export generic key exceeds the configured limit");
      }
    }
    std::sort(generic.private_definition_keys.begin(), generic.private_definition_keys.end());
    const std::string expected_digest = ExportMetadataCodec::bodyDigest(generic.portable_body);
    if (generic.body_digest.empty()) {
      generic.body_digest = expected_digest;
    }
    if (generic.definition_key.empty() || generic.portable_body.empty() ||
        generic.body_digest != expected_digest ||
        generic.parameter_type_keys.size() != generic.constraint_type_keys.size() ||
        definition_keys.find(generic.definition_key) == definition_keys.end() ||
        (!generic.source_path.empty() && !validRelativePath(generic.source_path)) ||
        std::adjacent_find(generic.private_definition_keys.begin(),
                           generic.private_definition_keys.end()) !=
            generic.private_definition_keys.end()) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                         "export generic body/identity is invalid");
    }
    for (const std::string &key : generic.parameter_type_keys) {
      if (!knownType(key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "export generic parameter type is dangling");
      }
    }
    for (const std::string &key : generic.constraint_type_keys) {
      if (!knownType(key)) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "export generic constraint type is dangling");
      }
    }
    if (generic.portable_body.rfind("portable-hir-v1:", 0) == 0) {
      auto body = portable::v1::Codec::decode(generic.portable_body);
      if (!body) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "portable generic body v1 is malformed");
      }
      const std::vector<std::string> referenced =
          portable::v1::Codec::privateDefinitionKeys(body.value());
      if (referenced != generic.private_definition_keys) {
        return failure<ExportPackageModel>(
            ExportMetadataErrorCode::InvalidInput,
            "portable generic body v1 private closure is not exact");
      }
      for (const std::string &key : referenced) {
        const auto object = definition_records.find(key);
        if (object == definition_records.end() || object->second->exported ||
            object->second->kind != ExportObjectKind::Variable) {
          return failure<ExportPackageModel>(
              ExportMetadataErrorCode::InvalidInput,
              "portable generic body v1 private closure object is absent or public");
        }
      }
    } else if (generic.portable_body.rfind("portable-hir-v2:", 0) == 0) {
      auto body = portable::v2::Codec::decode(generic.portable_body);
      if (!body) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "portable generic body v2 is malformed");
      }
      if (!generic.private_definition_keys.empty() ||
          body.value().type_parameter_count != generic.parameter_type_keys.size()) {
        return failure<ExportPackageModel>(
            ExportMetadataErrorCode::InvalidInput,
            "portable generic body v2 parameter/private-closure contract is inconsistent");
      }
      const auto validate_body_type = [&](const portable::v2::Type &type) {
        return type.kind != portable::v2::TypeKind::Exported || knownType(type.type_key);
      };
      if (!validate_body_type(body.value().result_type) ||
          !std::all_of(body.value().locals.begin(), body.value().locals.end(),
                       [&](const portable::v2::Local &local) {
                         return validate_body_type(local.type);
                       })) {
        return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                           "portable generic body v2 has a dangling type key");
      }
      for (const portable::v2::Block &block : body.value().blocks) {
        if (block.terminator.kind != portable::v2::TerminatorKind::Call)
          continue;
        const portable::v2::Callee &callee = block.terminator.callee;
        if (callee.kind == portable::v2::CalleeKind::Function) {
          const auto object = definition_records.find(callee.definition_key);
          if (object == definition_records.end() || !object->second->exported ||
              object->second->kind != ExportObjectKind::Function) {
            return failure<ExportPackageModel>(
                ExportMetadataErrorCode::InvalidInput,
                "portable generic body v2 function reference is absent or private");
          }
          continue;
        }
        const auto receiver = std::find_if(
            model.types.begin(), model.types.end(), [&](const ExportTypeRecord &type) {
              return type.key == callee.receiver_type_key;
            });
        const ExportTypeRecord *named = nullptr;
        if (receiver != model.types.end() && receiver->kind == ExportTypeKind::Pointer &&
            receiver->element_type_keys.size() == 1U) {
          const auto element = std::find_if(
              model.types.begin(), model.types.end(), [&](const ExportTypeRecord &type) {
                return type.key == receiver->element_type_keys.front();
              });
          if (element != model.types.end() && element->kind == ExportTypeKind::Named)
            named = &*element;
        }
        const bool known_method =
            named != nullptr &&
            std::any_of(named->methods.begin(), named->methods.end(),
                        [&](const ExportMethodRecord &method) {
                          return ExportMetadataCodec::definitionKey(
                                     method.package_identity, ExportObjectKind::Function,
                                     method.name, callee.receiver_type_key) ==
                                 callee.definition_key;
                        });
        if (!known_method) {
          return failure<ExportPackageModel>(
              ExportMetadataErrorCode::InvalidInput,
              "portable generic body v2 method reference has no matching receiver method");
        }
      }
    }
  }
  if (!sortUnique(model.generics, [](const auto &record) { return record.definition_key; })) {
    return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                       "export generics contain a duplicate definition key");
  }
  std::sort(model.init.entry_keys.begin(), model.init.entry_keys.end());
  if (std::adjacent_find(model.init.entry_keys.begin(), model.init.entry_keys.end()) !=
      model.init.entry_keys.end()) {
    return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                       "export init summary contains a duplicate entry");
  }
  for (const std::string &entry : model.init.entry_keys) {
    if (!validString(entry)) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::ResourceLimit,
                                         "export init entry exceeds the configured limit");
    }
    if (entry.empty()) {
      return failure<ExportPackageModel>(ExportMetadataErrorCode::InvalidInput,
                                         "export init summary contains an empty entry");
    }
  }

  std::map<std::string, const ExportTypeRecord *, std::less<>> types;
  for (const ExportTypeRecord &type : model.types) {
    types.emplace(type.key, &type);
  }
  std::set<std::string, std::less<>> complete;
  std::set<std::string, std::less<>> active;
  const auto visit = [&](const auto &self, std::string_view key, std::size_t depth,
                         bool named_anchor) -> Result<bool, ExportMetadataError> {
    if (depth > limits.maximum_type_depth) {
      return failure<bool>(ExportMetadataErrorCode::ResourceLimit,
                           "export type graph exceeds the configured depth limit");
    }
    if (complete.find(key) != complete.end()) {
      return Result<bool, ExportMetadataError>::success(true);
    }
    const auto found = types.find(key);
    if (found == types.end()) {
      return failure<bool>(ExportMetadataErrorCode::InvalidInput,
                           "export type graph contains a dangling key");
    }
    if (!active.insert(std::string(key)).second) {
      return named_anchor || found->second->kind == ExportTypeKind::Named
                 ? Result<bool, ExportMetadataError>::success(true)
                 : failure<bool>(ExportMetadataErrorCode::InvalidInput,
                                 "export type graph contains an unnamed cycle");
    }
    std::vector<std::string_view> references;
    for (const std::string &reference : found->second->element_type_keys) {
      references.push_back(reference);
    }
    for (const ExportFieldRecord &field : found->second->fields) {
      references.push_back(field.type_key);
    }
    for (const ExportMethodRecord &method : found->second->methods) {
      references.push_back(method.signature_type_key);
    }
    const bool anchored = named_anchor || found->second->kind == ExportTypeKind::Named;
    for (std::string_view reference : references) {
      auto nested = self(self, reference, depth + 1, anchored);
      if (!nested) {
        return nested;
      }
    }
    active.erase(std::string(key));
    complete.insert(std::string(key));
    return Result<bool, ExportMetadataError>::success(true);
  };
  for (const ExportTypeRecord &type : model.types) {
    auto checked = visit(visit, type.key, 1, false);
    if (!checked) {
      return Result<ExportPackageModel, ExportMetadataError>::failure(checked.error());
    }
  }
  return Result<ExportPackageModel, ExportMetadataError>::success(std::move(model));
}

void writeStringVector(Writer &writer, const std::vector<std::string> &values) {
  writer.u32(static_cast<std::uint32_t>(values.size()));
  for (const std::string &value : values) {
    writer.string(value);
  }
}

void writeTypes(Writer &writer, const std::vector<ExportTypeRecord> &types) {
  writer.u32(static_cast<std::uint32_t>(types.size()));
  for (const ExportTypeRecord &type : types) {
    writer.string(type.key);
    writer.byte(static_cast<std::uint8_t>(type.kind));
    writer.string(type.definition_key);
    writer.u16(type.basic_code);
    writer.u32(type.binder_depth);
    writer.u32(type.binder_index);
    writer.u64(type.array_length);
    writer.byte(type.channel_direction);
    writeStringVector(writer, type.element_type_keys);
    writer.u32(static_cast<std::uint32_t>(type.fields.size()));
    for (const ExportFieldRecord &field : type.fields) {
      writer.string(field.name);
      writer.string(field.package_identity);
      writer.string(field.type_key);
      writer.string(field.tag);
      writer.byte(field.embedded);
    }
    writer.u32(static_cast<std::uint32_t>(type.methods.size()));
    for (const ExportMethodRecord &method : type.methods) {
      writer.string(method.name);
      writer.string(method.package_identity);
      writer.string(method.signature_type_key);
    }
    writer.u32(type.result_count);
    writer.byte(type.variadic);
  }
}

void writeObjects(Writer &writer, const std::vector<ExportObjectRecord> &objects) {
  writer.u32(static_cast<std::uint32_t>(objects.size()));
  for (const ExportObjectRecord &object : objects) {
    writer.string(object.definition_key);
    writer.string(object.name);
    writer.byte(static_cast<std::uint8_t>(object.kind));
    writer.string(object.type_key);
    writer.string(object.constant_value);
    writer.byte(object.exported);
  }
}

void writeGenerics(Writer &writer, const std::vector<ExportGenericRecord> &generics,
                   bool include_source) {
  writer.u32(static_cast<std::uint32_t>(generics.size()));
  for (const ExportGenericRecord &generic : generics) {
    writer.string(generic.definition_key);
    writeStringVector(writer, generic.parameter_type_keys);
    writeStringVector(writer, generic.constraint_type_keys);
    writer.string(generic.portable_body);
    writer.string(generic.body_digest);
    writeStringVector(writer, generic.private_definition_keys);
    if (include_source) {
      writer.string(generic.source_path);
    }
  }
}

void writeDependencies(Writer &writer, const std::vector<ExportDependencyRecord> &dependencies) {
  writer.u32(static_cast<std::uint32_t>(dependencies.size()));
  for (const ExportDependencyRecord &dependency : dependencies) {
    writer.string(dependency.package_identity);
    writer.string(dependency.abi_digest);
  }
}

void writeInit(Writer &writer, const ExportInitSummary &init) {
  writer.byte(init.has_package_globals);
  writer.byte(init.has_init_functions);
  writeStringVector(writer, init.entry_keys);
}

std::vector<std::uint8_t> abiBytes(const ExportPackageModel &model) {
  Writer writer;
  writer.string("book-09-export-abi-v0");
  writer.string(model.package_identity);
  writer.string(model.package_path);
  writer.string(model.target_fingerprint);
  writer.string(model.runtime_fingerprint);
  writeDependencies(writer, model.dependencies);
  writeTypes(writer, model.types);
  writeObjects(writer, model.objects);
  writeGenerics(writer, model.generics, false);
  writeInit(writer, model.init);
  return writer.take();
}

std::vector<std::uint8_t> payloadBytes(const ExportPackageModel &model) {
  Writer writer;
  writer.string(model.package_identity);
  writer.string(model.package_path);
  writer.string(model.target_fingerprint);
  writer.string(model.runtime_fingerprint);
  writeDependencies(writer, model.dependencies);
  writer.u32(static_cast<std::uint32_t>(model.sources.size()));
  for (const ExportSourceRecord &source : model.sources) {
    writer.string(source.relative_path);
    writer.string(source.content_digest);
  }
  writeTypes(writer, model.types);
  writeObjects(writer, model.objects);
  writeGenerics(writer, model.generics, true);
  writeInit(writer, model.init);
  return writer.take();
}

template <typename Value>
Result<std::vector<Value>, ExportMetadataError> readVector(Reader &reader, std::string_view name,
                                                           const auto &read_value) {
  auto count = reader.count(name);
  if (!count) {
    return Result<std::vector<Value>, ExportMetadataError>::failure(count.error());
  }
  std::vector<Value> values;
  values.reserve(count.value());
  for (std::uint32_t index = 0; index < count.value(); ++index) {
    auto value = read_value();
    if (!value) {
      return Result<std::vector<Value>, ExportMetadataError>::failure(value.error());
    }
    values.push_back(std::move(value).value());
  }
  return Result<std::vector<Value>, ExportMetadataError>::success(std::move(values));
}

Result<std::vector<std::string>, ExportMetadataError> readStringVector(Reader &reader,
                                                                       std::string_view name) {
  return readVector<std::string>(reader, name, [&] { return reader.string(); });
}

ExportDecodeResult readPayload(ArrayRef<std::uint8_t> payload, const ExportReadOptions &options,
                               std::string payload_digest, std::string abi_digest) {
  Reader reader(payload, options.limits);
  ExportPackageModel model;
  auto package_identity = reader.string();
  if (!package_identity) {
    return ExportDecodeResult::failure(package_identity.error());
  }
  auto package_path = reader.string();
  if (!package_path) {
    return ExportDecodeResult::failure(package_path.error());
  }
  auto target = reader.string();
  if (!target) {
    return ExportDecodeResult::failure(target.error());
  }
  auto runtime = reader.string();
  if (!runtime) {
    return ExportDecodeResult::failure(runtime.error());
  }
  model.package_identity = std::move(package_identity).value();
  model.package_path = std::move(package_path).value();
  model.target_fingerprint = std::move(target).value();
  model.runtime_fingerprint = std::move(runtime).value();

  auto dependencies = readVector<ExportDependencyRecord>(reader, "dependency", [&] {
    auto identity = reader.string();
    auto digest = reader.string();
    if (!identity || !digest) {
      return failure<ExportDependencyRecord>(ExportMetadataErrorCode::Truncated,
                                             "export dependency record is truncated");
    }
    return Result<ExportDependencyRecord, ExportMetadataError>::success(
        ExportDependencyRecord{std::move(identity).value(), std::move(digest).value()});
  });
  if (!dependencies) {
    return ExportDecodeResult::failure(dependencies.error());
  }
  model.dependencies = std::move(dependencies).value();

  auto sources = readVector<ExportSourceRecord>(reader, "source", [&] {
    auto path = reader.string();
    auto digest = reader.string();
    if (!path || !digest) {
      return failure<ExportSourceRecord>(ExportMetadataErrorCode::Truncated,
                                         "export source record is truncated");
    }
    return Result<ExportSourceRecord, ExportMetadataError>::success(
        ExportSourceRecord{std::move(path).value(), std::move(digest).value()});
  });
  if (!sources) {
    return ExportDecodeResult::failure(sources.error());
  }
  model.sources = std::move(sources).value();

  auto types = readVector<ExportTypeRecord>(reader, "type", [&] {
    ExportTypeRecord type;
    auto key = reader.string();
    auto kind = reader.byte();
    auto definition = reader.string();
    auto basic = reader.u16();
    auto binder_depth = reader.u32();
    auto binder_index = reader.u32();
    auto array_length = reader.u64();
    auto channel_direction = reader.byte();
    if (!key || !kind || !definition || !basic || !binder_depth || !binder_index || !array_length ||
        !channel_direction || kind.value() > static_cast<std::uint8_t>(ExportTypeKind::Interface)) {
      return failure<ExportTypeRecord>(ExportMetadataErrorCode::Malformed,
                                       "export type scalar fields are malformed");
    }
    type.key = std::move(key).value();
    type.kind = static_cast<ExportTypeKind>(kind.value());
    type.definition_key = std::move(definition).value();
    type.basic_code = basic.value();
    type.binder_depth = binder_depth.value();
    type.binder_index = binder_index.value();
    type.array_length = array_length.value();
    type.channel_direction = channel_direction.value();
    auto elements = readStringVector(reader, "type-element");
    if (!elements) {
      return Result<ExportTypeRecord, ExportMetadataError>::failure(elements.error());
    }
    type.element_type_keys = std::move(elements).value();
    auto fields = readVector<ExportFieldRecord>(reader, "field", [&] {
      auto name = reader.string();
      auto package = reader.string();
      auto field_type = reader.string();
      auto tag = reader.string();
      auto embedded = reader.byte();
      if (!name || !package || !field_type || !tag || !embedded || embedded.value() > 1) {
        return failure<ExportFieldRecord>(ExportMetadataErrorCode::Malformed,
                                          "export field record is malformed");
      }
      return Result<ExportFieldRecord, ExportMetadataError>::success(ExportFieldRecord{
          std::move(name).value(), std::move(package).value(), std::move(field_type).value(),
          std::move(tag).value(), embedded.value() != 0});
    });
    if (!fields) {
      return Result<ExportTypeRecord, ExportMetadataError>::failure(fields.error());
    }
    type.fields = std::move(fields).value();
    auto methods = readVector<ExportMethodRecord>(reader, "method", [&] {
      auto name = reader.string();
      auto package = reader.string();
      auto signature = reader.string();
      if (!name || !package || !signature) {
        return failure<ExportMethodRecord>(ExportMetadataErrorCode::Malformed,
                                           "export method record is malformed");
      }
      return Result<ExportMethodRecord, ExportMetadataError>::success(ExportMethodRecord{
          std::move(name).value(), std::move(package).value(), std::move(signature).value()});
    });
    if (!methods) {
      return Result<ExportTypeRecord, ExportMetadataError>::failure(methods.error());
    }
    type.methods = std::move(methods).value();
    auto result_count = reader.u32();
    auto variadic = reader.byte();
    if (!result_count || !variadic || variadic.value() > 1) {
      return failure<ExportTypeRecord>(ExportMetadataErrorCode::Malformed,
                                       "export type signature fields are malformed");
    }
    type.result_count = result_count.value();
    type.variadic = variadic.value() != 0;
    return Result<ExportTypeRecord, ExportMetadataError>::success(std::move(type));
  });
  if (!types) {
    return ExportDecodeResult::failure(types.error());
  }
  model.types = std::move(types).value();

  auto objects = readVector<ExportObjectRecord>(reader, "object", [&] {
    auto definition = reader.string();
    auto name = reader.string();
    auto kind = reader.byte();
    auto type = reader.string();
    auto constant = reader.string();
    auto exported = reader.byte();
    if (!definition || !name || !kind || !type || !constant || !exported ||
        kind.value() > static_cast<std::uint8_t>(ExportObjectKind::Type) || exported.value() > 1) {
      return failure<ExportObjectRecord>(ExportMetadataErrorCode::Malformed,
                                         "export object record is malformed");
    }
    return Result<ExportObjectRecord, ExportMetadataError>::success(
        ExportObjectRecord{std::move(definition).value(), std::move(name).value(),
                           static_cast<ExportObjectKind>(kind.value()), std::move(type).value(),
                           std::move(constant).value(), exported.value() != 0});
  });
  if (!objects) {
    return ExportDecodeResult::failure(objects.error());
  }
  model.objects = std::move(objects).value();

  auto generics = readVector<ExportGenericRecord>(reader, "generic", [&] {
    ExportGenericRecord generic;
    auto definition = reader.string();
    auto parameters = readStringVector(reader, "generic-parameter");
    auto constraints = readStringVector(reader, "generic-constraint");
    auto body = reader.string();
    auto digest = reader.string();
    auto private_keys = readStringVector(reader, "generic-private-definition");
    auto source = reader.string();
    if (!definition || !parameters || !constraints || !body || !digest || !private_keys ||
        !source) {
      return failure<ExportGenericRecord>(ExportMetadataErrorCode::Malformed,
                                          "export generic record is malformed");
    }
    generic.definition_key = std::move(definition).value();
    generic.parameter_type_keys = std::move(parameters).value();
    generic.constraint_type_keys = std::move(constraints).value();
    generic.portable_body = std::move(body).value();
    generic.body_digest = std::move(digest).value();
    generic.private_definition_keys = std::move(private_keys).value();
    generic.source_path = std::move(source).value();
    return Result<ExportGenericRecord, ExportMetadataError>::success(std::move(generic));
  });
  if (!generics) {
    return ExportDecodeResult::failure(generics.error());
  }
  model.generics = std::move(generics).value();

  auto globals = reader.byte();
  auto init_functions = reader.byte();
  auto entries = readStringVector(reader, "init-entry");
  if (!globals || !init_functions || !entries || globals.value() > 1 ||
      init_functions.value() > 1 || !reader.finished()) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::Malformed,
                                          "export init summary or trailing bytes are malformed");
  }
  model.init.has_package_globals = globals.value() != 0;
  model.init.has_init_functions = init_functions.value() != 0;
  model.init.entry_keys = std::move(entries).value();

  auto canonical = canonicalize(std::move(model), options.limits);
  if (!canonical) {
    return ExportDecodeResult::failure(canonical.error());
  }
  return ExportDecodeResult::success(DecodedExportMetadata{
      std::move(canonical).value(), std::move(payload_digest), std::move(abi_digest)});
}

} // namespace

std::string ExportMetadataCodec::definitionKey(std::string_view package_identity,
                                               ExportObjectKind kind, std::string_view name,
                                               std::string_view receiver_key) {
  if (package_identity.empty() || name.empty()) {
    return {};
  }
  KeyHasher hash("lions-export-definition-v0");
  hash.field(package_identity);
  hash.integer(static_cast<std::uint8_t>(kind));
  hash.field(name);
  hash.field(receiver_key);
  return hash.finish("def-sha256:");
}

std::string ExportMetadataCodec::typeKey(const ExportTypeRecord &type) {
  KeyHasher hash("lions-export-type-v0");
  hash.integer(static_cast<std::uint8_t>(type.kind));
  hash.field(type.definition_key);
  if (type.kind == ExportTypeKind::Named) {
    return hash.finish("type-sha256:");
  }
  hash.integer(type.basic_code);
  hash.integer(type.binder_depth);
  hash.integer(type.binder_index);
  hash.integer(type.array_length);
  hash.integer(type.channel_direction);
  for (const std::string &element : type.element_type_keys) {
    hash.field(element);
  }
  for (const ExportFieldRecord &field : type.fields) {
    hash.field(field.name);
    hash.field(field.package_identity);
    hash.field(field.type_key);
    hash.field(field.tag);
    hash.integer(field.embedded);
  }
  std::vector<ExportMethodRecord> methods = type.methods;
  std::sort(methods.begin(), methods.end(), [](const auto &left, const auto &right) {
    return std::tie(left.package_identity, left.name, left.signature_type_key) <
           std::tie(right.package_identity, right.name, right.signature_type_key);
  });
  for (const ExportMethodRecord &method : methods) {
    hash.field(method.name);
    hash.field(method.package_identity);
    hash.field(method.signature_type_key);
  }
  hash.integer(type.result_count);
  hash.integer(type.variadic);
  return hash.finish("type-sha256:");
}

std::string ExportMetadataCodec::bodyDigest(std::string_view portable_body) {
  KeyHasher hash("lions-export-generic-body-v0");
  hash.field(portable_body);
  return hash.finish("");
}

std::string ExportMetadataCodec::instanceKey(std::string_view generic_definition_key,
                                             std::string_view defining_abi_digest,
                                             ArrayRef<std::string> receiver_type_keys,
                                             ArrayRef<std::string> type_argument_keys) {
  if (generic_definition_key.empty() || !validDigest(defining_abi_digest) ||
      type_argument_keys.empty()) {
    return {};
  }
  KeyHasher hash("lions-export-instance-v0");
  hash.field(generic_definition_key);
  hash.field(defining_abi_digest);
  hash.integer(exportMetadataSchemaVersion);
  for (const std::string &receiver : receiver_type_keys) {
    hash.field(receiver);
  }
  for (const std::string &argument : type_argument_keys) {
    hash.field(argument);
  }
  return hash.finish("instance-sha256:");
}

ExportBytesResult ExportMetadataCodec::encode(ExportPackageModel model) {
  ExportMetadataLimits limits;
  auto canonical = canonicalize(std::move(model), limits);
  if (!canonical) {
    return ExportBytesResult::failure(canonical.error());
  }
  model = std::move(canonical).value();
  std::vector<std::uint8_t> payload = payloadBytes(model);
  if (payload.size() > limits.maximum_artifact_bytes - kHeaderSize) {
    return failure<std::vector<std::uint8_t>>(
        ExportMetadataErrorCode::ResourceLimit,
        "export metadata payload exceeds the configured artifact limit");
  }
  const auto payload_digest = hashBytes(ArrayRef<std::uint8_t>(payload.data(), payload.size()));
  const std::vector<std::uint8_t> abi = abiBytes(model);
  const auto abi_digest = hashBytes(ArrayRef<std::uint8_t>(abi.data(), abi.size()));
  Writer writer;
  writer.append(ArrayRef<std::uint8_t>(kMagic.data(), kMagic.size()));
  writer.u32(exportMetadataSchemaVersion);
  writer.u32(kHeaderSize);
  writer.u64(kHeaderSize + payload.size());
  writer.digest(payload_digest);
  writer.digest(abi_digest);
  writer.append(ArrayRef<std::uint8_t>(payload.data(), payload.size()));
  return ExportBytesResult::success(writer.take());
}

ExportDecodeResult ExportMetadataCodec::decode(ArrayRef<std::uint8_t> bytes,
                                               ExportReadOptions options) {
  if (bytes.size() > options.limits.maximum_artifact_bytes) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::ResourceLimit,
                                          "export metadata artifact exceeds the configured limit");
  }
  if (bytes.size() < kHeaderSize) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::Truncated,
                                          "export metadata header is truncated");
  }
  Reader header(bytes, options.limits);
  auto magic = header.fixed(kMagic.size());
  if (!magic || !std::equal(kMagic.begin(), kMagic.end(), magic.value().begin())) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::InvalidMagic,
                                          "export metadata magic is invalid");
  }
  auto version = header.u32();
  auto header_size = header.u32();
  auto total_size = header.u64();
  auto payload_digest_bytes = header.fixed(32);
  auto abi_digest_bytes = header.fixed(32);
  if (!version || !header_size || !total_size || !payload_digest_bytes || !abi_digest_bytes) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::Truncated,
                                          "export metadata header fields are truncated");
  }
  if (version.value() != exportMetadataSchemaVersion) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::UnsupportedVersion,
                                          "export metadata schema version is unsupported");
  }
  if (header_size.value() != kHeaderSize || total_size.value() != bytes.size()) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::Malformed,
                                          "export metadata size fields are inconsistent");
  }
  ArrayRef<std::uint8_t> payload(bytes.data() + kHeaderSize, bytes.size() - kHeaderSize);
  const auto actual_payload_digest = hashBytes(payload);
  if (!std::equal(actual_payload_digest.begin(), actual_payload_digest.end(),
                  payload_digest_bytes.value().begin())) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::HashMismatch,
                                          "export metadata payload digest does not match");
  }
  std::array<std::uint8_t, 32> stored_abi_digest{};
  std::copy(abi_digest_bytes.value().begin(), abi_digest_bytes.value().end(),
            stored_abi_digest.begin());
  auto decoded = readPayload(payload, options, hexadecimal(actual_payload_digest),
                             hexadecimal(stored_abi_digest));
  if (!decoded) {
    return decoded;
  }
  const std::vector<std::uint8_t> abi = abiBytes(decoded.value().model);
  const auto actual_abi_digest = hashBytes(ArrayRef<std::uint8_t>(abi.data(), abi.size()));
  if (actual_abi_digest != stored_abi_digest) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::HashMismatch,
                                          "export metadata ABI digest does not match");
  }
  if (!options.expected_target_fingerprint.empty() &&
      options.expected_target_fingerprint != decoded.value().model.target_fingerprint) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::FingerprintMismatch,
                                          "export metadata target fingerprint does not match");
  }
  if (!options.expected_runtime_fingerprint.empty() &&
      options.expected_runtime_fingerprint != decoded.value().model.runtime_fingerprint) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::FingerprintMismatch,
                                          "export metadata runtime fingerprint does not match");
  }
  if (!options.expected_dependencies.empty()) {
    auto expected = options.expected_dependencies;
    std::sort(expected.begin(), expected.end(), [](const auto &left, const auto &right) {
      return left.package_identity < right.package_identity;
    });
    if (expected != decoded.value().model.dependencies) {
      return failure<DecodedExportMetadata>(ExportMetadataErrorCode::DependencyMismatch,
                                            "export metadata dependency ABI set does not match");
    }
  }
  auto reencoded = encode(decoded.value().model);
  if (!reencoded || reencoded.value().size() != bytes.size() ||
      !std::equal(reencoded.value().begin(), reencoded.value().end(), bytes.begin())) {
    return failure<DecodedExportMetadata>(ExportMetadataErrorCode::Malformed,
                                          "export metadata bytes are not canonical");
  }
  return decoded;
}

} // namespace lions::frontend
