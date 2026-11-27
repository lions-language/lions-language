// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/DescriptorEmission.h"

#include "lions/CodeGen/ProductionBackend.h"
#include "lions/Sema/PackageModel.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <cstdint>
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

namespace lions::frontend {
namespace {

namespace descriptor = lions::descriptor::v1;
namespace production = lions::codegen::production;

DescriptorEmissionResult failure(DescriptorEmissionErrorCode code, std::string message) {
  return DescriptorEmissionResult::failure({code, std::move(message)});
}

std::string digest(std::string_view domain, std::string_view value) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(domain.size() + value.size());
  bytes.insert(bytes.end(), domain.begin(), domain.end());
  bytes.insert(bytes.end(), value.begin(), value.end());
  const auto hash = llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size()));
  std::ostringstream output;
  output << std::hex << std::setfill('0');
  for (std::uint8_t byte : hash)
    output << std::setw(2) << static_cast<unsigned>(byte);
  return output.str();
}

std::uint64_t alignTo(std::uint64_t value, std::uint32_t alignment) {
  if (alignment == 0U || value > std::numeric_limits<std::uint64_t>::max() - (alignment - 1U)) {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return (value + alignment - 1U) & ~static_cast<std::uint64_t>(alignment - 1U);
}

struct Layout final {
  std::uint64_t size = 0;
  std::uint32_t alignment = 1;
  std::uint64_t pointer_bytes = 0;
  std::vector<std::uint8_t> bitmap;
  std::vector<std::uint64_t> field_offsets;
  bool concrete = true;
};

class Projection final {
public:
  Projection(const sema::SemanticPackageModel &model, std::string package_identity,
             production::TargetInfo target)
      : model_(model), types_(model.typeContext()), package_identity_(std::move(package_identity)),
        target_(std::move(target)), pointer_size_(target_.pointer_bits / 8U) {
    bundle_.package_identity = package_identity_;
    bundle_.target_fingerprint = target_.triple + ":" + target_.data_layout + ":descriptor-abi-v1";
    bundle_.pointer_size = pointer_size_;
    collectBinders();
  }

  DescriptorEmissionResult run() {
    for (const sema::SemanticObject &object : model_.scopeGraph().objects()) {
      if (!object.type.isValid() || object.type == types_.invalidType() ||
          object.kind == sema::ObjectKind::PackageName || object.kind == sema::ObjectKind::Label ||
          object.kind == sema::ObjectKind::Builtin || object.kind == sema::ObjectKind::Nil ||
          object.kind == sema::ObjectKind::Invalid) {
        continue;
      }
      sema::TypeID type = object.type;
      if (object.kind == sema::ObjectKind::Constant && types_.isUntyped(type)) {
        type = types_.defaultType(type);
      }
      if (!type.isValid() || type == types_.invalidType())
        continue;
      if (emitType(type).empty())
        return DescriptorEmissionResult::failure(*error_);
    }
    if (records_.empty()) {
      if (emitType(types_.basic(sema::BasicKind::Int)).empty()) {
        return DescriptorEmissionResult::failure(*error_);
      }
    }
    for (const auto &[identity, record] : records_) {
      static_cast<void>(identity);
      bundle_.types.push_back(record);
    }
    for (const auto &[identity, signature] : signatures_) {
      static_cast<void>(identity);
      bundle_.signatures.push_back(signature);
    }
    if (!buildCallPlans())
      return DescriptorEmissionResult::failure(*error_);
    auto encoded = descriptor::Codec::encode(std::move(bundle_));
    if (!encoded) {
      return failure(DescriptorEmissionErrorCode::EncodingFailed,
                     "descriptor ABI v1 encoding failed: " + encoded.error().message);
    }
    DescriptorEmissionOutput output;
    output.type_count = static_cast<std::uint32_t>(records_.size());
    output.signature_count = static_cast<std::uint32_t>(signatures_.size());
    output.call_plan_count = static_cast<std::uint32_t>(call_plan_count_);
    output.bytes = std::move(encoded).value().bytes;
    output.fingerprint =
        descriptor::Codec::decode(ArrayRef<std::uint8_t>(output.bytes.data(), output.bytes.size()))
            .value()
            .fingerprint;
    return DescriptorEmissionResult::success(std::move(output));
  }

private:
  const sema::SemanticPackageModel &model_;
  const sema::TypeContext &types_;
  std::string package_identity_;
  production::TargetInfo target_;
  std::uint32_t pointer_size_ = 0;
  descriptor::Bundle bundle_;
  std::map<std::uint32_t, std::string> identities_;
  std::map<std::string, descriptor::TypeRecord, std::less<>> records_;
  std::map<std::string, descriptor::SignatureRecord, std::less<>> signatures_;
  std::map<std::string, std::string, std::less<>> signature_memo_;
  std::map<std::uint32_t, Layout> layouts_;
  std::set<std::uint32_t> active_layouts_;
  std::set<std::uint32_t> active_types_;
  std::map<std::uint32_t, std::pair<std::string, std::uint32_t>> binders_;
  std::optional<DescriptorEmissionError> error_;
  std::size_t call_plan_count_ = 0;

  bool fail(DescriptorEmissionErrorCode code, std::string message) {
    if (!error_)
      error_ = DescriptorEmissionError{code, std::move(message)};
    return false;
  }

  void collectBinders() {
    for (const sema::SemanticObject &object : model_.scopeGraph().objects()) {
      const sema::GenericFunction *generic = model_.genericFunction(object.id);
      if (generic == nullptr)
        continue;
      const std::string owner = package_identity_ + ":generic-function:" + object.name;
      for (std::size_t index = 0; index < generic->type_parameters.size(); ++index) {
        binders_.emplace(
            generic->type_parameters[index].type.value(),
            std::pair<std::string, std::uint32_t>{owner, static_cast<std::uint32_t>(index)});
      }
    }
  }

  descriptor::TypeKind basicKind(sema::BasicKind kind) const {
    switch (kind) {
    case sema::BasicKind::Bool:
      return descriptor::TypeKind::Bool;
    case sema::BasicKind::Int:
    case sema::BasicKind::Int8:
    case sema::BasicKind::Int16:
    case sema::BasicKind::Int32:
    case sema::BasicKind::Int64:
      return descriptor::TypeKind::Int;
    case sema::BasicKind::Uint:
    case sema::BasicKind::Uint8:
    case sema::BasicKind::Uint16:
    case sema::BasicKind::Uint32:
    case sema::BasicKind::Uint64:
    case sema::BasicKind::Uintptr:
      return descriptor::TypeKind::Uint;
    case sema::BasicKind::Float32:
    case sema::BasicKind::Float64:
      return descriptor::TypeKind::Float;
    case sema::BasicKind::Complex64:
    case sema::BasicKind::Complex128:
      return descriptor::TypeKind::Complex;
    case sema::BasicKind::String:
      return descriptor::TypeKind::String;
    default:
      return descriptor::TypeKind::Invalid;
    }
  }

  Layout pointerLayout() const {
    return {pointer_size_, target_.pointer_alignment, pointer_size_, {1}, {}, true};
  }

  void mergeBitmap(Layout &destination, std::uint64_t offset, const Layout &source) const {
    for (std::size_t index = 0; index < source.bitmap.size(); ++index) {
      if (source.bitmap[index] == 0U)
        continue;
      const std::uint64_t byte = offset + index * pointer_size_;
      const std::size_t word = static_cast<std::size_t>(byte / pointer_size_);
      if (destination.bitmap.size() <= word)
        destination.bitmap.resize(word + 1U, 0U);
      destination.bitmap[word] = 1U;
      destination.pointer_bytes = std::max(destination.pointer_bytes,
                                           (static_cast<std::uint64_t>(word) + 1U) * pointer_size_);
    }
  }

  std::optional<Layout> layout(sema::TypeID id) {
    id = types_.unalias(id);
    const auto cached = layouts_.find(id.value());
    if (cached != layouts_.end())
      return cached->second;
    const sema::SemanticType *type = types_.type(id);
    if (type == nullptr || type->kind == sema::TypeKind::Invalid) {
      fail(DescriptorEmissionErrorCode::UnsupportedType,
           "descriptor projection encountered an invalid semantic type");
      return std::nullopt;
    }
    if (type->kind == sema::TypeKind::Pointer || type->kind == sema::TypeKind::Map ||
        type->kind == sema::TypeKind::Channel || type->kind == sema::TypeKind::Signature) {
      Layout result = pointerLayout();
      layouts_.emplace(id.value(), result);
      return result;
    }
    if (type->kind == sema::TypeKind::TypeParameter) {
      Layout result{0, 1, 0, {}, {}, false};
      layouts_.emplace(id.value(), result);
      return result;
    }
    if (!active_layouts_.insert(id.value()).second) {
      fail(DescriptorEmissionErrorCode::InvalidLayout,
           "descriptor layout encountered a direct recursive value type");
      return std::nullopt;
    }
    Layout result;
    switch (type->kind) {
    case sema::TypeKind::Basic: {
      const sema::BasicKind kind = type->basic;
      if (types_.isUntyped(id)) {
        const sema::TypeID concrete = types_.defaultType(id);
        active_layouts_.erase(id.value());
        return layout(concrete);
      }
      switch (kind) {
      case sema::BasicKind::Bool:
      case sema::BasicKind::Int8:
      case sema::BasicKind::Uint8:
        result = {1, 1, 0, {}, {}, true};
        break;
      case sema::BasicKind::Int16:
      case sema::BasicKind::Uint16:
        result = {2, 2, 0, {}, {}, true};
        break;
      case sema::BasicKind::Int32:
      case sema::BasicKind::Uint32:
      case sema::BasicKind::Float32:
        result = {4, 4, 0, {}, {}, true};
        break;
      case sema::BasicKind::Complex64:
        result = {8, 4, 0, {}, {}, true};
        break;
      case sema::BasicKind::Complex128:
        result = {16, 8, 0, {}, {}, true};
        break;
      case sema::BasicKind::String:
        result = {pointer_size_ * 2U, target_.pointer_alignment, pointer_size_, {1}, {}, true};
        break;
      default:
        result = {pointer_size_, target_.pointer_alignment, 0, {}, {}, true};
        break;
      }
      break;
    }
    case sema::TypeKind::Named:
      if (type->package_path == "unsafe" && type->name == "Pointer") {
        result = pointerLayout();
      } else {
        auto underlying = layout(type->underlying);
        if (!underlying)
          return std::nullopt;
        result = *underlying;
      }
      break;
    case sema::TypeKind::Array: {
      auto element = layout(type->element);
      if (!element || !element->concrete) {
        fail(DescriptorEmissionErrorCode::InvalidLayout,
             "descriptor array requires a concrete element layout");
        return std::nullopt;
      }
      const std::uint64_t stride = alignTo(element->size, element->alignment);
      if (stride == std::numeric_limits<std::uint64_t>::max() ||
          (stride != 0U &&
           type->array_length > std::numeric_limits<std::uint64_t>::max() / stride)) {
        fail(DescriptorEmissionErrorCode::InvalidLayout, "descriptor array layout overflows");
        return std::nullopt;
      }
      result.size = stride * type->array_length;
      result.alignment = element->alignment;
      for (std::uint64_t index = 0; index < type->array_length; ++index) {
        mergeBitmap(result, index * stride, *element);
      }
      break;
    }
    case sema::TypeKind::Slice:
      result = {pointer_size_ * 3U, target_.pointer_alignment, pointer_size_, {1}, {}, true};
      break;
    case sema::TypeKind::Interface:
      result = {
          pointer_size_ * 2U, target_.pointer_alignment, pointer_size_ * 2U, {1, 1}, {}, true};
      break;
    case sema::TypeKind::Struct:
    case sema::TypeKind::Tuple: {
      std::vector<sema::TypeID> elements;
      if (type->kind == sema::TypeKind::Struct) {
        for (const sema::StructField &field : type->fields)
          elements.push_back(field.type);
      } else {
        elements = type->elements;
      }
      std::uint64_t cursor = 0;
      for (sema::TypeID element_id : elements) {
        auto element = layout(element_id);
        if (!element || !element->concrete) {
          fail(DescriptorEmissionErrorCode::InvalidLayout,
               "descriptor aggregate contains a non-concrete field");
          return std::nullopt;
        }
        cursor = alignTo(cursor, element->alignment);
        if (cursor == std::numeric_limits<std::uint64_t>::max() ||
            element->size > std::numeric_limits<std::uint64_t>::max() - cursor) {
          fail(DescriptorEmissionErrorCode::InvalidLayout, "descriptor aggregate layout overflows");
          return std::nullopt;
        }
        result.field_offsets.push_back(cursor);
        result.alignment = std::max(result.alignment, element->alignment);
        mergeBitmap(result, cursor, *element);
        cursor += element->size;
      }
      result.size = alignTo(cursor, result.alignment);
      break;
    }
    case sema::TypeKind::Alias:
      active_layouts_.erase(id.value());
      return layout(type->underlying);
    case sema::TypeKind::Invalid:
    case sema::TypeKind::Pointer:
    case sema::TypeKind::Map:
    case sema::TypeKind::Channel:
    case sema::TypeKind::Signature:
    case sema::TypeKind::TypeParameter:
      break;
    }
    active_layouts_.erase(id.value());
    layouts_.emplace(id.value(), result);
    return result;
  }

  std::string syntheticPointer(std::string element_identity) {
    const std::string identity =
        digest("lions-descriptor-type-v1\0", "pointer:" + element_identity);
    if (records_.find(identity) == records_.end()) {
      descriptor::TypeRecord record;
      record.identity = identity;
      record.kind = descriptor::TypeKind::Pointer;
      record.flags =
          descriptor::Comparable | descriptor::DirectInterface | descriptor::RegularMemory;
      const Layout pointer = pointerLayout();
      record.size = pointer.size;
      record.alignment = pointer.alignment;
      record.pointer_bytes = pointer.pointer_bytes;
      record.pointer_bitmap = pointer.bitmap;
      record.element_identity = std::move(element_identity);
      records_.emplace(identity, std::move(record));
    }
    return identity;
  }

  std::string signatureIdentity(sema::TypeID id, std::string receiver = {}) {
    id = types_.unalias(id);
    const std::string memo_key = std::to_string(id.value()) + ":" + receiver;
    if (const auto found = signature_memo_.find(memo_key); found != signature_memo_.end()) {
      return found->second;
    }
    const sema::SemanticType *signature = types_.type(id);
    if (signature == nullptr || signature->kind != sema::TypeKind::Signature ||
        signature->result_count > signature->elements.size()) {
      fail(DescriptorEmissionErrorCode::UnsupportedType,
           "descriptor signature projection received a non-signature type");
      return {};
    }
    descriptor::SignatureRecord record;
    record.receiver_identity = std::move(receiver);
    record.variadic = signature->variadic;
    const std::size_t parameters = signature->elements.size() - signature->result_count;
    for (std::size_t index = 0; index < signature->elements.size(); ++index) {
      const std::string type = emitType(signature->elements[index]);
      if (type.empty())
        return {};
      (index < parameters ? record.parameter_identities : record.result_identities).push_back(type);
    }
    std::string key = "signature:receiver=" + record.receiver_identity +
                      ":variadic=" + (record.variadic ? "1" : "0") + ":parameters=";
    for (const std::string &type : record.parameter_identities)
      key += type + ",";
    key += ":results=";
    for (const std::string &type : record.result_identities)
      key += type + ",";
    record.identity = digest("lions-descriptor-signature-v1\0", key);
    signature_memo_.emplace(memo_key, record.identity);
    signatures_.emplace(record.identity, record);
    return record.identity;
  }

  std::string emitType(sema::TypeID id) {
    id = types_.unalias(id);
    if (!id.isValid() || id == types_.invalidType()) {
      fail(DescriptorEmissionErrorCode::UnsupportedType,
           "descriptor projection encountered an invalid type identity");
      return {};
    }
    if (const auto found = identities_.find(id.value()); found != identities_.end()) {
      return found->second;
    }
    const sema::SemanticType *type = types_.type(id);
    if (type == nullptr) {
      fail(DescriptorEmissionErrorCode::UnsupportedType,
           "descriptor projection encountered a missing semantic type");
      return {};
    }
    if (type->kind == sema::TypeKind::Basic && types_.isUntyped(id)) {
      return emitType(types_.defaultType(id));
    }
    std::string identity;
    if (type->kind == sema::TypeKind::Named) {
      identity =
          digest("lions-descriptor-type-v1\0", "named:" + type->package_path + ":" + type->name);
      identities_.emplace(id.value(), identity);
    } else if (type->kind == sema::TypeKind::TypeParameter) {
      const auto binder = binders_.find(id.value());
      if (binder == binders_.end()) {
        fail(DescriptorEmissionErrorCode::UnsupportedType,
             "descriptor type parameter has no persistent binder identity");
        return {};
      }
      identity = digest("lions-descriptor-type-v1\0", "binder:" + binder->second.first + ":" +
                                                          std::to_string(binder->second.second));
      identities_.emplace(id.value(), identity);
    }
    if (!active_types_.insert(id.value()).second && identity.empty()) {
      // A structural pointer may close a cycle through a named type whose
      // persistent identity is already known while its descriptor record is
      // still being projected.  The pointer identity depends only on that
      // named anchor, so publish the provisional identity now; the outermost
      // pointer projection will publish the complete record before encoding.
      if (type->kind == sema::TypeKind::Pointer) {
        const sema::TypeID element = types_.unalias(type->element);
        const auto anchor = identities_.find(element.value());
        if (anchor != identities_.end()) {
          identity = digest("lions-descriptor-type-v1\0", "pointer:" + anchor->second + ",");
          identities_.emplace(id.value(), identity);
          return identity;
        }
      }
      std::string active;
      for (const std::uint32_t active_id : active_types_) {
        const sema::SemanticType *candidate = types_.type(sema::TypeID(active_id));
        active += (active.empty() ? "" : ",") + std::to_string(active_id) + ":" +
                  (candidate == nullptr
                       ? std::string("<missing>")
                       : std::string(sema::semanticTypeKindName(candidate->kind))) +
                  ":" +
                  (candidate == nullptr || candidate->name.empty() ? std::string("<unnamed>")
                                                                   : candidate->name);
      }
      fail(DescriptorEmissionErrorCode::UnsupportedType,
           "descriptor projection encountered an unnamed recursive type id=" +
               std::to_string(id.value()) + " kind=" +
               std::string(sema::semanticTypeKindName(type->kind)) + " element=" +
               std::to_string(type->element.value()) + " underlying=" +
               std::to_string(type->underlying.value()) + " active=" + active);
      return {};
    }
    std::vector<std::string> elements;
    std::string signature;
    switch (type->kind) {
    case sema::TypeKind::Pointer:
    case sema::TypeKind::Array:
    case sema::TypeKind::Slice:
    case sema::TypeKind::Channel:
      elements.push_back(emitType(type->element));
      break;
    case sema::TypeKind::Map:
      elements.push_back(emitType(type->key));
      elements.push_back(emitType(type->element));
      break;
    case sema::TypeKind::Struct:
      for (const sema::StructField &field : type->fields)
        elements.push_back(emitType(field.type));
      break;
    case sema::TypeKind::Tuple:
      for (sema::TypeID element : type->elements)
        elements.push_back(emitType(element));
      break;
    case sema::TypeKind::Signature:
      signature = signatureIdentity(id);
      break;
    case sema::TypeKind::Named:
    case sema::TypeKind::Interface:
    case sema::TypeKind::Basic:
    case sema::TypeKind::TypeParameter:
      break;
    case sema::TypeKind::Alias:
      active_types_.erase(id.value());
      return emitType(type->underlying);
    case sema::TypeKind::Invalid:
      return {};
    }
    if (error_)
      return {};
    if (identity.empty()) {
      std::string key = std::string(sema::semanticTypeKindName(type->kind)) + ":";
      if (type->kind == sema::TypeKind::Basic)
        key += std::string(sema::basicKindName(type->basic));
      if (type->kind == sema::TypeKind::Array)
        key += std::to_string(type->array_length) + ":";
      if (type->kind == sema::TypeKind::Channel) {
        key += std::to_string(static_cast<std::uint8_t>(type->channel_direction)) + ":";
      }
      for (const std::string &element : elements)
        key += element + ",";
      key += signature;
      identity = digest("lions-descriptor-type-v1\0", key);
      identities_.emplace(id.value(), identity);
    }
    if (records_.find(identity) != records_.end()) {
      active_types_.erase(id.value());
      return identity;
    }
    auto type_layout = layout(id);
    if (!type_layout)
      return {};
    descriptor::TypeRecord record;
    record.identity = identity;
    record.size = type_layout->size;
    record.alignment = type_layout->alignment;
    record.pointer_bytes = type_layout->pointer_bytes;
    record.pointer_bitmap = type_layout->bitmap;
    record.flags = types_.isComparable(id) ? descriptor::Comparable : 0U;
    const sema::SemanticType *shape = type;
    if (type->kind == sema::TypeKind::Named && type->package_path == "unsafe" &&
        type->name == "Pointer") {
      record.kind = descriptor::TypeKind::UnsafePointer;
    } else {
      if (type->kind == sema::TypeKind::Named) {
        record.flags |= descriptor::Named;
        record.name = type->name;
        record.package_path = type->package_path;
        shape = types_.type(types_.underlying(id));
      }
      if (shape == nullptr)
        return {};
      switch (shape->kind) {
      case sema::TypeKind::Basic:
        record.kind = basicKind(shape->basic);
        break;
      case sema::TypeKind::Pointer:
        record.kind = descriptor::TypeKind::Pointer;
        break;
      case sema::TypeKind::Array:
        record.kind = descriptor::TypeKind::Array;
        break;
      case sema::TypeKind::Slice:
        record.kind = descriptor::TypeKind::Slice;
        break;
      case sema::TypeKind::Struct:
        record.kind = descriptor::TypeKind::Struct;
        break;
      case sema::TypeKind::Map:
        record.kind = descriptor::TypeKind::Map;
        break;
      case sema::TypeKind::Channel:
        record.kind = descriptor::TypeKind::Channel;
        break;
      case sema::TypeKind::Tuple:
        record.kind = descriptor::TypeKind::Tuple;
        break;
      case sema::TypeKind::Signature:
        record.kind = descriptor::TypeKind::Function;
        break;
      case sema::TypeKind::Interface:
        record.kind = descriptor::TypeKind::Interface;
        break;
      case sema::TypeKind::TypeParameter:
        record.kind = descriptor::TypeKind::TypeParameter;
        break;
      default:
        record.kind = descriptor::TypeKind::Invalid;
        break;
      }
    }
    if (record.kind == descriptor::TypeKind::Pointer || record.kind == descriptor::TypeKind::Map ||
        record.kind == descriptor::TypeKind::Channel ||
        record.kind == descriptor::TypeKind::Function ||
        record.kind == descriptor::TypeKind::UnsafePointer) {
      record.flags |= descriptor::DirectInterface;
    }
    if (record.kind != descriptor::TypeKind::Map && record.kind != descriptor::TypeKind::Slice &&
        record.kind != descriptor::TypeKind::Interface &&
        record.kind != descriptor::TypeKind::Function) {
      record.flags |= descriptor::RegularMemory;
    }
    const sema::SemanticType *detail = shape;
    if (detail->kind == sema::TypeKind::Pointer || detail->kind == sema::TypeKind::Array ||
        detail->kind == sema::TypeKind::Slice || detail->kind == sema::TypeKind::Channel) {
      record.element_identity = emitType(detail->element);
    } else if (detail->kind == sema::TypeKind::Map) {
      record.key_identity = emitType(detail->key);
      record.element_identity = emitType(detail->element);
    } else if (detail->kind == sema::TypeKind::Signature) {
      record.signature_identity = signatureIdentity(detail->id);
    }
    if (detail->kind == sema::TypeKind::Array)
      record.array_length = detail->array_length;
    if (detail->kind == sema::TypeKind::Struct) {
      for (std::size_t index = 0; index < detail->fields.size(); ++index) {
        const sema::StructField &field = detail->fields[index];
        record.fields.push_back({field.name, field.package_path, emitType(field.type),
                                 type_layout->field_offsets[index],
                                 (field.embedded ? 1U : 0U) | (field.exported ? 2U : 0U)});
      }
    } else if (detail->kind == sema::TypeKind::Tuple) {
      for (std::size_t index = 0; index < detail->elements.size(); ++index) {
        record.fields.push_back(
            {{}, {}, emitType(detail->elements[index]), type_layout->field_offsets[index], 0});
      }
    }
    const bool interface_methods = detail->kind == sema::TypeKind::Interface;
    const std::vector<sema::Method> &methods =
        interface_methods ? detail->methods : type->methods;
    const std::string receiver = identity;
    for (const sema::Method &method : methods) {
      const std::string method_receiver =
          interface_methods
              ? std::string{}
              : method.pointer_receiver ? syntheticPointer(receiver) : receiver;
      record.methods.push_back({method.name, method.package_path,
                                signatureIdentity(method.signature, method_receiver),
                                method.pointer_receiver ? 1U : 0U});
    }
    records_.emplace(identity, std::move(record));
    active_types_.erase(id.value());
    return identity;
  }

  production::ABIValueClass valueClass(const descriptor::TypeRecord &type) const {
    switch (type.kind) {
    case descriptor::TypeKind::Pointer:
    case descriptor::TypeKind::UnsafePointer:
    case descriptor::TypeKind::Map:
    case descriptor::TypeKind::Channel:
    case descriptor::TypeKind::Function:
      return production::ABIValueClass::Pointer;
    case descriptor::TypeKind::Array:
    case descriptor::TypeKind::Interface:
    case descriptor::TypeKind::Slice:
    case descriptor::TypeKind::String:
    case descriptor::TypeKind::Struct:
    case descriptor::TypeKind::Tuple:
    case descriptor::TypeKind::Complex:
      return production::ABIValueClass::Aggregate;
    default:
      return production::ABIValueClass::Integer;
    }
  }

  bool buildCallPlans() {
    const std::uint32_t register_count = target_.triple.find("aarch64") == 0 ? 8U : 6U;
    for (const auto &[identity, signature] : signatures_) {
      std::vector<std::string> parameter_ids;
      if (!signature.receiver_identity.empty())
        parameter_ids.push_back(signature.receiver_identity);
      parameter_ids.insert(parameter_ids.end(), signature.parameter_identities.begin(),
                           signature.parameter_identities.end());
      std::vector<production::ABIValue> parameters;
      std::vector<production::ABIValue> results;
      bool concrete = true;
      const auto append = [&](const std::vector<std::string> &ids,
                              std::vector<production::ABIValue> &values) {
        for (const std::string &type_id : ids) {
          const auto type = records_.find(type_id);
          if (type == records_.end() || type->second.kind == descriptor::TypeKind::TypeParameter ||
              type->second.size == 0U) {
            concrete = false;
            continue;
          }
          values.push_back(
              {{}, type->second.size, type->second.alignment, valueClass(type->second)});
        }
      };
      append(parameter_ids, parameters);
      append(signature.result_identities, results);
      if (!concrete)
        continue;
      auto classified = production::CallABI::classify(target_, "lions$descriptor$" + identity,
                                                      parameters, results, signature.variadic);
      if (!classified) {
        return fail(DescriptorEmissionErrorCode::InvalidCallABI,
                    "descriptor call ABI classification failed: " + classified.error().message);
      }
      descriptor::CallPlanRecord plan;
      plan.signature_identity = identity;
      plan.stack_bytes = classified.value().stack_bytes;
      plan.uses_sret = classified.value().uses_sret;
      plan.panic_boundary = descriptor::PanicBoundary::Status;
      plan.stack_pointer_bitmap.assign(plan.stack_bytes / pointer_size_, 0U);
      plan.input_register_pointer_bitmap.assign(register_count, 0U);
      plan.output_register_pointer_bitmap.assign(2U, 0U);
      std::uint32_t next_register = plan.uses_sret ? 1U : 0U;
      if (plan.uses_sret)
        plan.input_register_pointer_bitmap[0] = 1U;
      for (std::size_t index = 0; index < parameter_ids.size(); ++index) {
        const descriptor::TypeRecord &type = records_.at(parameter_ids[index]);
        const production::ABILocation &location = classified.value().parameter_locations[index];
        plan.parameters.push_back({parameter_ids[index],
                                   location.kind == production::ABILocationKind::Register
                                       ? descriptor::LocationKind::Register
                                   : location.kind == production::ABILocationKind::Stack
                                       ? descriptor::LocationKind::Stack
                                       : descriptor::LocationKind::Indirect,
                                   descriptor::RegisterClass::Integer, location.index,
                                   location.offset, location.size, type.alignment});
        const bool indirect =
            valueClass(type) == production::ABIValueClass::Aggregate && type.size > 16U;
        if (next_register < register_count) {
          if (indirect || !type.pointer_bitmap.empty()) {
            plan.input_register_pointer_bitmap[next_register] = 1U;
          }
          ++next_register;
        } else {
          const std::size_t word = static_cast<std::size_t>(location.offset / pointer_size_);
          if (indirect) {
            if (word < plan.stack_pointer_bitmap.size())
              plan.stack_pointer_bitmap[word] = 1U;
          } else {
            for (std::size_t bit = 0; bit < type.pointer_bitmap.size(); ++bit) {
              if (type.pointer_bitmap[bit] != 0U && word + bit < plan.stack_pointer_bitmap.size()) {
                plan.stack_pointer_bitmap[word + bit] = 1U;
              }
            }
          }
        }
      }
      for (std::size_t index = 0; index < signature.result_identities.size(); ++index) {
        const descriptor::TypeRecord &type = records_.at(signature.result_identities[index]);
        const production::ABILocation &location = classified.value().result_locations[index];
        plan.results.push_back({signature.result_identities[index],
                                location.kind == production::ABILocationKind::Register
                                    ? descriptor::LocationKind::Register
                                : location.kind == production::ABILocationKind::Stack
                                    ? descriptor::LocationKind::Stack
                                    : descriptor::LocationKind::Indirect,
                                descriptor::RegisterClass::Integer, location.index, location.offset,
                                location.size, type.alignment});
        if (!plan.uses_sret && !type.pointer_bitmap.empty() && index < 2U) {
          plan.output_register_pointer_bitmap[index] = 1U;
        }
      }
      bundle_.call_plans.push_back(std::move(plan));
      ++call_plan_count_;
    }
    return true;
  }
};

} // namespace

DescriptorEmissionResult DescriptorEmitterV1::emit(const sema::SemanticPackageModel &model,
                                                   std::string package_identity,
                                                   std::string target_triple) {
  if (model.hadErrors() || package_identity.empty() || target_triple.empty()) {
    return failure(DescriptorEmissionErrorCode::InvalidInput,
                   "descriptor emission requires a finalized error-free package and identity");
  }
  auto target = production::TargetInspector::inspect(target_triple);
  if (!target || target.value().pointer_bits == 0U || target.value().pointer_alignment == 0U) {
    return failure(DescriptorEmissionErrorCode::InvalidLayout,
                   target ? "descriptor target has no pointer layout"
                          : "descriptor target inspection failed: " + target.error().message);
  }
  return Projection(model, std::move(package_identity), std::move(target).value()).run();
}

} // namespace lions::frontend
