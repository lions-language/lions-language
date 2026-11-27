// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/MIR/Core.h"

#include <algorithm>
#include <array>
#include <iomanip>
#include <optional>
#include <ostream>
#include <sstream>
#include <unordered_set>
#include <utility>

namespace lions::mir::core {

namespace {

constexpr std::uint64_t kFNVOffset = 1469598103934665603ULL;
constexpr std::uint64_t kFNVPrime = 1099511628211ULL;

void hashInteger(std::uint64_t &hash, std::uint64_t value) noexcept {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    hash ^= static_cast<unsigned char>(value >> shift);
    hash *= kFNVPrime;
  }
}

void hashString(std::uint64_t &hash, std::string_view value) noexcept {
  for (const unsigned char byte : value) {
    hash ^= byte;
    hash *= kFNVPrime;
  }
  hash ^= 0xffU;
  hash *= kFNVPrime;
}

VerificationResult failure(VerificationErrorCode code, std::string message, BasicBlockID block = {},
                           LocalID local = {}, SourceInfoID source = {}) {
  return VerificationResult::failure(
      VerificationError{code, std::move(message), block, local, source});
}

bool validTypeImpl(const TypeRef &type, bool allow_void, std::size_t depth) noexcept {
  if (depth > 64U)
    return false;
  if (!type.id.isValid() || type.shape == TypeShape::Invalid ||
      (!allow_void && type.shape == TypeShape::Void)) {
    return false;
  }
  if (type.shape == TypeShape::Int && type.integer_bits != 8U && type.integer_bits != 16U &&
      type.integer_bits != 32U && type.integer_bits != 64U) {
    return false;
  }
  if (type.shape != TypeShape::Int && (type.integer_bits != 0U || type.integer_signed)) {
    return false;
  }
  if (type.managed_reference && type.shape != TypeShape::Pointer && type.shape != TypeShape::Map) {
    return false;
  }
  if (type.shape == TypeShape::Slice) {
    const bool valid_element =
        ((type.element_shape == TypeShape::Bool || type.element_shape == TypeShape::String ||
          type.element_shape == TypeShape::Interface || type.element_shape == TypeShape::Slice ||
          type.element_shape == TypeShape::Map) &&
         type.element_integer_bits == 0U && !type.element_integer_signed) ||
        (type.element_shape == TypeShape::Int &&
         (type.element_integer_bits == 8U || type.element_integer_bits == 16U ||
          type.element_integer_bits == 32U || type.element_integer_bits == 64U)) ||
        ((type.element_shape == TypeShape::Pointer ||
          type.element_shape == TypeShape::UnsafePointer) &&
         type.element_integer_bits == 0U && !type.element_integer_signed) ||
        (type.element_shape == TypeShape::Aggregate && type.element_integer_bits == 0U &&
         !type.element_integer_signed);
    return type.element_id.isValid() && valid_element && type.array_length == 0U &&
           !type.key_id.isValid() && type.key_shape == TypeShape::Invalid &&
           type.key_integer_bits == 0U && !type.key_integer_signed && type.field_ids.empty() &&
           type.field_shapes.empty() && type.field_types.empty() &&
           (type.element_shape != TypeShape::Aggregate &&
                    type.element_shape != TypeShape::Pointer &&
                    type.element_shape != TypeShape::UnsafePointer &&
                    type.element_shape != TypeShape::Interface &&
                    type.element_shape != TypeShape::Slice && type.element_shape != TypeShape::Map
                ? type.element_types.empty()
                : type.element_types.size() == 1U &&
                      type.element_types.front().id == type.element_id &&
                      type.element_types.front().shape == type.element_shape &&
                      validTypeImpl(type.element_types.front(), false, depth + 1U));
  }
  if (type.shape == TypeShape::Map) {
    const auto valid_key = [](TypeShape shape, std::uint8_t bits, bool is_signed) noexcept {
      if (shape == TypeShape::Int)
        return bits == 8U || bits == 16U || bits == 32U || bits == 64U;
      return (shape == TypeShape::Bool || shape == TypeShape::String ||
              shape == TypeShape::Pointer || shape == TypeShape::UnsafePointer ||
              shape == TypeShape::Aggregate || shape == TypeShape::Interface) &&
             bits == 0U && !is_signed;
    };
    const auto valid_value = [&valid_key](TypeShape shape, std::uint8_t bits,
                                          bool is_signed) noexcept {
      return valid_key(shape, bits, is_signed) ||
             ((shape == TypeShape::Slice || shape == TypeShape::Map) && bits == 0U && !is_signed);
    };
    const bool nested =
        type.element_types.empty() ||
        (type.element_types.size() == 2U && type.element_types[0].id == type.key_id &&
         type.element_types[0].shape == type.key_shape &&
         validTypeImpl(type.element_types[0], false, depth + 1U) &&
         type.element_types[1].id == type.element_id &&
         type.element_types[1].shape == type.element_shape &&
         validTypeImpl(type.element_types[1], false, depth + 1U));
    return type.key_id.isValid() && type.element_id.isValid() &&
           valid_key(type.key_shape, type.key_integer_bits, type.key_integer_signed) &&
           valid_value(type.element_shape, type.element_integer_bits,
                       type.element_integer_signed) &&
           type.array_length == 0U && type.field_ids.empty() && type.field_shapes.empty() &&
           nested && type.field_types.empty() &&
           ((type.key_shape == TypeShape::Aggregate || type.key_shape == TypeShape::Interface ||
             type.element_shape == TypeShape::Aggregate ||
             type.element_shape == TypeShape::Interface || type.element_shape == TypeShape::Slice ||
             type.element_shape == TypeShape::Map)
                ? type.element_types.size() == 2U
                : true);
  }
  if (type.shape == TypeShape::Array) {
    const bool integer_element =
        type.element_shape == TypeShape::Int &&
        (type.element_integer_bits == 8U || type.element_integer_bits == 16U ||
         type.element_integer_bits == 32U || type.element_integer_bits == 64U);
    const bool pointer_element = (type.element_shape == TypeShape::Pointer ||
                                  type.element_shape == TypeShape::UnsafePointer) &&
                                 type.element_integer_bits == 0U && !type.element_integer_signed;
    const bool string_element = type.element_shape == TypeShape::String &&
                                type.element_integer_bits == 0U && !type.element_integer_signed &&
                                type.element_types.size() == 1U;
    const bool aggregate_element = type.element_shape == TypeShape::Aggregate &&
                                   type.element_integer_bits == 0U &&
                                   !type.element_integer_signed && type.element_types.size() == 1U;
    return type.element_id.isValid() &&
           (integer_element || pointer_element || string_element || aggregate_element) &&
           type.array_length > 0U && type.array_length <= 1024U * 1024U && !type.key_id.isValid() &&
           type.key_shape == TypeShape::Invalid && type.key_integer_bits == 0U &&
           !type.key_integer_signed && type.field_ids.empty() && type.field_shapes.empty() &&
           type.field_types.empty() &&
           (type.element_types.empty() ||
            (type.element_types.size() == 1U && type.element_types.front().id == type.element_id &&
             type.element_types.front().shape == type.element_shape &&
             validTypeImpl(type.element_types.front(), false, depth + 1U)));
  }
  if (type.array_length != 0U)
    return false;
  if (type.element_shape != TypeShape::Int &&
      (type.element_integer_bits != 0U || type.element_integer_signed)) {
    return false;
  }
  if (type.shape == TypeShape::Pointer) {
    const bool element_valid =
        !type.element_id.isValid()
            ? type.element_shape == TypeShape::Invalid
            : type.element_shape != TypeShape::Invalid && type.element_shape != TypeShape::Void;
    const bool nested_element =
        type.element_types.empty()
            ? type.element_shape != TypeShape::Array
            : type.element_types.size() == 1U && type.element_types.front().id == type.element_id &&
                  type.element_types.front().shape == type.element_shape &&
                  validTypeImpl(type.element_types.front(), false, depth + 1U);
    return element_valid && nested_element && !type.key_id.isValid() &&
           type.key_shape == TypeShape::Invalid && type.key_integer_bits == 0U &&
           !type.key_integer_signed && type.field_ids.empty() && type.field_shapes.empty() &&
           type.field_types.empty();
  }
  if (type.shape == TypeShape::Aggregate) {
    if (type.element_id.isValid() || type.element_shape != TypeShape::Invalid ||
        type.key_id.isValid() || type.key_shape != TypeShape::Invalid ||
        type.key_integer_bits != 0U || type.key_integer_signed || !type.element_types.empty() ||
        type.field_ids.empty() || type.field_ids.size() != type.field_shapes.size() ||
        (!type.field_types.empty() && type.field_types.size() != type.field_shapes.size()))
      return false;
    for (std::size_t index = 0; index < type.field_ids.size(); ++index) {
      if (!type.field_ids[index].isValid() || type.field_shapes[index] == TypeShape::Invalid ||
          type.field_shapes[index] == TypeShape::Void)
        return false;
      if (!type.field_types.empty() && (type.field_types[index].id != type.field_ids[index] ||
                                        type.field_types[index].shape != type.field_shapes[index] ||
                                        !validTypeImpl(type.field_types[index], false, depth + 1U)))
        return false;
      if (type.field_shapes[index] == TypeShape::Aggregate && type.field_types.empty())
        return false;
    }
    return true;
  }
  return !type.element_id.isValid() && type.element_shape == TypeShape::Invalid &&
         !type.key_id.isValid() && type.key_shape == TypeShape::Invalid &&
         type.key_integer_bits == 0U && !type.key_integer_signed && type.element_types.empty() &&
         type.field_ids.empty() && type.field_shapes.empty() && type.field_types.empty();
}

bool validType(const TypeRef &type, bool allow_void = false) noexcept {
  return validTypeImpl(type, allow_void, 0U);
}

bool containsEmbeddedManagedRoot(const TypeRef &type, std::size_t depth = 0U) noexcept {
  if (depth > 64U)
    return true;
  if (type.managed_reference)
    return true;
  // An interface data word is conditionally managed according to its dynamic
  // descriptor.  It is represented as an aggregate root and filtered by heap
  // membership by the Runtime consumer.
  if (type.shape == TypeShape::Interface)
    return true;
  if (type.shape == TypeShape::Array && !type.element_types.empty())
    return containsEmbeddedManagedRoot(type.element_types.front(), depth + 1U);
  if (type.shape == TypeShape::Aggregate && !type.field_types.empty()) {
    return std::any_of(type.field_types.begin(), type.field_types.end(), [&](const TypeRef &field) {
      return containsEmbeddedManagedRoot(field, depth + 1U);
    });
  }
  return false;
}

bool validConstant(const Constant &constant, std::size_t depth = 0) noexcept {
  if (depth > 256U || constant.elements.size() > 1000000U) {
    return false;
  }
  if (!validType(constant.type)) {
    return false;
  }
  switch (constant.kind) {
  case ConstantKind::Integer:
    return constant.type.shape == TypeShape::Int;
  case ConstantKind::Boolean:
    return constant.type.shape == TypeShape::Bool;
  case ConstantKind::String:
    return constant.type.shape == TypeShape::String && constant.elements.empty();
  case ConstantKind::Aggregate:
    if ((constant.type.shape != TypeShape::Slice && constant.type.shape != TypeShape::Array &&
         constant.type.shape != TypeShape::Aggregate) ||
        constant.elements.empty())
      return false;
    if (constant.type.shape == TypeShape::Slice || constant.type.shape == TypeShape::Array) {
      if (constant.type.shape == TypeShape::Array &&
          constant.elements.size() != constant.type.array_length)
        return false;
      return std::all_of(constant.elements.begin(), constant.elements.end(),
                         [&](const Constant &element) {
                           return element.type.id == constant.type.element_id &&
                                  element.type.shape == constant.type.element_shape &&
                                  validConstant(element, depth + 1U);
                         });
    }
    if (constant.elements.size() != constant.type.field_ids.size())
      return false;
    for (std::size_t index = 0; index < constant.elements.size(); ++index) {
      if (constant.elements[index].type.id != constant.type.field_ids[index] ||
          constant.elements[index].type.shape != constant.type.field_shapes[index] ||
          !validConstant(constant.elements[index], depth + 1U))
        return false;
    }
    return true;
  case ConstantKind::Nil:
    return constant.type.shape == TypeShape::Pointer ||
           constant.type.shape == TypeShape::UnsafePointer ||
           constant.type.shape == TypeShape::Interface || constant.type.shape == TypeShape::Slice ||
           constant.type.shape == TypeShape::Map;
  case ConstantKind::Zero:
    return true;
  case ConstantKind::Invalid:
    return false;
  }
  return false;
}

bool sameType(TypeRef left, TypeRef right) noexcept { return left == right; }

VerificationResult verifyPlace(const Body &body, const Place &place, BasicBlockID block,
                               SourceInfoID source, bool allow_discard) {
  if (!validType(place.type)) {
    return failure(VerificationErrorCode::InvalidType, "MIR place has an invalid result type",
                   block, place.local, source);
  }
  if (place.kind == PlaceKind::Discard) {
    if (!allow_discard || place.local.isValid() || place.global.isValid() ||
        !place.projections.empty()) {
      return failure(VerificationErrorCode::InvalidPlace,
                     "discard place is only legal as a destination", block, {}, source);
    }
    return VerificationResult::success(true);
  }
  TypeRef current;
  if (place.kind == PlaceKind::Global) {
    const GlobalDecl *global = body.global(place.global);
    if (global == nullptr || place.local.isValid()) {
      return failure(VerificationErrorCode::InvalidPlace,
                     "MIR global place refers to a foreign global", block, {}, source);
    }
    current = global->type;
  } else {
    const LocalDecl *local = body.local(place.local);
    if (local == nullptr || place.global.isValid()) {
      return failure(VerificationErrorCode::InvalidPlace, "MIR place refers to a foreign local",
                     block, place.local, source);
    }
    current = local->type;
  }
  for (const Projection &projection : place.projections) {
    if (!validType(projection.result_type)) {
      return failure(VerificationErrorCode::InvalidType,
                     "MIR place projection has an invalid TypeID", block, place.local, source);
    }
    if (projection.kind == ProjectionKind::Dereference && current.shape != TypeShape::Pointer &&
        current.shape != TypeShape::UnsafePointer) {
      return failure(VerificationErrorCode::InvalidPlace,
                     "MIR dereference projection requires a pointer base", block, place.local,
                     source);
    }
    if (projection.kind == ProjectionKind::Dereference && current.shape == TypeShape::Pointer &&
        current.element_id.isValid() &&
        (projection.result_type.id != current.element_id ||
         projection.result_type.shape != current.element_shape)) {
      return failure(VerificationErrorCode::InvalidPlace,
                     "MIR dereference result disagrees with pointer element type", block,
                     place.local, source);
    }
    if (projection.kind == ProjectionKind::Field &&
        (current.shape != TypeShape::Aggregate || projection.index >= current.field_ids.size() ||
         projection.result_type.id != current.field_ids[projection.index] ||
         projection.result_type.shape != current.field_shapes[projection.index])) {
      return failure(VerificationErrorCode::InvalidPlace,
                     "MIR field projection disagrees with aggregate field type", block, place.local,
                     source);
    }
    if (projection.kind == ProjectionKind::Index) {
      const LocalDecl *index =
          projection.index_local.isValid() ? body.local(projection.index_local) : nullptr;
      const bool index_source =
          projection.index_is_constant
              ? !projection.index_local.isValid() && projection.constant_index >= 0
              : index != nullptr && index->type.shape == TypeShape::Int;
      const bool element_type =
          (current.shape == TypeShape::Slice || current.shape == TypeShape::Array) &&
          projection.result_type.id == current.element_id &&
          projection.result_type.shape == current.element_shape &&
          (current.element_shape != TypeShape::Int ||
           (projection.result_type.integer_bits == current.element_integer_bits &&
            projection.result_type.integer_signed == current.element_integer_signed));
      if (!projection.checked || !index_source || !element_type) {
        return failure(
            VerificationErrorCode::InvalidPlace,
            "MIR index projection must have a checked integer index and exact slice element type",
            block, place.local, source);
      }
    }
    current = projection.result_type;
  }
  if (!sameType(current, place.type)) {
    return failure(VerificationErrorCode::InvalidType,
                   "MIR place result type does not match its projection chain (projection=" +
                       std::to_string(current.id.value()) +
                       ", place=" + std::to_string(place.type.id.value()) +
                       ", local=" + std::to_string(place.local.value()) +
                       ", depth=" + std::to_string(place.projections.size()) + ")",
                   block, place.local, source);
  }
  return VerificationResult::success(true);
}

VerificationResult verifyOperand(const Body &body, const Operand &operand, BasicBlockID block,
                                 SourceInfoID source) {
  if (!validType(operand.type)) {
    return failure(VerificationErrorCode::InvalidType, "MIR operand has an invalid type", block,
                   operand.place.local, source);
  }
  if (operand.kind == OperandKind::Constant) {
    if (!validConstant(operand.constant) || !sameType(operand.type, operand.constant.type)) {
      return failure(VerificationErrorCode::InvalidOperand,
                     "MIR constant operand is malformed or has inconsistent type", block, {},
                     source);
    }
    return VerificationResult::success(true);
  }
  auto verified = verifyPlace(body, operand.place, block, source, false);
  if (!verified || !sameType(operand.type, operand.place.type)) {
    return verified ? failure(VerificationErrorCode::InvalidOperand,
                              "MIR place operand type is inconsistent", block, operand.place.local,
                              source)
                    : verified;
  }
  return VerificationResult::success(true);
}

VerificationResult verifyRvalue(const Body &body, const Rvalue &value, BasicBlockID block,
                                SourceInfoID source) {
  if (!validType(value.type)) {
    return failure(VerificationErrorCode::InvalidType, "MIR rvalue has an invalid result type",
                   block, {}, source);
  }
  if (value.effects.contains(Effect::MayPanic) || value.effects.contains(Effect::MayBlock) ||
      value.effects.contains(Effect::MaySafepoint) || value.effects.contains(Effect::Launch) ||
      value.effects.contains(Effect::Foreign)) {
    return failure(VerificationErrorCode::InvalidEffect,
                   "control-transferring effect must be represented by a terminator", block, {},
                   source);
  }
  for (const Operand &operand : value.operands) {
    auto checked = verifyOperand(body, operand, block, source);
    if (!checked) {
      return checked;
    }
  }
  switch (value.kind) {
  case RvalueKind::Use:
  case RvalueKind::Convert:
  case RvalueKind::Length:
  case RvalueKind::Capacity:
    if (value.operands.size() != 1) {
      return failure(VerificationErrorCode::InvalidOperand,
                     "unary-form MIR rvalue requires one operand", block, {}, source);
    }
    if (value.kind == RvalueKind::Use && !sameType(value.type, value.operands[0].type)) {
      return failure(VerificationErrorCode::InvalidType, "use rvalue must preserve operand type",
                     block, {}, source);
    }
    if (value.kind == RvalueKind::Convert) {
      const TypeShape source_shape = value.operands[0].type.shape;
      const TypeShape target_shape = value.type.shape;
      const bool checked_pointer_layout_erasure =
          source_shape == TypeShape::Pointer && target_shape == TypeShape::Pointer &&
          value.operands[0].type.id == value.type.id &&
          value.operands[0].type.element_id == value.type.element_id &&
          value.operands[0].type.element_shape == value.type.element_shape &&
          value.operands[0].type.element_types.size() == 1U && value.type.element_types.empty();
      const bool supported =
          sameType(value.type, value.operands[0].type) || checked_pointer_layout_erasure ||
          (source_shape == TypeShape::Bool && target_shape == TypeShape::Bool) ||
          (source_shape == TypeShape::String && target_shape == TypeShape::String) ||
          (source_shape == TypeShape::Int && target_shape == TypeShape::Int) ||
          (source_shape == TypeShape::Bool && target_shape == TypeShape::Int) ||
          (source_shape == TypeShape::Int && target_shape == TypeShape::Bool) ||
          (source_shape == TypeShape::Int && target_shape == TypeShape::UnsafePointer) ||
          (source_shape == TypeShape::UnsafePointer && target_shape == TypeShape::Int) ||
          (source_shape == TypeShape::Pointer && target_shape == TypeShape::UnsafePointer) ||
          (source_shape == TypeShape::UnsafePointer && target_shape == TypeShape::Pointer);
      if (!supported) {
        return failure(VerificationErrorCode::InvalidType,
                       "convert rvalue uses an unsupported source/target pair (source=" +
                           std::to_string(static_cast<unsigned>(source_shape)) + "/" +
                           std::to_string(value.operands[0].type.id.value()) +
                           ", target=" + std::to_string(static_cast<unsigned>(target_shape)) + "/" +
                           std::to_string(value.type.id.value()) + ")",
                       block, {}, source);
      }
    }
    if (value.kind == RvalueKind::Length && (value.type.shape != TypeShape::Int ||
                                             (value.operands[0].type.shape != TypeShape::String &&
                                              value.operands[0].type.shape != TypeShape::Slice &&
                                              value.operands[0].type.shape != TypeShape::Array))) {
      return failure(VerificationErrorCode::InvalidType, "length rvalue must produce int", block,
                     {}, source);
    }
    if (value.kind == RvalueKind::Capacity &&
        (value.type.shape != TypeShape::Int || value.operands[0].type.shape != TypeShape::Slice)) {
      return failure(VerificationErrorCode::InvalidType,
                     "capacity rvalue must consume a slice and produce int", block, {}, source);
    }
    break;
  case RvalueKind::StringSwitchBool: {
    std::size_t bytes = 0;
    for (const std::string &candidate : value.string_cases)
      bytes += candidate.size();
    if (value.operands.size() != 1U || value.operands[0].type.shape != TypeShape::String ||
        value.type.shape != TypeShape::Bool || value.string_cases.empty() ||
        value.string_cases.size() > 1024U || bytes > 1024U * 1024U ||
        std::any_of(value.string_cases.begin(), value.string_cases.end(),
                    [](const std::string &candidate) { return candidate.empty(); })) {
      return failure(VerificationErrorCode::InvalidType,
                     "string-switch-bool rvalue is malformed or exceeds resource bounds", block, {},
                     source);
    }
    std::vector<std::string> canonical = value.string_cases;
    std::sort(canonical.begin(), canonical.end());
    if (std::adjacent_find(canonical.begin(), canonical.end()) != canonical.end()) {
      return failure(VerificationErrorCode::InvalidOperand,
                     "string-switch-bool rvalue contains a duplicate case", block, {}, source);
    }
    break;
  }
  case RvalueKind::StringIndex:
    if (value.operands.size() != 2U || value.operands[0].type.shape != TypeShape::String ||
        value.operands[1].type.shape != TypeShape::Int || value.type.shape != TypeShape::Int ||
        value.type.integer_bits != 8U || value.type.integer_signed) {
      return failure(VerificationErrorCode::InvalidType,
                     "string index requires a string, integer index, and byte result", block, {},
                     source);
    }
    break;
  case RvalueKind::StringFromBytes:
    if (value.operands.size() != 1U || value.type.shape != TypeShape::String ||
        value.operands[0].type.shape != TypeShape::Slice ||
        value.operands[0].type.element_shape != TypeShape::Int ||
        value.operands[0].type.element_integer_bits != 8U ||
        value.operands[0].type.element_integer_signed) {
      return failure(VerificationErrorCode::InvalidType,
                     "string-from-bytes requires one unsigned byte slice and a string result",
                     block, {}, source);
    }
    break;
  case RvalueKind::Unary:
    if (value.operands.size() != 1 || (value.unary == UnaryOperator::LogicalNot
                                           ? value.operands[0].type.shape != TypeShape::Bool ||
                                                 value.type.shape != TypeShape::Bool
                                           : value.operands[0].type.shape != TypeShape::Int ||
                                                 value.type.shape != TypeShape::Int)) {
      return failure(VerificationErrorCode::InvalidType,
                     "unary rvalue has invalid arity or operand type: operation=" +
                         std::to_string(static_cast<unsigned>(value.unary)) +
                         " operands=" + std::to_string(value.operands.size()) + " operand-shape=" +
                         (value.operands.empty() ? std::string("none")
                                                 : std::to_string(static_cast<unsigned>(
                                                       value.operands.front().type.shape))) +
                         " result-shape=" + std::to_string(static_cast<unsigned>(value.type.shape)),
                     block, {}, source);
    }
    break;
  case RvalueKind::Binary:
  case RvalueKind::CheckedBinary:
    if (value.operands.size() != 2 || !sameType(value.operands[0].type, value.operands[1].type)) {
      return failure(VerificationErrorCode::InvalidType,
                     "binary rvalue requires two operands of the same type", block, {}, source);
    }
    if (value.operands[0].type.shape == TypeShape::String) {
      const bool comparison =
          value.binary == BinaryOperator::Equal || value.binary == BinaryOperator::NotEqual ||
          value.binary == BinaryOperator::Less || value.binary == BinaryOperator::LessEqual ||
          value.binary == BinaryOperator::Greater || value.binary == BinaryOperator::GreaterEqual;
      if (!comparison || value.type.shape != TypeShape::Bool) {
        return failure(VerificationErrorCode::InvalidType,
                       "string binary rvalue must be an ordered/equality comparison", block, {},
                       source);
      }
    }
    break;
  case RvalueKind::AddressOf: {
    auto checked = verifyPlace(body, value.address_source, block, source, false);
    if (!checked) {
      return checked;
    }
    if (value.type.shape != TypeShape::Pointer && value.type.shape != TypeShape::UnsafePointer) {
      return failure(VerificationErrorCode::InvalidType, "address-of rvalue must produce a pointer",
                     block, {}, source);
    }
    break;
  }
  case RvalueKind::SliceFromArray: {
    auto checked = verifyPlace(body, value.address_source, block, source, false);
    if (!checked)
      return checked;
    const TypeRef source_type = value.address_source.type;
    const TypeRef *array_type = source_type.shape == TypeShape::Array ? &source_type
                                : source_type.shape == TypeShape::Pointer &&
                                        source_type.element_shape == TypeShape::Array &&
                                        source_type.element_types.size() == 1U
                                    ? &source_type.element_types.front()
                                    : nullptr;
    const auto elementType = [](const TypeRef &container) {
      if (!container.element_types.empty())
        return container.element_types.front();
      TypeRef element{container.element_id, container.element_shape};
      element.integer_bits = container.element_integer_bits;
      element.integer_signed = container.element_integer_signed;
      return element;
    };
    if (array_type == nullptr || value.type.shape != TypeShape::Slice ||
        elementType(*array_type) != elementType(value.type)) {
      return failure(VerificationErrorCode::InvalidType,
                     "full array or pointer-to-array slice must preserve the exact element type",
                     block, {}, source);
    }
    break;
  }
  case RvalueKind::SliceFromPointer:
    if (value.operands.size() != 2U || value.operands[0].type.shape != TypeShape::Pointer ||
        value.operands[1].type.shape != TypeShape::Int || value.type.shape != TypeShape::Slice ||
        value.operands[0].type.element_id != value.type.element_id ||
        value.operands[0].type.element_shape != value.type.element_shape ||
        !value.effects.contains(Effect::Read)) {
      return failure(VerificationErrorCode::InvalidType,
                     "unsafe.Slice must preserve an exact pointer element and integer length",
                     block, {}, source);
    }
    break;
  case RvalueKind::Reslice: {
    const std::size_t expected = 1U + (value.slice_has_low ? 1U : 0U) +
                                 (value.slice_has_high ? 1U : 0U) + (value.slice_has_max ? 1U : 0U);
    const bool slice_sequence = !value.operands.empty() &&
                                value.operands.front().type.shape == TypeShape::Slice &&
                                value.type.shape == TypeShape::Slice;
    const bool string_sequence = !value.operands.empty() &&
                                 value.operands.front().type.shape == TypeShape::String &&
                                 value.type.shape == TypeShape::String && !value.slice_has_max;
    if (value.operands.size() != expected || (value.slice_has_max && !value.slice_has_high) ||
        (!slice_sequence && !string_sequence) ||
        !sameType(value.operands.front().type, value.type) ||
        std::any_of(value.operands.begin() + 1, value.operands.end(),
                    [](const Operand &bound) { return bound.type.shape != TypeShape::Int; })) {
      return failure(VerificationErrorCode::InvalidType,
                     "reslice must preserve one exact slice type and use integer bounds", block, {},
                     source);
    }
    break;
  }
  case RvalueKind::CopyBytes:
    if (value.operands.size() != 2U || value.type.shape != TypeShape::Int ||
        value.operands[0].type.shape != TypeShape::Slice ||
        value.operands[0].type.element_shape != TypeShape::Int ||
        value.operands[0].type.element_integer_bits != 8U ||
        (value.operands[1].type.shape != TypeShape::String &&
         (value.operands[1].type.shape != TypeShape::Slice ||
          value.operands[1].type.element_shape != TypeShape::Int ||
          value.operands[1].type.element_integer_bits != 8U))) {
      return failure(VerificationErrorCode::InvalidType,
                     "byte copy requires a byte-slice destination and byte-slice/string source",
                     block, {}, source);
    }
    break;
  case RvalueKind::CopySlice: {
    const bool scalar_destination = value.operands.size() == 2U &&
                                    value.operands[0].type.shape == TypeShape::Slice &&
                                    value.operands[0].type.element_shape == TypeShape::Int &&
                                    (value.operands[0].type.element_integer_bits == 8U ||
                                     value.operands[0].type.element_integer_bits == 16U ||
                                     value.operands[0].type.element_integer_bits == 32U ||
                                     value.operands[0].type.element_integer_bits == 64U);
    const bool slice_source =
        scalar_destination && value.operands[1].type.shape == TypeShape::Slice &&
        value.operands[1].type.element_id == value.operands[0].type.element_id &&
        value.operands[1].type.element_shape == value.operands[0].type.element_shape &&
        value.operands[1].type.element_integer_bits ==
            value.operands[0].type.element_integer_bits &&
        value.operands[1].type.element_integer_signed ==
            value.operands[0].type.element_integer_signed;
    const bool string_source = scalar_destination &&
                               value.operands[1].type.shape == TypeShape::String &&
                               value.operands[0].type.element_integer_bits == 8U &&
                               !value.operands[0].type.element_integer_signed;
    if (value.type.shape != TypeShape::Int || (!slice_source && !string_source) ||
        !value.effects.contains(Effect::Read) || !value.effects.contains(Effect::Write)) {
      return failure(VerificationErrorCode::InvalidType,
                     "slice copy requires compatible scalar slices or a byte string source", block,
                     {}, source);
    }
    break;
  }
  case RvalueKind::Aggregate:
    if (value.type.shape != TypeShape::Aggregate || value.operands.empty() ||
        value.operands.size() != value.type.field_ids.size()) {
      return failure(VerificationErrorCode::InvalidOperand,
                     "aggregate rvalue requires one operand for every result field", block, {},
                     source);
    }
    for (std::size_t index = 0; index < value.operands.size(); ++index) {
      if (value.operands[index].type.id != value.type.field_ids[index] ||
          value.operands[index].type.shape != value.type.field_shapes[index]) {
        return failure(VerificationErrorCode::InvalidType,
                       "aggregate rvalue field does not match its declared result field", block, {},
                       source);
      }
    }
    break;
  case RvalueKind::Tuple:
    if (value.operands.empty()) {
      return failure(VerificationErrorCode::InvalidOperand,
                     "tuple rvalue requires at least one operand", block, {}, source);
    }
    break;
  }
  return VerificationResult::success(true);
}

bool hasEdge(const Terminator &terminator, EdgeKind kind) noexcept {
  return std::any_of(terminator.edges.begin(), terminator.edges.end(),
                     [kind](const Edge &edge) { return edge.kind == kind; });
}

bool containsEffects(EffectSet actual, EffectSet required) noexcept {
  return (actual.bits() & required.bits()) == required.bits();
}

std::string_view edgeKindName(EdgeKind kind) noexcept {
  switch (kind) {
  case EdgeKind::Normal:
    return "normal";
  case EdgeKind::True:
    return "true";
  case EdgeKind::False:
    return "false";
  case EdgeKind::Case:
    return "case";
  case EdgeKind::Default:
    return "default";
  case EdgeKind::Panic:
    return "panic";
  case EdgeKind::Cleanup:
    return "cleanup";
  }
  return "invalid";
}

std::string_view statementKindName(StatementKind kind) noexcept {
  switch (kind) {
  case StatementKind::StorageLive:
    return "StorageLive";
  case StatementKind::StorageDead:
    return "StorageDead";
  case StatementKind::Assign:
    return "Assign";
  case StatementKind::Evaluate:
    return "Evaluate";
  case StatementKind::DebugPrint:
    return "DebugPrint";
  case StatementKind::Nop:
    return "Nop";
  }
  return "Invalid";
}

std::string_view terminatorKindName(TerminatorKind kind) noexcept {
  switch (kind) {
  case TerminatorKind::Goto:
    return "Goto";
  case TerminatorKind::SwitchInt:
    return "SwitchInt";
  case TerminatorKind::Call:
    return "Call";
  case TerminatorKind::Runtime:
    return "Runtime";
  case TerminatorKind::Return:
    return "Return";
  case TerminatorKind::Panic:
    return "Panic";
  case TerminatorKind::Unreachable:
    return "Unreachable";
  }
  return "Invalid";
}

void hashType(std::uint64_t &hash, const TypeRef &type) noexcept {
  hashInteger(hash, type.id.value());
  hashInteger(hash, static_cast<std::uint8_t>(type.shape));
  hashInteger(hash, type.managed_reference);
  hashInteger(hash, type.integer_bits);
  hashInteger(hash, type.integer_signed);
  hashInteger(hash, type.element_id.value());
  hashInteger(hash, static_cast<std::uint8_t>(type.element_shape));
  hashInteger(hash, type.element_integer_bits);
  hashInteger(hash, type.element_integer_signed);
  hashInteger(hash, type.key_id.value());
  hashInteger(hash, static_cast<std::uint8_t>(type.key_shape));
  hashInteger(hash, type.key_integer_bits);
  hashInteger(hash, type.key_integer_signed);
  hashInteger(hash, type.array_length);
  for (std::size_t index = 0; index < type.field_ids.size(); ++index) {
    hashInteger(hash, type.field_ids[index].value());
    hashInteger(hash, static_cast<std::uint8_t>(type.field_shapes[index]));
  }
  if (!type.element_types.empty()) {
    hashInteger(hash, type.element_types.size());
    for (const TypeRef &element : type.element_types)
      hashType(hash, element);
  }
  if (!type.field_types.empty()) {
    hashInteger(hash, type.field_types.size());
    for (const TypeRef &field : type.field_types)
      hashType(hash, field);
  }
}

void hashConstant(std::uint64_t &hash, const Constant &constant) noexcept {
  hashInteger(hash, static_cast<std::uint8_t>(constant.kind));
  hashType(hash, constant.type);
  hashInteger(hash, static_cast<std::uint64_t>(constant.integer));
  hashInteger(hash, constant.boolean);
  hashString(hash, constant.string);
  hashInteger(hash, constant.elements.size());
  for (const Constant &element : constant.elements)
    hashConstant(hash, element);
}

void hashPlace(std::uint64_t &hash, const Place &place) noexcept {
  hashInteger(hash, static_cast<std::uint8_t>(place.kind));
  hashInteger(hash, place.kind == PlaceKind::Global ? place.global.value() : place.local.value());
  hashType(hash, place.type);
  for (const Projection &projection : place.projections) {
    hashInteger(hash, static_cast<std::uint8_t>(projection.kind));
    hashInteger(hash, projection.index);
    hashInteger(hash, projection.index_local.value());
    hashInteger(hash, static_cast<std::uint64_t>(projection.constant_index));
    hashInteger(hash, projection.index_is_constant);
    hashType(hash, projection.result_type);
    hashInteger(hash, projection.checked);
  }
}

void hashOperand(std::uint64_t &hash, const Operand &operand) noexcept {
  hashInteger(hash, static_cast<std::uint8_t>(operand.kind));
  hashType(hash, operand.type);
  if (operand.kind == OperandKind::Constant) {
    hashConstant(hash, operand.constant);
  } else {
    hashPlace(hash, operand.place);
  }
}

void hashRvalue(std::uint64_t &hash, const Rvalue &value) noexcept {
  hashInteger(hash, static_cast<std::uint8_t>(value.kind));
  hashType(hash, value.type);
  hashInteger(hash, static_cast<std::uint8_t>(value.unary));
  hashInteger(hash, static_cast<std::uint8_t>(value.binary));
  hashInteger(hash, value.effects.bits());
  hashInteger(hash, value.string_case_result);
  hashInteger(hash, value.string_default_result);
  hashInteger(hash, value.slice_has_low);
  hashInteger(hash, value.slice_has_high);
  hashInteger(hash, value.slice_has_max);
  for (const std::string &candidate : value.string_cases)
    hashString(hash, candidate);
  hashPlace(hash, value.address_source);
  for (const Operand &operand : value.operands) {
    hashOperand(hash, operand);
  }
}

} // namespace

std::string_view phaseName(Phase phase) noexcept {
  switch (phase) {
  case Phase::Built:
    return "built";
  case Phase::Analyzed:
    return "analyzed";
  case Phase::Optimized:
    return "optimized";
  }
  return "invalid";
}

Place Place::localPlace(LocalID local, TypeRef type) {
  Place result;
  result.local = local;
  result.type = type;
  return result;
}

Place Place::globalPlace(GlobalID global, TypeRef type) {
  Place result;
  result.kind = PlaceKind::Global;
  result.global = global;
  result.type = type;
  return result;
}

Place Place::discard(TypeRef type) {
  Place result;
  result.kind = PlaceKind::Discard;
  result.type = type;
  return result;
}

Constant Constant::integerValue(TypeRef type, std::int64_t value) {
  Constant result;
  result.kind = ConstantKind::Integer;
  result.type = type;
  result.integer = value;
  return result;
}

Constant Constant::booleanValue(TypeRef type, bool value) {
  Constant result;
  result.kind = ConstantKind::Boolean;
  result.type = type;
  result.boolean = value;
  return result;
}

Constant Constant::stringValue(TypeRef type, std::string value) {
  Constant result;
  result.kind = ConstantKind::String;
  result.type = type;
  result.string = std::move(value);
  return result;
}

Constant Constant::aggregateValue(TypeRef type, std::vector<Constant> elements) {
  Constant result;
  result.kind = ConstantKind::Aggregate;
  result.type = type;
  result.elements = std::move(elements);
  return result;
}

Constant Constant::nilValue(TypeRef type) {
  Constant result;
  result.kind = ConstantKind::Nil;
  result.type = type;
  return result;
}

Constant Constant::zeroValue(TypeRef type) {
  Constant result;
  result.kind = ConstantKind::Zero;
  result.type = type;
  return result;
}

Operand Operand::copy(Place place) {
  Operand result;
  result.kind = OperandKind::Copy;
  result.type = place.type;
  result.place = std::move(place);
  return result;
}

Operand Operand::move(Place place) {
  Operand result;
  result.kind = OperandKind::Move;
  result.type = place.type;
  result.place = std::move(place);
  return result;
}

Operand Operand::fromConstant(Constant constant) {
  Operand result;
  result.type = constant.type;
  result.constant = std::move(constant);
  return result;
}

std::string formatEffects(EffectSet effects) {
  const std::array<std::pair<Effect, std::string_view>, 11> names{{
      {Effect::Read, "Read"},
      {Effect::Write, "Write"},
      {Effect::Allocate, "Allocate"},
      {Effect::MayPanic, "MayPanic"},
      {Effect::MayBlock, "MayBlock"},
      {Effect::MaySafepoint, "MaySafepoint"},
      {Effect::Launch, "Launch"},
      {Effect::Synchronize, "Synchronize"},
      {Effect::Foreign, "Foreign"},
      {Effect::Volatile, "Volatile"},
      {Effect::Atomic, "Atomic"},
  }};
  std::ostringstream stream;
  stream << '[';
  bool first = true;
  for (const auto &[effect, name] : names) {
    if (effects.contains(effect)) {
      stream << (first ? "" : "|") << name;
      first = false;
    }
  }
  stream << ']';
  return stream.str();
}

Rvalue Rvalue::use(Operand operand) {
  Rvalue result;
  result.type = operand.type;
  result.operands.push_back(std::move(operand));
  return result;
}

Rvalue Rvalue::unaryValue(UnaryOperator operation, TypeRef result_type, Operand operand) {
  Rvalue result;
  result.kind = RvalueKind::Unary;
  result.type = result_type;
  result.unary = operation;
  result.operands.push_back(std::move(operand));
  return result;
}

Rvalue Rvalue::binaryValue(BinaryOperator operation, TypeRef result_type, Operand left,
                           Operand right) {
  Rvalue result;
  result.kind = RvalueKind::Binary;
  result.type = result_type;
  result.binary = operation;
  result.operands.push_back(std::move(left));
  result.operands.push_back(std::move(right));
  return result;
}

Rvalue Rvalue::convertValue(TypeRef result_type, Operand operand) {
  Rvalue result;
  result.kind = RvalueKind::Convert;
  result.type = result_type;
  result.operands.push_back(std::move(operand));
  return result;
}

Rvalue Rvalue::stringSwitchBool(TypeRef result_type, Operand operand,
                                std::vector<std::string> cases, bool case_result,
                                bool default_result) {
  Rvalue result;
  result.kind = RvalueKind::StringSwitchBool;
  result.type = result_type;
  result.operands.push_back(std::move(operand));
  result.string_cases = std::move(cases);
  result.string_case_result = case_result;
  result.string_default_result = default_result;
  return result;
}

Rvalue Rvalue::addressOf(TypeRef result_type, Place source) {
  Rvalue result;
  result.kind = RvalueKind::AddressOf;
  result.type = result_type;
  result.address_source = std::move(source);
  result.effects.insert(Effect::Read);
  return result;
}

Rvalue Rvalue::sliceFromArray(TypeRef result_type, Place source) {
  Rvalue result;
  result.kind = RvalueKind::SliceFromArray;
  result.type = result_type;
  result.address_source = std::move(source);
  result.effects.insert(Effect::Read);
  return result;
}

Statement Statement::storageLive(LocalID local, SourceInfoID source) {
  Statement result;
  result.kind = StatementKind::StorageLive;
  result.source = source;
  result.storage_local = local;
  return result;
}

Statement Statement::storageDead(LocalID local, SourceInfoID source) {
  Statement result;
  result.kind = StatementKind::StorageDead;
  result.source = source;
  result.storage_local = local;
  return result;
}

Statement Statement::assign(Place destination, Rvalue value, SourceInfoID source) {
  Statement result;
  result.kind = StatementKind::Assign;
  result.source = source;
  result.destination = std::move(destination);
  result.value = std::move(value);
  return result;
}

Statement Statement::evaluate(Rvalue value, SourceInfoID source) {
  Statement result;
  result.kind = StatementKind::Evaluate;
  result.source = source;
  result.value = std::move(value);
  return result;
}

Statement Statement::debugPrint(std::vector<Operand> arguments, bool newline, SourceInfoID source) {
  Statement result;
  result.kind = StatementKind::DebugPrint;
  result.source = source;
  result.arguments = std::move(arguments);
  result.print_newline = newline;
  return result;
}

std::string_view runtimeOpName(RuntimeOp operation) noexcept {
  switch (operation) {
  case RuntimeOp::Allocate:
    return "Allocate";
  case RuntimeOp::TypedCopy:
    return "TypedCopy";
  case RuntimeOp::MapLookup:
    return "MapLookup";
  case RuntimeOp::MapInsert:
    return "MapInsert";
  case RuntimeOp::MapIter:
    return "MapIter";
  case RuntimeOp::InterfaceBox:
    return "InterfaceBox";
  case RuntimeOp::InterfaceAssert:
    return "InterfaceAssert";
  case RuntimeOp::MakeClosure:
    return "MakeClosure";
  case RuntimeOp::IndirectCall:
    return "IndirectCall";
  case RuntimeOp::RegisterDefer:
    return "RegisterDefer";
  case RuntimeOp::RunDefers:
    return "RunDefers";
  case RuntimeOp::BeginPanic:
    return "BeginPanic";
  case RuntimeOp::Recover:
    return "Recover";
  case RuntimeOp::Spawn:
    return "Spawn";
  case RuntimeOp::ChannelSend:
    return "ChannelSend";
  case RuntimeOp::ChannelReceive:
    return "ChannelReceive";
  case RuntimeOp::ChannelClose:
    return "ChannelClose";
  case RuntimeOp::Select:
    return "Select";
  case RuntimeOp::SafepointPoll:
    return "SafepointPoll";
  case RuntimeOp::ForeignCall:
    return "ForeignCall";
  case RuntimeOp::RangeNext:
    return "RangeNext";
  case RuntimeOp::MapMake:
    return "MapMake";
  case RuntimeOp::MapLength:
    return "MapLength";
  case RuntimeOp::MapDelete:
    return "MapDelete";
  case RuntimeOp::MapClear:
    return "MapClear";
  case RuntimeOp::SliceClear:
    return "SliceClear";
  case RuntimeOp::ChannelMake:
    return "ChannelMake";
  case RuntimeOp::ChannelLength:
    return "ChannelLength";
  case RuntimeOp::ChannelCapacity:
    return "ChannelCapacity";
  case RuntimeOp::SliceCopy:
    return "SliceCopy";
  case RuntimeOp::MapRangeNext:
    return "MapRangeNext";
  case RuntimeOp::ChannelSelect:
    return "ChannelSelect";
  case RuntimeOp::ChannelMakeManaged:
    return "ChannelMakeManaged";
  case RuntimeOp::MapMakeManaged:
    return "MapMakeManaged";
  case RuntimeOp::MapMakeManagedHint:
    return "MapMakeManagedHint";
  }
  return "Invalid";
}

EffectSet requiredEffects(RuntimeOp operation) noexcept {
  const auto effects = [](std::initializer_list<Effect> values) {
    EffectSet result;
    for (Effect value : values) {
      result.insert(value);
    }
    return result;
  };
  switch (operation) {
  case RuntimeOp::Allocate:
  case RuntimeOp::MapMake:
  case RuntimeOp::MapMakeManaged:
  case RuntimeOp::MapMakeManagedHint:
  case RuntimeOp::ChannelMake:
  case RuntimeOp::ChannelMakeManaged:
    return effects({Effect::Allocate, Effect::MayPanic, Effect::MaySafepoint});
  case RuntimeOp::TypedCopy:
    return effects({Effect::Read, Effect::Write});
  case RuntimeOp::MapLookup:
  case RuntimeOp::MapIter:
  case RuntimeOp::MapRangeNext:
  case RuntimeOp::MapLength:
  case RuntimeOp::ChannelLength:
  case RuntimeOp::ChannelCapacity:
    return effects({Effect::Read, Effect::MayPanic});
  case RuntimeOp::MapInsert:
  case RuntimeOp::MapDelete:
  case RuntimeOp::MapClear:
  case RuntimeOp::SliceClear:
  case RuntimeOp::SliceCopy:
    return effects({Effect::Read, Effect::Write, Effect::MayPanic});
  case RuntimeOp::InterfaceBox:
  case RuntimeOp::MakeClosure:
    return effects({Effect::Read, Effect::Write, Effect::MayPanic, Effect::MaySafepoint});
  case RuntimeOp::InterfaceAssert:
  case RuntimeOp::IndirectCall:
  case RuntimeOp::RegisterDefer:
  case RuntimeOp::RunDefers:
    return effects({Effect::Read, Effect::Write, Effect::MayPanic, Effect::MaySafepoint});
  case RuntimeOp::BeginPanic:
    return effects({Effect::Read, Effect::Write, Effect::MayPanic});
  case RuntimeOp::Recover:
    return effects({Effect::Read, Effect::Write});
  case RuntimeOp::Spawn:
    return effects({Effect::Read, Effect::Write, Effect::Allocate, Effect::MayPanic,
                    Effect::MaySafepoint, Effect::Launch, Effect::Synchronize});
  case RuntimeOp::ChannelSend:
  case RuntimeOp::ChannelReceive:
  case RuntimeOp::ChannelClose:
  case RuntimeOp::Select:
  case RuntimeOp::ChannelSelect:
    return effects({Effect::Read, Effect::Write, Effect::MayPanic, Effect::MayBlock,
                    Effect::MaySafepoint, Effect::Synchronize});
  case RuntimeOp::SafepointPoll:
    return effects({Effect::MaySafepoint});
  case RuntimeOp::ForeignCall:
    return effects({Effect::Read, Effect::Write, Effect::Foreign, Effect::MaySafepoint});
  case RuntimeOp::RangeNext:
    return effects({Effect::Read, Effect::Write});
  }
  return {};
}

Terminator Terminator::goTo(BasicBlockID target, SourceInfoID source) {
  Terminator result;
  result.kind = TerminatorKind::Goto;
  result.source = source;
  result.edges.push_back(Edge{EdgeKind::Normal, target, 0});
  return result;
}

Terminator Terminator::returnValue(std::vector<Operand> values, SourceInfoID source) {
  Terminator result;
  result.kind = TerminatorKind::Return;
  result.source = source;
  result.arguments = std::move(values);
  return result;
}

const SourceInfo *Body::sourceInfo(SourceInfoID id) const noexcept {
  return !id.isValid() || id.value() > source_infos.size() ? nullptr
                                                           : &source_infos[id.value() - 1];
}

const GlobalDecl *Body::global(GlobalID id) const noexcept {
  return !id.isValid() || id.value() > globals.size() ? nullptr : &globals[id.value() - 1];
}

const LocalDecl *Body::local(LocalID id) const noexcept {
  return !id.isValid() || id.value() > locals.size() ? nullptr : &locals[id.value() - 1];
}

LocalDecl *Body::local(LocalID id) noexcept {
  return !id.isValid() || id.value() > locals.size() ? nullptr : &locals[id.value() - 1];
}

const BasicBlock *Body::block(BasicBlockID id) const noexcept {
  return !id.isValid() || id.value() > blocks.size() ? nullptr : &blocks[id.value() - 1];
}

BasicBlock *Body::block(BasicBlockID id) noexcept {
  return !id.isValid() || id.value() > blocks.size() ? nullptr : &blocks[id.value() - 1];
}

VerificationResult Verifier::verify(const Body &body) {
  if (!body.id.isValid() || body.stable_name.empty() || body.blocks.empty() ||
      body.block(body.entry) == nullptr ||
      (body.package_body && (body.source_name.empty() || (body.init_function && body.user_main))) ||
      (body.linkonce_odr && body.user_main)) {
    return failure(
        VerificationErrorCode::InvalidBodyIdentity,
        "MIR body requires an owner-qualified ID, stable name, source role, and entry block");
  }
  if (body.revision == 0) {
    return failure(VerificationErrorCode::InvalidRevision, "MIR body revision must be positive");
  }
  if (!body.recovery_result_locals.empty()) {
    std::vector<const LocalDecl *> abi_results;
    for (const LocalDecl &local : body.locals) {
      if (local.role == LocalRole::Return && local.type.shape != TypeShape::Void)
        abi_results.push_back(&local);
    }
    if (abi_results.size() != body.recovery_result_locals.size()) {
      return failure(VerificationErrorCode::InvalidBodyIdentity,
                     "MIR recovery continuation must cover every ABI result");
    }
    for (std::size_t index = 0; index < abi_results.size(); ++index) {
      const LocalDecl *recovery = body.local(body.recovery_result_locals[index]);
      if (recovery == nullptr || recovery->role != LocalRole::User ||
          recovery->type.id != abi_results[index]->type.id ||
          recovery->type.shape != abi_results[index]->type.shape) {
        return failure(VerificationErrorCode::InvalidBodyIdentity,
                       "MIR recovery result local must match its ABI result");
      }
    }
  }
  for (std::size_t index = 0; index < body.source_infos.size(); ++index) {
    const SourceInfo &source = body.source_infos[index];
    if (!source.id.isValid() || source.id.value() != index + 1 ||
        (source.origin == SourceOrigin::User && !source.span.isValid()) ||
        (source.origin != SourceOrigin::User && source.reason.empty()) ||
        (source.parent.isValid() && source.parent.value() >= source.id.value())) {
      return failure(VerificationErrorCode::InvalidSource,
                     "MIR source identities and synthetic provenance must be complete", {}, {},
                     source.id);
    }
  }
  for (std::size_t index = 0; index < body.globals.size(); ++index) {
    const GlobalDecl &global = body.globals[index];
    if (!global.id.isValid() || global.id.value() != index + 1 || !validType(global.type) ||
        body.sourceInfo(global.source) == nullptr || global.name.empty() ||
        (global.imported ? global.initializer.kind != ConstantKind::Invalid
                         : (!validConstant(global.initializer) ||
                            !sameType(global.type, global.initializer.type)))) {
      return failure(VerificationErrorCode::InvalidLocal,
                     "MIR globals must be dense, typed, named, initialized, and source-backed", {},
                     {}, global.source);
    }
  }
  for (std::size_t index = 0; index < body.locals.size(); ++index) {
    const LocalDecl &local = body.locals[index];
    if (!local.id.isValid() || local.id.value() != index + 1 || local.name.empty() ||
        body.sourceInfo(local.source) == nullptr) {
      return failure(VerificationErrorCode::InvalidLocal,
                     "MIR locals must be dense, named, and source-backed", {}, local.id,
                     local.source);
    }
    if (!validType(local.type, local.role == LocalRole::Return)) {
      return failure(VerificationErrorCode::InvalidType, "MIR local has an invalid TypeID", {},
                     local.id, local.source);
    }
    if (local.type.managed_reference && local.pointer_shape != PointerShape::Managed) {
      return failure(VerificationErrorCode::InvalidLocal,
                     "managed-reference MIR local must publish a direct root shape", {}, local.id,
                     local.source);
    }
    if (local.pointer_shape == PointerShape::Interior &&
        (body.local(local.interior_base) == nullptr || local.interior_base == local.id)) {
      return failure(VerificationErrorCode::MissingInteriorBase,
                     "interior managed pointer requires a distinct base local", {}, local.id,
                     local.source);
    }
  }
  if (body.locals.empty() || body.locals.front().role != LocalRole::Return) {
    return failure(VerificationErrorCode::InvalidLocal,
                   "MIR local %1 must be the abstract return place");
  }
  for (std::size_t index = 0; index < body.blocks.size(); ++index) {
    const BasicBlock &block = body.blocks[index];
    if (!block.id.isValid() || block.id.value() != index + 1 ||
        body.sourceInfo(block.source) == nullptr ||
        body.sourceInfo(block.terminator.source) == nullptr) {
      return failure(VerificationErrorCode::InvalidBodyIdentity,
                     "MIR blocks must be dense and source-backed", block.id, {}, block.source);
    }
    for (const Statement &statement : block.statements) {
      if (body.sourceInfo(statement.source) == nullptr) {
        return failure(VerificationErrorCode::InvalidSource,
                       "MIR statement has dangling source info", block.id, {}, statement.source);
      }
      if (statement.kind == StatementKind::StorageLive ||
          statement.kind == StatementKind::StorageDead) {
        const LocalDecl *storage = body.local(statement.storage_local);
        if (storage == nullptr || storage->role == LocalRole::Parameter ||
            storage->role == LocalRole::Return) {
          return failure(VerificationErrorCode::InvalidStatement,
                         "StorageLive/Dead requires a non-parameter storage local", block.id,
                         statement.storage_local, statement.source);
        }
      } else if (statement.kind == StatementKind::Assign) {
        auto place = verifyPlace(body, statement.destination, block.id, statement.source, true);
        if (!place) {
          return place;
        }
        auto value = verifyRvalue(body, statement.value, block.id, statement.source);
        if (!value) {
          return value;
        }
        if (!sameType(statement.destination.type, statement.value.type)) {
          return failure(
              VerificationErrorCode::InvalidType,
              "MIR assignment destination and rvalue types differ (destination=" +
                  std::to_string(statement.destination.type.id.value()) + "/" +
                  std::to_string(static_cast<unsigned>(statement.destination.type.shape)) +
                  ", value=" + std::to_string(statement.value.type.id.value()) + "/" +
                  std::to_string(static_cast<unsigned>(statement.value.type.shape)) + ")",
              block.id, statement.destination.local, statement.source);
        }
      } else if (statement.kind == StatementKind::Evaluate) {
        auto value = verifyRvalue(body, statement.value, block.id, statement.source);
        if (!value) {
          return value;
        }
      } else if (statement.kind == StatementKind::DebugPrint) {
        if (statement.arguments.size() > 1024U ||
            (statement.arguments.empty() && !statement.print_newline)) {
          return failure(VerificationErrorCode::InvalidStatement,
                         "DebugPrint requires bounded arguments or a newline", block.id, {},
                         statement.source);
        }
        for (const Operand &argument : statement.arguments) {
          auto checked = verifyOperand(body, argument, block.id, statement.source);
          if (!checked)
            return checked;
          const bool supported = argument.type.shape == TypeShape::Bool ||
                                 argument.type.shape == TypeShape::Int ||
                                 argument.type.shape == TypeShape::String ||
                                 argument.type.shape == TypeShape::Pointer ||
                                 argument.type.shape == TypeShape::UnsafePointer;
          if (!supported) {
            return failure(VerificationErrorCode::InvalidType,
                           "DebugPrint argument has no v1 scalar encoding", block.id, {},
                           statement.source);
          }
        }
      }
    }

    const Terminator &terminator = block.terminator;
    for (const Operand &operand : terminator.arguments) {
      auto checked = verifyOperand(body, operand, block.id, terminator.source);
      if (!checked) {
        return checked;
      }
    }
    for (const Place &destination : terminator.destinations) {
      auto checked = verifyPlace(body, destination, block.id, terminator.source, true);
      if (!checked) {
        return checked;
      }
    }
    if ((!terminator.select_cases.empty() || terminator.select_has_default) &&
        (terminator.kind != TerminatorKind::Runtime ||
         terminator.runtime_op != RuntimeOp::ChannelSelect)) {
      return failure(VerificationErrorCode::InvalidTerminator,
                     "typed select metadata is only legal on the ChannelSelect runtime operation",
                     block.id, {}, terminator.source);
    }
    for (const SelectCase &select_case : terminator.select_cases) {
      auto checked_channel = verifyOperand(body, select_case.channel, block.id, terminator.source);
      if (!checked_channel)
        return checked_channel;
      if (select_case.operation == SelectCaseOperation::Send) {
        auto checked_value =
            verifyOperand(body, select_case.send_value, block.id, terminator.source);
        if (!checked_value)
          return checked_value;
      } else {
        auto checked_value =
            verifyPlace(body, select_case.receive_value, block.id, terminator.source, false);
        if (!checked_value)
          return checked_value;
        auto checked_ok =
            verifyPlace(body, select_case.receive_ok, block.id, terminator.source, false);
        if (!checked_ok)
          return checked_ok;
      }
    }
    std::unordered_set<std::uint64_t> edge_slots;
    for (const Edge &edge : terminator.edges) {
      if (body.block(edge.target) == nullptr) {
        return failure(VerificationErrorCode::InvalidEdge,
                       "MIR terminator has an edge outside its body", block.id, {},
                       terminator.source);
      }
      const std::uint64_t slot = (static_cast<std::uint64_t>(edge.kind) << 32U) | edge.case_index;
      if (!edge_slots.insert(slot).second) {
        return failure(VerificationErrorCode::InvalidEdge,
                       "MIR terminator edge slots must be unique", block.id, {}, terminator.source);
      }
    }
    switch (terminator.kind) {
    case TerminatorKind::Goto:
      if (terminator.edges.size() != 1 || terminator.edges[0].kind != EdgeKind::Normal) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "Goto requires one normal successor", block.id, {}, terminator.source);
      }
      break;
    case TerminatorKind::SwitchInt: {
      auto checked = verifyOperand(body, terminator.condition, block.id, terminator.source);
      if (!checked) {
        return checked;
      }
      if ((terminator.condition.type.shape != TypeShape::Bool &&
           terminator.condition.type.shape != TypeShape::Int) ||
          terminator.edges.size() != terminator.switch_values.size() + 1) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "SwitchInt requires int/bool condition, case edges, and one default",
                       block.id, {}, terminator.source);
      }
      break;
    }
    case TerminatorKind::Call:
      if (terminator.callee.empty() || !hasEdge(terminator, EdgeKind::Normal) ||
          (terminator.effects.contains(Effect::MayPanic) != hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "Call requires a callee, normal edge, and effect-consistent panic edge",
                       block.id, {}, terminator.source);
      }
      break;
    case TerminatorKind::Runtime:
      if (terminator.runtime_version !=
              (terminator.runtime_op == RuntimeOp::MapRangeNext ||
                       terminator.runtime_op == RuntimeOp::ChannelMakeManaged ||
                       terminator.runtime_op == RuntimeOp::MapMakeManaged
                   ? 2U
               : terminator.runtime_op == RuntimeOp::MapMakeManagedHint ? 3U
                                                                        : 1U) ||
          !containsEffects(terminator.effects, requiredEffects(terminator.runtime_op)) ||
          (!hasEdge(terminator, EdgeKind::Normal) && terminator.runtime_op != RuntimeOp::Select &&
           terminator.runtime_op != RuntimeOp::ChannelSelect &&
           terminator.runtime_op != RuntimeOp::RangeNext &&
           terminator.runtime_op != RuntimeOp::BeginPanic)) {
        return failure(VerificationErrorCode::InvalidEffect,
                       "runtime operation version/effect/successor contract is incomplete",
                       block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::Select && !hasEdge(terminator, EdgeKind::Case) &&
          !hasEdge(terminator, EdgeKind::Default)) {
        return failure(VerificationErrorCode::InvalidEdge,
                       "Select requires at least one case/default successor", block.id, {},
                       terminator.source);
      }
      if (terminator.effects.contains(Effect::MayPanic) && !hasEdge(terminator, EdgeKind::Panic)) {
        return failure(VerificationErrorCode::InvalidEdge,
                       "may-panic runtime operation requires an explicit panic edge", block.id, {},
                       terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::ChannelSelect) {
        const auto channel_shell = [](const TypeRef &type) noexcept {
          return type.shape == TypeShape::Pointer && type.element_id.isValid() &&
                 type.element_shape != TypeShape::Invalid && type.element_shape != TypeShape::Void;
        };
        const auto empty_place = [](const Place &place) noexcept {
          return !place.type.id.isValid() && place.type.shape == TypeShape::Invalid &&
                 !place.local.isValid() && !place.global.isValid() && place.projections.empty();
        };
        const auto empty_operand = [](const Operand &operand) noexcept {
          return !operand.type.id.isValid() && operand.type.shape == TypeShape::Invalid &&
                 operand.constant.kind == ConstantKind::Invalid && !operand.place.local.isValid() &&
                 !operand.place.global.isValid() && operand.place.projections.empty();
        };
        bool valid_select = terminator.arguments.empty() &&
                            terminator.select_cases.size() <= 65536U &&
                            terminator.destinations.size() == 2U &&
                            terminator.destinations[0].kind == PlaceKind::Local &&
                            terminator.destinations[0].type.shape == TypeShape::Int &&
                            terminator.destinations[0].type.integer_bits == 64U &&
                            terminator.destinations[1].kind == PlaceKind::Local &&
                            terminator.destinations[1].type.shape == TypeShape::Int;
        std::vector<bool> case_edges(terminator.select_cases.size(), false);
        bool default_edge = false;
        bool panic_edge = false;
        for (const Edge &edge : terminator.edges) {
          if (edge.kind == EdgeKind::Case && edge.case_index < case_edges.size() &&
              !case_edges[edge.case_index]) {
            case_edges[edge.case_index] = true;
          } else if (edge.kind == EdgeKind::Default && !default_edge) {
            default_edge = true;
          } else if (edge.kind == EdgeKind::Panic && !panic_edge) {
            panic_edge = true;
          } else {
            valid_select = false;
          }
        }
        valid_select = valid_select &&
                       std::all_of(case_edges.begin(), case_edges.end(),
                                   [](bool present) { return present; }) &&
                       default_edge == terminator.select_has_default && panic_edge;
        for (const SelectCase &select_case : terminator.select_cases) {
          valid_select = valid_select && channel_shell(select_case.channel.type);
          if (select_case.operation == SelectCaseOperation::Send) {
            valid_select = valid_select && select_case.send_value.kind != OperandKind::Constant &&
                           select_case.send_value.type.id == select_case.channel.type.element_id &&
                           empty_place(select_case.receive_value) &&
                           empty_place(select_case.receive_ok);
          } else {
            valid_select =
                valid_select && empty_operand(select_case.send_value) &&
                select_case.receive_value.type.id == select_case.channel.type.element_id &&
                select_case.receive_ok.type.shape == TypeShape::Bool;
          }
        }
        if (!valid_select) {
          return failure(
              VerificationErrorCode::InvalidTerminator,
              "typed Select requires exact case metadata, chosen/status destinations, and "
              "Case/Default/Panic edges",
              block.id, {}, terminator.source);
        }
      }
      if (terminator.runtime_op == RuntimeOp::InterfaceBox &&
          (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
           (terminator.arguments.front().type.shape != TypeShape::Bool &&
            terminator.arguments.front().type.shape != TypeShape::Int &&
            terminator.arguments.front().type.shape != TypeShape::Pointer) ||
           (terminator.arguments.front().type.shape == TypeShape::Pointer &&
            terminator.runtime_type_identity.empty()) ||
           (terminator.destinations.front().kind != PlaceKind::Local &&
            terminator.destinations.front().kind != PlaceKind::Global) ||
           terminator.destinations.front().type.shape != TypeShape::Interface ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "InterfaceBox requires one supported addressable argument, one interface "
                       "place, and normal/panic edges",
                       block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::RegisterDefer) {
        const bool supported_captures = std::all_of(
            terminator.arguments.begin(), terminator.arguments.end(), [](const Operand &argument) {
              return argument.kind != OperandKind::Constant && argument.place.projections.empty() &&
                     (argument.place.kind == PlaceKind::Local ||
                      argument.place.kind == PlaceKind::Global) &&
                     (argument.type.shape == TypeShape::Bool ||
                      argument.type.shape == TypeShape::Int ||
                      argument.type.shape == TypeShape::String ||
                      argument.type.shape == TypeShape::Pointer ||
                      argument.type.shape == TypeShape::UnsafePointer ||
                      argument.type.shape == TypeShape::Interface);
            });
        if (terminator.callee.empty() || !terminator.destinations.empty() || !supported_captures ||
            terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
            !hasEdge(terminator, EdgeKind::Panic)) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "RegisterDefer requires a direct callee, supported addressable captures, "
                         "and normal/panic edges",
                         block.id, {}, terminator.source);
        }
      }
      if (terminator.runtime_op == RuntimeOp::RunDefers &&
          (!terminator.arguments.empty() || !terminator.destinations.empty() ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "RunDefers requires no operands and normal/panic edges", block.id, {},
                       terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::Recover &&
          (!terminator.arguments.empty() || terminator.destinations.size() != 1U ||
           (terminator.destinations.front().kind != PlaceKind::Local &&
            terminator.destinations.front().kind != PlaceKind::Global) ||
           !terminator.destinations.front().projections.empty() ||
           terminator.destinations.front().type.shape != TypeShape::Interface ||
           terminator.edges.size() != 1U || !hasEdge(terminator, EdgeKind::Normal))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "Recover requires one interface destination and one normal edge", block.id,
                       {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::Allocate) {
        bool valid_allocation =
            (terminator.arguments.size() == 1U || terminator.arguments.size() == 2U) &&
            terminator.destinations.size() == 1U &&
            std::all_of(
                terminator.arguments.begin(), terminator.arguments.end(),
                [](const Operand &argument) { return argument.type.shape == TypeShape::Int; }) &&
            terminator.destinations.front().kind == PlaceKind::Local &&
            terminator.edges.size() == 2U && hasEdge(terminator, EdgeKind::Normal) &&
            hasEdge(terminator, EdgeKind::Panic);
        if (valid_allocation) {
          const TypeRef &destination = terminator.destinations.front().type;
          // The local TypeRef has already passed recursive validation above;
          // every representable slice element shape uses the same typed heap
          // allocation contract here.
          const bool supported_slice = destination.shape == TypeShape::Slice;
          const bool supported_object =
              destination.shape == TypeShape::Pointer && destination.element_types.size() == 1U &&
              destination.element_types.front().id == destination.element_id &&
              destination.element_types.front().shape == destination.element_shape &&
              terminator.arguments.size() == 1U &&
              terminator.arguments.front().kind == OperandKind::Constant &&
              terminator.arguments.front().constant.kind == ConstantKind::Integer &&
              terminator.arguments.front().constant.integer == 1;
          valid_allocation = supported_slice || supported_object;
        }
        if (!valid_allocation) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "Allocate requires a checked supported slice or exact pointer object, "
                         "integer count, and normal/panic edges",
                         block.id, {}, terminator.source);
        }
      }
      if (terminator.runtime_op == RuntimeOp::TypedCopy &&
          (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
           terminator.arguments.front().kind == OperandKind::Constant ||
           !sameType(terminator.arguments.front().type, terminator.destinations.front().type) ||
           (terminator.destinations.front().kind != PlaceKind::Local &&
            terminator.destinations.front().kind != PlaceKind::Global) ||
           terminator.edges.size() != 1U || !hasEdge(terminator, EdgeKind::Normal) ||
           hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "TypedCopy requires one addressable typed value, one exact destination, and "
                       "one normal edge",
                       block.id, {}, terminator.source);
      }
      if ((terminator.runtime_op == RuntimeOp::MapMake ||
           terminator.runtime_op == RuntimeOp::MapMakeManaged) &&
          (!terminator.arguments.empty() || terminator.destinations.size() != 1U ||
           terminator.destinations.front().kind != PlaceKind::Local ||
           terminator.destinations.front().type.shape != TypeShape::Map ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "MapMake requires one scalar-map destination and normal/panic edges",
                       block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapMakeManagedHint &&
          (terminator.arguments.size() != 1U ||
           terminator.arguments.front().type.shape != TypeShape::Int ||
           terminator.destinations.size() != 1U ||
           terminator.destinations.front().kind != PlaceKind::Local ||
           terminator.destinations.front().type.shape != TypeShape::Map ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "MapMakeManagedHint requires one integer hint, one map destination, and "
                       "normal/panic edges",
                       block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapMakeManaged &&
          !terminator.destinations.front().type.managed_reference) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "MapMakeManaged requires a managed map destination", block.id, {},
                       terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapMakeManagedHint &&
          !terminator.destinations.front().type.managed_reference) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "MapMakeManagedHint requires a managed map destination", block.id, {},
                       terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapLookup &&
          (terminator.arguments.size() != 2U || terminator.destinations.size() != 2U ||
           terminator.arguments[0].type.shape != TypeShape::Map ||
           terminator.arguments[1].kind == OperandKind::Constant ||
           terminator.arguments[1].type.id != terminator.arguments[0].type.key_id ||
           terminator.destinations[0].type.id != terminator.arguments[0].type.element_id ||
           terminator.destinations[1].type.shape != TypeShape::Bool ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(
            VerificationErrorCode::InvalidTerminator,
            "MapLookup requires map/key operands, value/ok destinations, and normal/panic edges",
            block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapInsert &&
          (terminator.arguments.size() != 3U || !terminator.destinations.empty() ||
           terminator.arguments[0].type.shape != TypeShape::Map ||
           terminator.arguments[1].kind == OperandKind::Constant ||
           terminator.arguments[2].kind == OperandKind::Constant ||
           terminator.arguments[1].type.id != terminator.arguments[0].type.key_id ||
           terminator.arguments[2].type.id != terminator.arguments[0].type.element_id ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(
            VerificationErrorCode::InvalidTerminator,
            "MapInsert requires addressable map/key/value operands and normal/panic edges",
            block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapLength &&
          (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
           terminator.arguments[0].type.shape != TypeShape::Map ||
           terminator.destinations[0].kind != PlaceKind::Local ||
           terminator.destinations[0].type.shape != TypeShape::Int ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(
            VerificationErrorCode::InvalidTerminator,
            "MapLength requires one map, one integer destination, and normal/panic edges", block.id,
            {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapDelete &&
          (terminator.arguments.size() != 2U || !terminator.destinations.empty() ||
           terminator.arguments[0].type.shape != TypeShape::Map ||
           terminator.arguments[1].kind == OperandKind::Constant ||
           terminator.arguments[1].type.id != terminator.arguments[0].type.key_id ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "MapDelete requires one map/addressable key and normal/panic edges",
                       block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapClear &&
          (terminator.arguments.size() != 1U || !terminator.destinations.empty() ||
           terminator.arguments[0].type.shape != TypeShape::Map || terminator.edges.size() != 2U ||
           !hasEdge(terminator, EdgeKind::Normal) || !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "MapClear requires one map and normal/panic edges", block.id, {},
                       terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::MapRangeNext &&
          (terminator.arguments.size() != 1U || terminator.destinations.size() != 4U ||
           terminator.arguments[0].type.shape != TypeShape::Map ||
           terminator.destinations[0].kind != PlaceKind::Local ||
           terminator.destinations[0].type.shape != TypeShape::Int ||
           terminator.destinations[1].kind != PlaceKind::Local ||
           terminator.destinations[1].type.id != terminator.arguments[0].type.key_id ||
           terminator.destinations[2].kind != PlaceKind::Local ||
           terminator.destinations[2].type.id != terminator.arguments[0].type.element_id ||
           terminator.destinations[3].kind != PlaceKind::Local ||
           terminator.destinations[3].type.shape != TypeShape::Bool ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "MapRangeNext requires one map, exact cursor/key/value/valid destinations, "
                       "and normal/panic edges",
                       block.id, {}, terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::SliceClear &&
          (terminator.arguments.size() != 1U || !terminator.destinations.empty() ||
           terminator.arguments[0].type.shape != TypeShape::Slice ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "SliceClear requires one slice and normal/panic edges", block.id, {},
                       terminator.source);
      }
      if (terminator.runtime_op == RuntimeOp::SliceCopy &&
          (terminator.arguments.size() != 2U || terminator.destinations.size() != 1U ||
           terminator.arguments[0].type.shape != TypeShape::Slice ||
           !sameType(terminator.arguments[0].type, terminator.arguments[1].type) ||
           terminator.destinations[0].kind != PlaceKind::Local ||
           terminator.destinations[0].type.shape != TypeShape::Int ||
           terminator.edges.size() != 2U || !hasEdge(terminator, EdgeKind::Normal) ||
           !hasEdge(terminator, EdgeKind::Panic))) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "SliceCopy requires two exact slices, one integer result, and "
                       "normal/panic edges",
                       block.id, {}, terminator.source);
      }
      {
        const auto channelShell = [](const TypeRef &type) noexcept {
          return type.shape == TypeShape::Pointer && type.element_id.isValid() &&
                 type.element_shape != TypeShape::Invalid && type.element_shape != TypeShape::Void;
        };
        const auto channelEdges = [](const Terminator &candidate) noexcept {
          return candidate.edges.size() == 2U && hasEdge(candidate, EdgeKind::Normal) &&
                 hasEdge(candidate, EdgeKind::Panic);
        };
        if ((terminator.runtime_op == RuntimeOp::ChannelMake ||
             terminator.runtime_op == RuntimeOp::ChannelMakeManaged) &&
            (terminator.arguments.size() != 1U ||
             terminator.arguments.front().type.shape != TypeShape::Int ||
             terminator.destinations.size() != 2U ||
             terminator.destinations[0].kind != PlaceKind::Local ||
             !channelShell(terminator.destinations[0].type) ||
             terminator.destinations[1].kind != PlaceKind::Local ||
             terminator.destinations[1].type.shape != TypeShape::Int ||
             !channelEdges(terminator))) {
          return failure(
              VerificationErrorCode::InvalidTerminator,
              "ChannelMake requires capacity, channel/status destinations, and normal/panic edges",
              block.id, {}, terminator.source);
        }
        if (terminator.runtime_op == RuntimeOp::ChannelMakeManaged &&
            !terminator.destinations[0].type.managed_reference) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "ChannelMakeManaged requires a managed channel destination", block.id, {},
                         terminator.source);
        }
        if ((terminator.runtime_op == RuntimeOp::ChannelLength ||
             terminator.runtime_op == RuntimeOp::ChannelCapacity) &&
            (terminator.arguments.size() != 1U || !channelShell(terminator.arguments[0].type) ||
             terminator.destinations.size() != 2U ||
             terminator.destinations[0].kind != PlaceKind::Local ||
             terminator.destinations[0].type.shape != TypeShape::Int ||
             terminator.destinations[1].kind != PlaceKind::Local ||
             terminator.destinations[1].type.shape != TypeShape::Int ||
             !channelEdges(terminator))) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "ChannelLength/Capacity require channel, integer/status destinations, and "
                         "normal/panic edges",
                         block.id, {}, terminator.source);
        }
        if (terminator.runtime_op == RuntimeOp::ChannelSend &&
            (terminator.arguments.size() != 2U || !channelShell(terminator.arguments[0].type) ||
             terminator.arguments[1].kind == OperandKind::Constant ||
             terminator.arguments[1].type.id != terminator.arguments[0].type.element_id ||
             terminator.destinations.size() != 1U ||
             terminator.destinations[0].kind != PlaceKind::Local ||
             terminator.destinations[0].type.shape != TypeShape::Int ||
             !channelEdges(terminator))) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "ChannelSend requires channel/addressable value, status destination, and "
                         "normal/panic edges",
                         block.id, {}, terminator.source);
        }
        if (terminator.runtime_op == RuntimeOp::ChannelReceive &&
            (terminator.arguments.size() != 1U || !channelShell(terminator.arguments[0].type) ||
             terminator.destinations.size() != 3U ||
             terminator.destinations[0].kind != PlaceKind::Local ||
             terminator.destinations[0].type.id != terminator.arguments[0].type.element_id ||
             terminator.destinations[1].kind != PlaceKind::Local ||
             terminator.destinations[1].type.shape != TypeShape::Bool ||
             terminator.destinations[2].kind != PlaceKind::Local ||
             terminator.destinations[2].type.shape != TypeShape::Int ||
             !channelEdges(terminator))) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "ChannelReceive requires channel, value/ok/status destinations, and "
                         "normal/panic edges",
                         block.id, {}, terminator.source);
        }
        if (terminator.runtime_op == RuntimeOp::ChannelClose &&
            (terminator.arguments.size() != 1U || !channelShell(terminator.arguments[0].type) ||
             terminator.destinations.size() != 1U ||
             terminator.destinations[0].kind != PlaceKind::Local ||
             terminator.destinations[0].type.shape != TypeShape::Int ||
             !channelEdges(terminator))) {
          return failure(
              VerificationErrorCode::InvalidTerminator,
              "ChannelClose requires channel, status destination, and normal/panic edges", block.id,
              {}, terminator.source);
        }
      }
      break;
    case TerminatorKind::Return:
      if (!terminator.edges.empty() || !terminator.effects.empty()) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "Return cannot have CFG successors or effects", block.id, {},
                       terminator.source);
      }
      {
        std::vector<TypeRef> result_types;
        for (const LocalDecl &local : body.locals) {
          if (local.role == LocalRole::Return && local.type.shape != TypeShape::Void)
            result_types.push_back(local.type);
        }
        if (terminator.arguments.size() != result_types.size()) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "Return operand arity must match the function result ABI", block.id, {},
                         terminator.source);
        }
        for (std::size_t result = 0; result < result_types.size(); ++result) {
          if (!sameType(terminator.arguments[result].type, result_types[result])) {
            return failure(VerificationErrorCode::InvalidType,
                           "Return operand type must match the function result ABI at index " +
                               std::to_string(result) + " (operand=" +
                               std::to_string(terminator.arguments[result].type.id.value()) +
                               ", result=" + std::to_string(result_types[result].id.value()) + ")",
                           block.id, {}, terminator.source);
          }
        }
      }
      break;
    case TerminatorKind::Panic:
      if (!terminator.effects.contains(Effect::MayPanic)) {
        return failure(VerificationErrorCode::InvalidEffect, "Panic terminator must carry MayPanic",
                       block.id, {}, terminator.source);
      }
      if (terminator.arguments.size() > 1U || !terminator.destinations.empty() ||
          !terminator.edges.empty()) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "Panic accepts at most one payload and has no destination/successor",
                       block.id, {}, terminator.source);
      }
      if (!terminator.arguments.empty()) {
        const TypeShape shape = terminator.arguments.front().type.shape;
        if (shape != TypeShape::Bool && shape != TypeShape::Int && shape != TypeShape::String &&
            shape != TypeShape::Pointer && shape != TypeShape::UnsafePointer &&
            shape != TypeShape::Interface) {
          return failure(VerificationErrorCode::InvalidType,
                         "Panic payload has no production interface representation", block.id, {},
                         terminator.source);
        }
        if (shape == TypeShape::Pointer && terminator.runtime_type_identity.empty()) {
          return failure(VerificationErrorCode::InvalidTerminator,
                         "Panic pointer payload requires persistent concrete type identity",
                         block.id, {}, terminator.source);
        }
      }
      break;
    case TerminatorKind::Unreachable:
      if (!terminator.edges.empty()) {
        return failure(VerificationErrorCode::InvalidTerminator,
                       "Unreachable cannot have successors", block.id, {}, terminator.source);
      }
      if (body.phase == Phase::Optimized) {
        return failure(VerificationErrorCode::InvalidPhase,
                       "optimized MIR cannot retain an Unreachable terminator", block.id, {},
                       terminator.source);
      }
      break;
    }
  }
  return VerificationResult::success(true);
}

BodyBuilder::BodyBuilder(hir::typed::BodyID id, std::string stable_name, Phase phase) {
  body_.id = id;
  body_.stable_name = std::move(stable_name);
  body_.phase = phase;
}

SourceInfoID BodyBuilder::addSource(SourceSpan span, SourceOrigin origin, std::string reason,
                                    SourceInfoID parent) {
  SourceInfo source;
  source.id = SourceInfoID(static_cast<std::uint32_t>(body_.source_infos.size() + 1));
  source.span = span;
  source.origin = origin;
  source.parent = parent;
  source.reason = std::move(reason);
  body_.source_infos.push_back(std::move(source));
  return body_.source_infos.back().id;
}

GlobalID BodyBuilder::addGlobal(TypeRef type, std::string name, Constant initializer,
                                SourceInfoID source) {
  GlobalDecl global;
  global.id = GlobalID(static_cast<std::uint32_t>(body_.globals.size() + 1));
  global.type = type;
  global.source = source;
  global.name = std::move(name);
  global.initializer = std::move(initializer);
  body_.globals.push_back(std::move(global));
  return body_.globals.back().id;
}

GlobalID BodyBuilder::addImportedGlobal(TypeRef type, std::string name, SourceInfoID source) {
  GlobalDecl global;
  global.id = GlobalID(static_cast<std::uint32_t>(body_.globals.size() + 1));
  global.type = type;
  global.source = source;
  global.name = std::move(name);
  global.imported = true;
  body_.globals.push_back(std::move(global));
  return body_.globals.back().id;
}

LocalID BodyBuilder::addLocal(TypeRef type, LocalRole role, std::string name, SourceInfoID source,
                              PointerShape pointer, LocalID interior_base) {
  LocalDecl local;
  local.id = LocalID(static_cast<std::uint32_t>(body_.locals.size() + 1));
  local.type = type;
  local.role = role;
  local.pointer_shape = type.managed_reference
                            ? PointerShape::Managed
                            : (pointer == PointerShape::None && containsEmbeddedManagedRoot(type)
                                   ? PointerShape::Aggregate
                                   : pointer);
  local.source = source;
  local.name = std::move(name);
  local.interior_base = interior_base;
  body_.locals.push_back(std::move(local));
  return body_.locals.back().id;
}

BasicBlockID BodyBuilder::addBlock(SourceInfoID source) {
  BasicBlock block;
  block.id = BasicBlockID(static_cast<std::uint32_t>(body_.blocks.size() + 1));
  block.source = source;
  block.terminator.source = source;
  body_.blocks.push_back(std::move(block));
  if (!body_.entry.isValid()) {
    body_.entry = body_.blocks.back().id;
  }
  return body_.blocks.back().id;
}

void BodyBuilder::append(BasicBlockID block, Statement statement) {
  if (BasicBlock *target = body_.block(block)) {
    target->statements.push_back(std::move(statement));
  }
}

void BodyBuilder::terminate(BasicBlockID block, Terminator terminator) {
  if (BasicBlock *target = body_.block(block)) {
    target->terminator = std::move(terminator);
  }
}

BuildResult BodyBuilder::finish() {
  auto verified = Verifier::verify(body_);
  if (!verified) {
    return BuildResult::failure(std::move(verified).error());
  }
  return BuildResult::success(std::move(body_));
}

std::uint64_t semanticHash(const Body &body) noexcept {
  std::uint64_t hash = kFNVOffset;
  hashInteger(hash, static_cast<std::uint8_t>(body.phase));
  hashString(hash, body.stable_name);
  if (body.package_body) {
    hashInteger(hash, body.init_function);
    hashInteger(hash, body.user_main);
    hashInteger(hash, body.language_frame_managed);
    for (LocalID local : body.recovery_result_locals)
      hashInteger(hash, local.value());
  }
  if (body.linkonce_odr) {
    hashInteger(hash, true);
  }
  for (const GlobalDecl &global : body.globals) {
    hashType(hash, global.type);
    hashString(hash, global.name);
    hashConstant(hash, global.initializer);
    hashInteger(hash, global.imported);
  }
  for (const LocalDecl &local : body.locals) {
    hashType(hash, local.type);
    hashInteger(hash, static_cast<std::uint8_t>(local.role));
    hashInteger(hash, static_cast<std::uint8_t>(local.pointer_shape));
    hashInteger(hash, static_cast<std::uint8_t>(local.placement));
    hashInteger(hash, local.interior_base.value());
  }
  hashInteger(hash, body.entry.value());
  for (const BasicBlock &block : body.blocks) {
    for (const Statement &statement : block.statements) {
      hashInteger(hash, static_cast<std::uint8_t>(statement.kind));
      hashInteger(hash, statement.storage_local.value());
      hashPlace(hash, statement.destination);
      hashRvalue(hash, statement.value);
      hashInteger(hash, statement.print_newline);
      for (const Operand &argument : statement.arguments)
        hashOperand(hash, argument);
    }
    const Terminator &terminator = block.terminator;
    hashInteger(hash, static_cast<std::uint8_t>(terminator.kind));
    hashInteger(hash, static_cast<std::uint8_t>(terminator.runtime_op));
    hashInteger(hash, terminator.runtime_version);
    hashString(hash, terminator.callee);
    hashString(hash, terminator.runtime_type_identity);
    hashInteger(hash, terminator.effects.bits());
    hashOperand(hash, terminator.condition);
    for (const Operand &argument : terminator.arguments) {
      hashOperand(hash, argument);
    }
    for (const Place &destination : terminator.destinations) {
      hashPlace(hash, destination);
    }
    hashInteger(hash, terminator.select_has_default);
    for (const SelectCase &select_case : terminator.select_cases) {
      hashInteger(hash, static_cast<std::uint8_t>(select_case.operation));
      hashOperand(hash, select_case.channel);
      hashOperand(hash, select_case.send_value);
      hashPlace(hash, select_case.receive_value);
      hashPlace(hash, select_case.receive_ok);
    }
    for (const std::int64_t value : terminator.switch_values) {
      hashInteger(hash, static_cast<std::uint64_t>(value));
    }
    for (const Edge &edge : terminator.edges) {
      hashInteger(hash, static_cast<std::uint8_t>(edge.kind));
      hashInteger(hash, edge.target.value());
      hashInteger(hash, edge.case_index);
    }
  }
  return hash;
}

std::uint64_t debugHash(const Body &body) noexcept {
  std::uint64_t hash = semanticHash(body);
  hashInteger(hash, body.revision);
  if (!body.source_name.empty()) {
    hashString(hash, body.source_name);
  }
  for (const SourceInfo &source : body.source_infos) {
    hashInteger(hash, source.span.begin().file().value());
    hashInteger(hash, source.span.begin().offset());
    hashInteger(hash, source.span.end().offset());
    hashInteger(hash, static_cast<std::uint8_t>(source.origin));
    hashInteger(hash, source.parent.value());
    hashString(hash, source.reason);
  }
  for (const LocalDecl &local : body.locals) {
    hashString(hash, local.name);
  }
  return hash;
}

std::string stableDump(const Body &body, bool include_debug) {
  std::ostringstream stream;
  stream << "mir-core-v1 body=@" << body.id.owner().index() << '.' << body.id.index()
         << " revision=" << body.revision << " phase=" << phaseName(body.phase) << " name=\""
         << body.stable_name << "\"\n";
  if (body.package_body) {
    stream << "package-role init=" << body.init_function << " user-main=" << body.user_main
           << " linkonce-odr=" << body.linkonce_odr
           << " language-frame=" << body.language_frame_managed << " source=\"" << body.source_name
           << "\"\n";
    if (!body.recovery_result_locals.empty()) {
      stream << "recovery-results";
      for (LocalID local : body.recovery_result_locals)
        stream << " %" << local.value();
      stream << '\n';
    }
  }
  for (const GlobalDecl &global : body.globals) {
    stream << "global @" << global.id.value() << " type=" << global.type.id.value() << ':'
           << static_cast<unsigned>(global.type.shape) << " name=\"" << global.name
           << "\" imported=" << global.imported
           << " initializer=" << static_cast<unsigned>(global.initializer.kind)
           << " elements=" << global.initializer.elements.size() << "\n";
  }
  for (const LocalDecl &local : body.locals) {
    stream << "local %" << local.id.value() << " type=" << local.type.id.value() << ':'
           << static_cast<unsigned>(local.type.shape) << " fields=" << local.type.field_ids.size()
           << " managed=" << local.type.managed_reference
           << " role=" << static_cast<unsigned>(local.role)
           << " pointer=" << static_cast<unsigned>(local.pointer_shape)
           << " placement=" << static_cast<unsigned>(local.placement);
    if (include_debug) {
      stream << " name=\"" << local.name << "\" source=%" << local.source.value();
    }
    stream << '\n';
  }
  for (const BasicBlock &block : body.blocks) {
    stream << "bb" << block.id.value() << ":\n";
    for (const Statement &statement : block.statements) {
      stream << "  " << statementKindName(statement.kind);
      if (statement.storage_local.isValid()) {
        stream << " %" << statement.storage_local.value();
      }
      if (statement.kind == StatementKind::Assign) {
        stream << (statement.destination.kind == PlaceKind::Global ? " @" : " %")
               << (statement.destination.kind == PlaceKind::Global
                       ? statement.destination.global.value()
                       : statement.destination.local.value())
               << " <- rvalue." << static_cast<unsigned>(statement.value.kind);
        if (statement.value.kind == RvalueKind::StringSwitchBool) {
          stream << " string-cases=" << statement.value.string_cases.size()
                 << " case-result=" << statement.value.string_case_result
                 << " default-result=" << statement.value.string_default_result;
        }
      } else if (statement.kind == StatementKind::DebugPrint) {
        stream << " arguments=" << statement.arguments.size()
               << " newline=" << statement.print_newline;
      }
      stream << " effects=" << formatEffects(statement.value.effects);
      if (include_debug) {
        stream << " source=%" << statement.source.value();
      }
      stream << '\n';
    }
    const Terminator &terminator = block.terminator;
    stream << "  " << terminatorKindName(terminator.kind);
    if (terminator.kind == TerminatorKind::Runtime) {
      stream << ' ' << runtimeOpName(terminator.runtime_op) << ".v" << terminator.runtime_version;
      if (!terminator.runtime_type_identity.empty())
        stream << " type=\"" << terminator.runtime_type_identity << "\"";
      if (terminator.runtime_op == RuntimeOp::ChannelSelect)
        stream << " typed-cases=" << terminator.select_cases.size()
               << " default=" << terminator.select_has_default;
    } else if (terminator.kind == TerminatorKind::Call) {
      stream << " \"" << terminator.callee << "\"";
    } else if (terminator.kind == TerminatorKind::Panic && !terminator.arguments.empty()) {
      stream << " payloads=" << terminator.arguments.size();
      if (!terminator.runtime_type_identity.empty())
        stream << " type=\"" << terminator.runtime_type_identity << "\"";
    }
    stream << " effects=" << formatEffects(terminator.effects);
    for (const Edge &edge : terminator.edges) {
      stream << " ->" << edgeKindName(edge.kind) << ":bb" << edge.target.value();
      if (edge.kind == EdgeKind::Case) {
        stream << '[' << edge.case_index << ']';
      }
    }
    if (include_debug) {
      stream << " source=%" << terminator.source.value();
    }
    stream << '\n';
  }
  stream << "semantic-hash=" << std::hex << std::setw(16) << std::setfill('0') << semanticHash(body)
         << std::dec << '\n';
  return stream.str();
}

std::string cfgDot(const Body &body) {
  std::ostringstream stream;
  stream << "digraph \"" << body.stable_name << "\" {\n";
  for (const BasicBlock &block : body.blocks) {
    stream << "  bb" << block.id.value() << " [label=\"bb" << block.id.value() << "\\n"
           << block.statements.size() << " statements\\n"
           << terminatorKindName(block.terminator.kind) << " ";
    if (block.terminator.kind == TerminatorKind::Runtime) {
      stream << runtimeOpName(block.terminator.runtime_op) << ' ';
    }
    stream << formatEffects(block.terminator.effects) << "\"];\n";
  }
  for (const BasicBlock &block : body.blocks) {
    for (const Edge &edge : block.terminator.edges) {
      stream << "  bb" << block.id.value() << " -> bb" << edge.target.value() << " [label=\""
             << edgeKindName(edge.kind);
      if (edge.kind == EdgeKind::Case) {
        stream << ':' << edge.case_index;
      }
      stream << "\"];\n";
    }
  }
  stream << "}\n";
  return stream.str();
}

} // namespace lions::mir::core
