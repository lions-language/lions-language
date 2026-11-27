// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/AdvancedSemantics.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <deque>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace lions::sema {
namespace {

Result<Operand, CheckError> operandFailure(CheckErrorCode code, std::string message) {
  return Result<Operand, CheckError>::failure(CheckError{code, std::move(message)});
}

Result<bool, CheckError> checkFailure(CheckErrorCode code, std::string message) {
  return Result<bool, CheckError>::failure(CheckError{code, std::move(message)});
}

bool isEquality(lex::TokenKind operation) noexcept {
  return operation == lex::TokenKind::EqualEqual || operation == lex::TokenKind::BangEqual;
}

bool isOrdering(lex::TokenKind operation) noexcept {
  return operation == lex::TokenKind::Less || operation == lex::TokenKind::LessEqual ||
         operation == lex::TokenKind::Greater || operation == lex::TokenKind::GreaterEqual;
}

bool isIntegerOperator(lex::TokenKind operation) noexcept {
  return operation == lex::TokenKind::Percent || operation == lex::TokenKind::Ampersand ||
         operation == lex::TokenKind::Pipe || operation == lex::TokenKind::Caret ||
         operation == lex::TokenKind::AndNot || operation == lex::TokenKind::ShiftLeft ||
         operation == lex::TokenKind::ShiftRight;
}

bool isArithmetic(lex::TokenKind operation) noexcept {
  return operation == lex::TokenKind::Plus || operation == lex::TokenKind::Minus ||
         operation == lex::TokenKind::Star || operation == lex::TokenKind::Slash ||
         isIntegerOperator(operation);
}

bool isNilable(TypeID type, const TypeContext &types) noexcept {
  const SemanticType *underlying = types.type(types.underlying(type));
  if (underlying == nullptr) {
    return false;
  }
  switch (underlying->kind) {
  case TypeKind::Pointer:
  case TypeKind::Slice:
  case TypeKind::Map:
  case TypeKind::Channel:
  case TypeKind::Signature:
  case TypeKind::Interface:
    return true;
  default:
    return false;
  }
}

TypeID commonUntypedType(TypeID left, TypeID right, const TypeContext &types) noexcept {
  if (!types.isUntyped(left)) {
    return left;
  }
  if (!types.isUntyped(right)) {
    return right;
  }
  const SemanticType *left_type = types.type(left);
  const SemanticType *right_type = types.type(right);
  if (left_type == nullptr || right_type == nullptr) {
    return types.invalidType();
  }
  const auto rank = [](BasicKind kind) {
    switch (kind) {
    case BasicKind::UntypedComplex:
      return 4;
    case BasicKind::UntypedFloat:
      return 3;
    case BasicKind::UntypedRune:
      return 2;
    case BasicKind::UntypedInt:
      return 1;
    default:
      return 0;
    }
  };
  return rank(left_type->basic) >= rank(right_type->basic) ? left : right;
}

bool sameUnderlying(TypeID left, TypeID right, const TypeContext &types) noexcept {
  return types.identical(types.underlying(left), types.underlying(right));
}

bool isGoNamed(TypeID type, const TypeContext &types) noexcept {
  const SemanticType *candidate = types.type(types.unalias(type));
  if (candidate == nullptr) {
    return false;
  }
  if (candidate->kind == TypeKind::Named || candidate->kind == TypeKind::TypeParameter) {
    return true;
  }
  return candidate->kind == TypeKind::Basic && !types.isUntyped(type);
}

const SemanticType *underlyingType(TypeID type, const TypeContext &types) noexcept {
  return types.type(types.underlying(type));
}

bool binaryTypesCompatible(const Operand &left, const Operand &right, const TypeContext &types) {
  if (types.identical(left.type, right.type)) {
    return true;
  }
  const bool left_untyped = types.isUntyped(left.type);
  const bool right_untyped = types.isUntyped(right.type);
  if (left_untyped && right_untyped) {
    return true;
  }
  if (left_untyped && left.mode == OperandMode::Constant) {
    return representable(left.constant, right.type, types);
  }
  if (right_untyped && right.mode == OperandMode::Constant) {
    return representable(right.constant, left.type, types);
  }
  return false;
}

bool isByteOrRuneSlice(TypeID type, const TypeContext &types) noexcept {
  const SemanticType *slice = underlyingType(type, types);
  if (slice == nullptr || slice->kind != TypeKind::Slice) {
    return false;
  }
  const SemanticType *element = underlyingType(slice->element, types);
  return element != nullptr && element->kind == TypeKind::Basic &&
         (element->basic == BasicKind::Uint8 || element->basic == BasicKind::Int32);
}

bool isComplexType(TypeID type, const TypeContext &types) noexcept {
  const SemanticType *candidate = underlyingType(type, types);
  return candidate != nullptr && candidate->kind == TypeKind::Basic &&
         (candidate->basic == BasicKind::Complex64 || candidate->basic == BasicKind::Complex128 ||
          candidate->basic == BasicKind::UntypedComplex);
}

bool isRealNumericType(TypeID type, const TypeContext &types) noexcept {
  return types.isNumeric(type) && !isComplexType(type, types);
}

std::optional<unsigned> unsignedWidth(TypeID type, const TypeContext &types) noexcept {
  const SemanticType *candidate = underlyingType(type, types);
  if (candidate == nullptr || candidate->kind != TypeKind::Basic) {
    return std::nullopt;
  }
  switch (candidate->basic) {
  case BasicKind::Uint8:
    return 8;
  case BasicKind::Uint16:
    return 16;
  case BasicKind::Uint32:
    return 32;
  case BasicKind::Uint:
  case BasicKind::Uint64:
  case BasicKind::Uintptr:
    return 64;
  default:
    return std::nullopt;
  }
}

ConstantValue constantForOperand(const Operand &operand, const TypeContext &types) {
  auto converted = convertConstantValue(operand.constant, operand.type, types);
  return converted ? std::move(converted).value() : operand.constant;
}

std::string utf8ForIntegerConstant(const ConstantValue &value) {
  constexpr std::uint32_t replacement = 0xfffdU;
  std::uint32_t code_point = replacement;
  if (value.kind == ConstantKind::Integer && !value.real_numerator.empty() &&
      value.real_numerator.front() != '-') {
    std::uint32_t parsed = 0;
    const char *begin = value.real_numerator.data();
    const char *end = begin + value.real_numerator.size();
    const auto conversion = std::from_chars(begin, end, parsed);
    if (conversion.ec == std::errc{} && conversion.ptr == end && parsed <= 0x10ffffU &&
        !(parsed >= 0xd800U && parsed <= 0xdfffU)) {
      code_point = parsed;
    }
  }
  std::string result;
  if (code_point <= 0x7fU) {
    result.push_back(static_cast<char>(code_point));
  } else if (code_point <= 0x7ffU) {
    result.push_back(static_cast<char>(0xc0U | (code_point >> 6U)));
    result.push_back(static_cast<char>(0x80U | (code_point & 0x3fU)));
  } else if (code_point <= 0xffffU) {
    result.push_back(static_cast<char>(0xe0U | (code_point >> 12U)));
    result.push_back(static_cast<char>(0x80U | ((code_point >> 6U) & 0x3fU)));
    result.push_back(static_cast<char>(0x80U | (code_point & 0x3fU)));
  } else {
    result.push_back(static_cast<char>(0xf0U | (code_point >> 18U)));
    result.push_back(static_cast<char>(0x80U | ((code_point >> 12U) & 0x3fU)));
    result.push_back(static_cast<char>(0x80U | ((code_point >> 6U) & 0x3fU)));
    result.push_back(static_cast<char>(0x80U | (code_point & 0x3fU)));
  }
  return result;
}

std::optional<std::uint64_t> constantIndex(const Operand &operand) noexcept {
  if (operand.mode != OperandMode::Constant ||
      (operand.constant.kind != ConstantKind::Integer &&
       operand.constant.kind != ConstantKind::Rational &&
       operand.constant.kind != ConstantKind::Complex) ||
      operand.constant.real_denominator != "1" || operand.constant.imaginary_numerator != "0" ||
      operand.constant.real_numerator.empty() || operand.constant.real_numerator.front() == '-') {
    return std::nullopt;
  }
  std::uint64_t value = 0;
  const char *begin = operand.constant.real_numerator.data();
  const char *end = begin + operand.constant.real_numerator.size();
  const auto conversion = std::from_chars(begin, end, value);
  if (conversion.ec != std::errc{} || conversion.ptr != end) {
    return std::nullopt;
  }
  return value;
}

bool isIntegerIndex(const Operand &operand, const TypeContext &types) {
  return types.isInteger(operand.type) ||
         (operand.mode == OperandMode::Constant && types.isUntyped(operand.type) &&
          representable(operand.constant, types.basic(BasicKind::Int), types));
}

std::vector<Operand> expandOperands(ArrayRef<Operand> sources, std::size_t expected_count,
                                    const TypeContext &types) {
  if (sources.size() != 1U) {
    return std::vector<Operand>(sources.begin(), sources.end());
  }
  const Operand &only = sources.front();
  const SemanticType *tuple = types.type(types.underlying(only.type));
  if (tuple != nullptr && tuple->kind == TypeKind::Tuple) {
    std::vector<Operand> expanded;
    for (const TypeID element : tuple->elements) {
      expanded.push_back(Operand{OperandMode::Value, element, {}, {}, {}, false, false, false});
    }
    return expanded;
  }
  if ((only.mode == OperandMode::CommaOk || only.mode == OperandMode::MapIndex) &&
      expected_count == 2U) {
    return {
        Operand{OperandMode::Value, only.type, {}, {}, {}, false, false, false},
        Operand{OperandMode::Value, types.basic(BasicKind::UntypedBool), {}, {}, {}, false, false,
                false}};
  }
  if (only.mode == OperandMode::CommaOk || only.mode == OperandMode::MapIndex) {
    Operand single = only;
    single.mode = OperandMode::Value;
    return {std::move(single)};
  }
  return {only};
}

} // namespace

std::string_view operandModeName(OperandMode mode) noexcept {
  switch (mode) {
  case OperandMode::Invalid:
    return "invalid";
  case OperandMode::NoValue:
    return "no-value";
  case OperandMode::Builtin:
    return "builtin";
  case OperandMode::Type:
    return "type";
  case OperandMode::Constant:
    return "constant";
  case OperandMode::Variable:
    return "variable";
  case OperandMode::MapIndex:
    return "map-index";
  case OperandMode::Value:
    return "value";
  case OperandMode::Nil:
    return "nil";
  case OperandMode::CommaOk:
    return "comma-ok";
  }
  return "unknown";
}

Result<Operand, CheckError> checkExpressionContext(Operand operand, ExpressionContext context) {
  if (operand.mode == OperandMode::Invalid) {
    return Result<Operand, CheckError>::success(std::move(operand));
  }
  const bool accepted = [&] {
    switch (context) {
    case ExpressionContext::Value:
      return operand.mode == OperandMode::Constant || operand.mode == OperandMode::Variable ||
             operand.mode == OperandMode::MapIndex || operand.mode == OperandMode::Value ||
             operand.mode == OperandMode::Nil || operand.mode == OperandMode::CommaOk;
    case ExpressionContext::Type:
      return operand.mode == OperandMode::Type;
    case ExpressionContext::Assignment:
      return operand.mode != OperandMode::Type && operand.mode != OperandMode::Builtin &&
             operand.mode != OperandMode::NoValue;
    case ExpressionContext::Conversion:
      return operand.mode == OperandMode::Type;
    case ExpressionContext::Call:
      return operand.mode == OperandMode::Builtin || operand.mode == OperandMode::Value ||
             operand.mode == OperandMode::Variable || operand.mode == OperandMode::Type;
    case ExpressionContext::Constant:
      return operand.mode == OperandMode::Constant;
    case ExpressionContext::Statement:
      return operand.statement_eligible;
    }
    return false;
  }();
  if (!accepted) {
    return operandFailure(CheckErrorCode::WrongContext,
                          std::string(operandModeName(operand.mode)) +
                              " operand is invalid in this expression context");
  }
  return Result<Operand, CheckError>::success(std::move(operand));
}

Result<Operand, CheckError> checkUnary(lex::TokenKind operation, Operand operand,
                                       TypeContext &types) {
  using lex::TokenKind;
  if (operand.mode == OperandMode::Invalid) {
    return Result<Operand, CheckError>::success(std::move(operand));
  }
  operand.call_result = false;
  operand.statement_eligible = false;
  if (operand.mode == OperandMode::Constant) {
    const bool valid_constant_operator =
        ((operation == TokenKind::Plus || operation == TokenKind::Minus) &&
         types.isNumeric(operand.type)) ||
        (operation == TokenKind::Bang && types.isBoolean(operand.type)) ||
        (operation == TokenKind::Caret && types.isInteger(operand.type));
    if (!valid_constant_operator) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "unary operator is not defined for operand type " +
                                types.format(operand.type));
    }
    ConstantValue input = constantForOperand(operand, types);
    Result<ConstantValue, ConstantError> folded = evaluateUnaryConstant(operation, input);
    if (operation == TokenKind::Caret) {
      if (const auto width = unsignedWidth(operand.type, types)) {
        const std::string maximum = *width == 64U
                                        ? "18446744073709551615"
                                        : std::to_string((std::uint64_t{1} << *width) - 1U);
        folded = evaluateBinaryConstant(TokenKind::Caret, ConstantValue::integer(maximum), input);
      }
    }
    if (!folded) {
      return operandFailure(CheckErrorCode::InvalidOperand, folded.error().message);
    }
    operand.constant = std::move(folded).value();
    auto represented = convertConstantValue(operand.constant, operand.type, types);
    if (!represented) {
      return operandFailure(CheckErrorCode::InvalidOperand, represented.error().message);
    }
    operand.constant = std::move(represented).value();
    return Result<Operand, CheckError>::success(std::move(operand));
  }
  if ((operation == TokenKind::Plus || operation == TokenKind::Minus) &&
      types.isNumeric(operand.type)) {
    operand.mode = OperandMode::Value;
    operand.addressable = false;
    return Result<Operand, CheckError>::success(std::move(operand));
  }
  if (operation == TokenKind::Bang && types.isBoolean(operand.type)) {
    operand.mode = OperandMode::Value;
    operand.addressable = false;
    return Result<Operand, CheckError>::success(std::move(operand));
  }
  if (operation == TokenKind::Caret && types.isInteger(operand.type)) {
    operand.mode = OperandMode::Value;
    operand.addressable = false;
    return Result<Operand, CheckError>::success(std::move(operand));
  }
  if (operation == TokenKind::Ampersand && operand.addressable) {
    operand.mode = OperandMode::Value;
    operand.type = types.pointerTo(operand.type);
    operand.addressable = false;
    return Result<Operand, CheckError>::success(std::move(operand));
  }
  if (operation == TokenKind::Star) {
    const SemanticType *pointer = underlyingType(operand.type, types);
    if (pointer != nullptr && pointer->kind == TypeKind::Pointer) {
      operand.mode = OperandMode::Variable;
      operand.type = pointer->element;
      operand.addressable = true;
      return Result<Operand, CheckError>::success(std::move(operand));
    }
  }
  if (operation == TokenKind::Arrow) {
    const SemanticType *channel = underlyingType(operand.type, types);
    if (channel != nullptr && channel->kind == TypeKind::Channel &&
        channel->channel_direction != ChannelDirection::SendOnly) {
      operand.mode = OperandMode::CommaOk;
      operand.type = channel->element;
      operand.addressable = false;
      operand.statement_eligible = true;
      return Result<Operand, CheckError>::success(std::move(operand));
    }
  }
  return operandFailure(CheckErrorCode::InvalidOperand,
                        "unary operator is not defined for operand type " +
                            types.format(operand.type));
}

Result<Operand, CheckError> checkBinary(lex::TokenKind operation, Operand left, Operand right,
                                        const TypeContext &types) {
  using lex::TokenKind;
  if (left.mode == OperandMode::Invalid || right.mode == OperandMode::Invalid) {
    return Result<Operand, CheckError>::success(Operand{});
  }
  const bool shift = operation == TokenKind::ShiftLeft || operation == TokenKind::ShiftRight;
  const bool nil_comparison =
      isEquality(operation) && ((left.mode == OperandMode::Nil && isNilable(right.type, types)) ||
                                (right.mode == OperandMode::Nil && isNilable(left.type, types)));
  const bool equality_assignment_compatible =
      isEquality(operation) &&
      (assignableTo(left, right.type, types) || assignableTo(right, left.type, types));
  if (!shift && !nil_comparison && !equality_assignment_compatible &&
      !binaryTypesCompatible(left, right, types)) {
    return operandFailure(CheckErrorCode::TypeMismatch, "binary operands have incompatible types " +
                                                            types.format(left.type) + " and " +
                                                            types.format(right.type));
  }
  if (operation == TokenKind::AndAnd || operation == TokenKind::OrOr) {
    if (!types.isBoolean(left.type) || !types.isBoolean(right.type)) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "logical operator requires boolean operands");
    }
  } else if (isEquality(operation)) {
    if (!nil_comparison &&
        (!types.isComparable(left.type) || !types.isComparable(right.type) ||
         (!assignableTo(left, right.type, types) && !assignableTo(right, left.type, types)))) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "equality operands are not comparable or compatible");
    }
  } else if (isOrdering(operation)) {
    if (!types.isOrdered(left.type) || !types.isOrdered(right.type) ||
        (!assignableTo(left, right.type, types) && !assignableTo(right, left.type, types))) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "ordered comparison requires compatible ordered operands");
    }
  } else if (shift) {
    const bool left_integer =
        types.isInteger(left.type) ||
        (left.mode == OperandMode::Constant &&
         representable(left.constant, types.basic(BasicKind::UntypedInt), types));
    const bool right_integer = types.isInteger(right.type) ||
                               (right.mode == OperandMode::Constant &&
                                representable(right.constant, types.basic(BasicKind::Uint), types));
    if (!left_integer || !right_integer ||
        (right.mode == OperandMode::Constant &&
         !representable(right.constant, types.basic(BasicKind::Uint), types))) {
      return operandFailure(
          CheckErrorCode::InvalidOperand,
          "shift requires an integer lhs and a non-negative uint-representable rhs");
    }
  } else if (isIntegerOperator(operation)) {
    if (!types.isInteger(left.type) || !types.isInteger(right.type)) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "integer operator requires integer operands");
    }
  } else if (isArithmetic(operation)) {
    const bool strings =
        operation == TokenKind::Plus && types.isString(left.type) && types.isString(right.type);
    if (!strings && (!types.isNumeric(left.type) || !types.isNumeric(right.type))) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "arithmetic operator requires numeric operands");
    }
  } else {
    return operandFailure(CheckErrorCode::InvalidOperand, "unknown binary operator");
  }

  TypeID result_type;
  if (isEquality(operation) || isOrdering(operation)) {
    result_type = types.basic(BasicKind::UntypedBool);
  } else if (shift) {
    result_type = left.type;
    if (types.isUntyped(result_type) && !types.isInteger(result_type)) {
      result_type = types.basic(BasicKind::UntypedInt);
    }
  } else {
    result_type = commonUntypedType(left.type, right.type, types);
  }

  if (left.mode == OperandMode::Constant && right.mode == OperandMode::Constant) {
    ConstantValue left_constant = constantForOperand(left, types);
    ConstantValue right_constant = constantForOperand(right, types);
    if (!types.isUntyped(left.type) && types.isUntyped(right.type)) {
      auto contextual = convertConstantValue(right.constant, left.type, types);
      if (contextual) {
        right_constant = std::move(contextual).value();
      }
    } else if (types.isUntyped(left.type) && !types.isUntyped(right.type)) {
      auto contextual = convertConstantValue(left.constant, right.type, types);
      if (contextual) {
        left_constant = std::move(contextual).value();
      }
    }
    auto folded = evaluateBinaryConstant(operation, left_constant, right_constant);
    if (!folded) {
      return operandFailure(CheckErrorCode::InvalidOperand, folded.error().message);
    }
    Operand result;
    result.mode = OperandMode::Constant;
    result.constant = std::move(folded).value();
    result.type = result_type;
    auto represented = convertConstantValue(result.constant, result_type, types);
    if (!represented) {
      return operandFailure(CheckErrorCode::InvalidOperand, represented.error().message);
    }
    result.constant = std::move(represented).value();
    return Result<Operand, CheckError>::success(std::move(result));
  }

  if ((operation == TokenKind::Slash || operation == TokenKind::Percent) &&
      types.isInteger(left.type) && right.mode == OperandMode::Constant) {
    auto divisor = convertConstantValue(right.constant, left.type, types);
    if (divisor && divisor.value().real_numerator == "0" &&
        divisor.value().imaginary_numerator == "0") {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            operation == TokenKind::Percent
                                ? "constant remainder by zero"
                                : "constant division by zero");
    }
  }

  Operand result;
  result.mode = OperandMode::Value;
  result.type = result_type;
  return Result<Operand, CheckError>::success(std::move(result));
}

Result<Operand, CheckError> checkCompositeLiteral(TypeID literal_type,
                                                  ArrayRef<CompositeElement> elements,
                                                  std::string_view accessing_package,
                                                  const TypeContext &types) {
  if (literal_type == types.invalidType() ||
      std::any_of(elements.begin(), elements.end(), [](const CompositeElement &element) {
        return element.value.mode == OperandMode::Invalid;
      })) {
    return Result<Operand, CheckError>::success(Operand{});
  }
  const SemanticType *written = types.type(types.unalias(literal_type));
  const std::string owner_package = written != nullptr && written->kind == TypeKind::Named
                                        ? written->package_path
                                        : std::string{};
  const SemanticType *literal = underlyingType(literal_type, types);
  if (literal == nullptr) {
    return operandFailure(CheckErrorCode::InvalidOperand, "composite literal has an invalid type");
  }
  std::unordered_set<std::string> keys;
  switch (literal->kind) {
  case TypeKind::Array:
  case TypeKind::Slice: {
    std::uint64_t next_index = 0;
    for (const CompositeElement &element : elements) {
      if (element.keyed) {
        if (element.key.mode == OperandMode::Invalid) {
          return Result<Operand, CheckError>::success(Operand{});
        }
        const auto explicit_index = constantIndex(element.key);
        if (!explicit_index) {
          return operandFailure(
              CheckErrorCode::InvalidOperand,
              "array/slice literal index must be a non-negative integer constant");
        }
        next_index = *explicit_index;
      }
      if (literal->kind == TypeKind::Array && next_index >= literal->array_length) {
        return operandFailure(CheckErrorCode::InvalidOperand,
                              "array literal index is outside the array length");
      }
      if (!keys.insert(std::to_string(next_index)).second) {
        return operandFailure(CheckErrorCode::InvalidOperand,
                              "array/slice literal repeats an element index");
      }
      if (!assignableTo(element.value, literal->element, types)) {
        return operandFailure(CheckErrorCode::TypeMismatch,
                              "composite element is not assignable to element type");
      }
      ++next_index;
    }
    break;
  }
  case TypeKind::Struct: {
    bool saw_keyed = false;
    bool saw_unkeyed = false;
    std::size_t unkeyed_index = 0;
    for (const CompositeElement &element : elements) {
      saw_keyed = saw_keyed || element.keyed;
      saw_unkeyed = saw_unkeyed || !element.keyed;
      if (saw_keyed && saw_unkeyed) {
        return operandFailure(CheckErrorCode::InvalidOperand,
                              "struct literal cannot mix keyed and unkeyed elements");
      }
      const StructField *field = nullptr;
      if (element.keyed) {
        if (element.field_name == "_") {
          return operandFailure(CheckErrorCode::InvalidOperand,
                                "blank fields cannot be named in struct literals");
        }
        if (element.field_name.empty() || !keys.insert(element.field_name).second) {
          return operandFailure(CheckErrorCode::InvalidOperand,
                                "struct literal repeats or omits a field key");
        }
        const auto found = std::find_if(literal->fields.begin(), literal->fields.end(),
                                        [&element](const StructField &candidate) {
                                          return candidate.name == element.field_name;
                                        });
        if (found == literal->fields.end()) {
          return operandFailure(CheckErrorCode::InvalidOperand,
                                "struct literal names an unknown direct field");
        }
        field = &*found;
      } else {
        if (unkeyed_index >= literal->fields.size()) {
          return operandFailure(CheckErrorCode::ArityMismatch,
                                "struct literal has too many values");
        }
        field = &literal->fields[unkeyed_index++];
      }
      if (!owner_package.empty() && accessing_package != owner_package && !field->exported) {
        return operandFailure(CheckErrorCode::InvalidOperand,
                              "struct literal cannot initialize an unexported foreign field");
      }
      if (!assignableTo(element.value, field->type, types)) {
        return operandFailure(CheckErrorCode::TypeMismatch,
                              "struct literal value is not assignable to field type");
      }
    }
    if (saw_unkeyed && unkeyed_index != literal->fields.size()) {
      return operandFailure(CheckErrorCode::ArityMismatch,
                            "unkeyed struct literal value count does not match field count");
    }
    break;
  }
  case TypeKind::Map:
    for (const CompositeElement &element : elements) {
      if (element.key.mode == OperandMode::Invalid) {
        return Result<Operand, CheckError>::success(Operand{});
      }
      if (!element.keyed || !assignableTo(element.key, literal->key, types) ||
          !assignableTo(element.value, literal->element, types)) {
        return operandFailure(CheckErrorCode::TypeMismatch,
                              "map literal requires assignable key/value pairs");
      }
      if (element.key.mode == OperandMode::Constant) {
        auto converted_key = convertOperand(element.key, literal->key, types);
        if (!converted_key) {
          return operandFailure(CheckErrorCode::TypeMismatch,
                                "map literal key cannot be converted to its key type");
        }
        if (!keys.insert(converted_key.value().constant.format()).second) {
          return operandFailure(CheckErrorCode::InvalidOperand,
                                "map literal repeats a constant key after conversion");
        }
      }
    }
    break;
  default:
    return operandFailure(CheckErrorCode::InvalidOperand, "type " + types.format(literal_type) +
                                                              " is not a composite literal type");
  }
  return Result<Operand, CheckError>::success(
      Operand{OperandMode::Value, literal_type, {}, {}, {}, false, false, false});
}

Result<Operand, CheckError> checkFunctionLiteral(TypeID signature, const TypeContext &types) {
  if (signature == types.invalidType()) {
    return Result<Operand, CheckError>::success(Operand{});
  }
  const SemanticType *function = underlyingType(signature, types);
  if (function == nullptr || function->kind != TypeKind::Signature) {
    return operandFailure(CheckErrorCode::InvalidOperand,
                          "function literal requires a complete signature");
  }
  return Result<Operand, CheckError>::success(
      Operand{OperandMode::Value, signature, {}, {}, {}, false, false, false});
}

Result<Operand, CheckError> checkIndex(Operand container, Operand index, const TypeContext &types) {
  if (container.mode == OperandMode::Invalid || index.mode == OperandMode::Invalid) {
    return Result<Operand, CheckError>::success(Operand{});
  }
  const SemanticType *indexed = underlyingType(container.type, types);
  if (indexed != nullptr && indexed->kind == TypeKind::Pointer) {
    const SemanticType *array = underlyingType(indexed->element, types);
    if (array != nullptr && array->kind == TypeKind::Array) {
      indexed = array;
      container.addressable = true;
    }
  }
  if (indexed == nullptr) {
    return operandFailure(CheckErrorCode::InvalidOperand, "index operand has invalid type");
  }
  if (indexed->kind == TypeKind::Map) {
    if (!assignableTo(index, indexed->key, types)) {
      return operandFailure(CheckErrorCode::TypeMismatch,
                            "map index is not assignable to map key type");
    }
    return Result<Operand, CheckError>::success(
        Operand{OperandMode::MapIndex, indexed->element, {}, {}, {}, false, false, false});
  }
  if (!isIntegerIndex(index, types)) {
    return operandFailure(CheckErrorCode::InvalidOperand, "index must have integer type");
  }
  const std::optional<std::uint64_t> constant_index = constantIndex(index);
  if (index.mode == OperandMode::Constant && !constant_index) {
    return operandFailure(CheckErrorCode::InvalidOperand,
                          "constant index must be a non-negative representable integer");
  }
  if (indexed->kind == TypeKind::Array || indexed->kind == TypeKind::Slice) {
    if (constant_index && indexed->kind == TypeKind::Array &&
        *constant_index >= indexed->array_length) {
      return operandFailure(CheckErrorCode::InvalidOperand, "constant index is out of bounds");
    }
    const bool addressable = indexed->kind == TypeKind::Slice || container.addressable;
    return Result<Operand, CheckError>::success(
        Operand{addressable ? OperandMode::Variable : OperandMode::Value,
                indexed->element,
                {},
                {},
                {},
                addressable,
                false,
                false});
  }
  if (types.isString(container.type)) {
    if (constant_index && container.mode == OperandMode::Constant &&
        *constant_index >= container.constant.text.size()) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "constant string index is out of bounds");
    }
    return Result<Operand, CheckError>::success(Operand{
        OperandMode::Value, types.basic(BasicKind::Uint8), {}, {}, {}, false, false, false});
  }
  return operandFailure(CheckErrorCode::InvalidOperand,
                        "type " + types.format(container.type) + " is not indexable");
}

Result<Operand, CheckError> checkSlice(Operand container, const std::optional<Operand> &low,
                                       const std::optional<Operand> &high,
                                       const std::optional<Operand> &maximum, TypeContext &types) {
  if (container.mode == OperandMode::Invalid) {
    return Result<Operand, CheckError>::success(Operand{});
  }
  const std::array<const std::optional<Operand> *, 3> indices{&low, &high, &maximum};
  for (const std::optional<Operand> *index : indices) {
    if (index->has_value() && index->value().mode == OperandMode::Invalid) {
      return Result<Operand, CheckError>::success(Operand{});
    }
    if (index->has_value() && !isIntegerIndex(index->value(), types)) {
      return operandFailure(CheckErrorCode::InvalidOperand, "slice indices must have integer type");
    }
    if (index->has_value() && index->value().mode == OperandMode::Constant &&
        !constantIndex(index->value())) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "constant slice index must be a non-negative representable integer");
    }
  }
  const auto low_value = low ? constantIndex(*low) : std::optional<std::uint64_t>(0);
  const auto high_value = high ? constantIndex(*high) : std::optional<std::uint64_t>{};
  const auto maximum_value = maximum ? constantIndex(*maximum) : std::optional<std::uint64_t>{};
  if ((low_value && high_value && *low_value > *high_value) ||
      (high_value && maximum_value && *high_value > *maximum_value)) {
    return operandFailure(CheckErrorCode::InvalidOperand, "constant slice indices are not ordered");
  }
  const SemanticType *sliced = underlyingType(container.type, types);
  if (sliced != nullptr && sliced->kind == TypeKind::Pointer) {
    sliced = underlyingType(sliced->element, types);
    container.addressable = true;
  }
  if (sliced != nullptr && sliced->kind == TypeKind::Array) {
    if (!container.addressable) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "array slice operand must be addressable");
    }
    if ((low_value && *low_value > sliced->array_length) ||
        (high_value && *high_value > sliced->array_length) ||
        (maximum_value && *maximum_value > sliced->array_length)) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "constant slice bound exceeds array length");
    }
    return Result<Operand, CheckError>::success(Operand{
        OperandMode::Value, types.sliceOf(sliced->element), {}, {}, {}, false, false, false});
  }
  if (sliced != nullptr && sliced->kind == TypeKind::Slice) {
    return Result<Operand, CheckError>::success(
        Operand{OperandMode::Value, container.type, {}, {}, {}, false, false, false});
  }
  if (types.isString(container.type) && !maximum.has_value()) {
    if (container.mode == OperandMode::Constant &&
        ((low_value && *low_value > container.constant.text.size()) ||
         (high_value && *high_value > container.constant.text.size()))) {
      return operandFailure(CheckErrorCode::InvalidOperand,
                            "constant slice bound exceeds string length");
    }
    return Result<Operand, CheckError>::success(
        Operand{OperandMode::Value, container.type, {}, {}, {}, false, false, false});
  }
  return operandFailure(CheckErrorCode::InvalidOperand,
                        "type " + types.format(container.type) + " is not sliceable");
}

bool assignableTo(const Operand &source, TypeID destination, const TypeContext &types) {
  if (source.mode == OperandMode::Invalid || destination == types.invalidType()) {
    return true;
  }
  if (source.mode == OperandMode::NoValue || source.mode == OperandMode::Builtin ||
      source.mode == OperandMode::Type || !destination.isValid()) {
    return false;
  }
  if (source.mode == OperandMode::Nil) {
    return isNilable(destination, types);
  }
  if (types.identical(source.type, destination)) {
    return true;
  }
  if (source.mode == OperandMode::Constant && types.isUntyped(source.type)) {
    const SemanticType *destination_type = underlyingType(destination, types);
    if (destination_type != nullptr && destination_type->kind == TypeKind::Interface) {
      return implements(types.defaultType(source.type), destination, types);
    }
    return representable(source.constant, destination, types);
  }
  if (types.isUntyped(source.type) &&
      types.identical(types.defaultType(source.type), destination)) {
    return true;
  }
  const SemanticType *written_source = types.type(types.unalias(source.type));
  const SemanticType *written_destination = types.type(types.unalias(destination));
  const bool involves_type_parameter =
      (written_source != nullptr && written_source->kind == TypeKind::TypeParameter) ||
      (written_destination != nullptr &&
       written_destination->kind == TypeKind::TypeParameter);
  // Go's identical-underlying assignment rule explicitly excludes type
  // parameters. A P constrained by int is still not directly assignable to
  // int (nor vice versa); an explicit conversion is required.
  if (!involves_type_parameter && sameUnderlying(source.type, destination, types) &&
      (!types.isNamed(source.type) || !types.isNamed(destination))) {
    return true;
  }
  // Type-parameter assignment is quantified over the applicable type set.
  // TypeContext stores the common core type when one exists, which is enough
  // for the unnamed-core cases used by assignment and generic inference.
  if (written_source != nullptr && written_source->kind == TypeKind::TypeParameter &&
      !isGoNamed(destination, types) && written_source->element.isValid()) {
    Operand core_source = source;
    core_source.type = written_source->element;
    return assignableTo(core_source, destination, types);
  }
  if (written_destination != nullptr &&
      written_destination->kind == TypeKind::TypeParameter &&
      !isGoNamed(source.type, types) && written_destination->element.isValid()) {
    return assignableTo(source, written_destination->element, types);
  }
  const SemanticType *source_type = underlyingType(source.type, types);
  const SemanticType *destination_type = underlyingType(destination, types);
  if (destination_type != nullptr && destination_type->kind == TypeKind::Interface) {
    return implements(source.type, destination, types);
  }
  if (source_type != nullptr && destination_type != nullptr &&
      source_type->kind == TypeKind::Channel && destination_type->kind == TypeKind::Channel &&
      source_type->channel_direction == ChannelDirection::SendReceive &&
      types.identical(source_type->element, destination_type->element) &&
      (!types.isNamed(source.type) || !types.isNamed(destination))) {
    return true;
  }
  return false;
}

bool convertibleTo(TypeID source, TypeID destination, const TypeContext &types) {
  if (!source.isValid() || !destination.isValid() || source == types.invalidType() ||
      destination == types.invalidType()) {
    return false;
  }
  if (types.identical(source, destination)) {
    return true;
  }
  const TypeID source_underlying = types.underlying(source);
  const TypeID destination_underlying = types.underlying(destination);
  if (source_underlying == types.invalidType() || destination_underlying == types.invalidType()) {
    return false;
  }
  if (types.identicalIgnoringTags(source_underlying, destination_underlying)) {
    return true;
  }
  const SemanticType *written_source = types.type(types.unalias(source));
  const SemanticType *written_destination = types.type(types.unalias(destination));
  const auto is_unsafe_pointer = [&](TypeID candidate) {
    const SemanticType *written = types.type(types.unalias(candidate));
    return written != nullptr && written->kind == TypeKind::Named &&
           written->package_path == "unsafe" && written->name == "Pointer";
  };
  const auto has_pointer_underlying = [&](TypeID candidate) {
    const SemanticType *underlying = types.type(types.underlying(candidate));
    return underlying != nullptr && underlying->kind == TypeKind::Pointer;
  };
  const auto has_uintptr_underlying = [&](TypeID candidate) {
    const SemanticType *underlying = types.type(types.underlying(candidate));
    return underlying != nullptr && underlying->kind == TypeKind::Basic &&
           underlying->basic == BasicKind::Uintptr;
  };
  if ((is_unsafe_pointer(source) &&
       (has_pointer_underlying(destination) || has_uintptr_underlying(destination))) ||
      (is_unsafe_pointer(destination) &&
       (has_pointer_underlying(source) || has_uintptr_underlying(source)))) {
    return true;
  }
  if (written_source != nullptr && written_destination != nullptr &&
      written_source->kind == TypeKind::Pointer && written_destination->kind == TypeKind::Pointer) {
    const TypeID source_base = types.underlying(written_source->element);
    const TypeID destination_base = types.underlying(written_destination->element);
    if (source_base != types.invalidType() && destination_base != types.invalidType() &&
        types.identicalIgnoringTags(source_base, destination_base)) {
      return true;
    }
  }
  if (isRealNumericType(source, types) && isRealNumericType(destination, types)) {
    return true;
  }
  if (isComplexType(source, types) && isComplexType(destination, types)) {
    return true;
  }
  if (types.isInteger(source) && types.isString(destination)) {
    return true;
  }
  const SemanticType *source_type = underlyingType(source, types);
  const SemanticType *destination_type = underlyingType(destination, types);
  if (source_type == nullptr || destination_type == nullptr) {
    return false;
  }
  if ((types.isString(source) && isByteOrRuneSlice(destination, types)) ||
      (isByteOrRuneSlice(source, types) && types.isString(destination))) {
    return true;
  }
  if (source_type->kind == TypeKind::Slice) {
    if (destination_type->kind == TypeKind::Array &&
        types.identical(source_type->element, destination_type->element)) {
      return true;
    }
    if (destination_type->kind == TypeKind::Pointer) {
      const SemanticType *array = underlyingType(destination_type->element, types);
      if (array != nullptr && array->kind == TypeKind::Array &&
          types.identical(source_type->element, array->element)) {
        return true;
      }
    }
  }
  return false;
}

Result<Operand, CheckError> convertOperand(Operand source, TypeID destination,
                                           const TypeContext &types) {
  if (source.mode == OperandMode::Invalid) {
    return Result<Operand, CheckError>::success(std::move(source));
  }
  if (source.mode == OperandMode::Nil && isNilable(destination, types)) {
    source.mode = OperandMode::Value;
    source.type = destination;
    source.constant = {};
    source.addressable = false;
    source.call_result = false;
    source.statement_eligible = false;
    return Result<Operand, CheckError>::success(std::move(source));
  }
  if (source.mode == OperandMode::Constant) {
    if (types.isInteger(source.type) && types.isString(destination)) {
      source.constant = ConstantValue::string(utf8ForIntegerConstant(source.constant));
      source.type = destination;
      source.call_result = false;
      source.statement_eligible = false;
      return Result<Operand, CheckError>::success(std::move(source));
    }
    auto converted = convertConstantValue(source.constant, destination, types);
    if (!converted) {
      return operandFailure(CheckErrorCode::NotConvertible, "constant " + source.constant.format() +
                                                                " is not representable by " +
                                                                types.format(destination));
    }
    source.constant = std::move(converted).value();
    source.type = destination;
    source.call_result = false;
    source.statement_eligible = false;
    return Result<Operand, CheckError>::success(std::move(source));
  }
  if (!convertibleTo(source.type, destination, types)) {
    return operandFailure(CheckErrorCode::NotConvertible, "cannot convert " +
                                                              types.format(source.type) + " to " +
                                                              types.format(destination));
  }
  source.mode = OperandMode::Value;
  source.type = destination;
  source.constant = {};
  source.addressable = false;
  source.call_result = false;
  source.statement_eligible = false;
  return Result<Operand, CheckError>::success(std::move(source));
}

Result<bool, CheckError> checkAssignment(ArrayRef<TypeID> destinations, ArrayRef<Operand> sources,
                                         const TypeContext &types) {
  std::vector<Operand> expanded = expandOperands(sources, destinations.size(), types);
  if (destinations.size() != expanded.size()) {
    return checkFailure(CheckErrorCode::ArityMismatch,
                        "assignment count mismatch: " + std::to_string(destinations.size()) +
                            " variables but " + std::to_string(expanded.size()) + " values");
  }
  for (std::size_t index = 0; index < destinations.size(); ++index) {
    if (!assignableTo(expanded[index], destinations[index], types)) {
      return checkFailure(CheckErrorCode::NotAssignable,
                          "cannot assign " + types.format(expanded[index].type) + " to " +
                              types.format(destinations[index]));
    }
  }
  return Result<bool, CheckError>::success(true);
}

Result<bool, CheckError> checkAssignmentTargets(ArrayRef<AssignmentTarget> destinations,
                                                ArrayRef<Operand> sources,
                                                const TypeContext &types) {
  std::vector<Operand> expanded = expandOperands(sources, destinations.size(), types);
  if (destinations.size() != expanded.size()) {
    return checkFailure(CheckErrorCode::ArityMismatch,
                        "assignment count mismatch: " + std::to_string(destinations.size()) +
                            " targets but " + std::to_string(expanded.size()) + " values");
  }
  for (std::size_t index = 0; index < destinations.size(); ++index) {
    if (destinations[index].blank) {
      if (expanded[index].mode == OperandMode::NoValue ||
          expanded[index].mode == OperandMode::Type ||
          expanded[index].mode == OperandMode::Builtin) {
        return checkFailure(CheckErrorCode::NotAssignable,
                            "blank assignment still requires a value operand");
      }
      continue;
    }
    if (!destinations[index].assignable) {
      return checkFailure(CheckErrorCode::NotAssignable, "assignment target is not addressable");
    }
    if (!assignableTo(expanded[index], destinations[index].type, types)) {
      return checkFailure(CheckErrorCode::NotAssignable,
                          "assignment value is not assignable to target type");
    }
  }
  return Result<bool, CheckError>::success(true);
}

Result<std::vector<ObjectID>, CheckError>
checkShortDeclaration(ScopeGraph &scopes, ScopeID scope, ArrayRef<std::string> names,
                      ArrayRef<Operand> values, const TypeContext &types, SourceSpan declaration,
                      std::uint32_t visible_from) {
  std::vector<Operand> expanded = expandOperands(values, names.size(), types);
  if (names.size() != expanded.size()) {
    return Result<std::vector<ObjectID>, CheckError>::failure(
        CheckError{CheckErrorCode::ArityMismatch, "short declaration name/value count mismatch"});
  }
  struct Pending final {
    ObjectID existing;
    TypeID inferred_type;
    bool blank = false;
  };
  std::vector<Pending> pending;
  pending.reserve(names.size());
  bool introduced = false;
  std::unordered_set<std::string> seen;
  for (std::size_t index = 0; index < names.size(); ++index) {
    if (!seen.insert(names[index]).second && names[index] != "_") {
      return Result<std::vector<ObjectID>, CheckError>::failure(CheckError{
          CheckErrorCode::NotAssignable, "short declaration repeats name " + names[index]});
    }
    if (names[index] == "_") {
      if (expanded[index].mode == OperandMode::NoValue ||
          expanded[index].mode == OperandMode::Type ||
          expanded[index].mode == OperandMode::Builtin) {
        return Result<std::vector<ObjectID>, CheckError>::failure(CheckError{
            CheckErrorCode::NotAssignable, "blank short declaration still requires a value"});
      }
      pending.push_back(Pending{{}, {}, true});
      continue;
    }
    const ObjectID existing = scopes.lookupLocal(scope, names[index]);
    if (existing.isValid()) {
      SemanticObject *object = scopes.object(existing);
      if (object == nullptr || object->kind != ObjectKind::Variable) {
        return Result<std::vector<ObjectID>, CheckError>::failure(
            CheckError{CheckErrorCode::NotAssignable,
                       "short declaration may only redeclare variables in the same block"});
      }
      if (object->type.isValid() && !assignableTo(expanded[index], object->type, types)) {
        return Result<std::vector<ObjectID>, CheckError>::failure(CheckError{
            CheckErrorCode::NotAssignable, "short redeclaration value has incompatible type"});
      }
      pending.push_back(Pending{existing, object->type, false});
      continue;
    }
    if (expanded[index].mode == OperandMode::Nil || expanded[index].mode == OperandMode::NoValue ||
        expanded[index].mode == OperandMode::Type || expanded[index].mode == OperandMode::Builtin) {
      return Result<std::vector<ObjectID>, CheckError>::failure(CheckError{
          CheckErrorCode::NotAssignable, "short declaration value has no inferable variable type"});
    }
    TypeID inferred = expanded[index].mode == OperandMode::Invalid
                          ? types.invalidType()
                          : types.defaultType(expanded[index].type);
    pending.push_back(Pending{{}, inferred, false});
    introduced = true;
  }
  if (!introduced) {
    return Result<std::vector<ObjectID>, CheckError>::failure(
        CheckError{CheckErrorCode::NotAssignable,
                   "short declaration requires at least one new non-blank variable"});
  }
  std::vector<ObjectID> objects;
  objects.reserve(names.size());
  for (std::size_t index = 0; index < names.size(); ++index) {
    if (pending[index].blank) {
      objects.push_back({});
      continue;
    }
    if (pending[index].existing.isValid()) {
      objects.push_back(pending[index].existing);
      continue;
    }
    auto declared = scopes.declareObject(scope, ObjectKind::Variable, names[index],
                                         pending[index].inferred_type, declaration, visible_from);
    if (!declared) {
      return Result<std::vector<ObjectID>, CheckError>::failure(
          CheckError{CheckErrorCode::NotAssignable, declared.error().message});
    }
    objects.push_back(declared.value());
  }
  return Result<std::vector<ObjectID>, CheckError>::success(std::move(objects));
}

std::string_view builtinKindName(BuiltinKind kind) noexcept {
  constexpr std::array<std::string_view, 18> names{
      "append", "cap", "clear", "close", "complex", "copy",  "delete",  "imag", "len",
      "make",   "max", "min",   "new",   "panic",   "print", "println", "real", "recover"};
  const std::size_t index = static_cast<std::size_t>(kind);
  return index < names.size() ? names[index] : "unknown";
}

std::optional<BuiltinKind> lookupBuiltin(std::string_view name) noexcept {
  for (std::size_t index = 0; index <= static_cast<std::size_t>(BuiltinKind::Recover); ++index) {
    const auto kind = static_cast<BuiltinKind>(index);
    if (builtinKindName(kind) == name) {
      return kind;
    }
  }
  return std::nullopt;
}

Result<Operand, CheckError> checkCall(TypeID callable, ArrayRef<Operand> arguments,
                                      bool has_ellipsis, const TypeContext &types) {
  const SemanticType *signature = underlyingType(callable, types);
  if (signature == nullptr || signature->kind != TypeKind::Signature) {
    return operandFailure(CheckErrorCode::InvalidCall,
                          "cannot call non-function type " + types.format(callable));
  }
  const std::size_t parameter_count = signature->elements.size() - signature->result_count;
  std::vector<Operand> expanded_arguments(arguments.begin(), arguments.end());
  if (arguments.size() == 1U) {
    const SemanticType *tuple = types.type(types.underlying(arguments.front().type));
    if (tuple != nullptr && tuple->kind == TypeKind::Tuple) {
      expanded_arguments.clear();
      for (const TypeID element : tuple->elements) {
        expanded_arguments.push_back(
            Operand{OperandMode::Value, element, {}, {}, {}, false, false, false});
      }
    }
  }
  if (!signature->variadic) {
    if (has_ellipsis || expanded_arguments.size() != parameter_count) {
      return operandFailure(CheckErrorCode::ArityMismatch,
                            "function call argument count does not match signature");
    }
  } else {
    if ((!has_ellipsis && expanded_arguments.size() + 1U < parameter_count) ||
        (has_ellipsis && expanded_arguments.size() != parameter_count)) {
      return operandFailure(CheckErrorCode::ArityMismatch,
                            "variadic function call argument count does not match signature");
    }
  }
  for (std::size_t index = 0; index < expanded_arguments.size(); ++index) {
    TypeID parameter;
    if (index < parameter_count) {
      parameter = signature->elements[index];
    } else {
      parameter = signature->elements[parameter_count - 1U];
    }
    if (signature->variadic && !has_ellipsis && index >= parameter_count - 1U) {
      const SemanticType *slice = underlyingType(parameter, types);
      if (slice == nullptr || slice->kind != TypeKind::Slice) {
        return operandFailure(CheckErrorCode::InvalidCall,
                              "variadic signature has a non-slice final parameter");
      }
      parameter = slice->element;
    }
    if (!assignableTo(expanded_arguments[index], parameter, types)) {
      return operandFailure(CheckErrorCode::TypeMismatch,
                            "call argument " + std::to_string(index + 1U) + " has type " +
                                types.format(expanded_arguments[index].type) + ", want " +
                                types.format(parameter));
    }
  }
  Operand result;
  result.call_result = true;
  result.statement_eligible = true;
  if (signature->result_count == 0) {
    result.mode = OperandMode::NoValue;
  } else {
    result.mode = OperandMode::Value;
    result.type = signature->element;
  }
  return Result<Operand, CheckError>::success(std::move(result));
}

Result<Operand, CheckError> checkBuiltin(BuiltinKind builtin, ArrayRef<Operand> arguments,
                                         TypeContext &types, bool has_ellipsis,
                                         bool array_length_constant_eligible) {
  auto require_count = [&](std::size_t minimum, std::size_t maximum) -> std::optional<CheckError> {
    if (arguments.size() < minimum || arguments.size() > maximum) {
      return CheckError{CheckErrorCode::ArityMismatch,
                        std::string(builtinKindName(builtin)) + " has invalid argument count"};
    }
    return std::nullopt;
  };
  Operand result;
  result.call_result = true;
  result.statement_eligible = builtin == BuiltinKind::Clear || builtin == BuiltinKind::Close ||
                              builtin == BuiltinKind::Copy || builtin == BuiltinKind::Delete ||
                              builtin == BuiltinKind::Panic || builtin == BuiltinKind::Print ||
                              builtin == BuiltinKind::Println || builtin == BuiltinKind::Recover;
  result.mode = OperandMode::Value;
  if (has_ellipsis && builtin != BuiltinKind::Append) {
    return operandFailure(CheckErrorCode::InvalidBuiltin,
                          std::string(builtinKindName(builtin)) +
                              " does not accept an ellipsis argument");
  }
  if (std::any_of(arguments.begin(), arguments.end(),
                  [](const Operand &argument) { return argument.mode == OperandMode::Invalid; })) {
    return Result<Operand, CheckError>::success(Operand{});
  }
  const auto is_value = [](const Operand &argument) {
    return argument.mode != OperandMode::NoValue && argument.mode != OperandMode::Builtin &&
           argument.mode != OperandMode::Type;
  };
  if (builtin != BuiltinKind::Make && builtin != BuiltinKind::New &&
      builtin != BuiltinKind::Recover &&
      !std::all_of(arguments.begin(), arguments.end(), is_value)) {
    return operandFailure(CheckErrorCode::InvalidBuiltin,
                          std::string(builtinKindName(builtin)) + " arguments must be values");
  }
  switch (builtin) {
  case BuiltinKind::Append: {
    if (const auto error = require_count(1, static_cast<std::size_t>(-1))) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *slice = underlyingType(arguments[0].type, types);
    if (slice == nullptr || slice->kind != TypeKind::Slice) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "append first argument must be a slice");
    }
    if (has_ellipsis && arguments.size() != 2U) {
      return operandFailure(CheckErrorCode::ArityMismatch,
                            "append with ellipsis requires one variadic argument");
    }
    for (std::size_t index = 1; index < arguments.size(); ++index) {
      const SemanticType *ellipsis_slice =
          has_ellipsis ? underlyingType(arguments[index].type, types) : nullptr;
      const bool ellipsis_value =
          has_ellipsis && ((ellipsis_slice != nullptr && ellipsis_slice->kind == TypeKind::Slice &&
                            types.identical(ellipsis_slice->element, slice->element)) ||
                           (types.identical(slice->element, types.basic(BasicKind::Uint8)) &&
                            types.isString(arguments[index].type)));
      if (!ellipsis_value && !assignableTo(arguments[index], slice->element, types)) {
        return operandFailure(CheckErrorCode::TypeMismatch,
                              "append element is not assignable to slice element type");
      }
    }
    result.type = arguments[0].type;
    break;
  }
  case BuiltinKind::Cap:
  case BuiltinKind::Len: {
    if (const auto error = require_count(1, 1)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *argument = underlyingType(arguments[0].type, types);
    const bool pointer_array = argument != nullptr && argument->kind == TypeKind::Pointer &&
                               underlyingType(argument->element, types) != nullptr &&
                               underlyingType(argument->element, types)->kind == TypeKind::Array;
    const bool accepts =
        argument != nullptr &&
        (argument->kind == TypeKind::Array || pointer_array || argument->kind == TypeKind::Slice ||
         argument->kind == TypeKind::Channel ||
         (builtin == BuiltinKind::Len &&
          (argument->kind == TypeKind::Map || types.isString(arguments[0].type))));
    if (!accepts) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            std::string(builtinKindName(builtin)) + " argument has invalid type");
    }
    result.type = types.basic(BasicKind::Int);
    if ((builtin == BuiltinKind::Len && arguments[0].mode == OperandMode::Constant &&
         types.isString(arguments[0].type)) ||
        (array_length_constant_eligible && (argument->kind == TypeKind::Array || pointer_array))) {
      std::uint64_t length = 0;
      if (types.isString(arguments[0].type)) {
        length = arguments[0].constant.text.size();
      } else {
        const SemanticType *array =
            argument->kind == TypeKind::Array ? argument : underlyingType(argument->element, types);
        length = array->array_length;
      }
      result.mode = OperandMode::Constant;
      result.constant = ConstantValue::integer(std::to_string(length));
    }
    break;
  }
  case BuiltinKind::Clear: {
    if (const auto error = require_count(1, 1)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *argument = underlyingType(arguments[0].type, types);
    if (argument == nullptr ||
        (argument->kind != TypeKind::Map && argument->kind != TypeKind::Slice)) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "clear argument must be a map or slice");
    }
    result.mode = OperandMode::NoValue;
    break;
  }
  case BuiltinKind::Close: {
    if (const auto error = require_count(1, 1)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *channel = underlyingType(arguments[0].type, types);
    if (channel == nullptr || channel->kind != TypeKind::Channel ||
        channel->channel_direction == ChannelDirection::ReceiveOnly) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "close argument must be a send-capable channel");
    }
    result.mode = OperandMode::NoValue;
    break;
  }
  case BuiltinKind::Complex: {
    if (const auto error = require_count(2, 2)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *real_type = underlyingType(arguments[0].type, types);
    const SemanticType *imaginary_type = underlyingType(arguments[1].type, types);
    const auto is_float = [](const SemanticType *type) {
      return type != nullptr && type->kind == TypeKind::Basic &&
             (type->basic == BasicKind::Float32 || type->basic == BasicKind::Float64 ||
              type->basic == BasicKind::UntypedInt || type->basic == BasicKind::UntypedRune ||
              type->basic == BasicKind::UntypedFloat);
    };
    if (!is_float(real_type) || !is_float(imaginary_type) ||
        !binaryTypesCompatible(arguments[0], arguments[1], types)) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "complex arguments must have compatible floating-point types");
    }
    const bool both_untyped =
        types.isUntyped(arguments[0].type) && types.isUntyped(arguments[1].type);
    const BasicKind typed_component =
        !types.isUntyped(arguments[0].type) ? real_type->basic : imaginary_type->basic;
    result.type = types.basic(both_untyped                            ? BasicKind::UntypedComplex
                              : typed_component == BasicKind::Float32 ? BasicKind::Complex64
                                                                      : BasicKind::Complex128);
    if (arguments[0].mode == OperandMode::Constant && arguments[1].mode == OperandMode::Constant) {
      ConstantValue imaginary = arguments[1].constant;
      imaginary.kind = ConstantKind::Complex;
      imaginary.imaginary_numerator = imaginary.real_numerator;
      imaginary.imaginary_denominator = imaginary.real_denominator;
      imaginary.real_numerator = "0";
      imaginary.real_denominator = "1";
      auto combined =
          evaluateBinaryConstant(lex::TokenKind::Plus, arguments[0].constant, imaginary);
      if (combined) {
        result.mode = OperandMode::Constant;
        result.constant = std::move(combined).value();
        auto represented = convertConstantValue(result.constant, result.type, types);
        if (!represented) {
          return operandFailure(CheckErrorCode::InvalidBuiltin, represented.error().message);
        }
        result.constant = std::move(represented).value();
      }
    }
    break;
  }
  case BuiltinKind::Copy: {
    if (const auto error = require_count(2, 2)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *destination = underlyingType(arguments[0].type, types);
    const SemanticType *source = underlyingType(arguments[1].type, types);
    const bool string_to_bytes =
        destination != nullptr && destination->kind == TypeKind::Slice &&
        types.isString(arguments[1].type) &&
        types.identical(destination->element, types.basic(BasicKind::Uint8));
    if (!string_to_bytes &&
        (destination == nullptr || source == nullptr || destination->kind != TypeKind::Slice ||
         source->kind != TypeKind::Slice ||
         !types.identical(destination->element, source->element))) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "copy requires slices with identical element types");
    }
    result.type = types.basic(BasicKind::Int);
    break;
  }
  case BuiltinKind::Delete: {
    if (const auto error = require_count(2, 2)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *map = underlyingType(arguments[0].type, types);
    if (map == nullptr || map->kind != TypeKind::Map ||
        !assignableTo(arguments[1], map->key, types)) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "delete requires a map and assignable key");
    }
    result.mode = OperandMode::NoValue;
    break;
  }
  case BuiltinKind::Imag:
  case BuiltinKind::Real: {
    if (const auto error = require_count(1, 1)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *argument = underlyingType(arguments[0].type, types);
    if (argument == nullptr || argument->kind != TypeKind::Basic ||
        (argument->basic != BasicKind::Complex64 && argument->basic != BasicKind::Complex128 &&
         argument->basic != BasicKind::UntypedComplex)) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            std::string(builtinKindName(builtin)) + " argument must be complex");
    }
    result.type = types.basic(argument->basic == BasicKind::Complex64    ? BasicKind::Float32
                              : argument->basic == BasicKind::Complex128 ? BasicKind::Float64
                                                                         : BasicKind::UntypedFloat);
    if (arguments[0].mode == OperandMode::Constant) {
      ConstantValue component;
      component.kind = ConstantKind::Rational;
      if (builtin == BuiltinKind::Real) {
        component.real_numerator = arguments[0].constant.real_numerator;
        component.real_denominator = arguments[0].constant.real_denominator;
      } else {
        component.real_numerator = arguments[0].constant.imaginary_numerator;
        component.real_denominator = arguments[0].constant.imaginary_denominator;
      }
      auto represented = convertConstantValue(component, result.type, types);
      if (!represented) {
        return operandFailure(CheckErrorCode::InvalidBuiltin, represented.error().message);
      }
      result.mode = OperandMode::Constant;
      result.constant = std::move(represented).value();
    }
    break;
  }
  case BuiltinKind::Make: {
    if (const auto error = require_count(1, 3)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    const SemanticType *made = underlyingType(arguments[0].type, types);
    if (arguments[0].mode != OperandMode::Type || made == nullptr ||
        (made->kind != TypeKind::Slice && made->kind != TypeKind::Map &&
         made->kind != TypeKind::Channel)) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "make first argument must be slice, map, or channel type");
    }
    const std::size_t maximum = made->kind == TypeKind::Slice ? 3U : 2U;
    if (arguments.size() > maximum || (made->kind == TypeKind::Slice && arguments.size() < 2U)) {
      return operandFailure(CheckErrorCode::ArityMismatch,
                            "make argument count does not match the constructed type");
    }
    for (std::size_t index = 1; index < arguments.size(); ++index) {
      if (!is_value(arguments[index]) || !isIntegerIndex(arguments[index], types)) {
        return operandFailure(CheckErrorCode::TypeMismatch, "make size arguments must be integers");
      }
      if (arguments[index].mode == OperandMode::Constant &&
          (!constantIndex(arguments[index]) ||
           !representable(arguments[index].constant, types.basic(BasicKind::Int), types))) {
        return operandFailure(CheckErrorCode::InvalidBuiltin,
                              "make size must be a non-negative int-representable constant");
      }
    }
    if (made->kind == TypeKind::Slice && arguments.size() == 3U) {
      const auto length = constantIndex(arguments[1]);
      const auto capacity = constantIndex(arguments[2]);
      if (length && capacity && *length > *capacity) {
        return operandFailure(CheckErrorCode::InvalidBuiltin, "make slice length exceeds capacity");
      }
    }
    result.type = arguments[0].type;
    break;
  }
  case BuiltinKind::Max:
  case BuiltinKind::Min: {
    if (const auto error = require_count(1, static_cast<std::size_t>(-1))) {
      return Result<Operand, CheckError>::failure(*error);
    }
    Operand exemplar = arguments[0];
    if (!types.isOrdered(exemplar.type)) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "min/max arguments must have compatible ordered types");
    }
    for (std::size_t index = 1; index < arguments.size(); ++index) {
      const Operand &argument = arguments[index];
      if (!types.isOrdered(argument.type) || !binaryTypesCompatible(exemplar, argument, types)) {
        return operandFailure(CheckErrorCode::InvalidBuiltin,
                              "min/max arguments must have compatible ordered types");
      }
      if (types.isUntyped(exemplar.type) && !types.isUntyped(argument.type)) {
        exemplar.type = argument.type;
      } else if (types.isUntyped(exemplar.type) && types.isUntyped(argument.type)) {
        exemplar.type = commonUntypedType(exemplar.type, argument.type, types);
      }
    }
    result.type = exemplar.type;
    const bool all_constants =
        std::all_of(arguments.begin(), arguments.end(),
                    [](const Operand &argument) { return argument.mode == OperandMode::Constant; });
    if (all_constants) {
      std::size_t selected = 0;
      for (std::size_t index = 1; index < arguments.size(); ++index) {
        auto ordered = evaluateBinaryConstant(lex::TokenKind::Less,
                                              constantForOperand(arguments[index], types),
                                              constantForOperand(arguments[selected], types));
        if (!ordered) {
          return operandFailure(CheckErrorCode::InvalidBuiltin, ordered.error().message);
        }
        const bool argument_less = ordered.value().boolean;
        if ((builtin == BuiltinKind::Min && argument_less) ||
            (builtin == BuiltinKind::Max && !argument_less)) {
          selected = index;
        }
      }
      result.mode = OperandMode::Constant;
      result.constant = constantForOperand(arguments[selected], types);
      if (!types.isUntyped(result.type)) {
        auto represented = convertConstantValue(result.constant, result.type, types);
        if (!represented) {
          return operandFailure(CheckErrorCode::InvalidBuiltin, represented.error().message);
        }
        result.constant = std::move(represented).value();
      }
    }
    break;
  }
  case BuiltinKind::New: {
    if (const auto error = require_count(1, 1)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    if (arguments[0].mode != OperandMode::Type || arguments[0].type == types.invalidType() ||
        types.type(arguments[0].type) == nullptr) {
      return operandFailure(CheckErrorCode::InvalidBuiltin, "new argument must be a type");
    }
    result.type = types.pointerTo(arguments[0].type);
    break;
  }
  case BuiltinKind::Panic:
    if (const auto error = require_count(1, 1)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    if (arguments[0].mode == OperandMode::NoValue || arguments[0].mode == OperandMode::Type ||
        arguments[0].mode == OperandMode::Builtin) {
      return operandFailure(CheckErrorCode::InvalidBuiltin, "panic argument must be a value");
    }
    result.mode = OperandMode::NoValue;
    break;
  case BuiltinKind::Print:
  case BuiltinKind::Println:
    if (std::any_of(arguments.begin(), arguments.end(),
                    [](const Operand &argument) { return argument.mode == OperandMode::Nil; })) {
      return operandFailure(CheckErrorCode::InvalidBuiltin,
                            "print cannot infer a type for untyped nil");
    }
    result.mode = OperandMode::NoValue;
    break;
  case BuiltinKind::Recover:
    if (const auto error = require_count(0, 0)) {
      return Result<Operand, CheckError>::failure(*error);
    }
    result.type = types.interfaceType();
    break;
  }
  return Result<Operand, CheckError>::success(std::move(result));
}

Result<bool, CheckError> checkGoDeferCall(const Operand &call_result) {
  if (call_result.mode == OperandMode::Invalid) {
    return Result<bool, CheckError>::success(false);
  }
  if (!call_result.call_result || !call_result.statement_eligible) {
    return checkFailure(CheckErrorCode::InvalidCall,
                        "go/defer operand must be a function or builtin call");
  }
  return Result<bool, CheckError>::success(true);
}

Result<Selection, CheckError> lookupFieldOrMethod(TypeID receiver, std::string_view name,
                                                  bool addressable, bool type_expression,
                                                  TypeContext &types,
                                                  std::string_view accessing_package) {
  if (name.empty() || name == "_") {
    return Result<Selection, CheckError>::failure(
        CheckError{CheckErrorCode::InvalidSelector, "blank or empty selector names never resolve"});
  }
  const SemanticType *receiver_raw = types.type(types.unalias(receiver));
  if (receiver_raw != nullptr && receiver_raw->kind == TypeKind::Pointer) {
    const SemanticType *pointed = types.type(types.underlying(receiver_raw->element));
    if (pointed != nullptr && pointed->kind == TypeKind::Interface) {
      return Result<Selection, CheckError>::failure(
          CheckError{CheckErrorCode::InvalidSelector, "a pointer to an interface has no methods"});
    }
  }
  struct Candidate final {
    TypeID type;
    std::vector<std::uint32_t> path;
    bool indirect = false;
    bool multiples = false;
  };
  std::vector<Candidate> current{{receiver, {}, false, false}};
  std::unordered_set<std::uint32_t> seen;
  const auto normalized = [&](TypeID type) {
    type = types.unalias(type);
    const SemanticType *raw = types.type(type);
    if (raw != nullptr && raw->kind == TypeKind::Pointer) {
      type = types.unalias(raw->element);
    }
    return type;
  };
  const auto consolidate = [&](std::vector<Candidate> candidates) {
    std::vector<Candidate> result;
    std::unordered_map<std::uint32_t, std::size_t> positions;
    for (Candidate &candidate : candidates) {
      const TypeID identity = normalized(candidate.type);
      const auto found = positions.find(identity.value());
      if (found == positions.end()) {
        positions.emplace(identity.value(), result.size());
        result.push_back(std::move(candidate));
      } else {
        result[found->second].multiples = true;
      }
    }
    return result;
  };
  for (std::size_t depth = 0; !current.empty(); ++depth) {
    std::vector<Selection> matches;
    std::vector<Candidate> next;
    for (const Candidate &candidate : current) {
      TypeID current_type = types.unalias(candidate.type);
      bool indirect = candidate.indirect;
      const SemanticType *raw = types.type(current_type);
      if (raw != nullptr && raw->kind == TypeKind::Pointer) {
        indirect = true;
        current_type = types.unalias(raw->element);
        raw = types.type(current_type);
      }
      if (raw == nullptr ||
          (raw->kind == TypeKind::Named && seen.find(current_type.value()) != seen.end())) {
        continue;
      }
      const bool current_is_named = raw->kind == TypeKind::Named;
      if (current_is_named) {
        const std::vector<Method> &methods = raw->methods;
        for (std::size_t method_index = 0; method_index < methods.size(); ++method_index) {
          const Method &method = methods[method_index];
          const bool visible =
              isExportedIdentifier(method.name) || method.package_path == accessing_package;
          if (method.name != name || !visible) {
            continue;
          }
          if (method.pointer_receiver && !indirect && (type_expression || !addressable)) {
            continue;
          }
          TypeID selection_type = method.signature;
          if (type_expression) {
            const SemanticType *signature = types.type(method.signature);
            if (signature == nullptr || signature->kind != TypeKind::Signature) {
              continue;
            }
            const std::size_t parameter_count =
                signature->elements.size() - signature->result_count;
            std::vector<TypeID> parameters;
            parameters.reserve(parameter_count + 1U);
            parameters.push_back(receiver);
            parameters.insert(parameters.end(), signature->elements.begin(),
                              signature->elements.begin() +
                                  static_cast<std::ptrdiff_t>(parameter_count));
            std::vector<TypeID> results(signature->elements.begin() +
                                            static_cast<std::ptrdiff_t>(parameter_count),
                                        signature->elements.end());
            selection_type =
                types.signature(std::move(parameters), std::move(results), signature->variadic);
          }
          std::vector<std::uint32_t> method_path = candidate.path;
          method_path.push_back(static_cast<std::uint32_t>(method_index));
          matches.push_back(Selection{type_expression ? SelectionKind::MethodExpression
                                                      : SelectionKind::MethodValue,
                                      receiver, selection_type, std::move(method_path), method.name,
                                      indirect || method.pointer_receiver});
          if (candidate.multiples) {
            matches.push_back(matches.back());
          }
        }
        raw = types.type(current_type);
        if (raw == nullptr) {
          continue;
        }
      }
      // A type parameter may have a concrete core type as well as a carrier
      // interface. Selectors are determined by the constraint's method set,
      // not by the core type; following underlying(T) would skip that carrier
      // whenever an exact term such as X is present.
      const SemanticType *structure =
          raw != nullptr && raw->kind == TypeKind::TypeParameter
              ? types.type(raw->underlying)
              : types.type(types.underlying(current_type));
      if (structure != nullptr && structure->kind == TypeKind::Interface) {
        const std::vector<Method> &methods = structure->methods;
        for (std::size_t method_index = 0; method_index < methods.size(); ++method_index) {
          const Method &method = methods[method_index];
          const bool visible =
              isExportedIdentifier(method.name) || method.package_path == accessing_package;
          if (method.name != name || !visible) {
            continue;
          }
          TypeID selection_type = method.signature;
          if (type_expression) {
            const SemanticType *signature = types.type(method.signature);
            if (signature == nullptr || signature->kind != TypeKind::Signature) {
              continue;
            }
            const std::size_t parameter_count =
                signature->elements.size() - signature->result_count;
            std::vector<TypeID> parameters;
            parameters.reserve(parameter_count + 1U);
            parameters.push_back(receiver);
            parameters.insert(parameters.end(), signature->elements.begin(),
                              signature->elements.begin() +
                                  static_cast<std::ptrdiff_t>(parameter_count));
            std::vector<TypeID> results(signature->elements.begin() +
                                            static_cast<std::ptrdiff_t>(parameter_count),
                                        signature->elements.end());
            selection_type =
                types.signature(std::move(parameters), std::move(results), signature->variadic);
          }
          std::vector<std::uint32_t> method_path = candidate.path;
          method_path.push_back(static_cast<std::uint32_t>(method_index));
          matches.push_back(Selection{type_expression ? SelectionKind::MethodExpression
                                                      : SelectionKind::MethodValue,
                                      receiver, selection_type, std::move(method_path), method.name,
                                      indirect});
          if (candidate.multiples) {
            matches.push_back(matches.back());
          }
        }
        if (current_is_named) {
          seen.insert(current_type.value());
        }
        continue;
      }
      if (structure == nullptr || structure->kind != TypeKind::Struct) {
        continue;
      }
      for (std::size_t index = 0; index < structure->fields.size(); ++index) {
        const StructField &field = structure->fields[index];
        std::vector<std::uint32_t> path = candidate.path;
        path.push_back(static_cast<std::uint32_t>(index));
        const bool visible = field.exported || field.package_path == accessing_package;
        if (!type_expression && field.name == name && visible) {
          matches.push_back(Selection{SelectionKind::FieldValue, receiver, field.type,
                                      std::move(path), field.name, indirect});
          if (candidate.multiples) {
            matches.push_back(matches.back());
          }
        }
        if (field.embedded) {
          next.push_back(Candidate{field.type, std::move(path), indirect, candidate.multiples});
        }
      }
      if (current_is_named) {
        seen.insert(current_type.value());
      }
    }
    if (matches.size() == 1U) {
      return Result<Selection, CheckError>::success(std::move(matches.front()));
    }
    if (matches.size() > 1U) {
      return Result<Selection, CheckError>::failure(
          CheckError{CheckErrorCode::AmbiguousSelector, "selector " + std::string(name) +
                                                            " is ambiguous at promotion depth " +
                                                            std::to_string(depth)});
    }
    current = consolidate(std::move(next));
  }
  return Result<Selection, CheckError>::failure(CheckError{
      CheckErrorCode::InvalidSelector,
      "type " + types.format(receiver) + " has no field or method " + std::string(name)});
}

} // namespace lions::sema
