// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/SemanticCore.h"

#include <boost/multiprecision/cpp_int.hpp>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <sstream>
#include <string>
#include <utility>

namespace lions::sema {
namespace {

using BigInt = boost::multiprecision::cpp_int;
constexpr std::size_t kMaximumNumericLiteralBytes = 10000;
constexpr unsigned kMaximumUntypedIntegerBits = 512;

struct Rational final {
  BigInt numerator = 0;
  BigInt denominator = 1;
};

BigInt absolute(BigInt value) { return value < 0 ? -value : value; }

BigInt gcd(BigInt left, BigInt right) {
  left = absolute(std::move(left));
  right = absolute(std::move(right));
  while (right != 0) {
    BigInt remainder = left % right;
    left = std::move(right);
    right = std::move(remainder);
  }
  return left;
}

Rational normalize(Rational value) {
  if (value.denominator == 0) {
    return {0, 0};
  }
  if (value.denominator < 0) {
    value.numerator = -value.numerator;
    value.denominator = -value.denominator;
  }
  const BigInt divisor = gcd(value.numerator, value.denominator);
  if (divisor != 0) {
    value.numerator /= divisor;
    value.denominator /= divisor;
  }
  return value;
}

std::string decimal(const BigInt &value) { return value.convert_to<std::string>(); }

BigInt power(BigInt base, std::uint64_t exponent) {
  BigInt result = 1;
  while (exponent != 0) {
    if ((exponent & 1U) != 0) {
      result *= base;
    }
    exponent >>= 1U;
    if (exponent != 0) {
      base *= base;
    }
  }
  return result;
}

bool parseUnsigned(std::string_view digits, unsigned base, BigInt &value) {
  value = 0;
  bool saw_digit = false;
  for (const char character : digits) {
    if (character == '_') {
      continue;
    }
    unsigned digit = 0;
    if (character >= '0' && character <= '9') {
      digit = static_cast<unsigned>(character - '0');
    } else if (character >= 'a' && character <= 'f') {
      digit = static_cast<unsigned>(character - 'a' + 10);
    } else if (character >= 'A' && character <= 'F') {
      digit = static_cast<unsigned>(character - 'A' + 10);
    } else {
      return false;
    }
    if (digit >= base) {
      return false;
    }
    saw_digit = true;
    value *= base;
    value += digit;
  }
  return saw_digit;
}

bool parseSignedDecimal(std::string_view digits, std::int64_t &value) {
  if (digits.empty()) {
    return false;
  }
  bool negative = false;
  std::size_t index = 0;
  if (digits[index] == '+' || digits[index] == '-') {
    negative = digits[index] == '-';
    ++index;
  }
  if (index == digits.size()) {
    return false;
  }
  std::int64_t result = 0;
  // The semantic core promises exact values through its 512-bit untyped
  // precision boundary. Constructing a decimal BigInt with millions of bits
  // cannot improve a representability decision and turns hostile literals
  // into a resource-exhaustion path.
  constexpr std::int64_t maximum_exponent = 10000;
  for (; index < digits.size(); ++index) {
    if (digits[index] == '_') {
      continue;
    }
    if (digits[index] < '0' || digits[index] > '9') {
      return false;
    }
    const std::int64_t digit = digits[index] - '0';
    if (result > (maximum_exponent - digit) / 10) {
      return false;
    }
    result = result * 10 + digit;
  }
  value = negative ? -result : result;
  return true;
}

Rational parseIntegerRational(std::string_view spelling, bool &valid) {
  valid = false;
  bool negative = false;
  if (!spelling.empty() && (spelling.front() == '+' || spelling.front() == '-')) {
    negative = spelling.front() == '-';
    spelling.remove_prefix(1);
  }
  unsigned base = 10;
  if (spelling.size() >= 2 && spelling[0] == '0') {
    switch (spelling[1]) {
    case 'b':
    case 'B':
      base = 2;
      spelling.remove_prefix(2);
      break;
    case 'o':
    case 'O':
      base = 8;
      spelling.remove_prefix(2);
      break;
    case 'x':
    case 'X':
      base = 16;
      spelling.remove_prefix(2);
      break;
    default:
      if (spelling.size() > 1) {
        base = 8;
        spelling.remove_prefix(1);
      }
      break;
    }
  }
  BigInt result;
  valid = parseUnsigned(spelling, base, result);
  if (negative) {
    result = -result;
  }
  return {std::move(result), 1};
}

Rational parseFloatRational(std::string spelling, bool &valid) {
  valid = false;
  spelling.erase(std::remove(spelling.begin(), spelling.end(), '_'), spelling.end());
  bool negative = false;
  if (!spelling.empty() && (spelling.front() == '+' || spelling.front() == '-')) {
    negative = spelling.front() == '-';
    spelling.erase(spelling.begin());
  }
  const bool hexadecimal =
      spelling.size() >= 2 && spelling[0] == '0' && (spelling[1] == 'x' || spelling[1] == 'X');
  const std::size_t exponent_pos = spelling.find_first_of(hexadecimal ? "pP" : "eE");
  std::string exponent_text =
      exponent_pos == std::string::npos ? std::string{} : spelling.substr(exponent_pos + 1U);
  std::string mantissa = spelling.substr(0, exponent_pos);
  std::int64_t exponent = 0;
  if (!exponent_text.empty() && !parseSignedDecimal(exponent_text, exponent)) {
    return {};
  }
  if (hexadecimal) {
    mantissa.erase(0, 2);
  }
  const std::size_t dot = mantissa.find('.');
  std::uint64_t fractional_digits = 0;
  if (dot != std::string::npos) {
    fractional_digits = mantissa.size() - dot - 1U;
    mantissa.erase(dot, 1);
  }
  BigInt significand;
  if (!parseUnsigned(mantissa, hexadecimal ? 16U : 10U, significand)) {
    return {};
  }
  Rational value{std::move(significand),
                 power(hexadecimal ? BigInt(16) : BigInt(10), fractional_digits)};
  const BigInt exponent_base = hexadecimal ? BigInt(2) : BigInt(10);
  if (exponent >= 0) {
    value.numerator *= power(exponent_base, static_cast<std::uint64_t>(exponent));
  } else {
    value.denominator *= power(exponent_base, static_cast<std::uint64_t>(-exponent));
  }
  if (negative) {
    value.numerator = -value.numerator;
  }
  valid = true;
  return normalize(std::move(value));
}

Rational rational(const ConstantValue &value, bool imaginary = false) {
  Rational result;
  const std::string &numerator = imaginary ? value.imaginary_numerator : value.real_numerator;
  const std::string &denominator = imaginary ? value.imaginary_denominator : value.real_denominator;
  std::istringstream numerator_stream(numerator);
  std::istringstream denominator_stream(denominator);
  numerator_stream >> result.numerator;
  denominator_stream >> result.denominator;
  return normalize(std::move(result));
}

ConstantValue fromRational(Rational value, bool prefer_integer) {
  value = normalize(std::move(value));
  ConstantValue result;
  result.kind =
      prefer_integer && value.denominator == 1 ? ConstantKind::Integer : ConstantKind::Rational;
  result.real_numerator = decimal(value.numerator);
  result.real_denominator = decimal(value.denominator);
  return result;
}

ConstantValue fromComplex(Rational real, Rational imaginary) {
  real = normalize(std::move(real));
  imaginary = normalize(std::move(imaginary));
  if (imaginary.numerator == 0) {
    return fromRational(std::move(real), real.denominator == 1);
  }
  ConstantValue result;
  result.kind = ConstantKind::Complex;
  result.real_numerator = decimal(real.numerator);
  result.real_denominator = decimal(real.denominator);
  result.imaginary_numerator = decimal(imaginary.numerator);
  result.imaginary_denominator = decimal(imaginary.denominator);
  return result;
}

bool isNumber(ConstantKind kind) noexcept {
  return kind == ConstantKind::Integer || kind == ConstantKind::Rational ||
         kind == ConstantKind::Complex;
}

bool isIntegral(const ConstantValue &value) {
  return (value.kind == ConstantKind::Integer || value.kind == ConstantKind::Rational) &&
         rational(value).denominator == 1;
}

Rational add(Rational left, const Rational &right) {
  left.numerator = left.numerator * right.denominator + right.numerator * left.denominator;
  left.denominator *= right.denominator;
  return normalize(std::move(left));
}

Rational subtract(Rational left, const Rational &right) {
  left.numerator = left.numerator * right.denominator - right.numerator * left.denominator;
  left.denominator *= right.denominator;
  return normalize(std::move(left));
}

Rational multiply(Rational left, const Rational &right) {
  left.numerator *= right.numerator;
  left.denominator *= right.denominator;
  return normalize(std::move(left));
}

Rational divide(Rational left, const Rational &right) {
  left.numerator *= right.denominator;
  left.denominator *= right.numerator;
  return normalize(std::move(left));
}

int compare(const Rational &left, const Rational &right) {
  const BigInt difference = left.numerator * right.denominator - right.numerator * left.denominator;
  return difference < 0 ? -1 : difference > 0 ? 1 : 0;
}

ConstantValue boolResult(bool value) { return ConstantValue::booleanValue(value); }

Result<ConstantValue, ConstantError> constantFailure(ConstantErrorCode code, std::string message) {
  return Result<ConstantValue, ConstantError>::failure(ConstantError{code, std::move(message)});
}

bool integerFits(const BigInt &value, unsigned bits, bool signed_type) {
  if (signed_type) {
    const BigInt limit = BigInt(1) << (bits - 1U);
    return value >= -limit && value < limit;
  }
  return value >= 0 && value < (BigInt(1) << bits);
}

bool integerWithinUntypedPrecision(const BigInt &value) {
  const BigInt magnitude = absolute(value);
  return magnitude == 0 || boost::multiprecision::msb(magnitude) < kMaximumUntypedIntegerBits;
}

bool roundBinary(Rational value, unsigned precision, int minimum_normal_exponent,
                 int maximum_exponent, Rational &rounded) {
  value = normalize(std::move(value));
  if (value.denominator == 0) {
    return false;
  }
  if (value.numerator == 0) {
    rounded = {0, 1};
    return true;
  }
  const bool negative = value.numerator < 0;
  const BigInt numerator = absolute(value.numerator);
  const BigInt denominator = value.denominator;
  long long exponent = static_cast<long long>(boost::multiprecision::msb(numerator)) -
                       static_cast<long long>(boost::multiprecision::msb(denominator));
  const bool below_power = exponent >= 0
                               ? numerator < (denominator << static_cast<unsigned>(exponent))
                               : (numerator << static_cast<unsigned>(-exponent)) < denominator;
  if (below_power) {
    --exponent;
  }

  const long long minimum_subnormal_exponent =
      static_cast<long long>(minimum_normal_exponent) - static_cast<long long>(precision - 1U);
  const long long quantum_exponent =
      std::max(exponent - static_cast<long long>(precision - 1U), minimum_subnormal_exponent);
  BigInt scaled_numerator = numerator;
  BigInt scaled_denominator = denominator;
  if (quantum_exponent >= 0) {
    scaled_denominator <<= static_cast<unsigned>(quantum_exponent);
  } else {
    scaled_numerator <<= static_cast<unsigned>(-quantum_exponent);
  }
  BigInt quotient = scaled_numerator / scaled_denominator;
  const BigInt remainder = scaled_numerator % scaled_denominator;
  const BigInt doubled_remainder = remainder << 1U;
  if (doubled_remainder > scaled_denominator ||
      (doubled_remainder == scaled_denominator && (quotient & 1) != 0)) {
    ++quotient;
  }

  Rational result;
  if (quantum_exponent >= 0) {
    result.numerator = quotient << static_cast<unsigned>(quantum_exponent);
  } else {
    result.numerator = std::move(quotient);
    result.denominator = BigInt(1) << static_cast<unsigned>(-quantum_exponent);
  }
  result = normalize(std::move(result));
  const long long maximum_quantum =
      static_cast<long long>(maximum_exponent) - static_cast<long long>(precision - 1U);
  BigInt maximum_finite_numerator = (BigInt(1) << precision) - 1;
  Rational maximum_finite{std::move(maximum_finite_numerator), 1};
  if (maximum_quantum >= 0) {
    maximum_finite.numerator <<= static_cast<unsigned>(maximum_quantum);
  } else {
    maximum_finite.denominator <<= static_cast<unsigned>(-maximum_quantum);
  }
  if (compare(result, maximum_finite) > 0) {
    return false;
  }
  if (negative) {
    result.numerator = -result.numerator;
  }
  rounded = normalize(std::move(result));
  return true;
}

} // namespace

std::string_view constantKindName(ConstantKind kind) noexcept {
  switch (kind) {
  case ConstantKind::Invalid:
    return "invalid";
  case ConstantKind::Bool:
    return "bool";
  case ConstantKind::Integer:
    return "integer";
  case ConstantKind::Rational:
    return "rational";
  case ConstantKind::Complex:
    return "complex";
  case ConstantKind::String:
    return "string";
  case ConstantKind::Nil:
    return "nil";
  }
  return "unknown";
}

std::string ConstantValue::format() const {
  switch (kind) {
  case ConstantKind::Invalid:
    return "<invalid>";
  case ConstantKind::Bool:
    return boolean ? "true" : "false";
  case ConstantKind::Integer:
    return real_numerator;
  case ConstantKind::Rational:
    return real_denominator == "1" ? real_numerator : real_numerator + "/" + real_denominator;
  case ConstantKind::Complex: {
    const std::string real =
        real_denominator == "1" ? real_numerator : real_numerator + "/" + real_denominator;
    const std::string imaginary = imaginary_denominator == "1"
                                      ? imaginary_numerator
                                      : imaginary_numerator + "/" + imaginary_denominator;
    return "(" + real + ")+(" + imaginary + ")i";
  }
  case ConstantKind::String:
    return '"' + text + '"';
  case ConstantKind::Nil:
    return "nil";
  }
  return "<invalid>";
}

ConstantValue ConstantValue::invalid() { return {}; }

ConstantValue ConstantValue::booleanValue(bool value) {
  ConstantValue result;
  result.kind = ConstantKind::Bool;
  result.boolean = value;
  return result;
}

ConstantValue ConstantValue::integer(std::string_view spelling) {
  if (spelling.size() > kMaximumNumericLiteralBytes) {
    return invalid();
  }
  bool valid = false;
  Rational value = parseIntegerRational(spelling, valid);
  return valid ? fromRational(std::move(value), true) : invalid();
}

ConstantValue ConstantValue::floating(std::string_view spelling) {
  if (spelling.size() > kMaximumNumericLiteralBytes) {
    return invalid();
  }
  bool valid = false;
  Rational value = parseFloatRational(std::string(spelling), valid);
  return valid ? fromRational(std::move(value), false) : invalid();
}

ConstantValue ConstantValue::imaginary(std::string_view spelling) {
  if (spelling.size() > kMaximumNumericLiteralBytes) {
    return invalid();
  }
  if (!spelling.empty() && spelling.back() == 'i') {
    spelling.remove_suffix(1);
  }
  bool valid = false;
  Rational value = spelling.find_first_of(".eEpP") == std::string_view::npos
                       ? parseIntegerRational(spelling, valid)
                       : parseFloatRational(std::string(spelling), valid);
  return valid ? fromComplex({0, 1}, std::move(value)) : invalid();
}

ConstantValue ConstantValue::rune(std::string_view normalized_utf8) {
  if (normalized_utf8.empty()) {
    return invalid();
  }
  const unsigned char first = static_cast<unsigned char>(normalized_utf8.front());
  if (normalized_utf8.size() == 1) {
    return fromRational({first, 1}, true);
  }
  std::uint32_t value = 0;
  std::uint32_t width = 0;
  if ((first & 0xe0U) == 0xc0U) {
    value = first & 0x1fU;
    width = 2;
  } else if ((first & 0xf0U) == 0xe0U) {
    value = first & 0x0fU;
    width = 3;
  } else if ((first & 0xf8U) == 0xf0U) {
    value = first & 0x07U;
    width = 4;
  }
  if (width == 0 || normalized_utf8.size() != width) {
    return invalid();
  }
  for (std::uint32_t index = 1; index < width; ++index) {
    const auto byte = static_cast<unsigned char>(normalized_utf8[index]);
    if ((byte & 0xc0U) != 0x80U) {
      return invalid();
    }
    value = (value << 6U) | (byte & 0x3fU);
  }
  const std::uint32_t minimum = width == 2 ? 0x80U : width == 3 ? 0x800U : 0x10000U;
  if (value < minimum || value > 0x10ffffU || (value >= 0xd800U && value <= 0xdfffU)) {
    return invalid();
  }
  return fromRational({value, 1}, true);
}

ConstantValue ConstantValue::string(std::string value) {
  ConstantValue result;
  result.kind = ConstantKind::String;
  result.text = std::move(value);
  return result;
}

ConstantValue ConstantValue::nil() {
  ConstantValue result;
  result.kind = ConstantKind::Nil;
  return result;
}

Result<ConstantValue, ConstantError> evaluateUnaryConstant(lex::TokenKind operation,
                                                           const ConstantValue &operand) {
  if (!operand.isValid()) {
    return constantFailure(ConstantErrorCode::InvalidLiteral, "invalid constant operand");
  }
  if (operation == lex::TokenKind::Bang && operand.kind == ConstantKind::Bool) {
    return Result<ConstantValue, ConstantError>::success(boolResult(!operand.boolean));
  }
  if (!isNumber(operand.kind)) {
    return constantFailure(ConstantErrorCode::InvalidOperator,
                           "unary operator is not defined for this constant");
  }
  if (operation == lex::TokenKind::Plus) {
    return Result<ConstantValue, ConstantError>::success(operand);
  }
  if (operation == lex::TokenKind::Minus) {
    return Result<ConstantValue, ConstantError>::success(
        fromComplex({-rational(operand).numerator, rational(operand).denominator},
                    {-rational(operand, true).numerator, rational(operand, true).denominator}));
  }
  if (operation == lex::TokenKind::Caret && isIntegral(operand)) {
    Rational value = rational(operand);
    value.numerator = ~value.numerator;
    return Result<ConstantValue, ConstantError>::success(fromRational(std::move(value), true));
  }
  return constantFailure(ConstantErrorCode::InvalidOperator,
                         "unary operator is not defined for this constant");
}

Result<ConstantValue, ConstantError> evaluateBinaryConstant(lex::TokenKind operation,
                                                            const ConstantValue &left,
                                                            const ConstantValue &right) {
  using lex::TokenKind;
  if (!left.isValid() || !right.isValid()) {
    return constantFailure(ConstantErrorCode::InvalidLiteral, "invalid constant operand");
  }
  if (operation == TokenKind::AndAnd || operation == TokenKind::OrOr) {
    if (left.kind != ConstantKind::Bool || right.kind != ConstantKind::Bool) {
      return constantFailure(ConstantErrorCode::InvalidOperator,
                             "logical operator requires boolean constants");
    }
    return Result<ConstantValue, ConstantError>::success(
        boolResult(operation == TokenKind::AndAnd ? left.boolean && right.boolean
                                                  : left.boolean || right.boolean));
  }
  if (left.kind == ConstantKind::String && right.kind == ConstantKind::String) {
    switch (operation) {
    case TokenKind::Plus:
      return Result<ConstantValue, ConstantError>::success(
          ConstantValue::string(left.text + right.text));
    case TokenKind::EqualEqual:
      return Result<ConstantValue, ConstantError>::success(boolResult(left.text == right.text));
    case TokenKind::BangEqual:
      return Result<ConstantValue, ConstantError>::success(boolResult(left.text != right.text));
    case TokenKind::Less:
      return Result<ConstantValue, ConstantError>::success(boolResult(left.text < right.text));
    case TokenKind::LessEqual:
      return Result<ConstantValue, ConstantError>::success(boolResult(left.text <= right.text));
    case TokenKind::Greater:
      return Result<ConstantValue, ConstantError>::success(boolResult(left.text > right.text));
    case TokenKind::GreaterEqual:
      return Result<ConstantValue, ConstantError>::success(boolResult(left.text >= right.text));
    default:
      return constantFailure(ConstantErrorCode::InvalidOperator,
                             "operator is not defined for string constants");
    }
  }
  if (!isNumber(left.kind) || !isNumber(right.kind)) {
    if ((operation == TokenKind::EqualEqual || operation == TokenKind::BangEqual) &&
        left.kind == right.kind) {
      const bool equal = left == right;
      return Result<ConstantValue, ConstantError>::success(
          boolResult(operation == TokenKind::EqualEqual ? equal : !equal));
    }
    return constantFailure(ConstantErrorCode::InvalidOperator,
                           "operator requires compatible constants");
  }

  const Rational left_real = rational(left);
  const Rational left_imaginary = rational(left, true);
  const Rational right_real = rational(right);
  const Rational right_imaginary = rational(right, true);
  switch (operation) {
  case TokenKind::Plus:
    return Result<ConstantValue, ConstantError>::success(
        fromComplex(add(left_real, right_real), add(left_imaginary, right_imaginary)));
  case TokenKind::Minus:
    return Result<ConstantValue, ConstantError>::success(
        fromComplex(subtract(left_real, right_real), subtract(left_imaginary, right_imaginary)));
  case TokenKind::Star:
    return Result<ConstantValue, ConstantError>::success(fromComplex(
        subtract(multiply(left_real, right_real), multiply(left_imaginary, right_imaginary)),
        add(multiply(left_real, right_imaginary), multiply(left_imaginary, right_real))));
  case TokenKind::Slash: {
    if (left.kind == ConstantKind::Integer && right.kind == ConstantKind::Integer) {
      if (right_real.numerator == 0) {
        return constantFailure(ConstantErrorCode::DivisionByZero, "constant division by zero");
      }
      return Result<ConstantValue, ConstantError>::success(
          fromRational({left_real.numerator / right_real.numerator, 1}, true));
    }
    const Rational divisor =
        add(multiply(right_real, right_real), multiply(right_imaginary, right_imaginary));
    if (divisor.numerator == 0) {
      return constantFailure(ConstantErrorCode::DivisionByZero, "constant division by zero");
    }
    return Result<ConstantValue, ConstantError>::success(fromComplex(
        divide(add(multiply(left_real, right_real), multiply(left_imaginary, right_imaginary)),
               divisor),
        divide(subtract(multiply(left_imaginary, right_real), multiply(left_real, right_imaginary)),
               divisor)));
  }
  case TokenKind::Percent:
  case TokenKind::Ampersand:
  case TokenKind::Pipe:
  case TokenKind::Caret:
  case TokenKind::AndNot: {
    if (!isIntegral(left) || !isIntegral(right)) {
      return constantFailure(ConstantErrorCode::InvalidOperator,
                             "integer operator requires integer constants");
    }
    BigInt left_integer = left_real.numerator;
    const BigInt right_integer = right_real.numerator;
    if (operation == TokenKind::Percent && right_integer == 0) {
      return constantFailure(ConstantErrorCode::DivisionByZero, "constant remainder by zero");
    }
    if (operation == TokenKind::Percent) {
      left_integer %= right_integer;
    } else if (operation == TokenKind::Ampersand) {
      left_integer &= right_integer;
    } else if (operation == TokenKind::Pipe) {
      left_integer |= right_integer;
    } else if (operation == TokenKind::Caret) {
      left_integer ^= right_integer;
    } else {
      left_integer &= ~right_integer;
    }
    return Result<ConstantValue, ConstantError>::success(
        fromRational({std::move(left_integer), 1}, true));
  }
  case TokenKind::ShiftLeft:
  case TokenKind::ShiftRight: {
    if (!isIntegral(left) || !isIntegral(right) || right_real.numerator < 0 ||
        right_real.numerator > 1074) {
      return constantFailure(ConstantErrorCode::InvalidShift,
                             "constant shift count must be a bounded non-negative integer");
    }
    const auto shift = right_real.numerator.convert_to<unsigned>();
    BigInt result = left_real.numerator;
    operation == TokenKind::ShiftLeft ? result <<= shift : result >>= shift;
    return Result<ConstantValue, ConstantError>::success(
        fromRational({std::move(result), 1}, true));
  }
  case TokenKind::EqualEqual:
  case TokenKind::BangEqual:
    if (left_imaginary.numerator == 0 && right_imaginary.numerator == 0) {
      const bool equal = compare(left_real, right_real) == 0;
      return Result<ConstantValue, ConstantError>::success(
          boolResult(operation == TokenKind::EqualEqual ? equal : !equal));
    } else {
      const bool equal =
          compare(left_real, right_real) == 0 && compare(left_imaginary, right_imaginary) == 0;
      return Result<ConstantValue, ConstantError>::success(
          boolResult(operation == TokenKind::EqualEqual ? equal : !equal));
    }
  case TokenKind::Less:
  case TokenKind::LessEqual:
  case TokenKind::Greater:
  case TokenKind::GreaterEqual: {
    if (left_imaginary.numerator != 0 || right_imaginary.numerator != 0) {
      return constantFailure(ConstantErrorCode::InvalidOperator,
                             "complex constants are not ordered");
    }
    const int ordering = compare(left_real, right_real);
    const bool result = operation == TokenKind::Less        ? ordering < 0
                        : operation == TokenKind::LessEqual ? ordering <= 0
                        : operation == TokenKind::Greater   ? ordering > 0
                                                            : ordering >= 0;
    return Result<ConstantValue, ConstantError>::success(boolResult(result));
  }
  default:
    return constantFailure(ConstantErrorCode::InvalidOperator,
                           "operator is not defined for constants");
  }
}

Result<ConstantValue, ConstantError>
convertConstantValue(const ConstantValue &value, TypeID destination, const TypeContext &types) {
  const SemanticType *type = types.type(types.underlying(destination));
  if (type == nullptr || type->kind != TypeKind::Basic || !value.isValid()) {
    return constantFailure(ConstantErrorCode::NotRepresentable,
                           "constant destination is not a basic type");
  }
  if (type->basic == BasicKind::Bool || type->basic == BasicKind::UntypedBool) {
    return value.kind == ConstantKind::Bool
               ? Result<ConstantValue, ConstantError>::success(value)
               : constantFailure(ConstantErrorCode::NotRepresentable, "constant is not boolean");
  }
  if (type->basic == BasicKind::String || type->basic == BasicKind::UntypedString) {
    return value.kind == ConstantKind::String
               ? Result<ConstantValue, ConstantError>::success(value)
               : constantFailure(ConstantErrorCode::NotRepresentable, "constant is not a string");
  }
  if (type->basic == BasicKind::UntypedNil) {
    return value.kind == ConstantKind::Nil
               ? Result<ConstantValue, ConstantError>::success(value)
               : constantFailure(ConstantErrorCode::NotRepresentable, "constant is not nil");
  }
  if (!isNumber(value.kind)) {
    return constantFailure(ConstantErrorCode::NotRepresentable, "constant is not numeric");
  }
  const Rational real = rational(value);
  const Rational imaginary = rational(value, true);
  const auto integer_result = [&](unsigned bits,
                                  bool signed_type) -> Result<ConstantValue, ConstantError> {
    if (imaginary.numerator != 0 || real.denominator != 1 ||
        !integerFits(real.numerator, bits, signed_type)) {
      return constantFailure(ConstantErrorCode::NotRepresentable,
                             "constant overflows integer destination");
    }
    return Result<ConstantValue, ConstantError>::success(fromRational(real, true));
  };
  const auto float_result = [&](unsigned precision, int minimum_exponent,
                                int maximum_exponent) -> Result<ConstantValue, ConstantError> {
    if (imaginary.numerator != 0) {
      return constantFailure(ConstantErrorCode::NotRepresentable,
                             "complex constant has a non-zero imaginary component");
    }
    Rational rounded;
    if (!roundBinary(real, precision, minimum_exponent, maximum_exponent, rounded)) {
      return constantFailure(ConstantErrorCode::NotRepresentable,
                             "constant overflows floating-point destination");
    }
    ConstantValue result = fromRational(std::move(rounded), false);
    result.kind = ConstantKind::Rational;
    return Result<ConstantValue, ConstantError>::success(std::move(result));
  };
  const auto complex_result = [&](unsigned precision, int minimum_exponent,
                                  int maximum_exponent) -> Result<ConstantValue, ConstantError> {
    Rational rounded_real;
    Rational rounded_imaginary;
    if (!roundBinary(real, precision, minimum_exponent, maximum_exponent, rounded_real) ||
        !roundBinary(imaginary, precision, minimum_exponent, maximum_exponent, rounded_imaginary)) {
      return constantFailure(ConstantErrorCode::NotRepresentable,
                             "constant overflows complex destination");
    }
    ConstantValue result;
    result.kind = ConstantKind::Complex;
    result.real_numerator = decimal(rounded_real.numerator);
    result.real_denominator = decimal(rounded_real.denominator);
    result.imaginary_numerator = decimal(rounded_imaginary.numerator);
    result.imaginary_denominator = decimal(rounded_imaginary.denominator);
    return Result<ConstantValue, ConstantError>::success(std::move(result));
  };
  switch (type->basic) {
  case BasicKind::Int:
  case BasicKind::Int64:
    return integer_result(64, true);
  case BasicKind::Int8:
    return integer_result(8, true);
  case BasicKind::Int16:
    return integer_result(16, true);
  case BasicKind::Int32:
    return integer_result(32, true);
  case BasicKind::Uint:
  case BasicKind::Uint64:
  case BasicKind::Uintptr:
    return integer_result(64, false);
  case BasicKind::Uint8:
    return integer_result(8, false);
  case BasicKind::Uint16:
    return integer_result(16, false);
  case BasicKind::Uint32:
    return integer_result(32, false);
  case BasicKind::Float32:
    return float_result(24, -126, 127);
  case BasicKind::Float64:
    return float_result(53, -1022, 1023);
  case BasicKind::Complex64:
    return complex_result(24, -126, 127);
  case BasicKind::Complex128:
    return complex_result(53, -1022, 1023);
  case BasicKind::UntypedInt:
  case BasicKind::UntypedRune:
    if (imaginary.numerator == 0 && real.denominator == 1 &&
        integerWithinUntypedPrecision(real.numerator)) {
      return Result<ConstantValue, ConstantError>::success(fromRational(real, true));
    }
    break;
  case BasicKind::UntypedFloat:
    if (imaginary.numerator == 0) {
      ConstantValue result = fromRational(real, false);
      result.kind = ConstantKind::Rational;
      return Result<ConstantValue, ConstantError>::success(std::move(result));
    }
    break;
  case BasicKind::UntypedComplex:
    return Result<ConstantValue, ConstantError>::success(value);
  case BasicKind::Bool:
  case BasicKind::String:
  case BasicKind::UntypedBool:
  case BasicKind::UntypedString:
  case BasicKind::UntypedNil:
    break;
  }
  return constantFailure(ConstantErrorCode::NotRepresentable,
                         "constant is not representable by destination type");
}

bool representable(const ConstantValue &value, TypeID destination, const TypeContext &types) {
  return convertConstantValue(value, destination, types).hasValue();
}

ConstantValue iotaConstant(std::uint64_t specification_index) {
  return ConstantValue::integer(std::to_string(specification_index));
}

} // namespace lions::sema
