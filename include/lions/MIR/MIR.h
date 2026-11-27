// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_MIR_MIR_H
#define LIONS_MIR_MIR_H

#include "lions/Basic/Result.h"
#include "lions/HIR/HIR.h"

#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace lions::mir {

using TypeKind = hir::TypeKind;
using FunctionID = hir::FunctionID;

class ValueID final {
public:
  constexpr ValueID() noexcept = default;
  explicit constexpr ValueID(std::uint32_t value) noexcept : value_(value) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(ValueID, ValueID) noexcept = default;

private:
  std::uint32_t value_ = 0;
};

enum class Opcode : std::uint8_t {
  Parameter,
  ConstantInt,
  ConstantBool,
  Negate,
  LogicalNot,
  Add,
  Subtract,
  Multiply,
  Divide,
  Remainder,
  Equal,
  NotEqual,
  Less,
  LessEqual,
  Greater,
  GreaterEqual,
  LogicalAnd,
  LogicalOr,
  Call,
};

[[nodiscard]] std::string_view opcodeName(Opcode opcode) noexcept;

struct Instruction final {
  ValueID id;
  Opcode opcode = Opcode::ConstantInt;
  TypeKind type = TypeKind::Error;
  SourceSpan span;
  std::int64_t integer = 0;
  bool boolean = false;
  std::uint32_t parameter_index = 0;
  FunctionID callee;
  std::vector<ValueID> operands;
};

enum class TerminatorKind : std::uint8_t {
  Return,
  Unreachable,
};

struct Terminator final {
  TerminatorKind kind = TerminatorKind::Unreachable;
  SourceSpan span;
  ValueID value;
};

struct BasicBlock final {
  std::uint32_t id = 1;
  std::vector<ValueID> instructions;
  Terminator terminator;
};

struct Function final {
  FunctionID id;
  std::string name;
  TypeKind result = TypeKind::Void;
  std::vector<TypeKind> parameters;
  std::vector<Instruction> values;
  BasicBlock entry;

  [[nodiscard]] const Instruction *value(ValueID id) const noexcept;
};

struct Module final {
  std::string package_name;
  std::vector<Function> functions;

  [[nodiscard]] const Function *function(FunctionID id) const noexcept;
};

enum class LoweringFailureCode : std::uint8_t {
  InvalidHIR,
  UninitializedLocal,
};

struct LoweringFailure final {
  LoweringFailureCode code;
  std::string message;
};

using LoweringResult = Result<Module, LoweringFailure>;

class Lowering final {
public:
  [[nodiscard]] static LoweringResult lower(const hir::Module &module);
};

enum class VerificationErrorCode : std::uint8_t {
  InvalidIdentity,
  InvalidOperand,
  TypeMismatch,
  InvalidCall,
  InvalidTerminator,
  ErrorValue,
};

struct VerificationError final {
  VerificationErrorCode code;
  std::string message;
};

using VerificationResult = Result<std::monostate, VerificationError>;

class Verifier final {
public:
  [[nodiscard]] static VerificationResult verify(const Module &module);
};

void printModule(const Module &module, std::ostream &stream);

static_assert(sizeof(ValueID) == 4);

} // namespace lions::mir

#endif
