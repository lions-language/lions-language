// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_HIR_HIR_H
#define LIONS_HIR_HIR_H

#include "lions/AST/ASTNode.h"
#include "lions/Basic/Result.h"
#include "lions/Sema/SemanticModel.h"

#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace lions::hir {

using TypeKind = sema::TypeKind;

class FunctionID final {
public:
  constexpr FunctionID() noexcept = default;
  explicit constexpr FunctionID(std::uint32_t value) noexcept : value_(value) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(FunctionID, FunctionID) noexcept = default;

private:
  std::uint32_t value_ = 0;
};

class LocalID final {
public:
  constexpr LocalID() noexcept = default;
  explicit constexpr LocalID(std::uint32_t value) noexcept : value_(value) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(LocalID, LocalID) noexcept = default;

private:
  std::uint32_t value_ = 0;
};

class ExprID final {
public:
  constexpr ExprID() noexcept = default;
  explicit constexpr ExprID(std::uint32_t value) noexcept : value_(value) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(ExprID, ExprID) noexcept = default;

private:
  std::uint32_t value_ = 0;
};

enum class ExprKind : std::uint8_t {
  Error,
  Integer,
  Boolean,
  Local,
  Unary,
  Binary,
  Call,
};

[[nodiscard]] std::string_view exprKindName(ExprKind kind) noexcept;

struct Expr final {
  ExprID id;
  ExprKind kind = ExprKind::Error;
  TypeKind type = TypeKind::Error;
  SourceSpan span;
  std::int64_t integer = 0;
  bool boolean = false;
  LocalID local;
  FunctionID callee;
  ast::UnaryOperator unary = ast::UnaryOperator::Positive;
  ast::BinaryOperator binary = ast::BinaryOperator::Add;
  std::vector<ExprID> operands;
};

enum class StmtKind : std::uint8_t {
  Error,
  Block,
  Declare,
  Assign,
  Evaluate,
  Return,
};

[[nodiscard]] std::string_view stmtKindName(StmtKind kind) noexcept;

struct Stmt final {
  StmtKind kind = StmtKind::Error;
  SourceSpan span;
  LocalID local;
  ExprID expression;
  std::vector<Stmt> children;
};

struct Local final {
  LocalID id;
  std::string name;
  TypeKind type = TypeKind::Error;
  SourceSpan span;
  bool parameter = false;
};

struct Function final {
  FunctionID id;
  std::string name;
  SourceSpan span;
  TypeKind result = TypeKind::Void;
  std::vector<Local> locals;
  std::vector<LocalID> parameters;
  std::vector<Expr> expressions;
  Stmt body;

  [[nodiscard]] const Expr *expression(ExprID id) const noexcept;
  [[nodiscard]] const Local *local(LocalID id) const noexcept;
};

struct Module final {
  std::string package_name;
  std::vector<Function> functions;

  [[nodiscard]] const Function *function(FunctionID id) const noexcept;
};

enum class LoweringFailureCode : std::uint8_t {
  InvalidSemanticModel,
  InvalidSource,
};

struct LoweringFailure final {
  LoweringFailureCode code;
  std::string message;
};

using LoweringResult = Result<Module, LoweringFailure>;

class Lowering final {
public:
  [[nodiscard]] static LoweringResult
  lower(const ast::File &file, const sema::SemanticModel &semantics, const SourceManager &sources);
};

void printModule(const Module &module, std::ostream &stream);

static_assert(sizeof(FunctionID) == 4);
static_assert(sizeof(LocalID) == 4);
static_assert(sizeof(ExprID) == 4);

} // namespace lions::hir

#endif
