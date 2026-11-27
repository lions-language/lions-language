// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_AST_ASTNODE_H
#define LIONS_AST_ASTNODE_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/SourceLocation.h"

#include <cstdint>
#include <type_traits>

namespace lions::ast {

class ASTContext;

// A dense identity allocated by one ASTContext. Like FileID, the numeric value
// is session-local and must not be serialized as a persistent node identity.
class NodeID final {
public:
  constexpr NodeID() noexcept = default;

  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr bool isInvalid() const noexcept { return !isValid(); }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }

  friend constexpr bool operator==(NodeID, NodeID) noexcept = default;

private:
  friend class ASTContext;
  explicit constexpr NodeID(std::uint32_t value) noexcept : value_(value) {}

  std::uint32_t value_ = 0;
};

enum class NodeKind : std::uint8_t {
  File,

  ErrorDecl,
  ParameterDecl,
  VariableDecl,
  FunctionDecl,

  ErrorStmt,
  BlockStmt,
  ReturnStmt,
  DeclStmt,
  ExprStmt,
  AssignmentStmt,

  ErrorExpr,
  IdentifierExpr,
  IntegerLiteralExpr,
  ParenExpr,
  UnaryExpr,
  BinaryExpr,
  CallExpr,
};

[[nodiscard]] const char *nodeKindName(NodeKind kind) noexcept;
[[nodiscard]] constexpr bool isDeclKind(NodeKind kind) noexcept {
  return kind >= NodeKind::ErrorDecl && kind <= NodeKind::FunctionDecl;
}
[[nodiscard]] constexpr bool isStmtKind(NodeKind kind) noexcept {
  return kind >= NodeKind::ErrorStmt && kind <= NodeKind::AssignmentStmt;
}
[[nodiscard]] constexpr bool isExprKind(NodeKind kind) noexcept {
  return kind >= NodeKind::ErrorExpr && kind <= NodeKind::CallExpr;
}

class ASTNode {
public:
  [[nodiscard]] constexpr NodeID id() const noexcept { return id_; }
  [[nodiscard]] constexpr NodeKind kind() const noexcept { return kind_; }
  [[nodiscard]] constexpr SourceSpan span() const noexcept { return span_; }

  ASTNode(const ASTNode &) = delete;
  ASTNode &operator=(const ASTNode &) = delete;

  [[nodiscard]] static constexpr bool classof(NodeKind) noexcept { return true; }

protected:
  constexpr ASTNode(NodeID id, NodeKind kind, SourceSpan span) noexcept
      : id_(id), kind_(kind), span_(span) {}
  ~ASTNode() = default;

  void operator delete(void *) = delete;

private:
  NodeID id_;
  NodeKind kind_;
  SourceSpan span_;
};

class Decl : public ASTNode {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept { return isDeclKind(kind); }

protected:
  constexpr Decl(NodeID id, NodeKind kind, SourceSpan span) noexcept : ASTNode(id, kind, span) {}
};

class Stmt : public ASTNode {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept { return isStmtKind(kind); }

protected:
  constexpr Stmt(NodeID id, NodeKind kind, SourceSpan span) noexcept : ASTNode(id, kind, span) {}
};

class Expr : public ASTNode {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept { return isExprKind(kind); }

protected:
  constexpr Expr(NodeID id, NodeKind kind, SourceSpan span) noexcept : ASTNode(id, kind, span) {}
};

template <typename To> [[nodiscard]] const To *dynCast(const ASTNode *node) noexcept {
  static_assert(std::is_base_of_v<ASTNode, To>, "AST casts require an ASTNode type");
  return node != nullptr && To::classof(node->kind()) ? static_cast<const To *>(node) : nullptr;
}

template <typename To> [[nodiscard]] bool isa(const ASTNode *node) noexcept {
  return dynCast<To>(node) != nullptr;
}

class File final : public ASTNode {
public:
  [[nodiscard]] SourceSpan packageNameSpan() const noexcept { return package_name_span_; }
  [[nodiscard]] bool hasPackageName() const noexcept { return !package_name_span_.isEmpty(); }
  [[nodiscard]] ArrayRef<const Decl *> declarations() const noexcept { return declarations_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::File;
  }

private:
  friend class ASTContext;
  File(NodeID id, SourceSpan span, SourceSpan package_name_span,
       ArrayRef<const Decl *> declarations) noexcept
      : ASTNode(id, NodeKind::File, span), package_name_span_(package_name_span),
        declarations_(declarations) {}

  SourceSpan package_name_span_;
  ArrayRef<const Decl *> declarations_;
};

class ErrorDecl final : public Decl {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::ErrorDecl;
  }

private:
  friend class ASTContext;
  ErrorDecl(NodeID id, SourceSpan span) noexcept : Decl(id, NodeKind::ErrorDecl, span) {}
};

class ParameterDecl final : public Decl {
public:
  [[nodiscard]] SourceSpan nameSpan() const noexcept { return name_span_; }
  [[nodiscard]] const Expr &type() const noexcept { return *type_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::ParameterDecl;
  }

private:
  friend class ASTContext;
  ParameterDecl(NodeID id, SourceSpan span, SourceSpan name_span, const Expr *type) noexcept
      : Decl(id, NodeKind::ParameterDecl, span), name_span_(name_span), type_(type) {}

  SourceSpan name_span_;
  const Expr *type_;
};

class VariableDecl final : public Decl {
public:
  [[nodiscard]] SourceSpan nameSpan() const noexcept { return name_span_; }
  [[nodiscard]] const Expr *explicitType() const noexcept { return explicit_type_; }
  [[nodiscard]] const Expr *initializer() const noexcept { return initializer_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::VariableDecl;
  }

private:
  friend class ASTContext;
  VariableDecl(NodeID id, SourceSpan span, SourceSpan name_span, const Expr *explicit_type,
               const Expr *initializer) noexcept
      : Decl(id, NodeKind::VariableDecl, span), name_span_(name_span),
        explicit_type_(explicit_type), initializer_(initializer) {}

  SourceSpan name_span_;
  const Expr *explicit_type_;
  const Expr *initializer_;
};

class BlockStmt;

class FunctionDecl final : public Decl {
public:
  [[nodiscard]] SourceSpan nameSpan() const noexcept { return name_span_; }
  [[nodiscard]] ArrayRef<const ParameterDecl *> parameters() const noexcept { return parameters_; }
  [[nodiscard]] const Expr *resultType() const noexcept { return result_type_; }
  [[nodiscard]] const BlockStmt &body() const noexcept { return *body_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::FunctionDecl;
  }

private:
  friend class ASTContext;
  FunctionDecl(NodeID id, SourceSpan span, SourceSpan name_span,
               ArrayRef<const ParameterDecl *> parameters, const Expr *result_type,
               const BlockStmt *body) noexcept
      : Decl(id, NodeKind::FunctionDecl, span), name_span_(name_span), parameters_(parameters),
        result_type_(result_type), body_(body) {}

  SourceSpan name_span_;
  ArrayRef<const ParameterDecl *> parameters_;
  const Expr *result_type_;
  const BlockStmt *body_;
};

class ErrorStmt final : public Stmt {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::ErrorStmt;
  }

private:
  friend class ASTContext;
  ErrorStmt(NodeID id, SourceSpan span) noexcept : Stmt(id, NodeKind::ErrorStmt, span) {}
};

class BlockStmt final : public Stmt {
public:
  [[nodiscard]] ArrayRef<const Stmt *> statements() const noexcept { return statements_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::BlockStmt;
  }

private:
  friend class ASTContext;
  BlockStmt(NodeID id, SourceSpan span, ArrayRef<const Stmt *> statements) noexcept
      : Stmt(id, NodeKind::BlockStmt, span), statements_(statements) {}

  ArrayRef<const Stmt *> statements_;
};

class ReturnStmt final : public Stmt {
public:
  [[nodiscard]] const Expr *result() const noexcept { return result_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::ReturnStmt;
  }

private:
  friend class ASTContext;
  ReturnStmt(NodeID id, SourceSpan span, const Expr *result) noexcept
      : Stmt(id, NodeKind::ReturnStmt, span), result_(result) {}

  const Expr *result_;
};

class DeclStmt final : public Stmt {
public:
  [[nodiscard]] const Decl &declaration() const noexcept { return *declaration_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::DeclStmt;
  }

private:
  friend class ASTContext;
  DeclStmt(NodeID id, SourceSpan span, const Decl *declaration) noexcept
      : Stmt(id, NodeKind::DeclStmt, span), declaration_(declaration) {}

  const Decl *declaration_;
};

class ExprStmt final : public Stmt {
public:
  [[nodiscard]] const Expr &expression() const noexcept { return *expression_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::ExprStmt;
  }

private:
  friend class ASTContext;
  ExprStmt(NodeID id, SourceSpan span, const Expr *expression) noexcept
      : Stmt(id, NodeKind::ExprStmt, span), expression_(expression) {}

  const Expr *expression_;
};

enum class AssignmentKind : std::uint8_t {
  Assign,
  Define,
};

[[nodiscard]] const char *assignmentKindName(AssignmentKind kind) noexcept;

class AssignmentStmt final : public Stmt {
public:
  [[nodiscard]] AssignmentKind assignmentKind() const noexcept { return assignment_kind_; }
  [[nodiscard]] const Expr &target() const noexcept { return *target_; }
  [[nodiscard]] const Expr &value() const noexcept { return *value_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::AssignmentStmt;
  }

private:
  friend class ASTContext;
  AssignmentStmt(NodeID id, SourceSpan span, AssignmentKind assignment_kind, const Expr *target,
                 const Expr *value) noexcept
      : Stmt(id, NodeKind::AssignmentStmt, span), assignment_kind_(assignment_kind),
        target_(target), value_(value) {}

  AssignmentKind assignment_kind_;
  const Expr *target_;
  const Expr *value_;
};

class ErrorExpr final : public Expr {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::ErrorExpr;
  }

private:
  friend class ASTContext;
  ErrorExpr(NodeID id, SourceSpan span) noexcept : Expr(id, NodeKind::ErrorExpr, span) {}
};

class IdentifierExpr final : public Expr {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::IdentifierExpr;
  }

private:
  friend class ASTContext;
  IdentifierExpr(NodeID id, SourceSpan span) noexcept : Expr(id, NodeKind::IdentifierExpr, span) {}
};

class IntegerLiteralExpr final : public Expr {
public:
  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::IntegerLiteralExpr;
  }

private:
  friend class ASTContext;
  IntegerLiteralExpr(NodeID id, SourceSpan span) noexcept
      : Expr(id, NodeKind::IntegerLiteralExpr, span) {}
};

class ParenExpr final : public Expr {
public:
  [[nodiscard]] const Expr &expression() const noexcept { return *expression_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::ParenExpr;
  }

private:
  friend class ASTContext;
  ParenExpr(NodeID id, SourceSpan span, const Expr *expression) noexcept
      : Expr(id, NodeKind::ParenExpr, span), expression_(expression) {}

  const Expr *expression_;
};

enum class UnaryOperator : std::uint8_t {
  Positive,
  Negative,
  LogicalNot,
};

[[nodiscard]] const char *unaryOperatorName(UnaryOperator op) noexcept;

class UnaryExpr final : public Expr {
public:
  [[nodiscard]] UnaryOperator op() const noexcept { return op_; }
  [[nodiscard]] SourceSpan operatorSpan() const noexcept { return operator_span_; }
  [[nodiscard]] const Expr &operand() const noexcept { return *operand_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::UnaryExpr;
  }

private:
  friend class ASTContext;
  UnaryExpr(NodeID id, SourceSpan span, UnaryOperator op, SourceSpan operator_span,
            const Expr *operand) noexcept
      : Expr(id, NodeKind::UnaryExpr, span), op_(op), operator_span_(operator_span),
        operand_(operand) {}

  UnaryOperator op_;
  SourceSpan operator_span_;
  const Expr *operand_;
};

enum class BinaryOperator : std::uint8_t {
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
};

[[nodiscard]] const char *binaryOperatorName(BinaryOperator op) noexcept;

class BinaryExpr final : public Expr {
public:
  [[nodiscard]] BinaryOperator op() const noexcept { return op_; }
  [[nodiscard]] SourceSpan operatorSpan() const noexcept { return operator_span_; }
  [[nodiscard]] const Expr &left() const noexcept { return *left_; }
  [[nodiscard]] const Expr &right() const noexcept { return *right_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::BinaryExpr;
  }

private:
  friend class ASTContext;
  BinaryExpr(NodeID id, SourceSpan span, BinaryOperator op, SourceSpan operator_span,
             const Expr *left, const Expr *right) noexcept
      : Expr(id, NodeKind::BinaryExpr, span), op_(op), operator_span_(operator_span), left_(left),
        right_(right) {}

  BinaryOperator op_;
  SourceSpan operator_span_;
  const Expr *left_;
  const Expr *right_;
};

class CallExpr final : public Expr {
public:
  [[nodiscard]] const Expr &callee() const noexcept { return *callee_; }
  [[nodiscard]] ArrayRef<const Expr *> arguments() const noexcept { return arguments_; }

  [[nodiscard]] static constexpr bool classof(NodeKind kind) noexcept {
    return kind == NodeKind::CallExpr;
  }

private:
  friend class ASTContext;
  CallExpr(NodeID id, SourceSpan span, const Expr *callee,
           ArrayRef<const Expr *> arguments) noexcept
      : Expr(id, NodeKind::CallExpr, span), callee_(callee), arguments_(arguments) {}

  const Expr *callee_;
  ArrayRef<const Expr *> arguments_;
};

static_assert(sizeof(NodeID) == 4, "NodeID must remain a compact scalar identity");
static_assert(sizeof(ASTNode) <= 24, "ASTNode must remain a compact kind/id/span record");
static_assert(std::is_trivially_destructible_v<File>);
static_assert(std::is_trivially_destructible_v<FunctionDecl>);
static_assert(std::is_trivially_destructible_v<ParenExpr>);
static_assert(std::is_trivially_destructible_v<CallExpr>);

} // namespace lions::ast

#endif
