// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_AST_ASTCONTEXT_H
#define LIONS_AST_ASTCONTEXT_H

#include "lions/AST/ASTNode.h"
#include "lions/Basic/Result.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <new>
#include <stdexcept>
#include <string_view>

namespace lions::ast {

enum class ASTErrorCode : std::uint8_t {
  InvalidSpan,
  EmptyRequiredSpan,
  ChildOutsideParent,
  NullChild,
  ForeignChild,
  AlreadyParented,
  DuplicateChild,
  MissingRequiredChild,
  MissingVariableTypeAndInitializer,
  NodeLimitExceeded,
};

struct ASTError final {
  ASTErrorCode code;
  std::string_view message;
};

template <typename Value> using ASTResult = Result<Value, ASTError>;

struct ASTContextOptions final {
  std::uint32_t max_nodes = std::numeric_limits<std::uint32_t>::max();
};

// ASTContext owns immutable nodes and their child arrays. Nodes are reclaimed
// together when the context dies; individual node deletion is intentionally
// unavailable. All spans supplied to one context must originate from the same
// compilation-session SourceManager.
class ASTContext final {
public:
  explicit ASTContext(ASTContextOptions options = {});
  ~ASTContext();

  ASTContext(const ASTContext &) = delete;
  ASTContext(ASTContext &&) = delete;
  ASTContext &operator=(const ASTContext &) = delete;
  ASTContext &operator=(ASTContext &&) = delete;

  [[nodiscard]] std::size_t nodeCount() const noexcept;
  [[nodiscard]] std::size_t bytesAllocated() const noexcept;
  [[nodiscard]] ArrayRef<const ASTNode *> nodes() const noexcept;
  [[nodiscard]] bool owns(const ASTNode *node) const noexcept;
  [[nodiscard]] const ASTNode *lookup(NodeID id) const noexcept;
  [[nodiscard]] const ASTNode *parent(const ASTNode &node) const noexcept;

  [[nodiscard]] ASTResult<const ErrorDecl *> createErrorDecl(SourceSpan span);
  [[nodiscard]] ASTResult<const ParameterDecl *>
  createParameterDecl(SourceSpan span, SourceSpan name_span, const Expr *type);
  [[nodiscard]] ASTResult<const VariableDecl *> createVariableDecl(SourceSpan span,
                                                                   SourceSpan name_span,
                                                                   const Expr *explicit_type,
                                                                   const Expr *initializer);
  [[nodiscard]] ASTResult<const FunctionDecl *>
  createFunctionDecl(SourceSpan span, SourceSpan name_span,
                     ArrayRef<const ParameterDecl *> parameters, const Expr *result_type,
                     const BlockStmt *body);

  [[nodiscard]] ASTResult<const ErrorStmt *> createErrorStmt(SourceSpan span);
  [[nodiscard]] ASTResult<const BlockStmt *> createBlockStmt(SourceSpan span,
                                                             ArrayRef<const Stmt *> statements);
  [[nodiscard]] ASTResult<const ReturnStmt *> createReturnStmt(SourceSpan span, const Expr *result);
  [[nodiscard]] ASTResult<const DeclStmt *> createDeclStmt(SourceSpan span,
                                                           const Decl *declaration);
  [[nodiscard]] ASTResult<const ExprStmt *> createExprStmt(SourceSpan span, const Expr *expression);
  [[nodiscard]] ASTResult<const AssignmentStmt *>
  createAssignmentStmt(SourceSpan span, AssignmentKind kind, const Expr *target, const Expr *value);

  [[nodiscard]] ASTResult<const ErrorExpr *> createErrorExpr(SourceSpan span);
  [[nodiscard]] ASTResult<const IdentifierExpr *> createIdentifierExpr(SourceSpan span);
  [[nodiscard]] ASTResult<const IntegerLiteralExpr *> createIntegerLiteralExpr(SourceSpan span);
  [[nodiscard]] ASTResult<const ParenExpr *> createParenExpr(SourceSpan span,
                                                             const Expr *expression);
  [[nodiscard]] ASTResult<const UnaryExpr *>
  createUnaryExpr(SourceSpan span, UnaryOperator op, SourceSpan operator_span, const Expr *operand);
  [[nodiscard]] ASTResult<const BinaryExpr *> createBinaryExpr(SourceSpan span, BinaryOperator op,
                                                               SourceSpan operator_span,
                                                               const Expr *left, const Expr *right);
  [[nodiscard]] ASTResult<const CallExpr *> createCallExpr(SourceSpan span, const Expr *callee,
                                                           ArrayRef<const Expr *> arguments);

  [[nodiscard]] ASTResult<const File *> createFile(SourceSpan span, SourceSpan package_name_span,
                                                   ArrayRef<const Decl *> declarations);

private:
  class Impl;

  [[nodiscard]] void *allocate(std::size_t size, std::size_t alignment);

  template <typename Node, typename... Arguments>
  [[nodiscard]] const Node *allocateNode(SourceSpan span, Arguments... arguments) {
    static_assert(std::is_base_of_v<ASTNode, Node>);
    static_assert(std::is_trivially_destructible_v<Node>);
    static_assert(alignof(Node) <= alignof(std::max_align_t));
    const NodeID id = nextNodeID();
    void *storage = allocate(sizeof(Node), alignof(Node));
    const Node *node = new (storage) Node(id, span, arguments...);
    registerNode(node);
    return node;
  }

  template <typename Element> [[nodiscard]] ArrayRef<Element> copyArray(ArrayRef<Element> values) {
    static_assert(std::is_trivially_copyable_v<Element>);
    static_assert(alignof(Element) <= alignof(std::max_align_t));
    if (values.empty()) {
      return {};
    }
    if (values.size() > std::numeric_limits<std::size_t>::max() / sizeof(Element)) {
      throw std::length_error("AST child array size overflow");
    }
    auto *storage =
        static_cast<Element *>(allocate(sizeof(Element) * values.size(), alignof(Element)));
    for (std::size_t index = 0; index < values.size(); ++index) {
      new (storage + index) Element(values[index]);
    }
    return ArrayRef<Element>(storage, values.size());
  }

  [[nodiscard]] NodeID nextNodeID() const noexcept;
  void registerNode(const ASTNode *node);
  void adopt(const ASTNode &parent, ArrayRef<const ASTNode *> children) noexcept;

  std::unique_ptr<Impl> impl_;
};

} // namespace lions::ast

#endif
