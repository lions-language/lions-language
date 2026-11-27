// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/AST/ASTWalker.h"

namespace lions::ast {
namespace {

bool walkNode(const ASTNode &node, ASTWalker &walker);

template <typename Node> bool walkNodes(ArrayRef<const Node *> nodes, ASTWalker &walker) {
  for (const Node *node : nodes) {
    if (!walkNode(*node, walker)) {
      return false;
    }
  }
  return true;
}

bool walkChildren(const ASTNode &node, ASTWalker &walker) {
  switch (node.kind()) {
  case NodeKind::File:
    return walkNodes(static_cast<const File &>(node).declarations(), walker);
  case NodeKind::ErrorDecl:
  case NodeKind::ErrorStmt:
  case NodeKind::ErrorExpr:
  case NodeKind::IdentifierExpr:
  case NodeKind::IntegerLiteralExpr:
    return true;
  case NodeKind::ParameterDecl:
    return walkNode(static_cast<const ParameterDecl &>(node).type(), walker);
  case NodeKind::VariableDecl: {
    const auto &declaration = static_cast<const VariableDecl &>(node);
    if (declaration.explicitType() != nullptr && !walkNode(*declaration.explicitType(), walker)) {
      return false;
    }
    return declaration.initializer() == nullptr || walkNode(*declaration.initializer(), walker);
  }
  case NodeKind::FunctionDecl: {
    const auto &declaration = static_cast<const FunctionDecl &>(node);
    if (!walkNodes(declaration.parameters(), walker)) {
      return false;
    }
    if (declaration.resultType() != nullptr && !walkNode(*declaration.resultType(), walker)) {
      return false;
    }
    return walkNode(declaration.body(), walker);
  }
  case NodeKind::BlockStmt:
    return walkNodes(static_cast<const BlockStmt &>(node).statements(), walker);
  case NodeKind::ReturnStmt: {
    const Expr *result = static_cast<const ReturnStmt &>(node).result();
    return result == nullptr || walkNode(*result, walker);
  }
  case NodeKind::DeclStmt:
    return walkNode(static_cast<const DeclStmt &>(node).declaration(), walker);
  case NodeKind::ExprStmt:
    return walkNode(static_cast<const ExprStmt &>(node).expression(), walker);
  case NodeKind::AssignmentStmt: {
    const auto &assignment = static_cast<const AssignmentStmt &>(node);
    return walkNode(assignment.target(), walker) && walkNode(assignment.value(), walker);
  }
  case NodeKind::ParenExpr:
    return walkNode(static_cast<const ParenExpr &>(node).expression(), walker);
  case NodeKind::UnaryExpr:
    return walkNode(static_cast<const UnaryExpr &>(node).operand(), walker);
  case NodeKind::BinaryExpr: {
    const auto &expression = static_cast<const BinaryExpr &>(node);
    return walkNode(expression.left(), walker) && walkNode(expression.right(), walker);
  }
  case NodeKind::CallExpr: {
    const auto &expression = static_cast<const CallExpr &>(node);
    return walkNode(expression.callee(), walker) && walkNodes(expression.arguments(), walker);
  }
  }
  return true;
}

bool walkNode(const ASTNode &node, ASTWalker &walker) {
  const WalkAction action = walker.enter(node);
  if (action == WalkAction::Stop) {
    return false;
  }
  if (action == WalkAction::Continue && !walkChildren(node, walker)) {
    return false;
  }
  walker.exit(node);
  return true;
}

} // namespace

WalkResult walkAST(const ASTNode &root, ASTWalker &walker) {
  return walkNode(root, walker) ? WalkResult::Completed : WalkResult::Stopped;
}

} // namespace lions::ast
