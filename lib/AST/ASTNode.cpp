// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/AST/ASTNode.h"

namespace lions::ast {

const char *nodeKindName(NodeKind kind) noexcept {
  switch (kind) {
  case NodeKind::File:
    return "file";
  case NodeKind::ErrorDecl:
    return "error-decl";
  case NodeKind::ParameterDecl:
    return "parameter-decl";
  case NodeKind::VariableDecl:
    return "variable-decl";
  case NodeKind::FunctionDecl:
    return "function-decl";
  case NodeKind::ErrorStmt:
    return "error-stmt";
  case NodeKind::BlockStmt:
    return "block-stmt";
  case NodeKind::ReturnStmt:
    return "return-stmt";
  case NodeKind::DeclStmt:
    return "decl-stmt";
  case NodeKind::ExprStmt:
    return "expr-stmt";
  case NodeKind::AssignmentStmt:
    return "assignment-stmt";
  case NodeKind::ErrorExpr:
    return "error-expr";
  case NodeKind::IdentifierExpr:
    return "identifier-expr";
  case NodeKind::IntegerLiteralExpr:
    return "integer-literal-expr";
  case NodeKind::ParenExpr:
    return "paren-expr";
  case NodeKind::UnaryExpr:
    return "unary-expr";
  case NodeKind::BinaryExpr:
    return "binary-expr";
  case NodeKind::CallExpr:
    return "call-expr";
  }
  return "unknown";
}

const char *assignmentKindName(AssignmentKind kind) noexcept {
  switch (kind) {
  case AssignmentKind::Assign:
    return "=";
  case AssignmentKind::Define:
    return ":=";
  }
  return "unknown";
}

const char *unaryOperatorName(UnaryOperator op) noexcept {
  switch (op) {
  case UnaryOperator::Positive:
    return "+";
  case UnaryOperator::Negative:
    return "-";
  case UnaryOperator::LogicalNot:
    return "!";
  }
  return "unknown";
}

const char *binaryOperatorName(BinaryOperator op) noexcept {
  switch (op) {
  case BinaryOperator::Add:
    return "+";
  case BinaryOperator::Subtract:
    return "-";
  case BinaryOperator::Multiply:
    return "*";
  case BinaryOperator::Divide:
    return "/";
  case BinaryOperator::Remainder:
    return "%";
  case BinaryOperator::Equal:
    return "==";
  case BinaryOperator::NotEqual:
    return "!=";
  case BinaryOperator::Less:
    return "<";
  case BinaryOperator::LessEqual:
    return "<=";
  case BinaryOperator::Greater:
    return ">";
  case BinaryOperator::GreaterEqual:
    return ">=";
  case BinaryOperator::LogicalAnd:
    return "&&";
  case BinaryOperator::LogicalOr:
    return "||";
  }
  return "unknown";
}

} // namespace lions::ast
