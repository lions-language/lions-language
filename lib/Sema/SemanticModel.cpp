// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/SemanticModel.h"

namespace lions::sema {

std::string_view typeKindName(TypeKind type) noexcept {
  switch (type) {
  case TypeKind::Error:
    return "error";
  case TypeKind::Void:
    return "void";
  case TypeKind::Int:
    return "int";
  case TypeKind::Bool:
    return "bool";
  case TypeKind::Function:
    return "function";
  }
  return "<invalid-type>";
}

std::string_view symbolKindName(SymbolKind kind) noexcept {
  switch (kind) {
  case SymbolKind::Function:
    return "function";
  case SymbolKind::Parameter:
    return "parameter";
  case SymbolKind::Local:
    return "local";
  case SymbolKind::BuiltinConstant:
    return "builtin-constant";
  }
  return "<invalid-symbol>";
}

SymbolID SemanticModel::addSymbol(Symbol symbol) {
  const SymbolID id(static_cast<std::uint32_t>(symbols_.size() + 1));
  symbol.id = id;
  symbols_.push_back(std::move(symbol));
  return id;
}

void SemanticModel::bindDeclaration(const ast::ASTNode &node, SymbolID symbol) {
  declarations_.emplace(node.id().value(), symbol);
}

void SemanticModel::bindExpression(const ast::Expr &expression, TypeKind type, SymbolID symbol) {
  expression_types_.insert_or_assign(expression.id().value(), type);
  if (symbol.isValid()) {
    resolutions_.insert_or_assign(expression.id().value(), symbol);
  }
}

const Symbol *SemanticModel::symbol(SymbolID id) const noexcept {
  if (!id.isValid() || id.value() > symbols_.size()) {
    return nullptr;
  }
  return &symbols_[id.value() - 1];
}

const Symbol *SemanticModel::declaredSymbol(const ast::ASTNode &node) const noexcept {
  const auto found = declarations_.find(node.id().value());
  return found == declarations_.end() ? nullptr : symbol(found->second);
}

const Symbol *SemanticModel::resolvedSymbol(const ast::Expr &expression) const noexcept {
  const auto found = resolutions_.find(expression.id().value());
  return found == resolutions_.end() ? nullptr : symbol(found->second);
}

TypeKind SemanticModel::expressionType(const ast::Expr &expression) const noexcept {
  const auto found = expression_types_.find(expression.id().value());
  return found == expression_types_.end() ? TypeKind::Error : found->second;
}

} // namespace lions::sema
