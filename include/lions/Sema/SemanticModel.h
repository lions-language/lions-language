// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_SEMA_SEMANTICMODEL_H
#define LIONS_SEMA_SEMANTICMODEL_H

#include "lions/AST/ASTNode.h"
#include "lions/Basic/ArrayRef.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace lions {
class SourceManager;
}

namespace lions::sema {

enum class TypeKind : std::uint8_t {
  Error,
  Void,
  Int,
  Bool,
  Function,
};

[[nodiscard]] std::string_view typeKindName(TypeKind type) noexcept;

class SymbolID final {
public:
  constexpr SymbolID() noexcept = default;
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(SymbolID, SymbolID) noexcept = default;

private:
  friend class SemanticModel;
  explicit constexpr SymbolID(std::uint32_t value) noexcept : value_(value) {}
  std::uint32_t value_ = 0;
};

enum class SymbolKind : std::uint8_t {
  Function,
  Parameter,
  Local,
  BuiltinConstant,
};

[[nodiscard]] std::string_view symbolKindName(SymbolKind kind) noexcept;

struct FunctionSignature final {
  std::vector<TypeKind> parameters;
  TypeKind result = TypeKind::Void;
};

struct Symbol final {
  SymbolID id;
  SymbolKind kind;
  std::string name;
  TypeKind type;
  SourceSpan declaration_span;
  const ast::ASTNode *declaration = nullptr;
  FunctionSignature function;
};

// SemanticModel owns all semantic records but borrows AST nodes and source
// spans. It is complete after Sema::analyze and immutable to downstream stages.
class SemanticModel final {
public:
  SemanticModel() = default;
  SemanticModel(const SemanticModel &) = delete;
  SemanticModel(SemanticModel &&) noexcept = default;
  SemanticModel &operator=(const SemanticModel &) = delete;
  SemanticModel &operator=(SemanticModel &&) = delete;

  [[nodiscard]] std::string_view packageName() const noexcept { return package_name_; }
  [[nodiscard]] bool isValidForLowering() const noexcept { return valid_for_lowering_; }
  [[nodiscard]] bool isFor(const ast::File &file, const SourceManager &sources) const noexcept {
    return file_ == &file && sources_ == &sources;
  }
  [[nodiscard]] ArrayRef<Symbol> symbols() const noexcept {
    return ArrayRef<Symbol>(symbols_.data(), symbols_.size());
  }
  [[nodiscard]] const Symbol *symbol(SymbolID id) const noexcept;
  [[nodiscard]] const Symbol *declaredSymbol(const ast::ASTNode &node) const noexcept;
  [[nodiscard]] const Symbol *resolvedSymbol(const ast::Expr &expression) const noexcept;
  [[nodiscard]] TypeKind expressionType(const ast::Expr &expression) const noexcept;

private:
  friend class Sema;
  friend class SemaImpl;

  [[nodiscard]] SymbolID addSymbol(Symbol symbol);
  void bindDeclaration(const ast::ASTNode &node, SymbolID symbol);
  void bindExpression(const ast::Expr &expression, TypeKind type, SymbolID symbol = SymbolID{});

  std::string package_name_;
  std::vector<Symbol> symbols_;
  std::unordered_map<std::uint32_t, SymbolID> declarations_;
  std::unordered_map<std::uint32_t, SymbolID> resolutions_;
  std::unordered_map<std::uint32_t, TypeKind> expression_types_;
  const ast::File *file_ = nullptr;
  const SourceManager *sources_ = nullptr;
  bool valid_for_lowering_ = false;
};

static_assert(sizeof(SymbolID) == 4);

} // namespace lions::sema

#endif
