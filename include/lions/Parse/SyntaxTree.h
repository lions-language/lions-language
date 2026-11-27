// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_PARSE_SYNTAXTREE_H
#define LIONS_PARSE_SYNTAXTREE_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Lex/Token.h"

#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace lions::parse {

// SyntaxKind describes source syntax, not resolved semantic meaning. For
// example CallExpr also represents the syntactically indistinguishable
// conversion form until Book 3 has type information.
enum class SyntaxKind : std::uint8_t {
  SourceFile,
  PackageClause,
  ImportDecl,
  ImportSpec,
  ConstDecl,
  ConstSpec,
  TypeDecl,
  TypeSpec,
  VarDecl,
  VarSpec,
  FuncDecl,
  MethodDecl,
  Receiver,
  TypeParameters,
  ParameterList,
  ParameterDecl,
  Type,
  ArrayType,
  SliceType,
  StructType,
  FieldDecl,
  PointerType,
  FunctionType,
  InterfaceType,
  InterfaceElem,
  MapType,
  ChannelType,
  BlockStmt,
  DeclStmt,
  EmptyStmt,
  LabeledStmt,
  ExprStmt,
  SendStmt,
  IncDecStmt,
  AssignmentStmt,
  ShortVarDeclStmt,
  GoStmt,
  DeferStmt,
  ReturnStmt,
  BranchStmt,
  IfStmt,
  ForStmt,
  RangeClause,
  SwitchStmt,
  TypeSwitchStmt,
  CaseClause,
  SelectStmt,
  CommClause,
  ExpressionList,
  Expression,
  UnaryExpr,
  BinaryExpr,
  IdentifierExpr,
  BasicLiteralExpr,
  ParenExpr,
  SelectorExpr,
  IndexExpr,
  SliceExpr,
  TypeAssertionExpr,
  CallExpr,
  CompositeLiteralExpr,
  FunctionLiteralExpr,
  KeyValueExpr,
  Error,
};

[[nodiscard]] std::string_view syntaxKindName(SyntaxKind kind) noexcept;

class SyntaxNode final {
public:
  [[nodiscard]] constexpr SyntaxKind kind() const noexcept { return kind_; }
  [[nodiscard]] constexpr std::uint32_t parentIndex() const noexcept { return parent_index_; }
  [[nodiscard]] constexpr std::uint32_t firstToken() const noexcept { return first_token_; }
  [[nodiscard]] constexpr std::uint32_t tokenEnd() const noexcept { return token_end_; }
  [[nodiscard]] constexpr bool hasError() const noexcept { return has_error_; }

private:
  friend class SyntaxTree;
  friend class SyntaxTreeBuilder;
  static constexpr std::uint32_t kNoParent = UINT32_MAX;

  SyntaxKind kind_ = SyntaxKind::Error;
  std::uint32_t parent_index_ = kNoParent;
  std::uint32_t first_token_ = 0;
  std::uint32_t token_end_ = 0;
  bool has_error_ = false;
};

enum class SyntaxTreeErrorCode : std::uint8_t {
  InvalidRoot,
  InvalidTokenRange,
  LosslessOwnershipGap,
};

struct SyntaxTreeError final {
  SyntaxTreeErrorCode code;
  std::string message;
};

class SyntaxTree final {
public:
  SyntaxTree() = default;
  SyntaxTree(const SyntaxTree &) = default;
  SyntaxTree(SyntaxTree &&) noexcept = default;
  SyntaxTree &operator=(const SyntaxTree &) = default;
  SyntaxTree &operator=(SyntaxTree &&) noexcept = default;

  [[nodiscard]] FileID file() const noexcept { return file_; }
  [[nodiscard]] ArrayRef<SyntaxNode> nodes() const noexcept {
    return ArrayRef<SyntaxNode>(nodes_.data(), nodes_.size());
  }
  [[nodiscard]] const SyntaxNode *root() const noexcept {
    return nodes_.empty() ? nullptr : &nodes_.front();
  }
  [[nodiscard]] ArrayRef<SyntaxNode> descendants(std::uint32_t node_index) const noexcept;
  [[nodiscard]] SourceResult<SourceSpan>
  span(const SyntaxNode &node, const lex::TokenBuffer &tokens, const SourceManager &sources) const;
  [[nodiscard]] Result<std::string, SyntaxTreeError>
  reconstructSource(const lex::TokenBuffer &tokens, const SourceManager &sources) const;

private:
  friend class SyntaxTreeBuilder;
  FileID file_;
  std::vector<SyntaxNode> nodes_;
};

class SyntaxTreeBuilder final {
public:
  explicit SyntaxTreeBuilder(FileID file) { tree_.file_ = file; }

  [[nodiscard]] std::uint32_t start(SyntaxKind kind, std::uint32_t token_index);
  void finish(std::uint32_t token_end);
  void markError() noexcept;
  [[nodiscard]] SyntaxTree take();

private:
  SyntaxTree tree_;
  std::vector<std::uint32_t> stack_;
};

void printSyntaxTree(const SyntaxTree &tree, const lex::TokenBuffer &tokens,
                     const SourceManager &sources, std::ostream &stream);

} // namespace lions::parse

#endif
