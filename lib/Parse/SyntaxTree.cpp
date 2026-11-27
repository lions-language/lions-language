// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Parse/SyntaxTree.h"

#include <algorithm>
#include <cassert>
#include <ostream>
#include <utility>
#include <vector>

namespace lions::parse {

std::string_view syntaxKindName(SyntaxKind kind) noexcept {
  switch (kind) {
  case SyntaxKind::SourceFile:
    return "source-file";
  case SyntaxKind::PackageClause:
    return "package-clause";
  case SyntaxKind::ImportDecl:
    return "import-decl";
  case SyntaxKind::ImportSpec:
    return "import-spec";
  case SyntaxKind::ConstDecl:
    return "const-decl";
  case SyntaxKind::ConstSpec:
    return "const-spec";
  case SyntaxKind::TypeDecl:
    return "type-decl";
  case SyntaxKind::TypeSpec:
    return "type-spec";
  case SyntaxKind::VarDecl:
    return "var-decl";
  case SyntaxKind::VarSpec:
    return "var-spec";
  case SyntaxKind::FuncDecl:
    return "func-decl";
  case SyntaxKind::MethodDecl:
    return "method-decl";
  case SyntaxKind::Receiver:
    return "receiver";
  case SyntaxKind::TypeParameters:
    return "type-parameters";
  case SyntaxKind::ParameterList:
    return "parameter-list";
  case SyntaxKind::ParameterDecl:
    return "parameter-decl";
  case SyntaxKind::Type:
    return "type";
  case SyntaxKind::ArrayType:
    return "array-type";
  case SyntaxKind::SliceType:
    return "slice-type";
  case SyntaxKind::StructType:
    return "struct-type";
  case SyntaxKind::FieldDecl:
    return "field-decl";
  case SyntaxKind::PointerType:
    return "pointer-type";
  case SyntaxKind::FunctionType:
    return "function-type";
  case SyntaxKind::InterfaceType:
    return "interface-type";
  case SyntaxKind::InterfaceElem:
    return "interface-element";
  case SyntaxKind::MapType:
    return "map-type";
  case SyntaxKind::ChannelType:
    return "channel-type";
  case SyntaxKind::BlockStmt:
    return "block-stmt";
  case SyntaxKind::DeclStmt:
    return "decl-stmt";
  case SyntaxKind::EmptyStmt:
    return "empty-stmt";
  case SyntaxKind::LabeledStmt:
    return "labeled-stmt";
  case SyntaxKind::ExprStmt:
    return "expr-stmt";
  case SyntaxKind::SendStmt:
    return "send-stmt";
  case SyntaxKind::IncDecStmt:
    return "inc-dec-stmt";
  case SyntaxKind::AssignmentStmt:
    return "assignment-stmt";
  case SyntaxKind::ShortVarDeclStmt:
    return "short-var-decl-stmt";
  case SyntaxKind::GoStmt:
    return "go-stmt";
  case SyntaxKind::DeferStmt:
    return "defer-stmt";
  case SyntaxKind::ReturnStmt:
    return "return-stmt";
  case SyntaxKind::BranchStmt:
    return "branch-stmt";
  case SyntaxKind::IfStmt:
    return "if-stmt";
  case SyntaxKind::ForStmt:
    return "for-stmt";
  case SyntaxKind::RangeClause:
    return "range-clause";
  case SyntaxKind::SwitchStmt:
    return "switch-stmt";
  case SyntaxKind::TypeSwitchStmt:
    return "type-switch-stmt";
  case SyntaxKind::CaseClause:
    return "case-clause";
  case SyntaxKind::SelectStmt:
    return "select-stmt";
  case SyntaxKind::CommClause:
    return "comm-clause";
  case SyntaxKind::ExpressionList:
    return "expression-list";
  case SyntaxKind::Expression:
    return "expression";
  case SyntaxKind::UnaryExpr:
    return "unary-expr";
  case SyntaxKind::BinaryExpr:
    return "binary-expr";
  case SyntaxKind::IdentifierExpr:
    return "identifier-expr";
  case SyntaxKind::BasicLiteralExpr:
    return "basic-literal-expr";
  case SyntaxKind::ParenExpr:
    return "paren-expr";
  case SyntaxKind::SelectorExpr:
    return "selector-expr";
  case SyntaxKind::IndexExpr:
    return "index-expr";
  case SyntaxKind::SliceExpr:
    return "slice-expr";
  case SyntaxKind::TypeAssertionExpr:
    return "type-assertion-expr";
  case SyntaxKind::CallExpr:
    return "call-expr";
  case SyntaxKind::CompositeLiteralExpr:
    return "composite-literal-expr";
  case SyntaxKind::FunctionLiteralExpr:
    return "function-literal-expr";
  case SyntaxKind::KeyValueExpr:
    return "key-value-expr";
  case SyntaxKind::Error:
    return "error";
  }
  return "unknown";
}

ArrayRef<SyntaxNode> SyntaxTree::descendants(std::uint32_t node_index) const noexcept {
  if (node_index >= nodes_.size()) {
    return {};
  }
  // Preorder descendants are contiguous; callers select direct children by
  // comparing parentIndex() with node_index.
  std::size_t end = node_index + 1;
  while (end < nodes_.size()) {
    std::uint32_t ancestor = nodes_[end].parent_index_;
    bool is_descendant = false;
    while (ancestor != SyntaxNode::kNoParent && ancestor < nodes_.size()) {
      if (ancestor == node_index) {
        is_descendant = true;
        break;
      }
      ancestor = nodes_[ancestor].parent_index_;
    }
    if (!is_descendant)
      break;
    ++end;
  }
  return ArrayRef<SyntaxNode>(nodes_.data() + node_index + 1, end - node_index - 1);
}

SourceResult<SourceSpan> SyntaxTree::span(const SyntaxNode &node, const lex::TokenBuffer &tokens,
                                          const SourceManager &sources) const {
  const auto all_tokens = tokens.tokens();
  if (tokens.file() != file_ || node.firstToken() > node.tokenEnd() ||
      node.tokenEnd() > all_tokens.size()) {
    return SourceResult<SourceSpan>::failure(
        SourceError{SourceErrorCode::OffsetOutOfRange, "syntax node token range is invalid"});
  }
  if (node.firstToken() == node.tokenEnd()) {
    if (node.firstToken() >= all_tokens.size()) {
      return SourceResult<SourceSpan>::failure(
          SourceError{SourceErrorCode::OffsetOutOfRange, "empty syntax node is past EOF"});
    }
    return SourceResult<SourceSpan>::success(all_tokens[node.firstToken()].span());
  }
  const SourceSpan first = all_tokens[node.firstToken()].span();
  const SourceSpan last = all_tokens[node.tokenEnd() - 1].span();
  return sources.getSpan(first.begin(), last.end());
}

Result<std::string, SyntaxTreeError>
SyntaxTree::reconstructSource(const lex::TokenBuffer &tokens, const SourceManager &sources) const {
  if (tokens.file() != file_ || root() == nullptr || root()->kind() != SyntaxKind::SourceFile) {
    return Result<std::string, SyntaxTreeError>::failure(
        SyntaxTreeError{SyntaxTreeErrorCode::InvalidRoot, "syntax tree and token buffer disagree"});
  }
  struct Piece final {
    std::uint32_t begin;
    std::uint32_t end;
  };
  std::vector<Piece> pieces;
  for (const lex::Trivia &trivia : tokens.trivia()) {
    pieces.push_back(Piece{trivia.span().begin().offset(), trivia.span().end().offset()});
  }
  for (const lex::Token &token : tokens.tokens()) {
    if (!token.isInserted() && token.kind() != lex::TokenKind::EndOfFile) {
      pieces.push_back(Piece{token.span().begin().offset(), token.span().end().offset()});
    }
  }
  std::sort(pieces.begin(), pieces.end(), [](Piece left, Piece right) {
    return left.begin < right.begin || (left.begin == right.begin && left.end < right.end);
  });
  auto contents = sources.getContents(file_);
  if (!contents) {
    return Result<std::string, SyntaxTreeError>::failure(
        SyntaxTreeError{SyntaxTreeErrorCode::InvalidTokenRange, contents.error().message});
  }
  std::uint32_t cursor = 0;
  for (const Piece piece : pieces) {
    if (piece.begin != cursor || piece.end < piece.begin) {
      return Result<std::string, SyntaxTreeError>::failure(
          SyntaxTreeError{SyntaxTreeErrorCode::LosslessOwnershipGap,
                          "physical token/trivia spans do not own each source byte exactly once"});
    }
    cursor = piece.end;
  }
  if (cursor != contents.value().size()) {
    return Result<std::string, SyntaxTreeError>::failure(
        SyntaxTreeError{SyntaxTreeErrorCode::LosslessOwnershipGap,
                        "physical token/trivia spans do not cover the complete source"});
  }
  return Result<std::string, SyntaxTreeError>::success(std::string(contents.value()));
}

std::uint32_t SyntaxTreeBuilder::start(SyntaxKind kind, std::uint32_t token_index) {
  SyntaxNode node;
  node.kind_ = kind;
  node.first_token_ = token_index;
  node.token_end_ = token_index;
  node.parent_index_ = stack_.empty() ? SyntaxNode::kNoParent : stack_.back();
  const auto index = static_cast<std::uint32_t>(tree_.nodes_.size());
  tree_.nodes_.push_back(node);
  stack_.push_back(index);
  return index;
}

void SyntaxTreeBuilder::finish(std::uint32_t token_end) {
  assert(!stack_.empty());
  tree_.nodes_[stack_.back()].token_end_ = token_end;
  stack_.pop_back();
}

void SyntaxTreeBuilder::markError() noexcept {
  for (const std::uint32_t index : stack_) {
    tree_.nodes_[index].has_error_ = true;
  }
}

SyntaxTree SyntaxTreeBuilder::take() {
  assert(stack_.empty());
  return std::move(tree_);
}

void printSyntaxTree(const SyntaxTree &tree, const lex::TokenBuffer &tokens,
                     const SourceManager &sources, std::ostream &stream) {
  const auto nodes = tree.nodes();
  for (std::size_t index = 0; index < nodes.size(); ++index) {
    const SyntaxNode &node = nodes[index];
    std::uint32_t depth = 0;
    std::uint32_t parent = node.parentIndex();
    while (parent != UINT32_MAX && parent < nodes.size()) {
      ++depth;
      parent = nodes[parent].parentIndex();
    }
    stream << std::string(depth * 2, ' ') << syntaxKindName(node.kind()) << " tokens=["
           << node.firstToken() << ',' << node.tokenEnd() << ')';
    if (node.hasError()) {
      stream << " error";
    }
    auto source_span = tree.span(node, tokens, sources);
    if (source_span) {
      stream << " bytes=[" << source_span.value().begin().offset() << ','
             << source_span.value().end().offset() << ')';
      auto spelling = sources.slice(source_span.value());
      if (spelling && spelling.value().size() <= 32) {
        stream << " text=\"" << spelling.value() << '\"';
      }
    }
    stream << '\n';
  }
}

} // namespace lions::parse
