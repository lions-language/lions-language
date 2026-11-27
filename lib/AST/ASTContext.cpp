// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/AST/ASTContext.h"

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <vector>

namespace lions::ast {
namespace {

constexpr ASTError error(ASTErrorCode code, std::string_view message) noexcept {
  return ASTError{code, message};
}

std::optional<ASTError> validateSpan(SourceSpan span) {
  if (span.isInvalid()) {
    return error(ASTErrorCode::InvalidSpan, "AST nodes require a valid source span");
  }
  return std::nullopt;
}

bool contains(SourceSpan parent, SourceSpan child) {
  return parent.isValid() && child.isValid() && parent.begin().file() == child.begin().file() &&
         parent.begin().offset() <= child.begin().offset() &&
         child.end().offset() <= parent.end().offset();
}

std::optional<ASTError> validateSubspan(SourceSpan parent, SourceSpan child) {
  if (child.isInvalid()) {
    return error(ASTErrorCode::InvalidSpan, "AST source-part spans must be valid");
  }
  if (!contains(parent, child)) {
    return error(ASTErrorCode::ChildOutsideParent,
                 "AST source-part spans must be contained by the parent span");
  }
  return std::nullopt;
}

std::optional<ASTError> validateNonEmptySubspan(SourceSpan parent, SourceSpan child) {
  if (auto span_error = validateSubspan(parent, child)) {
    return span_error;
  }
  if (child.isEmpty()) {
    return error(ASTErrorCode::EmptyRequiredSpan,
                 "source-written AST names and operators require a non-empty span");
  }
  return std::nullopt;
}

template <typename Node> std::vector<const ASTNode *> asNodes(ArrayRef<const Node *> nodes) {
  std::vector<const ASTNode *> result;
  result.reserve(nodes.size());
  for (const Node *node : nodes) {
    result.push_back(node);
  }
  return result;
}

std::optional<ASTError> validateChildren(const ASTContext &context, SourceSpan parent_span,
                                         ArrayRef<const ASTNode *> children) {
  for (std::size_t index = 0; index < children.size(); ++index) {
    const ASTNode *child = children[index];
    if (child == nullptr) {
      return error(ASTErrorCode::NullChild, "AST child lists cannot contain null nodes");
    }
    if (!context.owns(child)) {
      return error(ASTErrorCode::ForeignChild,
                   "AST parent and child must belong to the same ASTContext");
    }
    if (context.parent(*child) != nullptr) {
      return error(ASTErrorCode::AlreadyParented,
                   "an AST node cannot be adopted by more than one parent");
    }
    if (!contains(parent_span, child->span())) {
      return error(ASTErrorCode::ChildOutsideParent,
                   "every AST child span must be contained by its parent span");
    }
    for (std::size_t previous = 0; previous < index; ++previous) {
      if (children[previous] == child) {
        return error(ASTErrorCode::DuplicateChild,
                     "an AST node cannot occur twice in one child list");
      }
    }
  }
  return std::nullopt;
}

template <typename Node> ASTResult<const Node *> nodeLimitFailure() {
  return ASTResult<const Node *>::failure(
      error(ASTErrorCode::NodeLimitExceeded, "ASTContext node limit exceeded"));
}

template <typename Node> ASTResult<const Node *> failure(ASTError ast_error) {
  return ASTResult<const Node *>::failure(ast_error);
}

template <typename Node> ASTResult<const Node *> success(const Node *node) {
  return ASTResult<const Node *>::success(node);
}

} // namespace

class ASTContext::Impl final {
public:
  explicit Impl(ASTContextOptions options) : options(options) {}

  struct Block final {
    explicit Block(std::size_t size) : storage(std::make_unique<std::byte[]>(size)), size(size) {}

    std::unique_ptr<std::byte[]> storage;
    std::size_t size;
    std::size_t used = 0;
  };

  [[nodiscard]] void *allocate(std::size_t size, std::size_t alignment) {
    assert(size != 0 && alignment != 0 && (alignment & (alignment - 1)) == 0);
    assert(alignment <= alignof(std::max_align_t));
    if (size > std::numeric_limits<std::size_t>::max() - alignment) {
      throw std::bad_alloc();
    }

    if (!blocks.empty()) {
      Block &block = blocks.back();
      const std::uintptr_t address =
          reinterpret_cast<std::uintptr_t>(block.storage.get() + block.used);
      const std::size_t padding =
          static_cast<std::size_t>((alignment - address % alignment) % alignment);
      if (padding <= block.size - block.used && size <= block.size - block.used - padding) {
        block.used += padding;
        void *result = block.storage.get() + block.used;
        block.used += size;
        return result;
      }
    }

    constexpr std::size_t initial_block_size = 4096;
    constexpr std::size_t maximum_growth_block_size = 2 * 1024 * 1024;
    const std::size_t minimum_size = size + alignment;
    std::size_t next_size = initial_block_size;
    if (!blocks.empty()) {
      next_size = blocks.back().size >= maximum_growth_block_size / 2 ? maximum_growth_block_size
                                                                      : blocks.back().size * 2;
    }
    next_size = std::max(next_size, minimum_size);
    blocks.emplace_back(next_size);
    return allocate(size, alignment);
  }

  ASTContextOptions options;
  std::vector<Block> blocks;
  std::vector<const ASTNode *> nodes;
  std::vector<NodeID> parents;
  std::size_t requested_bytes = 0;
};

ASTContext::ASTContext(ASTContextOptions options) : impl_(std::make_unique<Impl>(options)) {}
ASTContext::~ASTContext() = default;

std::size_t ASTContext::nodeCount() const noexcept { return impl_->nodes.size(); }
std::size_t ASTContext::bytesAllocated() const noexcept { return impl_->requested_bytes; }

ArrayRef<const ASTNode *> ASTContext::nodes() const noexcept {
  return ArrayRef<const ASTNode *>(impl_->nodes.data(), impl_->nodes.size());
}

const ASTNode *ASTContext::lookup(NodeID id) const noexcept {
  if (id.isInvalid() || id.value() > impl_->nodes.size()) {
    return nullptr;
  }
  return impl_->nodes[id.value() - 1];
}

bool ASTContext::owns(const ASTNode *node) const noexcept {
  return node != nullptr && lookup(node->id()) == node;
}

const ASTNode *ASTContext::parent(const ASTNode &node) const noexcept {
  if (!owns(&node)) {
    return nullptr;
  }
  return lookup(impl_->parents[node.id().value() - 1]);
}

void *ASTContext::allocate(std::size_t size, std::size_t alignment) {
  if (size > std::numeric_limits<std::size_t>::max() - impl_->requested_bytes) {
    throw std::bad_alloc();
  }
  void *result = impl_->allocate(size, alignment);
  impl_->requested_bytes += size;
  return result;
}

NodeID ASTContext::nextNodeID() const noexcept {
  if (impl_->nodes.size() >= impl_->options.max_nodes ||
      impl_->nodes.size() >= std::numeric_limits<std::uint32_t>::max()) {
    return {};
  }
  return NodeID(static_cast<std::uint32_t>(impl_->nodes.size() + 1));
}

void ASTContext::registerNode(const ASTNode *node) {
  assert(node != nullptr && node->id().isValid());
  assert(node->id().value() == impl_->nodes.size() + 1);
  // Reserve both side tables before publishing the node. Their element moves
  // are noexcept, so the two pushes cannot leave different logical sizes.
  impl_->nodes.reserve(impl_->nodes.size() + 1);
  impl_->parents.reserve(impl_->parents.size() + 1);
  impl_->nodes.push_back(node);
  impl_->parents.emplace_back();
}

void ASTContext::adopt(const ASTNode &parent_node, ArrayRef<const ASTNode *> children) noexcept {
  assert(owns(&parent_node));
  for (const ASTNode *child : children) {
    assert(owns(child));
    assert(impl_->parents[child->id().value() - 1].isInvalid());
    impl_->parents[child->id().value() - 1] = parent_node.id();
  }
}

ASTResult<const ErrorDecl *> ASTContext::createErrorDecl(SourceSpan span) {
  if (auto span_error = validateSpan(span)) {
    return failure<ErrorDecl>(*span_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<ErrorDecl>();
  }
  return success(allocateNode<ErrorDecl>(span));
}

ASTResult<const ParameterDecl *>
ASTContext::createParameterDecl(SourceSpan span, SourceSpan name_span, const Expr *type) {
  if (auto span_error = validateSpan(span)) {
    return failure<ParameterDecl>(*span_error);
  }
  if (auto name_error = validateNonEmptySubspan(span, name_span)) {
    return failure<ParameterDecl>(*name_error);
  }
  if (type == nullptr) {
    return failure<ParameterDecl>(error(ASTErrorCode::MissingRequiredChild,
                                        "parameter declarations require a type expression"));
  }
  const ASTNode *children[] = {type};
  if (auto child_error = validateChildren(*this, span, ArrayRef<const ASTNode *>(children, 1))) {
    return failure<ParameterDecl>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<ParameterDecl>();
  }
  const ParameterDecl *node = allocateNode<ParameterDecl>(span, name_span, type);
  adopt(*node, ArrayRef<const ASTNode *>(children, 1));
  return success(node);
}

ASTResult<const VariableDecl *> ASTContext::createVariableDecl(SourceSpan span,
                                                               SourceSpan name_span,
                                                               const Expr *explicit_type,
                                                               const Expr *initializer) {
  if (auto span_error = validateSpan(span)) {
    return failure<VariableDecl>(*span_error);
  }
  if (auto name_error = validateNonEmptySubspan(span, name_span)) {
    return failure<VariableDecl>(*name_error);
  }
  if (explicit_type == nullptr && initializer == nullptr) {
    return failure<VariableDecl>(
        error(ASTErrorCode::MissingVariableTypeAndInitializer,
              "variable declarations require an explicit type, an initializer, or both"));
  }
  std::vector<const ASTNode *> children;
  if (explicit_type != nullptr) {
    children.push_back(explicit_type);
  }
  if (initializer != nullptr) {
    children.push_back(initializer);
  }
  if (auto child_error = validateChildren(
          *this, span, ArrayRef<const ASTNode *>(children.data(), children.size()))) {
    return failure<VariableDecl>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<VariableDecl>();
  }
  const VariableDecl *node =
      allocateNode<VariableDecl>(span, name_span, explicit_type, initializer);
  adopt(*node, ArrayRef<const ASTNode *>(children.data(), children.size()));
  return success(node);
}

ASTResult<const FunctionDecl *>
ASTContext::createFunctionDecl(SourceSpan span, SourceSpan name_span,
                               ArrayRef<const ParameterDecl *> parameters, const Expr *result_type,
                               const BlockStmt *body) {
  if (auto span_error = validateSpan(span)) {
    return failure<FunctionDecl>(*span_error);
  }
  if (auto name_error = validateNonEmptySubspan(span, name_span)) {
    return failure<FunctionDecl>(*name_error);
  }
  if (body == nullptr) {
    return failure<FunctionDecl>(
        error(ASTErrorCode::MissingRequiredChild, "Book 1 function declarations require a body"));
  }
  std::vector<const ASTNode *> children = asNodes(parameters);
  if (result_type != nullptr) {
    children.push_back(result_type);
  }
  children.push_back(body);
  if (auto child_error = validateChildren(
          *this, span, ArrayRef<const ASTNode *>(children.data(), children.size()))) {
    return failure<FunctionDecl>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<FunctionDecl>();
  }
  auto stored_parameters = copyArray(parameters);
  const FunctionDecl *node =
      allocateNode<FunctionDecl>(span, name_span, stored_parameters, result_type, body);
  adopt(*node, ArrayRef<const ASTNode *>(children.data(), children.size()));
  return success(node);
}

ASTResult<const ErrorStmt *> ASTContext::createErrorStmt(SourceSpan span) {
  if (auto span_error = validateSpan(span)) {
    return failure<ErrorStmt>(*span_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<ErrorStmt>();
  }
  return success(allocateNode<ErrorStmt>(span));
}

ASTResult<const BlockStmt *> ASTContext::createBlockStmt(SourceSpan span,
                                                         ArrayRef<const Stmt *> statements) {
  if (auto span_error = validateSpan(span)) {
    return failure<BlockStmt>(*span_error);
  }
  auto children = asNodes(statements);
  if (auto child_error = validateChildren(
          *this, span, ArrayRef<const ASTNode *>(children.data(), children.size()))) {
    return failure<BlockStmt>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<BlockStmt>();
  }
  auto stored_statements = copyArray(statements);
  const BlockStmt *node = allocateNode<BlockStmt>(span, stored_statements);
  adopt(*node, ArrayRef<const ASTNode *>(children.data(), children.size()));
  return success(node);
}

ASTResult<const ReturnStmt *> ASTContext::createReturnStmt(SourceSpan span, const Expr *result) {
  if (auto span_error = validateSpan(span)) {
    return failure<ReturnStmt>(*span_error);
  }
  std::vector<const ASTNode *> children;
  if (result != nullptr) {
    children.push_back(result);
  }
  if (auto child_error = validateChildren(
          *this, span, ArrayRef<const ASTNode *>(children.data(), children.size()))) {
    return failure<ReturnStmt>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<ReturnStmt>();
  }
  const ReturnStmt *node = allocateNode<ReturnStmt>(span, result);
  adopt(*node, ArrayRef<const ASTNode *>(children.data(), children.size()));
  return success(node);
}

ASTResult<const DeclStmt *> ASTContext::createDeclStmt(SourceSpan span, const Decl *declaration) {
  if (auto span_error = validateSpan(span)) {
    return failure<DeclStmt>(*span_error);
  }
  if (declaration == nullptr) {
    return failure<DeclStmt>(
        error(ASTErrorCode::MissingRequiredChild, "declaration statements require a declaration"));
  }
  const ASTNode *children[] = {declaration};
  if (auto child_error = validateChildren(*this, span, ArrayRef<const ASTNode *>(children, 1))) {
    return failure<DeclStmt>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<DeclStmt>();
  }
  const DeclStmt *node = allocateNode<DeclStmt>(span, declaration);
  adopt(*node, ArrayRef<const ASTNode *>(children, 1));
  return success(node);
}

ASTResult<const ExprStmt *> ASTContext::createExprStmt(SourceSpan span, const Expr *expression) {
  if (auto span_error = validateSpan(span)) {
    return failure<ExprStmt>(*span_error);
  }
  if (expression == nullptr) {
    return failure<ExprStmt>(
        error(ASTErrorCode::MissingRequiredChild, "expression statements require an expression"));
  }
  const ASTNode *children[] = {expression};
  if (auto child_error = validateChildren(*this, span, ArrayRef<const ASTNode *>(children, 1))) {
    return failure<ExprStmt>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<ExprStmt>();
  }
  const ExprStmt *node = allocateNode<ExprStmt>(span, expression);
  adopt(*node, ArrayRef<const ASTNode *>(children, 1));
  return success(node);
}

ASTResult<const AssignmentStmt *> ASTContext::createAssignmentStmt(SourceSpan span,
                                                                   AssignmentKind kind,
                                                                   const Expr *target,
                                                                   const Expr *value) {
  if (auto span_error = validateSpan(span)) {
    return failure<AssignmentStmt>(*span_error);
  }
  if (target == nullptr || value == nullptr) {
    return failure<AssignmentStmt>(error(ASTErrorCode::MissingRequiredChild,
                                         "assignments require both target and value expressions"));
  }
  const ASTNode *children[] = {target, value};
  if (auto child_error = validateChildren(*this, span, ArrayRef<const ASTNode *>(children, 2))) {
    return failure<AssignmentStmt>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<AssignmentStmt>();
  }
  const AssignmentStmt *node = allocateNode<AssignmentStmt>(span, kind, target, value);
  adopt(*node, ArrayRef<const ASTNode *>(children, 2));
  return success(node);
}

ASTResult<const ErrorExpr *> ASTContext::createErrorExpr(SourceSpan span) {
  if (auto span_error = validateSpan(span)) {
    return failure<ErrorExpr>(*span_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<ErrorExpr>();
  }
  return success(allocateNode<ErrorExpr>(span));
}

ASTResult<const IdentifierExpr *> ASTContext::createIdentifierExpr(SourceSpan span) {
  if (auto span_error = validateSpan(span)) {
    return failure<IdentifierExpr>(*span_error);
  }
  if (span.isEmpty()) {
    return failure<IdentifierExpr>(
        error(ASTErrorCode::EmptyRequiredSpan, "identifier expressions require source bytes"));
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<IdentifierExpr>();
  }
  return success(allocateNode<IdentifierExpr>(span));
}

ASTResult<const IntegerLiteralExpr *> ASTContext::createIntegerLiteralExpr(SourceSpan span) {
  if (auto span_error = validateSpan(span)) {
    return failure<IntegerLiteralExpr>(*span_error);
  }
  if (span.isEmpty()) {
    return failure<IntegerLiteralExpr>(
        error(ASTErrorCode::EmptyRequiredSpan, "integer literals require source bytes"));
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<IntegerLiteralExpr>();
  }
  return success(allocateNode<IntegerLiteralExpr>(span));
}

ASTResult<const ParenExpr *> ASTContext::createParenExpr(SourceSpan span, const Expr *expression) {
  if (auto span_error = validateSpan(span)) {
    return failure<ParenExpr>(*span_error);
  }
  if (expression == nullptr) {
    return failure<ParenExpr>(
        error(ASTErrorCode::MissingRequiredChild, "parenthesized expressions require a child"));
  }
  const ASTNode *children[] = {expression};
  if (auto child_error = validateChildren(*this, span, ArrayRef<const ASTNode *>(children, 1))) {
    return failure<ParenExpr>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<ParenExpr>();
  }
  const ParenExpr *node = allocateNode<ParenExpr>(span, expression);
  adopt(*node, ArrayRef<const ASTNode *>(children, 1));
  return success(node);
}

ASTResult<const UnaryExpr *> ASTContext::createUnaryExpr(SourceSpan span, UnaryOperator op,
                                                         SourceSpan operator_span,
                                                         const Expr *operand) {
  if (auto span_error = validateSpan(span)) {
    return failure<UnaryExpr>(*span_error);
  }
  if (auto operator_error = validateNonEmptySubspan(span, operator_span)) {
    return failure<UnaryExpr>(*operator_error);
  }
  if (operand == nullptr) {
    return failure<UnaryExpr>(
        error(ASTErrorCode::MissingRequiredChild, "unary expressions require an operand"));
  }
  const ASTNode *children[] = {operand};
  if (auto child_error = validateChildren(*this, span, ArrayRef<const ASTNode *>(children, 1))) {
    return failure<UnaryExpr>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<UnaryExpr>();
  }
  const UnaryExpr *node = allocateNode<UnaryExpr>(span, op, operator_span, operand);
  adopt(*node, ArrayRef<const ASTNode *>(children, 1));
  return success(node);
}

ASTResult<const BinaryExpr *> ASTContext::createBinaryExpr(SourceSpan span, BinaryOperator op,
                                                           SourceSpan operator_span,
                                                           const Expr *left, const Expr *right) {
  if (auto span_error = validateSpan(span)) {
    return failure<BinaryExpr>(*span_error);
  }
  if (auto operator_error = validateNonEmptySubspan(span, operator_span)) {
    return failure<BinaryExpr>(*operator_error);
  }
  if (left == nullptr || right == nullptr) {
    return failure<BinaryExpr>(
        error(ASTErrorCode::MissingRequiredChild, "binary expressions require two operands"));
  }
  const ASTNode *children[] = {left, right};
  if (auto child_error = validateChildren(*this, span, ArrayRef<const ASTNode *>(children, 2))) {
    return failure<BinaryExpr>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<BinaryExpr>();
  }
  const BinaryExpr *node = allocateNode<BinaryExpr>(span, op, operator_span, left, right);
  adopt(*node, ArrayRef<const ASTNode *>(children, 2));
  return success(node);
}

ASTResult<const CallExpr *> ASTContext::createCallExpr(SourceSpan span, const Expr *callee,
                                                       ArrayRef<const Expr *> arguments) {
  if (auto span_error = validateSpan(span)) {
    return failure<CallExpr>(*span_error);
  }
  if (callee == nullptr) {
    return failure<CallExpr>(
        error(ASTErrorCode::MissingRequiredChild, "call expressions require a callee"));
  }
  std::vector<const ASTNode *> children;
  children.reserve(arguments.size() + 1);
  children.push_back(callee);
  auto argument_nodes = asNodes(arguments);
  children.insert(children.end(), argument_nodes.begin(), argument_nodes.end());
  if (auto child_error = validateChildren(
          *this, span, ArrayRef<const ASTNode *>(children.data(), children.size()))) {
    return failure<CallExpr>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<CallExpr>();
  }
  auto stored_arguments = copyArray(arguments);
  const CallExpr *node = allocateNode<CallExpr>(span, callee, stored_arguments);
  adopt(*node, ArrayRef<const ASTNode *>(children.data(), children.size()));
  return success(node);
}

ASTResult<const File *> ASTContext::createFile(SourceSpan span, SourceSpan package_name_span,
                                               ArrayRef<const Decl *> declarations) {
  if (auto span_error = validateSpan(span)) {
    return failure<File>(*span_error);
  }
  // An empty package-name span is the recovery representation for a missing
  // package clause/name. A source-written name is still always non-empty.
  if (auto package_error = validateSubspan(span, package_name_span)) {
    return failure<File>(*package_error);
  }
  auto children = asNodes(declarations);
  if (auto child_error = validateChildren(
          *this, span, ArrayRef<const ASTNode *>(children.data(), children.size()))) {
    return failure<File>(*child_error);
  }
  if (nextNodeID().isInvalid()) {
    return nodeLimitFailure<File>();
  }
  auto stored_declarations = copyArray(declarations);
  const File *node = allocateNode<File>(span, package_name_span, stored_declarations);
  adopt(*node, ArrayRef<const ASTNode *>(children.data(), children.size()));
  return success(node);
}

} // namespace lions::ast
