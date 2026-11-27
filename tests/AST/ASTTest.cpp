// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/AST/ASTContext.h"
#include "lions/AST/ASTDumper.h"
#include "lions/AST/ASTWalker.h"
#include "lions/Basic/SourceManager.h"

#include <algorithm>
#include <cstddef>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using lions::ArrayRef;
using lions::FileID;
using lions::SourceManager;
using lions::SourceSpan;
using namespace lions::ast;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

SourceSpan span(SourceManager &sources, FileID file, std::size_t begin, std::size_t end) {
  auto begin_location = sources.getLocation(file, begin);
  auto end_location = sources.getLocation(file, end);
  expect(begin_location.hasValue() && end_location.hasValue(), "test source offsets are valid");
  if (!begin_location || !end_location) {
    return {};
  }
  auto result = sources.getSpan(begin_location.value(), end_location.value());
  expect(result.hasValue(), "test source span is valid");
  return result ? result.value() : SourceSpan{};
}

std::size_t findAt(std::string_view source, std::string_view needle, std::size_t from = 0) {
  const std::size_t result = source.find(needle, from);
  expect(result != std::string_view::npos, "test fixture substring exists");
  return result;
}

template <typename Node>
const Node *must(ASTResult<const Node *> result, std::string_view message) {
  expect(result.hasValue(), message);
  if (!result) {
    std::cerr << "  AST error: " << result.error().message << '\n';
    return nullptr;
  }
  return result.value();
}

struct VerticalAST final {
  SourceManager sources;
  ASTContext context;
  FileID file_id;
  const File *root = nullptr;
  const BinaryExpr *addition = nullptr;
  const CallExpr *call = nullptr;
  std::string source;
};

void buildVerticalAST(VerticalAST &fixture) {
  fixture.source = "package main\n\n"
                   "func add(a int, b int) int {\n"
                   "\treturn a + b\n"
                   "}\n\n"
                   "func main() {\n"
                   "\tadd(20, 22)\n"
                   "}\n";
  auto file = fixture.sources.addVirtualFile("vertical.go", fixture.source);
  expect(file.hasValue(), "vertical AST source registers");
  if (!file) {
    return;
  }
  fixture.file_id = file.value();

  const std::size_t add_begin = findAt(fixture.source, "func add");
  const std::size_t add_end = findAt(fixture.source, "}\n\n", add_begin) + 1;
  const std::size_t add_body_begin = findAt(fixture.source, "{", add_begin);
  const std::size_t add_body_end = add_end;
  const std::size_t a_parameter = findAt(fixture.source, "a int", add_begin);
  const std::size_t b_parameter = findAt(fixture.source, "b int", a_parameter + 1);
  const std::size_t result_type = findAt(fixture.source, "int {", b_parameter);
  const std::size_t return_begin = findAt(fixture.source, "return", add_body_begin);
  const std::size_t return_end = findAt(fixture.source, "\n", return_begin);
  const std::size_t a_operand = findAt(fixture.source, "a + b", return_begin);
  const std::size_t plus = a_operand + 2;
  const std::size_t b_operand = a_operand + 4;

  const Expr *a_type =
      must(fixture.context.createIdentifierExpr(
               span(fixture.sources, fixture.file_id, a_parameter + 2, a_parameter + 5)),
           "first parameter type is created");
  const ParameterDecl *a_decl =
      must(fixture.context.createParameterDecl(
               span(fixture.sources, fixture.file_id, a_parameter, a_parameter + 5),
               span(fixture.sources, fixture.file_id, a_parameter, a_parameter + 1), a_type),
           "first parameter is created");
  const Expr *b_type =
      must(fixture.context.createIdentifierExpr(
               span(fixture.sources, fixture.file_id, b_parameter + 2, b_parameter + 5)),
           "second parameter type is created");
  const ParameterDecl *b_decl =
      must(fixture.context.createParameterDecl(
               span(fixture.sources, fixture.file_id, b_parameter, b_parameter + 5),
               span(fixture.sources, fixture.file_id, b_parameter, b_parameter + 1), b_type),
           "second parameter is created");
  const Expr *result = must(fixture.context.createIdentifierExpr(span(
                                fixture.sources, fixture.file_id, result_type, result_type + 3)),
                            "function result type is created");
  const Expr *left = must(fixture.context.createIdentifierExpr(
                              span(fixture.sources, fixture.file_id, a_operand, a_operand + 1)),
                          "left operand is created");
  const Expr *right = must(fixture.context.createIdentifierExpr(
                               span(fixture.sources, fixture.file_id, b_operand, b_operand + 1)),
                           "right operand is created");
  fixture.addition = must(fixture.context.createBinaryExpr(
                              span(fixture.sources, fixture.file_id, a_operand, b_operand + 1),
                              BinaryOperator::Add,
                              span(fixture.sources, fixture.file_id, plus, plus + 1), left, right),
                          "binary expression is created");
  const ReturnStmt *return_statement =
      must(fixture.context.createReturnStmt(
               span(fixture.sources, fixture.file_id, return_begin, return_end), fixture.addition),
           "return statement is created");
  const Stmt *add_statements[] = {return_statement};
  const BlockStmt *add_body =
      must(fixture.context.createBlockStmt(
               span(fixture.sources, fixture.file_id, add_body_begin, add_body_end),
               ArrayRef<const Stmt *>(add_statements, 1)),
           "add body is created");
  const ParameterDecl *parameters[] = {a_decl, b_decl};
  const FunctionDecl *add_function =
      must(fixture.context.createFunctionDecl(
               span(fixture.sources, fixture.file_id, add_begin, add_end),
               span(fixture.sources, fixture.file_id, add_begin + 5, add_begin + 8),
               ArrayRef<const ParameterDecl *>(parameters, 2), result, add_body),
           "add function is created");

  const std::size_t main_begin = findAt(fixture.source, "func main");
  const std::size_t main_end = fixture.source.size() - 1;
  const std::size_t main_body_begin = findAt(fixture.source, "{", main_begin);
  const std::size_t call_begin = findAt(fixture.source, "add(20", main_begin);
  const std::size_t call_end = findAt(fixture.source, ")", call_begin) + 1;
  const std::size_t twenty = findAt(fixture.source, "20", call_begin);
  const std::size_t twenty_two = findAt(fixture.source, "22", twenty + 2);
  const Expr *callee = must(fixture.context.createIdentifierExpr(
                                span(fixture.sources, fixture.file_id, call_begin, call_begin + 3)),
                            "call callee is created");
  const Expr *first_argument = must(fixture.context.createIntegerLiteralExpr(
                                        span(fixture.sources, fixture.file_id, twenty, twenty + 2)),
                                    "first call argument is created");
  const Expr *second_argument =
      must(fixture.context.createIntegerLiteralExpr(
               span(fixture.sources, fixture.file_id, twenty_two, twenty_two + 2)),
           "second call argument is created");
  const Expr *arguments[] = {first_argument, second_argument};
  fixture.call = must(
      fixture.context.createCallExpr(span(fixture.sources, fixture.file_id, call_begin, call_end),
                                     callee, ArrayRef<const Expr *>(arguments, 2)),
      "call expression is created");
  const ExprStmt *call_statement =
      must(fixture.context.createExprStmt(
               span(fixture.sources, fixture.file_id, call_begin, call_end), fixture.call),
           "call statement is created");
  const Stmt *main_statements[] = {call_statement};
  const BlockStmt *main_body =
      must(fixture.context.createBlockStmt(
               span(fixture.sources, fixture.file_id, main_body_begin, main_end),
               ArrayRef<const Stmt *>(main_statements, 1)),
           "main body is created");
  const FunctionDecl *main_function =
      must(fixture.context.createFunctionDecl(
               span(fixture.sources, fixture.file_id, main_begin, main_end),
               span(fixture.sources, fixture.file_id, main_begin + 5, main_begin + 9), {}, nullptr,
               main_body),
           "main function is created");

  const Decl *declarations[] = {add_function, main_function};
  const std::size_t package_name = findAt(fixture.source, "main");
  fixture.root = must(fixture.context.createFile(
                          span(fixture.sources, fixture.file_id, 0, fixture.source.size()),
                          span(fixture.sources, fixture.file_id, package_name, package_name + 4),
                          ArrayRef<const Decl *>(declarations, 2)),
                      "file root is created");
}

class CountingWalker final : public ASTWalker {
public:
  WalkAction enter(const ASTNode &node) override {
    entered.push_back(node.kind());
    ++depth;
    maximum_depth = std::max(maximum_depth, depth);
    return WalkAction::Continue;
  }

  void exit(const ASTNode &) override {
    exited += 1;
    --depth;
  }

  std::vector<NodeKind> entered;
  std::size_t exited = 0;
  std::size_t depth = 0;
  std::size_t maximum_depth = 0;
};

void testVerticalTreeIdentityTraversalAndDump() {
  VerticalAST fixture;
  buildVerticalAST(fixture);
  if (fixture.root == nullptr) {
    return;
  }

  expect(fixture.context.nodeCount() == 19, "vertical AST has the expected dense node count");
  expect(fixture.root->id().value() == 19 &&
             fixture.context.lookup(fixture.root->id()) == fixture.root,
         "NodeID performs dense context-local lookup");
  expect(fixture.context.parent(*fixture.root) == nullptr,
         "the completed File is the only structural root");
  expect(fixture.context.parent(fixture.addition->left()) == fixture.addition,
         "parent lookup follows the adopted expression edge");
  expect(isa<Expr>(fixture.addition) && isa<BinaryExpr>(fixture.addition) &&
             !isa<CallExpr>(fixture.addition) && dynCast<BinaryExpr>(fixture.addition) != nullptr,
         "kind-based casts preserve Decl/Stmt/Expr categories without RTTI");

  CountingWalker walker;
  expect(walkAST(*fixture.root, walker) == WalkResult::Completed,
         "generic AST traversal completes");
  expect(walker.entered.size() == fixture.context.nodeCount() &&
             walker.exited == fixture.context.nodeCount() && walker.depth == 0,
         "every tree node receives balanced enter and exit callbacks");
  expect(walker.entered.front() == NodeKind::File && walker.entered[1] == NodeKind::FunctionDecl &&
             walker.entered.back() == NodeKind::IntegerLiteralExpr && walker.maximum_depth == 6,
         "walker order is deterministic and source-structural");

  std::ostringstream first_dump;
  std::ostringstream second_dump;
  printAST(*fixture.root, fixture.sources, first_dump);
  printAST(*fixture.root, fixture.sources, second_dump);
  expect(first_dump.str() == second_dump.str(), "AST dump is byte-deterministic");
  const bool dump_shape =
      first_dump.str().find("file #19 file=1 [0,89) package=\"main\"") == 0 &&
      first_dump.str().find("binary-expr #8 file=1 [51,56) op=+") != std::string::npos &&
      first_dump.str().find("call-expr #15 file=1 [75,86)") != std::string::npos;
  expect(dump_shape,
         "AST dump contains stable IDs, half-open spans, operators, and source-backed spelling");
  if (!dump_shape) {
    std::cerr << first_dump.str();
  }
}

void testConstructionRejectsBrokenTreesWithoutMutation() {
  SourceManager sources;
  const std::string source = "x + y";
  auto file = sources.addVirtualFile("broken.go", source);
  expect(file.hasValue(), "broken-tree source registers");
  if (!file) {
    return;
  }
  const SourceSpan whole = span(sources, file.value(), 0, source.size());
  const SourceSpan x_span = span(sources, file.value(), 0, 1);
  const SourceSpan plus_span = span(sources, file.value(), 2, 3);
  const SourceSpan y_span = span(sources, file.value(), 4, 5);

  ASTContext context;
  ASTContext foreign_context;
  const Expr *x = must(context.createIdentifierExpr(x_span), "local child is created");
  const Expr *foreign_y =
      must(foreign_context.createIdentifierExpr(y_span), "foreign child is created");
  const std::size_t before_foreign = context.nodeCount();
  auto foreign = context.createBinaryExpr(whole, BinaryOperator::Add, plus_span, x, foreign_y);
  expect(!foreign && foreign.error().code == ASTErrorCode::ForeignChild &&
             context.nodeCount() == before_foreign && context.parent(*x) == nullptr,
         "foreign children fail before allocating or adopting any node");

  const Expr *y = must(context.createIdentifierExpr(y_span), "second local child is created");
  const Expr *duplicates[] = {y};
  auto duplicate = context.createCallExpr(whole, y, ArrayRef<const Expr *>(duplicates, 1));
  expect(!duplicate && duplicate.error().code == ASTErrorCode::DuplicateChild &&
             context.parent(*y) == nullptr,
         "duplicate edges are rejected without partially parenting the child");

  const ExprStmt *statement = must(context.createExprStmt(x_span, x), "x is adopted once");
  expect(statement != nullptr && context.parent(*x) == statement,
         "successful construction records the parent edge");
  auto reused = context.createReturnStmt(whole, x);
  expect(!reused && reused.error().code == ASTErrorCode::AlreadyParented,
         "a node cannot be shared by two AST parents");

  auto missing_variable = context.createVariableDecl(whole, x_span, nullptr, nullptr);
  expect(!missing_variable &&
             missing_variable.error().code == ASTErrorCode::MissingVariableTypeAndInitializer,
         "a structurally empty variable declaration is rejected");
  auto invalid_span = context.createErrorExpr({});
  expect(!invalid_span && invalid_span.error().code == ASTErrorCode::InvalidSpan,
         "invalid SourceSpan cannot enter the AST");
  auto empty_identifier =
      context.createIdentifierExpr(span(sources, file.value(), source.size(), source.size()));
  expect(!empty_identifier && empty_identifier.error().code == ASTErrorCode::EmptyRequiredSpan,
         "source-written identifier nodes cannot use an empty recovery span");

  const Expr *outside = must(context.createIdentifierExpr(y_span), "outside candidate is created");
  auto outside_parent = context.createReturnStmt(x_span, outside);
  expect(!outside_parent && outside_parent.error().code == ASTErrorCode::ChildOutsideParent &&
             context.parent(*outside) == nullptr,
         "parent spans must contain child spans and failure is transactional");
}

void testArenaGrowthLimitsAndRecoveryLeaves() {
  SourceManager sources;
  auto file = sources.addVirtualFile("arena.go", "x");
  expect(file.hasValue(), "arena source registers");
  if (!file) {
    return;
  }
  const SourceSpan location = span(sources, file.value(), 1, 1);

  ASTContext context;
  const ErrorExpr *first =
      must(context.createErrorExpr(location), "first recovery leaf is created");
  for (std::size_t index = 1; index < 4096; ++index) {
    static_cast<void>(must(context.createErrorExpr(location), "arena recovery leaf is created"));
  }
  expect(context.nodeCount() == 4096 && context.lookup(first->id()) == first,
         "arena growth preserves every previously returned node address");
  expect(context.bytesAllocated() >= context.nodeCount() * sizeof(ErrorExpr),
         "arena exposes deterministic requested-byte accounting");

  ASTContext limited(ASTContextOptions{2});
  expect(limited.createErrorDecl(location).hasValue() &&
             limited.createErrorStmt(location).hasValue(),
         "configured node budget admits nodes up to its limit");
  auto exhausted = limited.createErrorExpr(location);
  expect(!exhausted && exhausted.error().code == ASTErrorCode::NodeLimitExceeded &&
             limited.nodeCount() == 2,
         "node limit failure is explicit and does not mutate the context");
}

void testRemainingBookOneNodeShapes() {
  SourceManager sources;
  const std::string source = "var x int = -1\nx = x + 1";
  auto file = sources.addVirtualFile("nodes.go", source);
  expect(file.hasValue(), "remaining-node source registers");
  if (!file) {
    return;
  }

  ASTContext context;
  const SourceSpan type_span = span(sources, file.value(), 6, 9);
  const SourceSpan first_one_span = span(sources, file.value(), 13, 14);
  const Expr *type = must(context.createIdentifierExpr(type_span), "variable type is created");
  const Expr *first_one =
      must(context.createIntegerLiteralExpr(first_one_span), "unary operand is created");
  const UnaryExpr *negative =
      must(context.createUnaryExpr(span(sources, file.value(), 12, 14), UnaryOperator::Negative,
                                   span(sources, file.value(), 12, 13), first_one),
           "unary expression is created");
  const VariableDecl *variable =
      must(context.createVariableDecl(span(sources, file.value(), 0, 14),
                                      span(sources, file.value(), 4, 5), type, negative),
           "variable declaration is created");
  const DeclStmt *declaration =
      must(context.createDeclStmt(span(sources, file.value(), 0, 14), variable),
           "declaration statement is created");

  const Expr *target = must(context.createIdentifierExpr(span(sources, file.value(), 15, 16)),
                            "assignment target is created");
  const Expr *left = must(context.createIdentifierExpr(span(sources, file.value(), 19, 20)),
                          "assignment value name is created");
  const Expr *second_one =
      must(context.createIntegerLiteralExpr(span(sources, file.value(), 23, 24)),
           "assignment integer is created");
  const BinaryExpr *addition =
      must(context.createBinaryExpr(span(sources, file.value(), 19, 24), BinaryOperator::Add,
                                    span(sources, file.value(), 21, 22), left, second_one),
           "assignment value is created");
  const AssignmentStmt *assignment =
      must(context.createAssignmentStmt(span(sources, file.value(), 15, 24), AssignmentKind::Assign,
                                        target, addition),
           "assignment statement is created");
  const Stmt *statements[] = {declaration, assignment};
  const BlockStmt *block =
      must(context.createBlockStmt(span(sources, file.value(), 0, source.size()),
                                   ArrayRef<const Stmt *>(statements, 2)),
           "synthetic test block is created");

  expect(block != nullptr && context.parent(*variable) == declaration &&
             context.parent(*negative) == variable && context.parent(*addition) == assignment,
         "variable, unary, declaration, and assignment nodes form checked parent edges");
  expect(unaryOperatorName(negative->op()) == std::string_view("-") &&
             assignmentKindName(assignment->assignmentKind()) == std::string_view("="),
         "Book 1 unary and assignment operators have stable names");
}

class StopWalker final : public ASTWalker {
public:
  WalkAction enter(const ASTNode &node) override {
    ++entered;
    return node.kind() == NodeKind::BinaryExpr ? WalkAction::Stop : WalkAction::Continue;
  }
  void exit(const ASTNode &) override { ++exited; }

  std::size_t entered = 0;
  std::size_t exited = 0;
};

class SkipWalker final : public ASTWalker {
public:
  WalkAction enter(const ASTNode &node) override {
    kinds.push_back(node.kind());
    return node.kind() == NodeKind::FunctionDecl ? WalkAction::SkipChildren : WalkAction::Continue;
  }
  void exit(const ASTNode &) override { ++exited; }

  std::vector<NodeKind> kinds;
  std::size_t exited = 0;
};

void testWalkerStopAndSkipContracts() {
  VerticalAST fixture;
  buildVerticalAST(fixture);
  if (fixture.root == nullptr) {
    return;
  }
  StopWalker stopped;
  expect(walkAST(*fixture.root, stopped) == WalkResult::Stopped && stopped.entered > stopped.exited,
         "Stop aborts traversal without fabricating exit callbacks for open ancestors");

  SkipWalker skipped;
  expect(walkAST(*fixture.root, skipped) == WalkResult::Completed && skipped.kinds.size() == 3 &&
             skipped.kinds[0] == NodeKind::File && skipped.kinds[1] == NodeKind::FunctionDecl &&
             skipped.kinds[2] == NodeKind::FunctionDecl && skipped.exited == 3,
         "SkipChildren prunes a subtree but still balances the skipped node callback");
}

} // namespace

int main() {
  testVerticalTreeIdentityTraversalAndDump();
  testConstructionRejectsBrokenTreesWithoutMutation();
  testArenaGrowthLimitsAndRecoveryLeaves();
  testRemainingBookOneNodeShapes();
  testWalkerStopAndSkipContracts();

  if (failures != 0) {
    std::cerr << failures << " AST test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS AST arena, invariants, traversal, and dump\n";
  return 0;
}
