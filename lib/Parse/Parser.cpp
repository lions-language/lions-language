// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Parse/Parser.h"

#include "lions/AST/ASTDumper.h"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <new>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::parse {
namespace {

using ast::AssignmentKind;
using ast::ASTError;
using ast::ASTErrorCode;
using ast::ASTResult;
using ast::BinaryOperator;
using ast::UnaryOperator;
using lex::Token;
using lex::TokenKind;

struct BinaryOperatorInfo final {
  BinaryOperator op;
  std::uint8_t precedence;
};

std::optional<BinaryOperatorInfo> binaryOperatorInfo(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::OrOr:
    return BinaryOperatorInfo{BinaryOperator::LogicalOr, 1};
  case TokenKind::AndAnd:
    return BinaryOperatorInfo{BinaryOperator::LogicalAnd, 2};
  case TokenKind::EqualEqual:
    return BinaryOperatorInfo{BinaryOperator::Equal, 3};
  case TokenKind::BangEqual:
    return BinaryOperatorInfo{BinaryOperator::NotEqual, 3};
  case TokenKind::Less:
    return BinaryOperatorInfo{BinaryOperator::Less, 3};
  case TokenKind::LessEqual:
    return BinaryOperatorInfo{BinaryOperator::LessEqual, 3};
  case TokenKind::Greater:
    return BinaryOperatorInfo{BinaryOperator::Greater, 3};
  case TokenKind::GreaterEqual:
    return BinaryOperatorInfo{BinaryOperator::GreaterEqual, 3};
  case TokenKind::Plus:
    return BinaryOperatorInfo{BinaryOperator::Add, 4};
  case TokenKind::Minus:
    return BinaryOperatorInfo{BinaryOperator::Subtract, 4};
  case TokenKind::Star:
    return BinaryOperatorInfo{BinaryOperator::Multiply, 5};
  case TokenKind::Slash:
    return BinaryOperatorInfo{BinaryOperator::Divide, 5};
  case TokenKind::Percent:
    return BinaryOperatorInfo{BinaryOperator::Remainder, 5};
  default:
    return std::nullopt;
  }
}

std::optional<UnaryOperator> unaryOperator(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::Plus:
    return UnaryOperator::Positive;
  case TokenKind::Minus:
    return UnaryOperator::Negative;
  case TokenKind::Bang:
    return UnaryOperator::LogicalNot;
  default:
    return std::nullopt;
  }
}

bool isExpressionStart(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::Identifier:
  case TokenKind::IntegerLiteral:
  case TokenKind::LeftParen:
  case TokenKind::Plus:
  case TokenKind::Minus:
  case TokenKind::Bang:
    return true;
  default:
    return false;
  }
}

bool isStatementStart(TokenKind kind) noexcept {
  return isExpressionStart(kind) || kind == TokenKind::KeywordReturn ||
         kind == TokenKind::KeywordVar || kind == TokenKind::LeftBrace;
}

void emitStandaloneDiagnostic(DiagnosticEngine &diagnostics, DiagnosticDefinition definition,
                              std::string message, std::optional<SourceSpan> span = std::nullopt) {
  auto diagnostic = diagnostics.report(definition, std::move(message));
  if (span.has_value()) {
    static_cast<void>(diagnostic.setPrimary(*span));
  }
  static_cast<void>(diagnostic.emit());
}

ParseResult invalidInput(DiagnosticEngine &diagnostics, ParseFailureCode code, std::string message,
                         std::optional<SourceSpan> span = std::nullopt) {
  emitStandaloneDiagnostic(diagnostics, diag::parseInvalidInput, message, span);
  return ParseResult::failure(ParseFailure{code, std::move(message)});
}

class ParserImpl final {
public:
  ParserImpl(ArrayRef<Token> tokens, FileID file, const SourceManager &sources,
             DiagnosticEngine &diagnostics, ast::ASTContext &context, ParserOptions options)
      : tokens_(tokens), file_(file), sources_(sources), diagnostics_(diagnostics),
        context_(context), options_(options) {}

  ParseResult run() {
    SourceSpan package_name = pointAtCurrent();

    if (consumeIf(TokenKind::KeywordPackage)) {
      package_name = parsePackageName();
      consumeRequiredSemicolon("after the package clause");
    } else {
      reportExpected("keyword 'package' as the first source token");
      synchronizeTopLevel(true);
      if (consumeIf(TokenKind::KeywordPackage)) {
        package_name = parsePackageName();
        consumeRequiredSemicolon("after the package clause");
      }
    }

    std::vector<const ast::Decl *> declarations;
    while (!at(TokenKind::EndOfFile)) {
      if (diagnostics_.stopped()) {
        drainToEndOfFile();
        break;
      }
      if (consumeIf(TokenKind::Semicolon)) {
        continue;
      }

      const std::size_t before = index_;
      if (at(TokenKind::KeywordFunc)) {
        if (const ast::Decl *declaration = parseFunctionDeclaration()) {
          declarations.push_back(declaration);
        }
        if (!failed_.has_value()) {
          consumeRequiredSemicolon("after the function declaration");
        }
      } else {
        const SourceLocation begin = current().span().begin();
        reportUnexpected("expected a top-level function declaration");
        synchronizeTopLevel(false);
        const SourceSpan recovered_span = spanFrom(begin, recoveryEnd(begin));
        if (const ast::ErrorDecl *error_declaration =
                take(context_.createErrorDecl(recovered_span))) {
          declarations.push_back(error_declaration);
        }
      }

      if (failed_.has_value()) {
        return ParseResult::failure(std::move(*failed_));
      }
      if (index_ == before && !at(TokenKind::EndOfFile)) {
        // This is the final fail-safe, not a normal grammar path. Every parse
        // loop either consumes input or intentionally stops on a synchronizer.
        advance();
      }
    }

    if (failed_.has_value()) {
      return ParseResult::failure(std::move(*failed_));
    }

    const SourceSpan file_span = spanFrom(fileBegin(), current().span().end());
    const ast::File *root = take(
        context_.createFile(file_span, package_name,
                            ArrayRef<const ast::Decl *>(declarations.data(), declarations.size())));
    if (root == nullptr || failed_.has_value()) {
      return ParseResult::failure(std::move(*failed_));
    }
    return ParseResult::success(ParseOutput{
        root,
        syntax_error_count_,
        index_,
        had_syntax_errors_,
        at(TokenKind::EndOfFile),
    });
  }

private:
  [[nodiscard]] const Token &current() const noexcept {
    assert(index_ < tokens_.size());
    return tokens_[index_];
  }

  [[nodiscard]] bool at(TokenKind kind) const noexcept { return current().kind() == kind; }

  void advance() noexcept {
    if (at(TokenKind::EndOfFile)) {
      return;
    }
    previous_span_ = current().span();
    ++index_;
  }

  [[nodiscard]] bool consumeIf(TokenKind kind) noexcept {
    if (!at(kind)) {
      return false;
    }
    advance();
    return true;
  }

  [[nodiscard]] SourceLocation fileBegin() const {
    auto location = sources_.getLocation(file_, 0);
    assert(location.hasValue());
    return location.value();
  }

  [[nodiscard]] SourceSpan spanFrom(SourceLocation begin, SourceLocation end) const {
    auto result = sources_.getSpan(begin, end);
    assert(result.hasValue());
    return result.hasValue() ? result.value() : SourceSpan{};
  }

  [[nodiscard]] SourceSpan spanFrom(SourceSpan begin, SourceSpan end) const {
    return spanFrom(begin.begin(), end.end());
  }

  [[nodiscard]] SourceSpan pointAtCurrent() const {
    return spanFrom(current().span().begin(), current().span().begin());
  }

  [[nodiscard]] SourceLocation recoveryEnd(SourceLocation fallback) const noexcept {
    return previous_span_.has_value() ? previous_span_->end() : fallback;
  }

  void report(DiagnosticDefinition definition, std::string message, SourceSpan span) {
    had_syntax_errors_ = true;
    if (diagnostics_.stopped()) {
      return;
    }
    auto diagnostic = diagnostics_.report(definition, std::move(message));
    static_cast<void>(diagnostic.setPrimary(span));
    if (diagnostic.emit()) {
      ++syntax_error_count_;
    }
  }

  void reportExpected(std::string_view expected) {
    report(diag::parseExpectedToken,
           "expected " + std::string(expected) + ", found '" +
               std::string(lex::tokenKindName(current().kind())) + "'",
           current().span());
  }

  void reportUnexpected(std::string_view context) {
    report(diag::parseUnexpectedToken,
           "unexpected token '" + std::string(lex::tokenKindName(current().kind())) + "'; " +
               std::string(context),
           current().span());
  }

  void fail(ASTError ast_error) {
    if (failed_.has_value()) {
      return;
    }
    const bool resource_limit = ast_error.code == ASTErrorCode::NodeLimitExceeded;
    const ParseFailureCode code =
        resource_limit ? ParseFailureCode::ResourceLimit : ParseFailureCode::ASTConstructionFailure;
    std::string message = resource_limit ? "parser AST resource limit exceeded: "
                                         : "parser could not construct a valid AST: ";
    message += ast_error.message;
    emitStandaloneDiagnostic(diagnostics_,
                             resource_limit ? diag::parseResourceLimit : diag::parseInvalidInput,
                             message, current().span());
    failed_ = ParseFailure{code, std::move(message)};
  }

  template <typename Node> const Node *take(ASTResult<const Node *> result) {
    if (!result) {
      fail(result.error());
      return nullptr;
    }
    return result.value();
  }

  [[nodiscard]] SourceSpan parsePackageName() {
    if (at(TokenKind::Identifier)) {
      const SourceSpan name = current().span();
      advance();
      return name;
    }
    reportExpected("a package name");
    return pointAtCurrent();
  }

  void consumeRequiredSemicolon(std::string_view context) {
    if (consumeIf(TokenKind::Semicolon)) {
      return;
    }
    reportExpected(std::string("semicolon or newline ") + std::string(context));
    if (at(TokenKind::KeywordFunc) || at(TokenKind::EndOfFile)) {
      return;
    }
    synchronizeTopLevel(false);
    static_cast<void>(consumeIf(TokenKind::Semicolon));
  }

  void synchronizeTopLevel(bool stop_at_package) {
    while (!at(TokenKind::EndOfFile) && !at(TokenKind::KeywordFunc) && !at(TokenKind::Semicolon) &&
           !(stop_at_package && at(TokenKind::KeywordPackage))) {
      advance();
    }
  }

  void synchronizeParameterList() {
    while (!at(TokenKind::EndOfFile) && !at(TokenKind::Comma) && !at(TokenKind::RightParen) &&
           !at(TokenKind::LeftBrace)) {
      advance();
    }
  }

  void synchronizeStatement() {
    while (!at(TokenKind::EndOfFile) && !at(TokenKind::Semicolon) && !at(TokenKind::RightBrace) &&
           !isStatementStart(current().kind())) {
      advance();
    }
  }

  void synchronizeArgumentList() {
    while (!at(TokenKind::EndOfFile) && !at(TokenKind::Comma) && !at(TokenKind::RightParen) &&
           !at(TokenKind::Semicolon) && !at(TokenKind::RightBrace)) {
      advance();
    }
  }

  void drainToEndOfFile() noexcept {
    while (!at(TokenKind::EndOfFile)) {
      advance();
    }
  }

  [[nodiscard]] bool enterNesting() {
    if (nesting_ < options_.max_nesting) {
      ++nesting_;
      return true;
    }
    if (!nesting_limit_reported_) {
      report(diag::parseNestingLimit,
             "parser nesting limit of " + std::to_string(options_.max_nesting) + " exceeded",
             current().span());
      nesting_limit_reported_ = true;
    }
    return false;
  }

  void leaveNesting() noexcept {
    assert(nesting_ != 0);
    --nesting_;
  }

  [[nodiscard]] SourceSpan skipBalanced(TokenKind open, TokenKind close) {
    assert(at(open));
    const SourceLocation begin = current().span().begin();
    std::uint32_t balance = 0;
    do {
      if (at(open)) {
        ++balance;
      } else if (at(close)) {
        --balance;
      }
      advance();
    } while (!at(TokenKind::EndOfFile) && balance != 0);
    return spanFrom(begin, recoveryEnd(begin));
  }

  const ast::Decl *parseFunctionDeclaration() {
    const SourceSpan function_keyword = current().span();
    advance();

    if (!at(TokenKind::Identifier)) {
      reportExpected("a function name");
      synchronizeTopLevel(false);
      const SourceSpan error_span =
          spanFrom(function_keyword.begin(), recoveryEnd(function_keyword.end()));
      return take(context_.createErrorDecl(error_span));
    }
    const SourceSpan name = current().span();
    advance();

    std::vector<const ast::ParameterDecl *> parameters;
    if (at(TokenKind::LeftParen)) {
      parseParameterList(parameters);
    } else {
      reportExpected("'(' after the function name");
    }

    const ast::Expr *result_type = nullptr;
    if (at(TokenKind::Identifier)) {
      result_type = take(context_.createIdentifierExpr(current().span()));
      advance();
    }

    const ast::BlockStmt *body = parseBlockStatement();
    if (body == nullptr || failed_.has_value()) {
      return nullptr;
    }
    const SourceSpan function_span = spanFrom(function_keyword, body->span());
    return take(context_.createFunctionDecl(
        function_span, name,
        ArrayRef<const ast::ParameterDecl *>(parameters.data(), parameters.size()), result_type,
        body));
  }

  void parseParameterList(std::vector<const ast::ParameterDecl *> &parameters) {
    assert(at(TokenKind::LeftParen));
    if (!enterNesting()) {
      static_cast<void>(skipBalanced(TokenKind::LeftParen, TokenKind::RightParen));
      return;
    }
    advance();

    while (!at(TokenKind::RightParen) && !at(TokenKind::EndOfFile) && !at(TokenKind::LeftBrace)) {
      if (consumeIf(TokenKind::Comma)) {
        reportUnexpected("expected a parameter before ','");
        continue;
      }
      if (!at(TokenKind::Identifier)) {
        reportExpected("a parameter name");
        synchronizeParameterList();
        if (consumeIf(TokenKind::Comma)) {
          continue;
        }
        break;
      }

      const SourceSpan name = current().span();
      advance();
      const ast::Expr *type = nullptr;
      if (at(TokenKind::Identifier)) {
        type = take(context_.createIdentifierExpr(current().span()));
        advance();
      } else {
        reportExpected("a parameter type");
        type = take(context_.createErrorExpr(pointAtCurrent()));
      }
      if (type == nullptr || failed_.has_value()) {
        leaveNesting();
        return;
      }

      const SourceSpan parameter_span = spanFrom(name.begin(), type->span().end());
      if (const ast::ParameterDecl *parameter =
              take(context_.createParameterDecl(parameter_span, name, type))) {
        parameters.push_back(parameter);
      }
      if (failed_.has_value()) {
        leaveNesting();
        return;
      }

      if (consumeIf(TokenKind::Comma)) {
        continue;
      }
      if (at(TokenKind::RightParen)) {
        break;
      }
      reportExpected("',' or ')' after a parameter");
      if (at(TokenKind::Identifier)) {
        continue;
      }
      synchronizeParameterList();
      static_cast<void>(consumeIf(TokenKind::Comma));
    }

    if (!consumeIf(TokenKind::RightParen)) {
      reportExpected("')' to close the parameter list");
    }
    leaveNesting();
  }

  const ast::BlockStmt *parseBlockStatement() {
    if (!at(TokenKind::LeftBrace)) {
      reportExpected("'{' to start a function or block body");
      return take(context_.createBlockStmt(pointAtCurrent(), {}));
    }
    if (!enterNesting()) {
      const SourceSpan recovered = skipBalanced(TokenKind::LeftBrace, TokenKind::RightBrace);
      return take(context_.createBlockStmt(recovered, {}));
    }

    const SourceSpan left_brace = current().span();
    advance();
    std::vector<const ast::Stmt *> statements;
    while (!at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
      if (diagnostics_.stopped()) {
        while (!at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
          advance();
        }
        break;
      }
      if (consumeIf(TokenKind::Semicolon)) {
        continue;
      }

      const std::size_t before = index_;
      if (const ast::Stmt *statement = parseStatement()) {
        statements.push_back(statement);
      }
      if (failed_.has_value()) {
        leaveNesting();
        return nullptr;
      }

      consumeStatementTerminator();
      if (index_ == before && !at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
        advance();
      }
    }

    SourceLocation end = current().span().begin();
    if (at(TokenKind::RightBrace)) {
      end = current().span().end();
      advance();
    } else {
      reportExpected("'}' to close the block");
    }
    leaveNesting();

    const SourceSpan block_span = spanFrom(left_brace.begin(), end);
    return take(context_.createBlockStmt(
        block_span, ArrayRef<const ast::Stmt *>(statements.data(), statements.size())));
  }

  void consumeStatementTerminator() {
    if (consumeIf(TokenKind::Semicolon)) {
      while (consumeIf(TokenKind::Semicolon)) {
      }
      return;
    }
    if (at(TokenKind::RightBrace) || at(TokenKind::EndOfFile)) {
      return;
    }

    reportExpected("semicolon, newline, or '}' after a statement");
    if (!isStatementStart(current().kind())) {
      synchronizeStatement();
    }
    while (consumeIf(TokenKind::Semicolon)) {
    }
  }

  const ast::Stmt *parseStatement() {
    switch (current().kind()) {
    case TokenKind::KeywordReturn:
      return parseReturnStatement();
    case TokenKind::KeywordVar:
      return parseVariableDeclarationStatement();
    case TokenKind::LeftBrace:
      return parseBlockStatement();
    default:
      if (isExpressionStart(current().kind())) {
        return parseSimpleStatement();
      }
      break;
    }

    const SourceLocation begin = current().span().begin();
    reportUnexpected("expected a statement");
    advance();
    synchronizeStatement();
    return take(context_.createErrorStmt(spanFrom(begin, recoveryEnd(begin))));
  }

  const ast::Stmt *parseReturnStatement() {
    const SourceSpan keyword = current().span();
    advance();
    const ast::Expr *result = nullptr;
    if (!at(TokenKind::Semicolon) && !at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
      result = parseExpression();
    }
    if (failed_.has_value()) {
      return nullptr;
    }
    const SourceSpan statement_span =
        result == nullptr ? keyword : spanFrom(keyword.begin(), result->span().end());
    return take(context_.createReturnStmt(statement_span, result));
  }

  const ast::Stmt *parseVariableDeclarationStatement() {
    const SourceSpan keyword = current().span();
    advance();
    if (!at(TokenKind::Identifier)) {
      reportExpected("a variable name");
      synchronizeStatement();
      return take(context_.createErrorStmt(spanFrom(keyword.begin(), recoveryEnd(keyword.end()))));
    }

    const SourceSpan name = current().span();
    advance();
    const ast::Expr *explicit_type = nullptr;
    const ast::Expr *initializer = nullptr;
    if (at(TokenKind::Identifier)) {
      explicit_type = take(context_.createIdentifierExpr(current().span()));
      advance();
    }
    if (at(TokenKind::Assign) || at(TokenKind::Define)) {
      if (at(TokenKind::Define)) {
        reportExpected("'=' in a variable declaration");
      }
      advance();
      initializer = parseExpression();
    }
    if (explicit_type == nullptr && initializer == nullptr) {
      reportExpected("a type or '=' initializer after the variable name");
      initializer = take(context_.createErrorExpr(pointAtCurrent()));
    }
    if (failed_.has_value()) {
      return nullptr;
    }

    const ast::Expr *last = initializer != nullptr ? initializer : explicit_type;
    assert(last != nullptr);
    const SourceSpan declaration_span = spanFrom(keyword.begin(), last->span().end());
    const ast::VariableDecl *declaration =
        take(context_.createVariableDecl(declaration_span, name, explicit_type, initializer));
    if (declaration == nullptr) {
      return nullptr;
    }
    return take(context_.createDeclStmt(declaration_span, declaration));
  }

  const ast::Stmt *parseSimpleStatement() {
    const ast::Expr *left = parseExpression();
    if (left == nullptr || failed_.has_value()) {
      return nullptr;
    }
    if (at(TokenKind::Assign) || at(TokenKind::Define)) {
      const AssignmentKind kind =
          at(TokenKind::Define) ? AssignmentKind::Define : AssignmentKind::Assign;
      advance();
      const ast::Expr *right = parseExpression();
      if (right == nullptr || failed_.has_value()) {
        return nullptr;
      }
      const SourceSpan assignment_span = spanFrom(left->span().begin(), right->span().end());
      return take(context_.createAssignmentStmt(assignment_span, kind, left, right));
    }
    return take(context_.createExprStmt(left->span(), left));
  }

  const ast::Expr *parseExpression() { return parseBinaryExpression(1); }

  const ast::Expr *parseBinaryExpression(std::uint8_t minimum_precedence) {
    const ast::Expr *left = parseUnaryExpression();
    if (left == nullptr || failed_.has_value()) {
      return nullptr;
    }

    while (true) {
      const auto info = binaryOperatorInfo(current().kind());
      if (!info.has_value() || info->precedence < minimum_precedence) {
        break;
      }
      const SourceSpan operator_span = current().span();
      advance();
      const ast::Expr *right = parseBinaryExpression(info->precedence + 1);
      if (right == nullptr || failed_.has_value()) {
        return nullptr;
      }
      const SourceSpan expression_span = spanFrom(left->span().begin(), right->span().end());
      left = take(context_.createBinaryExpr(expression_span, info->op, operator_span, left, right));
      if (left == nullptr || failed_.has_value()) {
        return nullptr;
      }
    }
    return left;
  }

  const ast::Expr *parseUnaryExpression() {
    const auto op = unaryOperator(current().kind());
    if (!op.has_value()) {
      return parsePrimaryExpression();
    }

    const SourceSpan operator_span = current().span();
    if (!enterNesting()) {
      const SourceLocation begin = operator_span.begin();
      do {
        advance();
      } while (!at(TokenKind::EndOfFile) && !at(TokenKind::Semicolon) &&
               !at(TokenKind::RightBrace) && !at(TokenKind::RightParen) && !at(TokenKind::Comma));
      return take(context_.createErrorExpr(spanFrom(begin, recoveryEnd(begin))));
    }
    advance();
    const ast::Expr *operand = parseUnaryExpression();
    leaveNesting();
    if (operand == nullptr || failed_.has_value()) {
      return nullptr;
    }
    const SourceSpan expression_span = spanFrom(operator_span.begin(), operand->span().end());
    return take(context_.createUnaryExpr(expression_span, *op, operator_span, operand));
  }

  const ast::Expr *parsePrimaryExpression() {
    const ast::Expr *expression = nullptr;
    if (at(TokenKind::Identifier)) {
      expression = take(context_.createIdentifierExpr(current().span()));
      advance();
    } else if (at(TokenKind::IntegerLiteral)) {
      expression = take(context_.createIntegerLiteralExpr(current().span()));
      advance();
    } else if (at(TokenKind::LeftParen)) {
      expression = parseParenthesizedExpression();
    } else {
      const SourceSpan error_span =
          isExpressionBoundary(current().kind()) ? pointAtCurrent() : current().span();
      reportUnexpected("expected an expression");
      if (!isExpressionBoundary(current().kind())) {
        advance();
      }
      expression = take(context_.createErrorExpr(error_span));
    }
    if (expression == nullptr || failed_.has_value()) {
      return nullptr;
    }

    while (at(TokenKind::LeftParen)) {
      expression = parseCallExpression(expression);
      if (expression == nullptr || failed_.has_value()) {
        return nullptr;
      }
    }
    return expression;
  }

  [[nodiscard]] static bool isExpressionBoundary(TokenKind kind) noexcept {
    return kind == TokenKind::Comma || kind == TokenKind::RightParen ||
           kind == TokenKind::Semicolon || kind == TokenKind::RightBrace ||
           kind == TokenKind::EndOfFile;
  }

  const ast::Expr *parseParenthesizedExpression() {
    assert(at(TokenKind::LeftParen));
    const SourceSpan left_paren = current().span();
    if (!enterNesting()) {
      return take(
          context_.createErrorExpr(skipBalanced(TokenKind::LeftParen, TokenKind::RightParen)));
    }
    advance();
    const ast::Expr *inner = parseExpression();
    if (inner == nullptr || failed_.has_value()) {
      leaveNesting();
      return nullptr;
    }

    SourceLocation end = inner->span().end();
    if (at(TokenKind::RightParen)) {
      end = current().span().end();
      advance();
    } else {
      reportExpected("')' to close the expression");
    }
    leaveNesting();
    return take(context_.createParenExpr(spanFrom(left_paren.begin(), end), inner));
  }

  const ast::Expr *parseCallExpression(const ast::Expr *callee) {
    assert(callee != nullptr && at(TokenKind::LeftParen));
    if (!enterNesting()) {
      const SourceSpan skipped = skipBalanced(TokenKind::LeftParen, TokenKind::RightParen);
      return take(context_.createCallExpr(spanFrom(callee->span(), skipped), callee, {}));
    }
    advance();

    std::vector<const ast::Expr *> arguments;
    while (!at(TokenKind::RightParen) && !at(TokenKind::EndOfFile) && !at(TokenKind::Semicolon) &&
           !at(TokenKind::RightBrace)) {
      const ast::Expr *argument = parseExpression();
      if (argument == nullptr || failed_.has_value()) {
        leaveNesting();
        return nullptr;
      }
      arguments.push_back(argument);
      if (consumeIf(TokenKind::Comma)) {
        continue;
      }
      if (at(TokenKind::RightParen)) {
        break;
      }
      reportExpected("',' or ')' after a call argument");
      if (isExpressionStart(current().kind())) {
        continue;
      }
      synchronizeArgumentList();
      static_cast<void>(consumeIf(TokenKind::Comma));
    }

    SourceLocation end = arguments.empty() ? previous_span_->end() : arguments.back()->span().end();
    if (at(TokenKind::RightParen)) {
      end = current().span().end();
      advance();
    } else {
      reportExpected("')' to close the call");
    }
    leaveNesting();
    return take(
        context_.createCallExpr(spanFrom(callee->span().begin(), end), callee,
                                ArrayRef<const ast::Expr *>(arguments.data(), arguments.size())));
  }

  ArrayRef<Token> tokens_;
  FileID file_;
  const SourceManager &sources_;
  DiagnosticEngine &diagnostics_;
  ast::ASTContext &context_;
  ParserOptions options_;
  std::size_t index_ = 0;
  std::optional<SourceSpan> previous_span_;
  std::optional<ParseFailure> failed_;
  std::uint32_t syntax_error_count_ = 0;
  std::uint32_t nesting_ = 0;
  bool had_syntax_errors_ = false;
  bool nesting_limit_reported_ = false;
};

} // namespace

ParseResult Parser::parse(const lex::TokenBuffer &token_buffer, const SourceManager &sources,
                          DiagnosticEngine &diagnostics, ast::ASTContext &context,
                          ParserOptions options) {
  const auto tokens = token_buffer.tokens();
  if (!token_buffer.isComplete() || token_buffer.hadErrors() || tokens.empty()) {
    const std::optional<SourceSpan> span =
        tokens.empty() ? std::nullopt : std::optional<SourceSpan>(tokens.front().span());
    return invalidInput(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                        "parser requires a complete TokenBuffer without lexical errors", span);
  }
  if (diagnostics.stopped()) {
    return invalidInput(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                        "parser requires an active DiagnosticEngine", tokens.front().span());
  }
  if (context.nodeCount() != 0) {
    return invalidInput(diagnostics, ParseFailureCode::InvalidASTContext,
                        "parser requires an empty ASTContext", tokens.front().span());
  }
  if (options.max_nesting == 0 || options.max_nesting > kMaximumParserNesting) {
    return invalidInput(diagnostics, ParseFailureCode::ResourceLimit,
                        "parser max_nesting must be between 1 and " +
                            std::to_string(kMaximumParserNesting),
                        tokens.front().span());
  }
  if (token_buffer.file().isInvalid() || tokens.back().kind() != TokenKind::EndOfFile) {
    return invalidInput(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                        "parser TokenBuffer must end in EOF for a valid file",
                        tokens.back().span());
  }

  SourceLocation previous_end;
  for (std::size_t index = 0; index < tokens.size(); ++index) {
    const Token &token = tokens[index];
    const SourceSpan span = token.span();
    const bool valid_span =
        span.isValid() && span.begin().file() == token_buffer.file() &&
        span.end().file() == token_buffer.file() &&
        (!previous_end.isValid() || previous_end.offset() <= span.begin().offset());
    const bool eof_position = token.kind() != TokenKind::EndOfFile || index + 1 == tokens.size();
    if (!valid_span || !eof_position || !sources.slice(span)) {
      return invalidInput(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                          "parser TokenBuffer contains an invalid, unordered, or misplaced token",
                          span.isValid() ? std::optional<SourceSpan>(span) : std::nullopt);
    }
    previous_end = span.end();
  }

  try {
    return ParserImpl(tokens, token_buffer.file(), sources, diagnostics, context, options).run();
  } catch (const std::bad_alloc &) {
    constexpr std::string_view message = "parser memory allocation failed";
    emitStandaloneDiagnostic(diagnostics, diag::parseResourceLimit, std::string(message),
                             tokens.front().span());
    return ParseResult::failure(
        ParseFailure{ParseFailureCode::ResourceLimit, std::string(message)});
  } catch (const std::length_error &error) {
    std::string message = "parser resource limit exceeded: ";
    message += error.what();
    emitStandaloneDiagnostic(diagnostics, diag::parseResourceLimit, message, tokens.front().span());
    return ParseResult::failure(ParseFailure{ParseFailureCode::ResourceLimit, std::move(message)});
  }
}

void printParseOutput(const ParseOutput &output, const SourceManager &sources,
                      std::ostream &stream) {
  stream << "parse-output complete=" << (output.isComplete() ? "true" : "false")
         << " errors=" << output.syntax_error_count
         << " had-errors=" << (output.hadErrors() ? "true" : "false")
         << " consumed=" << output.consumed_token_count << '\n';
  if (output.root != nullptr) {
    ast::printAST(*output.root, sources, stream);
  }
}

} // namespace lions::parse
