// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Parse/Parser.h"
#include "lions/AST/ASTWalker.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

using lions::Diagnostic;
using lions::DiagnosticEngine;
using lions::DiagnosticOptions;
using lions::RecordingDiagnosticConsumer;
using lions::SourceManager;
using lions::ast::AssignmentStmt;
using lions::ast::ASTContext;
using lions::ast::ASTContextOptions;
using lions::ast::ASTNode;
using lions::ast::BinaryExpr;
using lions::ast::BinaryOperator;
using lions::ast::DeclStmt;
using lions::ast::dynCast;
using lions::ast::FunctionDecl;
using lions::ast::NodeKind;
using lions::ast::ParenExpr;
using lions::ast::VariableDecl;
using lions::ast::WalkAction;
using lions::ast::walkAST;
using lions::ast::WalkResult;
using lions::lex::Lexer;
using lions::parse::ParseFailureCode;
using lions::parse::ParseOutput;
using lions::parse::Parser;
using lions::parse::ParserOptions;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

bool containsDiagnostic(const std::vector<Diagnostic> &diagnostics,
                        lions::DiagnosticDefinition definition) {
  for (const Diagnostic &diagnostic : diagnostics) {
    if (diagnostic.id == definition.id) {
      return true;
    }
  }
  return false;
}

class CountingWalker final : public lions::ast::ASTWalker {
public:
  WalkAction enter(const ASTNode &) override {
    ++count;
    return WalkAction::Continue;
  }

  std::size_t count = 0;
};

void testVerticalProgramAndPrecedence() {
  const std::string source = "package main\n\n"
                             "func add(a int, b int) int {\n"
                             "\tvar x int = a + b * 2\n"
                             "\tx = (x - 1)\n"
                             "\treturn x\n"
                             "}\n\n"
                             "func main() {\n"
                             "\tvalue := add(20, 22)\n"
                             "\tvalue\n"
                             "}\n";

  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto file = sources.addVirtualFile("vertical.go", source);
  expect(file.hasValue(), "vertical parser source registers");
  if (!file) {
    return;
  }
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && !lexed.value().hadErrors(), "vertical source lexes cleanly");
  if (!lexed || lexed.value().hadErrors()) {
    return;
  }

  ASTContext context;
  auto parsed = Parser::parse(lexed.value(), sources, diagnostics, context);
  expect(parsed.hasValue(), "vertical source produces a ParseOutput");
  if (!parsed) {
    return;
  }
  const ParseOutput &output = parsed.value();
  expect(output.root != nullptr && output.isComplete() && !output.hadErrors(),
         "vertical parse reaches EOF without recovery diagnostics");
  expect(output.consumed_token_count + 1 == lexed.value().tokens().size(),
         "the monotonic cursor consumes every non-EOF token");
  expect(consumer.diagnostics().empty(), "valid input emits no diagnostics");
  expect(output.root->declarations().size() == 2, "the file contains two functions");

  const auto *add = dynCast<FunctionDecl>(output.root->declarations()[0]);
  const auto *main = dynCast<FunctionDecl>(output.root->declarations()[1]);
  expect(add != nullptr && main != nullptr, "both top-level declarations are functions");
  if (add == nullptr || main == nullptr) {
    return;
  }
  expect(add->parameters().size() == 2 && add->resultType() != nullptr,
         "function signature preserves parameters and result type");
  expect(add->body().statements().size() == 3 && main->body().statements().size() == 2,
         "function bodies preserve source statement order");

  const auto *declaration_statement = dynCast<DeclStmt>(add->body().statements()[0]);
  const auto *variable = declaration_statement == nullptr
                             ? nullptr
                             : dynCast<VariableDecl>(&declaration_statement->declaration());
  const auto *addition =
      variable == nullptr ? nullptr : dynCast<BinaryExpr>(variable->initializer());
  expect(variable != nullptr && addition != nullptr && addition->op() == BinaryOperator::Add &&
             dynCast<BinaryExpr>(&addition->right()) != nullptr &&
             dynCast<BinaryExpr>(&addition->right())->op() == BinaryOperator::Multiply,
         "multiplication binds more tightly than addition");

  const auto *assignment = dynCast<AssignmentStmt>(add->body().statements()[1]);
  expect(assignment != nullptr && dynCast<ParenExpr>(&assignment->value()) != nullptr,
         "parenthesized source syntax remains explicit in the AST");

  CountingWalker walker;
  expect(walkAST(*output.root, walker) == WalkResult::Completed &&
             walker.count == context.nodeCount(),
         "every parser-created node is reachable from the File root");

  std::ostringstream dump;
  lions::parse::printParseOutput(output, sources, dump);
  expect(dump.str().find("parse-output complete=true errors=0") == 0 &&
             dump.str().find("binary-expr") != std::string::npos &&
             dump.str().find("paren-expr") != std::string::npos &&
             dump.str().find("assignment-stmt") != std::string::npos,
         "parse dump exposes completion, precedence, grouping, and assignment shape");
}

void testRecoveryProducesOneRootedTree() {
  const std::string source = "package main\n"
                             "func broken(a, b int {\n"
                             "\tvar x =\n"
                             "\treturn 1 +\n"
                             "\tvar y int = 2\n"
                             "}\n"
                             "func ok() {}\n";

  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  DiagnosticOptions options;
  options.error_limit = 0;
  DiagnosticEngine diagnostics(sources, consumer, options);
  auto file = sources.addVirtualFile("recovery.go", source);
  expect(file.hasValue(), "recovery source registers");
  if (!file) {
    return;
  }
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && !lexed.value().hadErrors(), "recovery fixture is lexically valid");
  if (!lexed || lexed.value().hadErrors()) {
    return;
  }

  ASTContext context;
  auto parsed = Parser::parse(lexed.value(), sources, diagnostics, context);
  expect(parsed.hasValue(), "syntax errors remain a recoverable ParseOutput");
  if (!parsed) {
    return;
  }
  expect(parsed.value().isComplete() && parsed.value().hadErrors() &&
             parsed.value().syntax_error_count >= 4,
         "recovery reports multiple errors and still reaches EOF");
  expect(parsed.value().root->declarations().size() == 2,
         "top-level synchronization preserves the following valid function");
  expect(containsDiagnostic(consumer.diagnostics(), lions::diag::parseExpectedToken),
         "missing grammar elements use the stable expected-token diagnostic");

  CountingWalker walker;
  static_cast<void>(walkAST(*parsed.value().root, walker));
  expect(walker.count == context.nodeCount(),
         "recovered expression and declaration nodes have no orphan roots");
}

void testMalformedCorpusAlwaysReachesEOF() {
  const std::vector<std::string> corpus = {
      "",
      "func main() {}",
      "package main; 1; 2; 3; func ok() {}",
      "package main; func first() {} func second() {}",
      "package main; func f(a int b int) { return (1 + ); var x }",
      "package main; func f( { { { return } } }",
      "package ; func f() { , , , ; return }",
  };

  for (std::size_t index = 0; index < corpus.size(); ++index) {
    SourceManager sources;
    RecordingDiagnosticConsumer consumer;
    DiagnosticOptions diagnostic_options;
    diagnostic_options.error_limit = 0;
    DiagnosticEngine diagnostics(sources, consumer, diagnostic_options);
    auto file = sources.addVirtualFile("malformed-" + std::to_string(index) + ".go", corpus[index]);
    expect(file.hasValue(), "malformed corpus source registers");
    if (!file) {
      continue;
    }
    auto lexed = Lexer::lex(sources, diagnostics, file.value());
    expect(lexed.hasValue() && !lexed.value().hadErrors(),
           "malformed corpus remains inside the lexer subset");
    if (!lexed || lexed.value().hadErrors()) {
      continue;
    }

    ASTContext context;
    auto parsed = Parser::parse(lexed.value(), sources, diagnostics, context);
    expect(parsed.hasValue() && parsed.value().isComplete(),
           "every malformed corpus entry terminates at EOF");
    if (parsed) {
      expect(parsed.value().consumed_token_count + 1 == lexed.value().tokens().size(),
             "malformed-input cursor remains monotonic and complete");
    }
  }

  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  DiagnosticOptions options;
  options.error_limit = 0;
  DiagnosticEngine diagnostics(sources, consumer, options);
  auto file = sources.addVirtualFile("missing-top-level-semicolon.go",
                                     "package p\nfunc first() {} func second() {}\n");
  expect(file.hasValue(), "top-level terminator source registers");
  if (file) {
    auto lexed = Lexer::lex(sources, diagnostics, file.value());
    ASTContext context;
    auto parsed = Parser::parse(lexed.value(), sources, diagnostics, context);
    expect(parsed.hasValue() && parsed.value().isComplete() && parsed.value().hadErrors(),
           "missing top-level semicolon is diagnosed without stopping parse");
    if (parsed) {
      expect(parsed.value().root->declarations().size() == 2,
             "top-level terminator recovery preserves the following function");
    }
  }
}

void testDeterministicMalformedTokenStress() {
  constexpr std::string_view vocabulary[] = {
      "package", "func", "return", "var", "x",  "int", "1",  "(",  ")",  "{",
      "}",       ",",    ";",      "=",   ":=", "+",   "-",  "*",  "/",  "%",
      "!",       "==",   "!=",     "<",   "<=", ">",   ">=", "&&", "||",
  };
  std::uint32_t state = 0x4C494F4EU;

  for (std::size_t case_index = 0; case_index < 256; ++case_index) {
    std::string source;
    const std::size_t token_count = 16 + case_index % 113;
    for (std::size_t token_index = 0; token_index < token_count; ++token_index) {
      state = state * 1664525U + 1013904223U;
      source += vocabulary[state % (sizeof(vocabulary) / sizeof(vocabulary[0]))];
      source += (state & 7U) == 0 ? '\n' : ' ';
    }

    SourceManager sources;
    RecordingDiagnosticConsumer consumer;
    DiagnosticOptions diagnostic_options;
    diagnostic_options.error_limit = 4;
    DiagnosticEngine diagnostics(sources, consumer, diagnostic_options);
    auto file = sources.addVirtualFile("stress-" + std::to_string(case_index) + ".go", source);
    expect(file.hasValue(), "stress source registers");
    if (!file) {
      continue;
    }
    auto lexed = Lexer::lex(sources, diagnostics, file.value());
    expect(lexed.hasValue() && !lexed.value().hadErrors(),
           "stress vocabulary remains lexically valid");
    if (!lexed || lexed.value().hadErrors()) {
      continue;
    }

    ASTContext context;
    auto parsed = Parser::parse(lexed.value(), sources, diagnostics, context);
    expect(parsed.hasValue() && parsed.value().isComplete(),
           "deterministic malformed-token stress always reaches EOF");
    if (!parsed) {
      continue;
    }
    CountingWalker walker;
    static_cast<void>(walkAST(*parsed.value().root, walker));
    expect(walker.count == context.nodeCount(),
           "stress recovery leaves no parser-created orphan nodes");
    expect(context.nodeCount() <= lexed.value().tokens().size() * 4,
           "stress recovery keeps AST growth linear in token count");
  }
}

void testNestingErrorBudgetAndStructuralFailures() {
  std::string deeply_nested = "package p\nfunc f() { return ";
  deeply_nested.append(40, '(');
  deeply_nested += "1";
  deeply_nested.append(40, ')');
  deeply_nested += "\n}\n";

  SourceManager nesting_sources;
  RecordingDiagnosticConsumer nesting_consumer;
  DiagnosticOptions unlimited;
  unlimited.error_limit = 0;
  DiagnosticEngine nesting_diagnostics(nesting_sources, nesting_consumer, unlimited);
  auto nesting_file = nesting_sources.addVirtualFile("nesting.go", deeply_nested);
  expect(nesting_file.hasValue(), "nesting source registers");
  if (nesting_file) {
    auto lexed = Lexer::lex(nesting_sources, nesting_diagnostics, nesting_file.value());
    ASTContext context;
    ParserOptions parser_options;
    parser_options.max_nesting = 8;
    auto parsed =
        Parser::parse(lexed.value(), nesting_sources, nesting_diagnostics, context, parser_options);
    expect(parsed.hasValue() && parsed.value().isComplete() && parsed.value().hadErrors(),
           "nesting exhaustion is diagnosed and recovered without recursion failure");
    expect(containsDiagnostic(nesting_consumer.diagnostics(), lions::diag::parseNestingLimit),
           "nesting exhaustion uses its stable diagnostic identity");

    ASTContext invalid_options_context;
    ParserOptions invalid_options;
    invalid_options.max_nesting = lions::parse::kMaximumParserNesting + 1;
    auto invalid_options_result = Parser::parse(lexed.value(), nesting_sources, nesting_diagnostics,
                                                invalid_options_context, invalid_options);
    expect(!invalid_options_result &&
               invalid_options_result.error().code == ParseFailureCode::ResourceLimit,
           "callers cannot raise max_nesting beyond the reviewed stack-safety cap");
  }

  SourceManager budget_sources;
  RecordingDiagnosticConsumer budget_consumer;
  DiagnosticOptions budget_options;
  budget_options.error_limit = 2;
  DiagnosticEngine budget_diagnostics(budget_sources, budget_consumer, budget_options);
  auto budget_file =
      budget_sources.addVirtualFile("budget.go", "package p; 1; 2; 3; 4; 5; func preserved() {}");
  expect(budget_file.hasValue(), "error-budget source registers");
  if (budget_file) {
    auto lexed = Lexer::lex(budget_sources, budget_diagnostics, budget_file.value());
    ASTContext context;
    auto parsed = Parser::parse(lexed.value(), budget_sources, budget_diagnostics, context);
    expect(parsed.hasValue() && parsed.value().isComplete() &&
               parsed.value().syntax_error_count == 2 && budget_diagnostics.stopped(),
           "global diagnostic budget stops reporting while the cursor drains safely to EOF");
    expect(containsDiagnostic(budget_consumer.diagnostics(), lions::diag::tooManyErrors),
           "error-budget exhaustion emits the shared fatal diagnostic");
  }

  SourceManager limit_sources;
  RecordingDiagnosticConsumer limit_consumer;
  DiagnosticEngine limit_diagnostics(limit_sources, limit_consumer);
  auto limit_file = limit_sources.addVirtualFile("limit.go", "package p\nfunc f() {}\n");
  expect(limit_file.hasValue(), "node-limit source registers");
  if (limit_file) {
    auto lexed = Lexer::lex(limit_sources, limit_diagnostics, limit_file.value());
    ASTContext limited_context(ASTContextOptions{2});
    auto parsed = Parser::parse(lexed.value(), limit_sources, limit_diagnostics, limited_context);
    expect(!parsed && parsed.error().code == ParseFailureCode::ResourceLimit,
           "AST node exhaustion is a typed structural parse failure");
    expect(containsDiagnostic(limit_consumer.diagnostics(), lions::diag::parseResourceLimit),
           "AST node exhaustion uses the parser resource diagnostic");

    auto reused = Parser::parse(lexed.value(), limit_sources, limit_diagnostics, limited_context);
    expect(!reused && reused.error().code == ParseFailureCode::InvalidASTContext,
           "a partially populated context cannot be reused after structural failure");
  }

  SourceManager invalid_sources;
  RecordingDiagnosticConsumer invalid_consumer;
  DiagnosticEngine invalid_diagnostics(invalid_sources, invalid_consumer);
  auto invalid_file = invalid_sources.addVirtualFile("invalid.go", "package @ p\n");
  expect(invalid_file.hasValue(), "lexically invalid parser source registers");
  if (invalid_file) {
    auto lexed = Lexer::lex(invalid_sources, invalid_diagnostics, invalid_file.value());
    ASTContext context;
    auto parsed = Parser::parse(lexed.value(), invalid_sources, invalid_diagnostics, context);
    expect(!parsed && parsed.error().code == ParseFailureCode::InvalidTokenBuffer,
           "Parser rejects a TokenBuffer that still contains lexical errors");
    expect(containsDiagnostic(invalid_consumer.diagnostics(), lions::diag::parseInvalidInput),
           "invalid Parser API input fails closed with a stable diagnostic");
  }
}

} // namespace

int main() {
  static_assert(!std::is_constructible_v<Parser>);
  testVerticalProgramAndPrecedence();
  testRecoveryProducesOneRootedTree();
  testMalformedCorpusAlwaysReachesEOF();
  testDeterministicMalformedTokenStress();
  testNestingErrorBudgetAndStructuralFailures();
  if (failures != 0) {
    std::cerr << failures << " parser test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS parser precedence/recovery/resource tests\n";
  return 0;
}
