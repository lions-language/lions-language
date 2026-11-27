// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_PARSE_PARSER_H
#define LIONS_PARSE_PARSER_H

#include "lions/AST/ASTContext.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/Result.h"
#include "lions/Lex/Token.h"

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <string>

namespace lions::parse {

inline constexpr std::uint32_t kMaximumParserNesting = 256;

enum class ParseFailureCode : std::uint8_t {
  InvalidTokenBuffer,
  InvalidASTContext,
  ResourceLimit,
  ASTConstructionFailure,
};

struct ParseFailure final {
  ParseFailureCode code;
  std::string message;
};

struct ParserOptions final {
  // Bounds recursive delimiter, unary-expression, and block parsing. Binary
  // precedence recursion is independently bounded by the fixed operator table.
  // Callers may lower this for tighter resource policy, but cannot raise it
  // beyond the build's reviewed stack-safety cap.
  std::uint32_t max_nesting = kMaximumParserNesting;
};

// ParseOutput borrows its root from the caller-owned ASTContext. The token
// buffer may die after parse(), but SourceManager and ASTContext must outlive
// every AST consumer.
struct ParseOutput final {
  const ast::File *root = nullptr;
  std::uint32_t syntax_error_count = 0;
  std::size_t consumed_token_count = 0;
  bool had_syntax_errors = false;
  bool complete = false;

  [[nodiscard]] bool hadErrors() const noexcept { return had_syntax_errors; }
  [[nodiscard]] bool isComplete() const noexcept { return complete; }
};

using ParseResult = Result<ParseOutput, ParseFailure>;

// Deterministic, source-backed debugging output. This is the Parse-owned seam
// used by Frontend so the orchestration layer does not reach around Parse into
// AST implementation headers.
void printParseOutput(const ParseOutput &output, const SourceManager &sources,
                      std::ostream &stream);

class Parser final {
public:
  // Recoverable syntax errors emit diagnostics and return a complete
  // ParseOutput containing Error* nodes. Structural input, arena, and resource
  // failures use ParseResult::failure and never return a partially owned root;
  // callers must destroy the possibly populated ASTContext after such failure.
  [[nodiscard]] static ParseResult parse(const lex::TokenBuffer &tokens,
                                         const SourceManager &sources,
                                         DiagnosticEngine &diagnostics, ast::ASTContext &context,
                                         ParserOptions options = {});

  Parser(const Parser &) = delete;
  Parser(Parser &&) = delete;
  Parser &operator=(const Parser &) = delete;
  Parser &operator=(Parser &&) = delete;
};

} // namespace lions::parse

#endif
