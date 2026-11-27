// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_PARSE_SYNTAXPARSER_H
#define LIONS_PARSE_SYNTAXPARSER_H

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/Result.h"
#include "lions/Lex/Token.h"
#include "lions/Parse/Parser.h"
#include "lions/Parse/SyntaxTree.h"

#include <cstddef>
#include <cstdint>

namespace lions::parse {

struct SyntaxParseOutput final {
  SyntaxTree tree;
  std::uint32_t syntax_error_count = 0;
  std::size_t consumed_token_count = 0;
  bool complete = false;

  [[nodiscard]] bool hadErrors() const noexcept { return syntax_error_count != 0; }
  [[nodiscard]] bool isComplete() const noexcept { return complete; }
};

using SyntaxParseResult = Result<SyntaxParseOutput, ParseFailure>;

class SyntaxParser final {
public:
  // Parses the complete Go 1.24 source grammar into a source-backed lossless
  // tree. Lexical errors are structural input failures; syntax errors recover
  // into Error nodes and still return a complete tree unless the diagnostic or
  // nesting resource policy stops the parse.
  [[nodiscard]] static SyntaxParseResult parse(const lex::TokenBuffer &tokens,
                                               const SourceManager &sources,
                                               DiagnosticEngine &diagnostics,
                                               ParserOptions options = {});
};

} // namespace lions::parse

#endif
