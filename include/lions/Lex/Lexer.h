// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_LEX_LEXER_H
#define LIONS_LEX_LEXER_H

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/Result.h"
#include "lions/Lex/Token.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace lions::lex {

enum class LexFailureCode : std::uint8_t {
  InvalidSource,
};

struct LexFailure final {
  LexFailureCode code;
  std::string message;
};

using LexResult = Result<TokenBuffer, LexFailure>;

class Lexer final {
public:
  // Structural source failures use LexResult::failure. Recoverable lexical
  // errors emit diagnostics and still return a TokenBuffer containing Invalid
  // tokens; callers inspect TokenBuffer::hadErrors().
  [[nodiscard]] static LexResult lex(SourceManager &sources, DiagnosticEngine &diagnostics,
                                     FileID file);

  Lexer(const Lexer &) = delete;
  Lexer(Lexer &&) = delete;
  Lexer &operator=(const Lexer &) = delete;
  Lexer &operator=(Lexer &&) = delete;

private:
  struct TriviaScan final {
    TriviaRange range;
    std::optional<std::uint32_t> first_newline;
  };

  Lexer(SourceManager &sources, DiagnosticEngine &diagnostics, FileID file,
        std::string_view source);

  [[nodiscard]] TokenBuffer run();
  [[nodiscard]] TriviaScan scanLeadingTrivia();
  void lexPhysicalToken(TriviaRange leading);
  void lexIdentifier(TriviaRange leading);
  void lexNumber(TriviaRange leading, bool seen_point);
  void lexRuneLiteral(TriviaRange leading);
  void lexStringLiteral(TriviaRange leading, bool raw);
  void lexOperatorOrPunctuation(TriviaRange leading);
  [[nodiscard]] bool decodeEscape(char delimiter, std::string &value);
  void addToken(TokenKind kind, std::uint32_t begin, std::uint32_t end, TriviaRange leading = {},
                TokenFlags flags = TokenFlags::None, std::string normalized_value = {});
  void addTrivia(TriviaKind kind, std::uint32_t begin, std::uint32_t end,
                 TriviaFlags flags = TriviaFlags::None);
  void classifyCommentDirective(std::uint32_t begin, std::uint32_t end, bool block);
  void addDirective(DirectiveKind kind, std::uint32_t begin, std::uint32_t end,
                    std::uint32_t name_begin, std::uint32_t name_end, std::uint32_t payload_begin,
                    std::uint32_t payload_end, bool valid);
  void report(DiagnosticDefinition definition, std::string message, std::uint32_t begin,
              std::uint32_t end);
  void validateEncoding(std::uint32_t begin, std::uint32_t end);
  [[nodiscard]] SourceSpan span(std::uint32_t begin, std::uint32_t end) const;
  [[nodiscard]] bool previousTokenAllowsSemicolon() const noexcept;

  SourceManager &sources_;
  DiagnosticEngine &diagnostics_;
  FileID file_;
  std::string_view source_;
  std::uint32_t offset_ = 0;
  TokenBuffer buffer_;
  bool semicolon_eligible_ = false;
  bool saw_go_build_directive_ = false;
};

} // namespace lions::lex

#endif
