// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Lex/Token.h"

#include <cassert>
#include <iomanip>
#include <ostream>
#include <string_view>

namespace lions::lex {
namespace {

void printEscaped(std::ostream &output, std::string_view text) {
  constexpr char hex[] = "0123456789ABCDEF";
  output << '"';
  for (const unsigned char byte : text) {
    switch (byte) {
    case '\\':
      output << "\\\\";
      break;
    case '"':
      output << "\\\"";
      break;
    case '\n':
      output << "\\n";
      break;
    case '\r':
      output << "\\r";
      break;
    case '\t':
      output << "\\t";
      break;
    default:
      if (byte >= 0x20U && byte <= 0x7EU) {
        output << static_cast<char>(byte);
      } else {
        output << "\\x" << hex[byte >> 4U] << hex[byte & 0x0FU];
      }
      break;
    }
  }
  output << '"';
}

void printSpan(std::ostream &output, SourceSpan span) {
  output << '[' << span.begin().offset() << ',' << span.end().offset() << ')';
}

} // namespace

std::string_view tokenKindName(TokenKind kind) noexcept {
  switch (kind) {
#define LIONS_TOKEN(kind, name, spelling)                                                          \
  case TokenKind::kind:                                                                            \
    return name;
#include "lions/Lex/TokenKinds.def"
#undef LIONS_TOKEN
  case TokenKind::Count:
    break;
  }
  return "unknown";
}

std::string_view tokenFixedSpelling(TokenKind kind) noexcept {
  switch (kind) {
#define LIONS_TOKEN(kind, name, spelling)                                                          \
  case TokenKind::kind:                                                                            \
    return spelling;
#include "lions/Lex/TokenKinds.def"
#undef LIONS_TOKEN
  case TokenKind::Count:
    break;
  }
  return {};
}

bool isKeyword(TokenKind kind) noexcept {
  return kind >= TokenKind::KeywordBreak && kind <= TokenKind::KeywordVar;
}

bool isLiteral(TokenKind kind) noexcept {
  return kind >= TokenKind::IntegerLiteral && kind <= TokenKind::StringLiteral;
}

bool allowsInsertedSemicolon(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::Identifier:
  case TokenKind::IntegerLiteral:
  case TokenKind::FloatLiteral:
  case TokenKind::ImaginaryLiteral:
  case TokenKind::RuneLiteral:
  case TokenKind::StringLiteral:
  case TokenKind::KeywordBreak:
  case TokenKind::KeywordContinue:
  case TokenKind::KeywordFallthrough:
  case TokenKind::KeywordReturn:
  case TokenKind::PlusPlus:
  case TokenKind::MinusMinus:
  case TokenKind::RightParen:
  case TokenKind::RightBracket:
  case TokenKind::RightBrace:
    return true;
  default:
    return false;
  }
}

std::string_view triviaKindName(TriviaKind kind) noexcept {
  switch (kind) {
  case TriviaKind::Whitespace:
    return "whitespace";
  case TriviaKind::Newline:
    return "newline";
  case TriviaKind::LineComment:
    return "line-comment";
  case TriviaKind::BlockComment:
    return "block-comment";
  case TriviaKind::ByteOrderMark:
    return "byte-order-mark";
  }
  return "unknown";
}

std::string_view directiveKindName(DirectiveKind kind) noexcept {
  switch (kind) {
  case DirectiveKind::Line:
    return "line";
  case DirectiveKind::GoBuild:
    return "go-build";
  case DirectiveKind::LegacyBuild:
    return "legacy-build";
  case DirectiveKind::KnownCompiler:
    return "known-compiler";
  case DirectiveKind::UnknownCompiler:
    return "unknown-compiler";
  }
  return "unknown";
}

ArrayRef<Trivia> TokenBuffer::leadingTrivia(std::size_t token_index) const noexcept {
  assert(token_index < tokens_.size());
  if (token_index >= tokens_.size()) {
    return {};
  }
  const TriviaRange range = tokens_[token_index].leadingTriviaRange();
  assert(range.end() <= trivia_.size());
  if (range.end() > trivia_.size()) {
    return {};
  }
  return ArrayRef<Trivia>(trivia_.data(), trivia_.size()).subspan(range.begin, range.count);
}

SourceResult<std::string_view> TokenBuffer::spelling(const SourceManager &sources,
                                                     std::size_t token_index) const {
  if (token_index >= tokens_.size()) {
    return SourceResult<std::string_view>::failure(
        SourceError{SourceErrorCode::OffsetOutOfRange, "token index is outside the TokenBuffer"});
  }
  return sources.slice(tokens_[token_index].span());
}

std::string_view TokenBuffer::normalizedValue(std::size_t token_index) const noexcept {
  if (token_index >= normalized_values_.size()) {
    return {};
  }
  return normalized_values_[token_index];
}

void printTokenBuffer(const TokenBuffer &buffer, const SourceManager &sources,
                      std::ostream &output) {
  output << "token-buffer file=" << buffer.file().value()
         << " complete=" << (buffer.isComplete() ? "true" : "false")
         << " errors=" << buffer.lexicalErrorCount() << '\n';

  const auto tokens = buffer.tokens();
  for (std::size_t index = 0; index < tokens.size(); ++index) {
    const Token &token = tokens[index];
    const TriviaRange leading = token.leadingTriviaRange();
    output << "  token " << index << ' ' << tokenKindName(token.kind()) << ' ';
    printSpan(output, token.span());
    output << " leading=[" << leading.begin << ',' << leading.end() << ')';
    if (token.isInserted()) {
      output << " inserted";
    }
    if (token.hasInvalidValue()) {
      output << " invalid-value";
    }
    output << " text=";
    auto spelling = buffer.spelling(sources, index);
    if (spelling) {
      printEscaped(output, spelling.value());
    } else {
      output << "<unavailable>";
    }
    const std::string_view value = buffer.normalizedValue(index);
    if (!value.empty()) {
      output << " value=";
      printEscaped(output, value);
    }
    output << '\n';
  }

  const auto trivia = buffer.trivia();
  for (std::size_t index = 0; index < trivia.size(); ++index) {
    const Trivia &piece = trivia[index];
    output << "  trivia " << index << ' ' << triviaKindName(piece.kind()) << ' ';
    printSpan(output, piece.span());
    if (piece.containsNewline()) {
      output << " contains-newline";
    }
    if (piece.isUnterminated()) {
      output << " unterminated";
    }
    output << " text=";
    auto spelling = sources.slice(piece.span());
    if (spelling) {
      printEscaped(output, spelling.value());
    } else {
      output << "<unavailable>";
    }
    output << '\n';
  }
  for (const Directive &directive : buffer.directives()) {
    output << "  directive " << directiveKindName(directive.kind()) << ' ';
    printSpan(output, directive.span());
    output << " trivia=" << directive.triviaIndex() << " attachment=" << directive.attachmentToken()
           << " valid=" << (directive.isValid() ? "true" : "false") << '\n';
  }
}

} // namespace lions::lex
