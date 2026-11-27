// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_LEX_TOKEN_H
#define LIONS_LEX_TOKEN_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/SourceManager.h"

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace lions::lex {

enum class TokenKind : std::uint16_t {
#define LIONS_TOKEN(kind, name, spelling) kind,
#include "lions/Lex/TokenKinds.def"
#undef LIONS_TOKEN
  Count,
};

[[nodiscard]] std::string_view tokenKindName(TokenKind kind) noexcept;
[[nodiscard]] std::string_view tokenFixedSpelling(TokenKind kind) noexcept;
[[nodiscard]] bool isKeyword(TokenKind kind) noexcept;
[[nodiscard]] bool isLiteral(TokenKind kind) noexcept;
[[nodiscard]] bool allowsInsertedSemicolon(TokenKind kind) noexcept;

enum class TokenFlags : std::uint8_t {
  None = 0,
  Inserted = 1U << 0U,
  InvalidValue = 1U << 1U,
};

enum class TriviaKind : std::uint8_t {
  Whitespace,
  Newline,
  LineComment,
  BlockComment,
  ByteOrderMark,
};

[[nodiscard]] std::string_view triviaKindName(TriviaKind kind) noexcept;

enum class TriviaFlags : std::uint8_t {
  None = 0,
  ContainsNewline = 1U << 0U,
  Unterminated = 1U << 1U,
};

enum class DirectiveKind : std::uint8_t {
  Line,
  GoBuild,
  LegacyBuild,
  KnownCompiler,
  UnknownCompiler,
};

[[nodiscard]] std::string_view directiveKindName(DirectiveKind kind) noexcept;

class Directive final {
public:
  [[nodiscard]] DirectiveKind kind() const noexcept { return kind_; }
  [[nodiscard]] SourceSpan span() const noexcept { return span_; }
  [[nodiscard]] SourceSpan nameSpan() const noexcept { return name_span_; }
  [[nodiscard]] SourceSpan payloadSpan() const noexcept { return payload_span_; }
  [[nodiscard]] std::uint32_t triviaIndex() const noexcept { return trivia_index_; }
  [[nodiscard]] std::uint32_t attachmentToken() const noexcept { return attachment_token_; }
  [[nodiscard]] bool isValid() const noexcept { return valid_; }

private:
  friend class Lexer;
  static constexpr std::uint32_t kUnattached = UINT32_MAX;
  Directive(DirectiveKind kind, SourceSpan span, SourceSpan name_span, SourceSpan payload_span,
            std::uint32_t trivia_index, bool valid) noexcept
      : kind_(kind), span_(span), name_span_(name_span), payload_span_(payload_span),
        trivia_index_(trivia_index), valid_(valid) {}

  DirectiveKind kind_;
  SourceSpan span_;
  SourceSpan name_span_;
  SourceSpan payload_span_;
  std::uint32_t trivia_index_;
  std::uint32_t attachment_token_ = kUnattached;
  bool valid_;
};

struct TriviaRange final {
  std::uint32_t begin = 0;
  std::uint32_t count = 0;

  [[nodiscard]] constexpr std::uint32_t end() const noexcept { return begin + count; }
  friend constexpr bool operator==(TriviaRange, TriviaRange) noexcept = default;
};

class Trivia final {
public:
  [[nodiscard]] constexpr TriviaKind kind() const noexcept { return kind_; }
  [[nodiscard]] constexpr SourceSpan span() const noexcept { return span_; }
  [[nodiscard]] constexpr bool containsNewline() const noexcept {
    return (static_cast<std::uint8_t>(flags_) &
            static_cast<std::uint8_t>(TriviaFlags::ContainsNewline)) != 0;
  }
  [[nodiscard]] constexpr bool isUnterminated() const noexcept {
    return (static_cast<std::uint8_t>(flags_) &
            static_cast<std::uint8_t>(TriviaFlags::Unterminated)) != 0;
  }

private:
  friend class Lexer;
  constexpr Trivia(TriviaKind kind, SourceSpan span, TriviaFlags flags) noexcept
      : kind_(kind), flags_(flags), span_(span) {}

  TriviaKind kind_;
  TriviaFlags flags_;
  SourceSpan span_;
};

class Token final {
public:
  [[nodiscard]] constexpr TokenKind kind() const noexcept { return kind_; }
  [[nodiscard]] constexpr SourceSpan span() const noexcept { return span_; }
  [[nodiscard]] constexpr TriviaRange leadingTriviaRange() const noexcept {
    return leading_trivia_;
  }
  [[nodiscard]] constexpr bool isInserted() const noexcept {
    return (static_cast<std::uint8_t>(flags_) & static_cast<std::uint8_t>(TokenFlags::Inserted)) !=
           0;
  }
  [[nodiscard]] constexpr bool hasInvalidValue() const noexcept {
    return (static_cast<std::uint8_t>(flags_) &
            static_cast<std::uint8_t>(TokenFlags::InvalidValue)) != 0;
  }

private:
  friend class Lexer;
  constexpr Token(TokenKind kind, SourceSpan span, TriviaRange leading_trivia,
                  TokenFlags flags) noexcept
      : span_(span), leading_trivia_(leading_trivia), kind_(kind), flags_(flags) {}

  SourceSpan span_;
  TriviaRange leading_trivia_;
  TokenKind kind_;
  TokenFlags flags_;
};

class TokenBuffer final {
public:
  TokenBuffer(const TokenBuffer &) = delete;
  TokenBuffer(TokenBuffer &&) noexcept = default;
  TokenBuffer &operator=(const TokenBuffer &) = delete;
  TokenBuffer &operator=(TokenBuffer &&) noexcept = default;

  [[nodiscard]] FileID file() const noexcept { return file_; }
  [[nodiscard]] ArrayRef<Token> tokens() const noexcept {
    return ArrayRef<Token>(tokens_.data(), tokens_.size());
  }
  [[nodiscard]] ArrayRef<Trivia> trivia() const noexcept {
    return ArrayRef<Trivia>(trivia_.data(), trivia_.size());
  }
  [[nodiscard]] ArrayRef<Directive> directives() const noexcept {
    return ArrayRef<Directive>(directives_.data(), directives_.size());
  }
  [[nodiscard]] ArrayRef<Trivia> leadingTrivia(std::size_t token_index) const noexcept;
  [[nodiscard]] SourceResult<std::string_view> spelling(const SourceManager &sources,
                                                        std::size_t token_index) const;
  // The normalized value is deliberately computed without machine-sized
  // numeric conversion. Numbers have separators removed; strings and runes
  // contain the decoded byte sequence. Unicode escapes are UTF-8 encoded,
  // while hexadecimal-byte and octal escapes contribute one raw byte. Empty
  // means either no semantic value or an invalid literal whose spelling
  // remains available.
  [[nodiscard]] std::string_view normalizedValue(std::size_t token_index) const noexcept;
  [[nodiscard]] std::uint32_t lexicalErrorCount() const noexcept { return lexical_error_count_; }
  [[nodiscard]] bool hadErrors() const noexcept { return lexical_error_count_ != 0; }
  [[nodiscard]] bool isComplete() const noexcept { return complete_; }

private:
  friend class Lexer;
  explicit TokenBuffer(FileID file) : file_(file) {}

  FileID file_;
  std::vector<Token> tokens_;
  std::vector<Trivia> trivia_;
  std::vector<Directive> directives_;
  std::vector<std::string> normalized_values_;
  std::uint32_t lexical_error_count_ = 0;
  bool complete_ = false;
};

// A deterministic, byte-escaped debugging format used by --dump=tokens and
// tests. It never writes user-controlled control bytes to the output stream.
void printTokenBuffer(const TokenBuffer &buffer, const SourceManager &sources,
                      std::ostream &output);

static_assert(std::is_trivially_copyable_v<Token>);
static_assert(std::is_trivially_copyable_v<Trivia>);
static_assert(sizeof(Token) <= 32, "Token must remain a compact source-backed record");
static_assert(sizeof(Trivia) <= 24, "Trivia must remain a compact source-backed record");

} // namespace lions::lex

#endif
