// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Lex/Lexer.h"

#include "Unicode.h"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

namespace lions::lex {
namespace {

bool isAsciiLetter(unsigned char byte) noexcept {
  return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z');
}

bool isAsciiDigit(unsigned char byte) noexcept { return byte >= '0' && byte <= '9'; }

bool isAsciiIdentifierStart(unsigned char byte) noexcept {
  return isAsciiLetter(byte) || byte == '_';
}

bool isAsciiIdentifierContinue(unsigned char byte) noexcept {
  return isAsciiIdentifierStart(byte) || isAsciiDigit(byte);
}

unsigned char asciiLower(unsigned char byte) noexcept {
  return byte >= 'A' && byte <= 'Z' ? static_cast<unsigned char>(byte | 0x20U) : byte;
}

int digitValue(unsigned char byte) noexcept {
  if (byte >= '0' && byte <= '9') {
    return static_cast<int>(byte - '0');
  }
  const unsigned char lower = asciiLower(byte);
  if (lower >= 'a' && lower <= 'f') {
    return static_cast<int>(lower - 'a') + 10;
  }
  return -1;
}

bool startsWithAt(std::string_view source, std::uint32_t offset, std::string_view expected) {
  return offset <= source.size() && expected.size() <= source.size() - offset &&
         source.substr(offset, expected.size()) == expected;
}

TriviaFlags combine(TriviaFlags left, TriviaFlags right) noexcept {
  return static_cast<TriviaFlags>(static_cast<std::uint8_t>(left) |
                                  static_cast<std::uint8_t>(right));
}

TokenKind keywordKind(std::string_view spelling) noexcept {
  // The fixed 25-entry table is intentionally transparent. At this scale its
  // predictable linear probes are not a lexer bottleneck; a generated perfect
  // hash may replace the implementation without changing the token contract.
  constexpr std::array keywords{
      std::pair{std::string_view("break"), TokenKind::KeywordBreak},
      std::pair{std::string_view("case"), TokenKind::KeywordCase},
      std::pair{std::string_view("chan"), TokenKind::KeywordChan},
      std::pair{std::string_view("const"), TokenKind::KeywordConst},
      std::pair{std::string_view("continue"), TokenKind::KeywordContinue},
      std::pair{std::string_view("default"), TokenKind::KeywordDefault},
      std::pair{std::string_view("defer"), TokenKind::KeywordDefer},
      std::pair{std::string_view("else"), TokenKind::KeywordElse},
      std::pair{std::string_view("fallthrough"), TokenKind::KeywordFallthrough},
      std::pair{std::string_view("for"), TokenKind::KeywordFor},
      std::pair{std::string_view("func"), TokenKind::KeywordFunc},
      std::pair{std::string_view("go"), TokenKind::KeywordGo},
      std::pair{std::string_view("goto"), TokenKind::KeywordGoto},
      std::pair{std::string_view("if"), TokenKind::KeywordIf},
      std::pair{std::string_view("import"), TokenKind::KeywordImport},
      std::pair{std::string_view("interface"), TokenKind::KeywordInterface},
      std::pair{std::string_view("map"), TokenKind::KeywordMap},
      std::pair{std::string_view("package"), TokenKind::KeywordPackage},
      std::pair{std::string_view("range"), TokenKind::KeywordRange},
      std::pair{std::string_view("return"), TokenKind::KeywordReturn},
      std::pair{std::string_view("select"), TokenKind::KeywordSelect},
      std::pair{std::string_view("struct"), TokenKind::KeywordStruct},
      std::pair{std::string_view("switch"), TokenKind::KeywordSwitch},
      std::pair{std::string_view("type"), TokenKind::KeywordType},
      std::pair{std::string_view("var"), TokenKind::KeywordVar},
  };
  for (const auto &[keyword, kind] : keywords) {
    if (spelling == keyword) {
      return kind;
    }
  }
  return TokenKind::Identifier;
}

std::string invalidByteMessage(unsigned char byte) {
  constexpr char hex[] = "0123456789ABCDEF";
  std::string message = "invalid character byte 0x00";
  message[message.size() - 2] = hex[byte >> 4U];
  message[message.size() - 1] = hex[byte & 0x0FU];
  return message;
}

std::string codePointName(char32_t code_point) {
  std::ostringstream stream;
  stream << "U+" << std::uppercase << std::hex << std::setfill('0')
         << std::setw(code_point <= 0xFFFFU ? 4 : 6) << static_cast<std::uint32_t>(code_point);
  return stream.str();
}

std::string invalidUTF8Message(detail::UTF8DecodeError error) {
  return "invalid UTF-8 encoding: " + std::string(detail::utf8DecodeErrorName(error));
}

void appendUTF8(std::string &output, char32_t code_point) {
  if (code_point <= 0x7FU) {
    output.push_back(static_cast<char>(code_point));
  } else if (code_point <= 0x7FFU) {
    output.push_back(static_cast<char>(0xC0U | (code_point >> 6U)));
    output.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
  } else if (code_point <= 0xFFFFU) {
    output.push_back(static_cast<char>(0xE0U | (code_point >> 12U)));
    output.push_back(static_cast<char>(0x80U | ((code_point >> 6U) & 0x3FU)));
    output.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
  } else {
    output.push_back(static_cast<char>(0xF0U | (code_point >> 18U)));
    output.push_back(static_cast<char>(0x80U | ((code_point >> 12U) & 0x3FU)));
    output.push_back(static_cast<char>(0x80U | ((code_point >> 6U) & 0x3FU)));
    output.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
  }
}

std::optional<std::size_t> invalidSeparator(std::string_view literal) {
  unsigned char prefix = ' ';
  unsigned char previous = '.';
  std::size_t index = 0;
  if (literal.size() >= 2 && literal[0] == '0') {
    prefix = asciiLower(static_cast<unsigned char>(literal[1]));
    if (prefix == 'x' || prefix == 'o' || prefix == 'b') {
      previous = '0';
      index = 2;
    }
  }

  for (; index < literal.size(); ++index) {
    const unsigned char before = previous;
    previous = static_cast<unsigned char>(literal[index]);
    if (previous == '_') {
      if (before != '0') {
        return index;
      }
    } else if (isAsciiDigit(previous) || (prefix == 'x' && digitValue(previous) >= 0)) {
      previous = '0';
    } else {
      if (before == '_') {
        return index - 1;
      }
      previous = '.';
    }
  }
  if (previous == '_') {
    return literal.size() - 1;
  }
  return std::nullopt;
}

std::string removeSeparators(std::string_view spelling) {
  std::string value;
  value.reserve(spelling.size());
  for (char character : spelling) {
    if (character != '_') {
      value.push_back(character);
    }
  }
  return value;
}

bool isKnownGoDirective(std::string_view name) noexcept {
  constexpr std::array known{
      std::string_view("go:build"),
      std::string_view("go:cgo_dynamic_linker"),
      std::string_view("go:cgo_export_dynamic"),
      std::string_view("go:cgo_export_static"),
      std::string_view("go:cgo_import_dynamic"),
      std::string_view("go:cgo_import_static"),
      std::string_view("go:cgo_ldflag"),
      std::string_view("go:cgo_unsafe_args"),
      std::string_view("go:debug"),
      std::string_view("go:embed"),
      std::string_view("go:generate"),
      std::string_view("go:linkname"),
      std::string_view("go:nocheckptr"),
      std::string_view("go:noescape"),
      std::string_view("go:noinline"),
      std::string_view("go:nointerface"),
      std::string_view("go:norace"),
      std::string_view("go:nosplit"),
      std::string_view("go:nowritebarrier"),
      std::string_view("go:nowritebarrierrec"),
      std::string_view("go:registerparams"),
      std::string_view("go:systemstack"),
      std::string_view("go:uintptrescapes"),
      std::string_view("go:uintptrkeepalive"),
      std::string_view("go:wasmexport"),
      std::string_view("go:wasmimport"),
      std::string_view("go:yeswritebarrierrec"),
      std::string_view("go:notinheap"),
      std::string_view("go:binary-only-package"),
  };
  for (std::string_view candidate : known) {
    if (candidate == name)
      return true;
  }
  return false;
}

bool validBuildConstraint(std::string_view text) {
  std::size_t cursor = 0;
  const auto skip = [&] {
    while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t'))
      ++cursor;
  };
  const auto tag = [&] {
    skip();
    const std::size_t begin = cursor;
    while (cursor < text.size()) {
      const unsigned char byte = static_cast<unsigned char>(text[cursor]);
      if (isAsciiLetter(byte) || isAsciiDigit(byte) || byte == '_' || byte == '.' || byte == '-') {
        ++cursor;
      } else {
        break;
      }
    }
    return cursor != begin;
  };
  // Small iterative operator/operand automaton. Parenthesis balance plus the
  // alternation rule is sufficient for go/build's boolean expression surface.
  std::uint32_t parens = 0;
  bool expect_operand = true;
  bool saw_operand = false;
  while (true) {
    skip();
    if (cursor == text.size())
      break;
    if (expect_operand) {
      while (cursor < text.size() && text[cursor] == '!') {
        ++cursor;
        skip();
      }
      if (cursor < text.size() && text[cursor] == '(') {
        ++cursor;
        ++parens;
        continue;
      }
      if (!tag())
        return false;
      saw_operand = true;
      expect_operand = false;
    } else if (cursor < text.size() && text[cursor] == ')') {
      if (parens == 0)
        return false;
      --parens;
      ++cursor;
    } else if (cursor + 1 < text.size() && ((text[cursor] == '&' && text[cursor + 1] == '&') ||
                                            (text[cursor] == '|' && text[cursor + 1] == '|'))) {
      cursor += 2;
      expect_operand = true;
    } else {
      return false;
    }
  }
  return saw_operand && !expect_operand && parens == 0;
}

struct TrailingNumber final {
  std::size_t colon = 0;
  std::uint32_t value = 0;
  bool found = false;
  bool valid = false;
};

TrailingNumber trailingNumber(std::string_view text) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string_view::npos)
    return {};
  std::uint64_t value = 0;
  bool valid = colon + 1 < text.size();
  for (std::size_t index = colon + 1; index < text.size(); ++index) {
    const unsigned char byte = static_cast<unsigned char>(text[index]);
    if (!isAsciiDigit(byte)) {
      valid = false;
      break;
    }
    value = value * 10U + static_cast<std::uint64_t>(byte - '0');
    if (value > (1U << 30U))
      valid = false;
  }
  return TrailingNumber{colon, static_cast<std::uint32_t>(value), true, valid};
}

} // namespace

Lexer::Lexer(SourceManager &sources, DiagnosticEngine &diagnostics, FileID file,
             std::string_view source)
    : sources_(sources), diagnostics_(diagnostics), file_(file), source_(source), buffer_(file) {}

LexResult Lexer::lex(SourceManager &sources, DiagnosticEngine &diagnostics, FileID file) {
  auto source = sources.getContents(file);
  if (!source) {
    return LexResult::failure(LexFailure{LexFailureCode::InvalidSource, source.error().message});
  }
  Lexer lexer(sources, diagnostics, file, source.value());
  return LexResult::success(lexer.run());
}

TokenBuffer Lexer::run() {
  TriviaRange eof_leading{static_cast<std::uint32_t>(buffer_.trivia_.size()), 0};

  while (offset_ < source_.size() && !diagnostics_.stopped()) {
    const TriviaScan leading = scanLeadingTrivia();
    eof_leading = leading.range;

    if (previousTokenAllowsSemicolon() && leading.first_newline.has_value()) {
      const std::uint32_t insertion = *leading.first_newline;
      addToken(TokenKind::Semicolon, insertion, insertion, {}, TokenFlags::Inserted);
      semicolon_eligible_ = false;
    }

    if (offset_ == source_.size() || diagnostics_.stopped()) {
      break;
    }
    lexPhysicalToken(leading.range);
    eof_leading = TriviaRange{static_cast<std::uint32_t>(buffer_.trivia_.size()), 0};
  }

  buffer_.complete_ = offset_ == source_.size();
  if (buffer_.complete_ && previousTokenAllowsSemicolon()) {
    addToken(TokenKind::Semicolon, offset_, offset_, {}, TokenFlags::Inserted);
    semicolon_eligible_ = false;
  }
  addToken(TokenKind::EndOfFile, offset_, offset_, eof_leading);
  return std::move(buffer_);
}

Lexer::TriviaScan Lexer::scanLeadingTrivia() {
  const std::uint32_t trivia_begin = static_cast<std::uint32_t>(buffer_.trivia_.size());
  std::optional<std::uint32_t> first_newline;

  while (offset_ < source_.size()) {
    if (diagnostics_.stopped()) {
      break;
    }
    const auto byte = static_cast<unsigned char>(source_[offset_]);

    if (offset_ == 0 && startsWithAt(source_, offset_, "\xEF\xBB\xBF")) {
      addTrivia(TriviaKind::ByteOrderMark, offset_, offset_ + 3);
      offset_ += 3;
      continue;
    }
    if (byte == ' ' || byte == '\t' || byte == '\r') {
      const std::uint32_t begin = offset_++;
      while (offset_ < source_.size()) {
        const auto next = static_cast<unsigned char>(source_[offset_]);
        if (next != ' ' && next != '\t' && next != '\r') {
          break;
        }
        ++offset_;
      }
      addTrivia(TriviaKind::Whitespace, begin, offset_);
      continue;
    }
    if (byte == '\n') {
      const std::uint32_t begin = offset_++;
      while (offset_ < source_.size() && source_[offset_] == '\n') {
        ++offset_;
      }
      if (!first_newline.has_value()) {
        first_newline = begin;
      }
      addTrivia(TriviaKind::Newline, begin, offset_, TriviaFlags::ContainsNewline);
      continue;
    }
    if (startsWithAt(source_, offset_, "//")) {
      const std::uint32_t begin = offset_;
      offset_ += 2;
      while (offset_ < source_.size() && source_[offset_] != '\n') {
        ++offset_;
      }
      validateEncoding(begin, offset_);
      addTrivia(TriviaKind::LineComment, begin, offset_);
      classifyCommentDirective(begin, offset_, false);
      continue;
    }
    if (startsWithAt(source_, offset_, "/*")) {
      const std::uint32_t begin = offset_;
      offset_ += 2;
      bool contains_newline = false;
      bool terminated = false;
      while (offset_ < source_.size()) {
        if (startsWithAt(source_, offset_, "*/")) {
          offset_ += 2;
          terminated = true;
          break;
        }
        if (source_[offset_] == '\n') {
          contains_newline = true;
          if (!first_newline.has_value()) {
            first_newline = offset_;
          }
        }
        ++offset_;
      }
      TriviaFlags flags = contains_newline ? TriviaFlags::ContainsNewline : TriviaFlags::None;
      if (!terminated) {
        flags = combine(flags, TriviaFlags::Unterminated);
      }
      validateEncoding(begin, offset_);
      addTrivia(TriviaKind::BlockComment, begin, offset_, flags);
      classifyCommentDirective(begin, offset_, true);
      if (!terminated) {
        report(diag::lexUnterminatedBlockComment, "block comment is not terminated", begin,
               offset_);
      }
      continue;
    }
    break;
  }

  const auto trivia_end = static_cast<std::uint32_t>(buffer_.trivia_.size());
  return TriviaScan{TriviaRange{trivia_begin, trivia_end - trivia_begin}, first_newline};
}

void Lexer::lexPhysicalToken(TriviaRange leading) {
  const std::uint32_t begin = offset_;
  const auto byte = static_cast<unsigned char>(source_[offset_]);

  if (isAsciiIdentifierStart(byte)) {
    lexIdentifier(leading);
    return;
  }
  if (isAsciiDigit(byte)) {
    lexNumber(leading, false);
    return;
  }
  if (byte == '.' && begin + 1 < source_.size() &&
      isAsciiDigit(static_cast<unsigned char>(source_[begin + 1]))) {
    lexNumber(leading, true);
    return;
  }
  if (byte == '\'') {
    lexRuneLiteral(leading);
    return;
  }
  if (byte == '"' || byte == '`') {
    lexStringLiteral(leading, byte == '`');
    return;
  }
  if (byte == 0) {
    ++offset_;
    addToken(TokenKind::Invalid, begin, offset_, leading);
    report(diag::lexInvalidCharacter, "invalid NUL character", begin, offset_);
    semicolon_eligible_ = false;
    return;
  }
  if (byte >= 0x80U) {
    const detail::UTF8DecodeResult decoded = detail::decodeUTF8(source_, offset_);
    if (!decoded.valid()) {
      offset_ += decoded.width;
      addToken(TokenKind::Invalid, begin, offset_, leading);
      report(diag::lexInvalidUTF8, invalidUTF8Message(decoded.error), begin, offset_);
      semicolon_eligible_ = false;
      return;
    }
    if (decoded.code_point == U'\uFEFF') {
      offset_ += decoded.width;
      addToken(TokenKind::Invalid, begin, offset_, leading);
      report(diag::lexMisplacedBOM,
             "a byte order mark is only permitted at the beginning of a source file", begin,
             offset_);
      semicolon_eligible_ = false;
      return;
    }
    lexIdentifier(leading);
    return;
  }
  lexOperatorOrPunctuation(leading);
}

void Lexer::lexIdentifier(TriviaRange leading) {
  const std::uint32_t begin = offset_;
  while (offset_ < source_.size() && !diagnostics_.stopped()) {
    const auto byte = static_cast<unsigned char>(source_[offset_]);
    if (byte < 0x80U) {
      if (!isAsciiIdentifierContinue(byte)) {
        break;
      }
      ++offset_;
      continue;
    }
    const detail::UTF8DecodeResult decoded = detail::decodeUTF8(source_, offset_);
    if (!decoded.valid() || decoded.code_point == U'\uFEFF') {
      break;
    }
    const std::uint32_t code_point_begin = offset_;
    offset_ += decoded.width;
    if (code_point_begin == begin && detail::isGoUnicodeDigit(decoded.code_point)) {
      report(diag::lexInvalidIdentifierCharacter,
             "identifier cannot begin with Unicode digit " + codePointName(decoded.code_point),
             code_point_begin, offset_);
    } else if (!detail::isGoUnicodeLetter(decoded.code_point) &&
               !detail::isGoUnicodeDigit(decoded.code_point)) {
      report(diag::lexInvalidIdentifierCharacter,
             "invalid character " + codePointName(decoded.code_point) + " in identifier",
             code_point_begin, offset_);
    }
  }

  const std::string_view spelling = source_.substr(begin, offset_ - begin);
  const TokenKind kind = keywordKind(spelling);
  addToken(kind, begin, offset_, leading, TokenFlags::None,
           kind == TokenKind::Identifier ? std::string(spelling) : std::string{});
  semicolon_eligible_ = allowsInsertedSemicolon(kind);
}

void Lexer::lexNumber(TriviaRange leading, bool seen_point) {
  const std::uint32_t begin = offset_;
  bool valid = true;
  TokenKind kind = TokenKind::IntegerLiteral;
  int base = 10;
  unsigned char prefix = 0;
  unsigned digsep = 0;
  std::optional<std::uint32_t> invalid_digit;

  const auto scanDigits = [&](int digit_base, bool record_invalid) {
    unsigned result = 0;
    while (offset_ < source_.size()) {
      const unsigned char byte = static_cast<unsigned char>(source_[offset_]);
      if (byte == '_') {
        result |= 2U;
        ++offset_;
        continue;
      }
      const int digit = digitValue(byte);
      const bool accepted = digit >= 0 && (digit_base > 10 ? digit < digit_base : digit < 10);
      if (!accepted) {
        break;
      }
      result |= 1U;
      if (record_invalid && digit >= digit_base && !invalid_digit.has_value()) {
        invalid_digit = offset_;
      }
      ++offset_;
    }
    return result;
  };

  if (seen_point) {
    ++offset_; // leading '.'
  } else if (source_[offset_] == '0') {
    ++offset_;
    if (offset_ < source_.size()) {
      const unsigned char lower = asciiLower(static_cast<unsigned char>(source_[offset_]));
      if (lower == 'x' || lower == 'o' || lower == 'b') {
        ++offset_;
        prefix = lower;
        base = lower == 'x' ? 16 : (lower == 'o' ? 8 : 2);
      } else {
        prefix = '0';
        base = 8;
        digsep = 1U;
      }
    } else {
      prefix = '0';
      base = 8;
      digsep = 1U;
    }
  }

  if (!seen_point) {
    digsep |= scanDigits(base, base <= 10);
    if (offset_ < source_.size() && source_[offset_] == '.') {
      if (prefix == 'o' || prefix == 'b') {
        report(diag::lexInvalidNumericLiteral,
               std::string("invalid radix point in ") + (base == 8 ? "octal" : "binary") +
                   " literal",
               offset_, offset_ + 1);
        valid = false;
      }
      ++offset_;
      seen_point = true;
    }
  }
  if (seen_point) {
    kind = TokenKind::FloatLiteral;
    digsep |= scanDigits(base, base <= 10);
  }

  if ((digsep & 1U) == 0U) {
    const char *base_name = base == 2    ? "binary"
                            : base == 8  ? "octal"
                            : base == 16 ? "hexadecimal"
                                         : "decimal";
    report(diag::lexInvalidNumericLiteral, std::string(base_name) + " literal has no digits", begin,
           offset_);
    valid = false;
  }

  if (offset_ < source_.size()) {
    const unsigned char exponent = asciiLower(static_cast<unsigned char>(source_[offset_]));
    if (exponent == 'e' || exponent == 'p') {
      const std::uint32_t exponent_begin = offset_;
      if ((exponent == 'e' && prefix != 0 && prefix != '0') || (exponent == 'p' && prefix != 'x')) {
        report(diag::lexInvalidNumericLiteral,
               std::string("exponent '") + static_cast<char>(source_[offset_]) +
                   "' is not valid for this mantissa",
               exponent_begin, exponent_begin + 1);
        valid = false;
      }
      ++offset_;
      kind = TokenKind::FloatLiteral;
      if (offset_ < source_.size() && (source_[offset_] == '+' || source_[offset_] == '-')) {
        ++offset_;
      }
      const unsigned exponent_digits = scanDigits(10, false);
      digsep = exponent_digits | (digsep & 2U);
      if ((exponent_digits & 1U) == 0U) {
        report(diag::lexInvalidNumericLiteral, "exponent has no digits", exponent_begin, offset_);
        valid = false;
      }
    } else if (prefix == 'x' && kind == TokenKind::FloatLiteral) {
      report(diag::lexInvalidNumericLiteral, "hexadecimal mantissa requires a 'p' exponent", begin,
             offset_);
      valid = false;
    }
  }

  if (offset_ < source_.size() && source_[offset_] == 'i') {
    ++offset_;
    kind = TokenKind::ImaginaryLiteral;
  }

  const std::string_view spelling = source_.substr(begin, offset_ - begin);
  if (invalid_digit.has_value() && kind == TokenKind::IntegerLiteral) {
    const unsigned char invalid = static_cast<unsigned char>(source_[*invalid_digit]);
    const char *base_name = base == 2 ? "binary" : base == 8 ? "octal" : "decimal";
    report(diag::lexInvalidNumericLiteral,
           "invalid digit '" + std::string(1, static_cast<char>(invalid)) + "' in " + base_name +
               " literal",
           *invalid_digit, *invalid_digit + 1);
    valid = false;
  }
  if ((digsep & 2U) != 0U) {
    if (const std::optional<std::size_t> invalid = invalidSeparator(spelling)) {
      const std::uint32_t location = begin + static_cast<std::uint32_t>(*invalid);
      report(diag::lexInvalidNumericLiteral,
             "'_' must separate successive digits in a numeric literal", location, location + 1);
      valid = false;
    }
  }

  const TokenFlags flags = valid ? TokenFlags::None : TokenFlags::InvalidValue;
  addToken(kind, begin, offset_, leading, flags,
           valid ? removeSeparators(spelling) : std::string{});
  semicolon_eligible_ = true;
}

bool Lexer::decodeEscape(char delimiter, std::string &value) {
  const std::uint32_t escape_character = offset_;
  if (offset_ >= source_.size()) {
    return false;
  }
  const unsigned char byte = static_cast<unsigned char>(source_[offset_]);
  const auto appendSimple = [&](char character) {
    value.push_back(character);
    ++offset_;
  };
  switch (byte) {
  case 'a':
    appendSimple('\a');
    return true;
  case 'b':
    appendSimple('\b');
    return true;
  case 'f':
    appendSimple('\f');
    return true;
  case 'n':
    appendSimple('\n');
    return true;
  case 'r':
    appendSimple('\r');
    return true;
  case 't':
    appendSimple('\t');
    return true;
  case 'v':
    appendSimple('\v');
    return true;
  case '\\':
    appendSimple('\\');
    return true;
  default:
    break;
  }
  if (byte == static_cast<unsigned char>(delimiter)) {
    appendSimple(delimiter);
    return true;
  }

  int count = 0;
  int base = 0;
  std::uint32_t maximum = 0;
  bool byte_escape = false;
  if (byte >= '0' && byte <= '7') {
    count = 3;
    base = 8;
    maximum = 255;
    byte_escape = true;
  } else if (byte == 'x' || byte == 'u' || byte == 'U') {
    ++offset_;
    count = byte == 'x' ? 2 : (byte == 'u' ? 4 : 8);
    base = 16;
    maximum = byte == 'x' ? 255 : 0x10FFFFU;
    byte_escape = byte == 'x';
  } else {
    report(diag::lexInvalidEscape, "unknown escape sequence", escape_character,
           escape_character + 1);
    ++offset_;
    return false;
  }

  std::uint32_t decoded = 0;
  for (int index = 0; index < count; ++index) {
    if (offset_ >= source_.size()) {
      return false;
    }
    const int digit = digitValue(static_cast<unsigned char>(source_[offset_]));
    if (digit < 0 || digit >= base) {
      report(diag::lexInvalidEscape,
             std::string("invalid character in ") + (base == 8 ? "octal" : "hexadecimal") +
                 " escape",
             offset_, offset_ + 1);
      ++offset_;
      return false;
    }
    decoded = decoded * static_cast<std::uint32_t>(base) + static_cast<std::uint32_t>(digit);
    ++offset_;
  }
  if (decoded > maximum || (decoded >= 0xD800U && decoded < 0xE000U)) {
    report(diag::lexInvalidEscape, "escape is not a valid Unicode code point", escape_character,
           offset_);
    return false;
  }
  if (byte_escape)
    value.push_back(static_cast<char>(decoded));
  else
    appendUTF8(value, static_cast<char32_t>(decoded));
  return true;
}

void Lexer::lexRuneLiteral(TriviaRange leading) {
  const std::uint32_t begin = offset_++;
  bool valid = true;
  bool terminated = false;
  std::uint32_t rune_count = 0;
  std::string value;

  while (offset_ < source_.size()) {
    const unsigned char byte = static_cast<unsigned char>(source_[offset_]);
    if (byte == '\'') {
      ++offset_;
      terminated = true;
      break;
    }
    if (byte == '\n') {
      report(diag::lexInvalidLiteral, "newline in rune literal", offset_, offset_ + 1);
      valid = false;
      break;
    }
    if (byte == '\\') {
      ++offset_;
      valid = decodeEscape('\'', value) && valid;
      ++rune_count;
      continue;
    }
    if (byte == 0) {
      report(diag::lexInvalidCharacter, "invalid NUL character", offset_, offset_ + 1);
      ++offset_;
      valid = false;
      ++rune_count;
      continue;
    }
    if (byte < 0x80U) {
      value.push_back(static_cast<char>(byte));
      ++offset_;
      ++rune_count;
      continue;
    }
    const detail::UTF8DecodeResult decoded = detail::decodeUTF8(source_, offset_);
    if (!decoded.valid()) {
      report(diag::lexInvalidUTF8, invalidUTF8Message(decoded.error), offset_,
             offset_ + decoded.width);
      offset_ += decoded.width;
      valid = false;
      ++rune_count;
      continue;
    }
    if (decoded.code_point == U'\uFEFF') {
      report(diag::lexMisplacedBOM,
             "a byte order mark is only permitted at the beginning of a source file", offset_,
             offset_ + decoded.width);
      valid = false;
    } else {
      value.append(source_.substr(offset_, decoded.width));
    }
    offset_ += decoded.width;
    ++rune_count;
  }

  if (!terminated) {
    report(diag::lexInvalidLiteral, "rune literal is not terminated", begin, offset_);
    valid = false;
  } else if (rune_count == 0) {
    report(diag::lexInvalidLiteral, "empty rune literal", begin, offset_);
    valid = false;
  } else if (rune_count != 1) {
    report(diag::lexInvalidLiteral, "more than one character in rune literal", begin, offset_);
    valid = false;
  }

  addToken(TokenKind::RuneLiteral, begin, offset_, leading,
           valid ? TokenFlags::None : TokenFlags::InvalidValue,
           valid ? std::move(value) : std::string{});
  semicolon_eligible_ = true;
}

void Lexer::lexStringLiteral(TriviaRange leading, bool raw) {
  const std::uint32_t begin = offset_++;
  const unsigned char delimiter = raw ? '`' : '"';
  bool valid = true;
  bool terminated = false;
  std::string value;

  while (offset_ < source_.size()) {
    const unsigned char byte = static_cast<unsigned char>(source_[offset_]);
    if (byte == delimiter) {
      ++offset_;
      terminated = true;
      break;
    }
    if (!raw && byte == '\n') {
      report(diag::lexInvalidLiteral, "newline in string literal", offset_, offset_ + 1);
      valid = false;
      break;
    }
    if (!raw && byte == '\\') {
      ++offset_;
      valid = decodeEscape('"', value) && valid;
      continue;
    }
    if (byte == 0) {
      report(diag::lexInvalidCharacter, "invalid NUL character", offset_, offset_ + 1);
      ++offset_;
      valid = false;
      continue;
    }
    if (raw && byte == '\r') {
      ++offset_; // CR is present in source spelling but absent from raw value.
      continue;
    }
    if (byte < 0x80U) {
      value.push_back(static_cast<char>(byte));
      ++offset_;
      continue;
    }
    const detail::UTF8DecodeResult decoded = detail::decodeUTF8(source_, offset_);
    if (!decoded.valid()) {
      report(diag::lexInvalidUTF8, invalidUTF8Message(decoded.error), offset_,
             offset_ + decoded.width);
      offset_ += decoded.width;
      valid = false;
      continue;
    }
    if (decoded.code_point == U'\uFEFF') {
      report(diag::lexMisplacedBOM,
             "a byte order mark is only permitted at the beginning of a source file", offset_,
             offset_ + decoded.width);
      valid = false;
    } else {
      value.append(source_.substr(offset_, decoded.width));
    }
    offset_ += decoded.width;
  }

  if (!terminated) {
    report(diag::lexInvalidLiteral, "string literal is not terminated", begin, offset_);
    valid = false;
  }
  addToken(TokenKind::StringLiteral, begin, offset_, leading,
           valid ? TokenFlags::None : TokenFlags::InvalidValue,
           valid ? std::move(value) : std::string{});
  semicolon_eligible_ = true;
}

void Lexer::lexOperatorOrPunctuation(TriviaRange leading) {
  const std::uint32_t begin = offset_;
  struct FixedToken final {
    std::string_view spelling;
    TokenKind kind;
  };
  // Longest-match order is part of the lexer contract.
  constexpr std::array fixed_tokens{
      FixedToken{"<<=", TokenKind::ShiftLeftAssign},
      FixedToken{">>=", TokenKind::ShiftRightAssign},
      FixedToken{"&^=", TokenKind::AndNotAssign},
      FixedToken{"...", TokenKind::Ellipsis},
      FixedToken{"++", TokenKind::PlusPlus},
      FixedToken{"--", TokenKind::MinusMinus},
      FixedToken{"+=", TokenKind::PlusAssign},
      FixedToken{"-=", TokenKind::MinusAssign},
      FixedToken{"*=", TokenKind::StarAssign},
      FixedToken{"/=", TokenKind::SlashAssign},
      FixedToken{"%=", TokenKind::PercentAssign},
      FixedToken{"&=", TokenKind::AmpersandAssign},
      FixedToken{"|=", TokenKind::PipeAssign},
      FixedToken{"^=", TokenKind::CaretAssign},
      FixedToken{"<<", TokenKind::ShiftLeft},
      FixedToken{">>", TokenKind::ShiftRight},
      FixedToken{"&^", TokenKind::AndNot},
      FixedToken{"<-", TokenKind::Arrow},
      FixedToken{":=", TokenKind::Define},
      FixedToken{"==", TokenKind::EqualEqual},
      FixedToken{"!=", TokenKind::BangEqual},
      FixedToken{"<=", TokenKind::LessEqual},
      FixedToken{">=", TokenKind::GreaterEqual},
      FixedToken{"&&", TokenKind::AndAnd},
      FixedToken{"||", TokenKind::OrOr},
      FixedToken{"(", TokenKind::LeftParen},
      FixedToken{")", TokenKind::RightParen},
      FixedToken{"[", TokenKind::LeftBracket},
      FixedToken{"]", TokenKind::RightBracket},
      FixedToken{"{", TokenKind::LeftBrace},
      FixedToken{"}", TokenKind::RightBrace},
      FixedToken{",", TokenKind::Comma},
      FixedToken{";", TokenKind::Semicolon},
      FixedToken{":", TokenKind::Colon},
      FixedToken{".", TokenKind::Dot},
      FixedToken{"=", TokenKind::Assign},
      FixedToken{"+", TokenKind::Plus},
      FixedToken{"-", TokenKind::Minus},
      FixedToken{"*", TokenKind::Star},
      FixedToken{"/", TokenKind::Slash},
      FixedToken{"%", TokenKind::Percent},
      FixedToken{"&", TokenKind::Ampersand},
      FixedToken{"|", TokenKind::Pipe},
      FixedToken{"^", TokenKind::Caret},
      FixedToken{"!", TokenKind::Bang},
      FixedToken{"~", TokenKind::Tilde},
      FixedToken{"<", TokenKind::Less},
      FixedToken{">", TokenKind::Greater},
  };
  for (const FixedToken token : fixed_tokens) {
    if (startsWithAt(source_, begin, token.spelling)) {
      offset_ += static_cast<std::uint32_t>(token.spelling.size());
      addToken(token.kind, begin, offset_, leading);
      semicolon_eligible_ = allowsInsertedSemicolon(token.kind);
      return;
    }
  }

  const unsigned char byte = static_cast<unsigned char>(source_[offset_++]);
  addToken(TokenKind::Invalid, begin, offset_, leading);
  report(diag::lexInvalidCharacter, invalidByteMessage(byte), begin, offset_);
  semicolon_eligible_ = false;
}

void Lexer::addToken(TokenKind kind, std::uint32_t begin, std::uint32_t end, TriviaRange leading,
                     TokenFlags flags, std::string normalized_value) {
  const auto token_index = static_cast<std::uint32_t>(buffer_.tokens_.size());
  for (Directive &directive : buffer_.directives_) {
    if (directive.attachment_token_ == Directive::kUnattached &&
        directive.trivia_index_ >= leading.begin && directive.trivia_index_ < leading.end()) {
      directive.attachment_token_ = token_index;
    }
  }
  buffer_.tokens_.push_back(Token(kind, span(begin, end), leading, flags));
  buffer_.normalized_values_.push_back(std::move(normalized_value));
  assert(buffer_.normalized_values_.size() == buffer_.tokens_.size());
}

void Lexer::classifyCommentDirective(std::uint32_t begin, std::uint32_t end, bool block) {
  if (end <= begin + (block ? 4U : 2U))
    return;
  const std::uint32_t content_begin = begin + 2;
  const std::uint32_t content_end = block ? end - 2 : end;
  const std::string_view content = source_.substr(content_begin, content_end - content_begin);
  const auto trivia_index = static_cast<std::uint32_t>(buffer_.trivia_.size() - 1);
  static_cast<void>(trivia_index);

  const auto addNamed = [&](DirectiveKind kind, std::string_view prefix, bool valid) {
    std::uint32_t name_end = content_begin;
    while (name_end < content_end && source_[name_end] != ' ' && source_[name_end] != '\t') {
      ++name_end;
    }
    std::uint32_t payload_begin = name_end;
    while (payload_begin < content_end &&
           (source_[payload_begin] == ' ' || source_[payload_begin] == '\t')) {
      ++payload_begin;
    }
    addDirective(kind, begin, end, content_begin, name_end, payload_begin, content_end, valid);
    static_cast<void>(prefix);
  };

  if (!block && startsWithAt(content, 0, "go:")) {
    std::size_t name_length = 0;
    while (name_length < content.size() && content[name_length] != ' ' &&
           content[name_length] != '\t')
      ++name_length;
    const std::string_view name = content.substr(0, name_length);
    const std::string_view payload =
        name_length < content.size() ? content.substr(name_length + 1) : std::string_view{};
    if (name == "go:build") {
      const bool valid = validBuildConstraint(payload) && !saw_go_build_directive_;
      addNamed(DirectiveKind::GoBuild, name, valid);
      if (!valid) {
        report(diag::lexInvalidDirective,
               saw_go_build_directive_ ? "multiple //go:build directives"
                                       : "invalid //go:build expression",
               begin, end);
      }
      saw_go_build_directive_ = true;
    } else {
      addNamed(isKnownGoDirective(name) ? DirectiveKind::KnownCompiler
                                        : DirectiveKind::UnknownCompiler,
               name, true);
    }
    return;
  }
  if (!block && startsWithAt(content, 0, " +build")) {
    const std::uint32_t name_begin = content_begin + 1;
    const std::uint32_t name_end = name_begin + 6;
    std::uint32_t payload_begin = name_end;
    while (payload_begin < content_end && source_[payload_begin] == ' ')
      ++payload_begin;
    addDirective(DirectiveKind::LegacyBuild, begin, end, name_begin, name_end, payload_begin,
                 content_end, payload_begin < content_end);
    return;
  }

  if (!startsWithAt(content, 0, "line "))
    return;
  auto physical = sources_.resolve(span(begin, begin).begin());
  if (!physical || physical.value().byte_column != 1)
    return;
  const std::uint32_t payload_begin = content_begin + 5;
  const std::string_view payload = source_.substr(payload_begin, content_end - payload_begin);
  TrailingNumber final = trailingNumber(payload);
  bool valid = final.found && final.valid;
  std::uint32_t line = final.value;
  std::uint32_t column = 0;
  std::size_t filename_end = final.colon;
  if (valid) {
    const TrailingNumber previous = trailingNumber(payload.substr(0, final.colon));
    if (previous.found && previous.valid) {
      line = previous.value;
      column = final.value;
      filename_end = previous.colon;
      valid = column != 0;
    }
    valid = valid && line != 0;
  }
  const std::string_view filename = valid ? payload.substr(0, filename_end) : std::string_view{};
  addDirective(DirectiveKind::Line, begin, end, content_begin, content_begin + 4, payload_begin,
               content_end, valid);
  if (!valid) {
    report(diag::lexInvalidDirective, "invalid //line directive", payload_begin, content_end);
    return;
  }
  std::uint32_t applies = end;
  if (!block && applies < source_.size() && source_[applies] == '\n')
    ++applies;
  auto applies_location = sources_.getLocation(file_, applies);
  assert(applies_location);
  std::string resolved_filename(filename);
  if (resolved_filename.empty() && column != 0) {
    auto previous = sources_.resolvePresumed(span(begin, begin).begin());
    if (previous)
      resolved_filename = std::string(previous.value().source_name);
  }
  auto added = sources_.addPresumedLocation(applies_location.value(), std::move(resolved_filename),
                                            line, column);
  if (!added) {
    report(diag::lexInvalidDirective, added.error().message, begin, end);
  }
}

void Lexer::addDirective(DirectiveKind kind, std::uint32_t begin, std::uint32_t end,
                         std::uint32_t name_begin, std::uint32_t name_end,
                         std::uint32_t payload_begin, std::uint32_t payload_end, bool valid) {
  assert(!buffer_.trivia_.empty());
  buffer_.directives_.push_back(Directive(
      kind, span(begin, end), span(name_begin, name_end), span(payload_begin, payload_end),
      static_cast<std::uint32_t>(buffer_.trivia_.size() - 1), valid));
}

void Lexer::addTrivia(TriviaKind kind, std::uint32_t begin, std::uint32_t end, TriviaFlags flags) {
  buffer_.trivia_.push_back(Trivia(kind, span(begin, end), flags));
}

void Lexer::report(DiagnosticDefinition definition, std::string message, std::uint32_t begin,
                   std::uint32_t end) {
  ++buffer_.lexical_error_count_;
  auto diagnostic = diagnostics_.report(definition, std::move(message));
  static_cast<void>(diagnostic.setPrimary(span(begin, end)));
  static_cast<void>(diagnostic.emit());
}

void Lexer::validateEncoding(std::uint32_t begin, std::uint32_t end) {
  std::uint32_t cursor = begin;
  while (cursor < end && !diagnostics_.stopped()) {
    const auto byte = static_cast<unsigned char>(source_[cursor]);
    if (byte == 0) {
      report(diag::lexInvalidCharacter, "invalid NUL character", cursor, cursor + 1);
      ++cursor;
      continue;
    }
    if (byte < 0x80U) {
      ++cursor;
      continue;
    }
    const detail::UTF8DecodeResult decoded = detail::decodeUTF8(source_.substr(0, end), cursor);
    if (!decoded.valid()) {
      report(diag::lexInvalidUTF8, invalidUTF8Message(decoded.error), cursor,
             cursor + decoded.width);
      cursor += decoded.width;
      continue;
    }
    if (decoded.code_point == U'\uFEFF') {
      report(diag::lexMisplacedBOM,
             "a byte order mark is only permitted at the beginning of a source file", cursor,
             cursor + decoded.width);
    }
    cursor += decoded.width;
  }
}

SourceSpan Lexer::span(std::uint32_t begin, std::uint32_t end) const {
  auto begin_location = sources_.getLocation(file_, begin);
  auto end_location = sources_.getLocation(file_, end);
  assert(begin_location && end_location);
  auto source_span = sources_.getSpan(begin_location.value(), end_location.value());
  assert(source_span);
  return source_span.value();
}

bool Lexer::previousTokenAllowsSemicolon() const noexcept { return semicolon_eligible_; }

} // namespace lions::lex
