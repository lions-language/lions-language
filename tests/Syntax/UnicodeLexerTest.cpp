// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"
#include "lions/Lex/Token.h"
#include "lions/Lex/UnicodeProperties.h"

#include "Unicode.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using lions::DiagnosticEngine;
using lions::DiagnosticID;
using lions::RecordingDiagnosticConsumer;
using lions::SourceManager;
using lions::lex::Lexer;
using lions::lex::TokenBuffer;
using lions::lex::TokenKind;
using lions::lex::TriviaKind;
using lions::lex::detail::UTF8DecodeError;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::string reconstructPhysicalSource(const TokenBuffer &buffer, const SourceManager &sources) {
  std::string result;
  std::uint32_t next_trivia = 0;
  const auto tokens = buffer.tokens();
  for (std::size_t index = 0; index < tokens.size(); ++index) {
    const auto &token = tokens[index];
    if (token.isInserted()) {
      expect(token.span().isEmpty(), "inserted tokens have empty source spans");
      continue;
    }
    const auto leading = token.leadingTriviaRange();
    expect(leading.begin == next_trivia, "physical tokens partition leading trivia");
    for (const auto &trivia : buffer.leadingTrivia(index)) {
      auto spelling = sources.slice(trivia.span());
      expect(spelling.hasValue(), "trivia remains source-backed");
      if (spelling) {
        result.append(spelling.value());
      }
    }
    next_trivia = leading.end();
    auto spelling = buffer.spelling(sources, index);
    expect(spelling.hasValue(), "token spelling remains source-backed");
    if (spelling) {
      result.append(spelling.value());
    }
  }
  expect(next_trivia == buffer.trivia().size(), "all trivia belongs to a physical token");
  return result;
}

void expectDiagnostic(const RecordingDiagnosticConsumer &consumer, std::size_t index,
                      DiagnosticID id, std::uint32_t begin, std::uint32_t end,
                      std::string_view message) {
  if (index >= consumer.diagnostics().size()) {
    expect(false, message);
    return;
  }
  const auto &diagnostic = consumer.diagnostics()[index];
  expect(diagnostic.id == id && diagnostic.primary.has_value() &&
             diagnostic.primary->span.begin().offset() == begin &&
             diagnostic.primary->span.end().offset() == end,
         message);
}

void testDecoderAndPinnedTables() {
  using lions::lex::detail::decodeUTF8;
  using lions::lex::detail::goUnicodeTableDigest;
  using lions::lex::detail::goUnicodeVersion;
  using lions::lex::detail::isGoBinaryDigit;
  using lions::lex::detail::isGoDecimalDigit;
  using lions::lex::detail::isGoHexDigit;
  using lions::lex::detail::isGoLetter;
  using lions::lex::detail::isGoNewline;
  using lions::lex::detail::isGoOctalDigit;
  using lions::lex::detail::isGoUnicodeChar;
  using lions::lex::detail::isGoUnicodeDigit;
  using lions::lex::detail::isGoUnicodeLetter;
  using lions::lex::detail::isGoUnicodeUpper;

  const auto ascii = decodeUTF8("A", 0);
  const auto astral = decodeUTF8(std::string("\xF0\x90\x90\x80", 4), 0);
  expect(ascii.valid() && ascii.code_point == U'A' && ascii.width == 1,
         "the decoder preserves the ASCII fast path");
  expect(astral.valid() && astral.code_point == 0x10400U && astral.width == 4,
         "the decoder accepts a four-byte scalar value");
  expect(goUnicodeVersion() == "15.0.0" &&
             goUnicodeTableDigest() ==
                 "4f7da515f13e06395b324504013007b2bf280a98a5e8d7491d1bc545e152f06d",
         "the compiled classifier exposes its fixed Unicode authority");
  expect(isGoUnicodeLetter(U'\u4E2D') && isGoUnicodeLetter(0x10400U) &&
             !isGoUnicodeLetter(U'\u0301'),
         "letter classification covers BMP and astral ranges without accepting marks");
  expect(isGoUnicodeDigit(U'7') && isGoUnicodeDigit(U'\u0662') && !isGoUnicodeDigit(U'\u00B2'),
         "digit classification follows Nd rather than every numeric Unicode category");
  expect(isGoUnicodeUpper(U'A') && isGoUnicodeUpper(U'\u0394') &&
             !isGoUnicodeUpper(U'a') &&
             lions::lex::isGoExportedIdentifier("\xCE\x94" "elta") &&
             !lions::lex::isGoExportedIdentifier("delta") &&
             !lions::lex::isGoExportedIdentifier("_"),
         "exported identifiers use the pinned Unicode Upper property");
  expect(isGoNewline(U'\n') && !isGoNewline(U'\u2028') && isGoUnicodeChar(U'\u2028') &&
             !isGoUnicodeChar(U'\n') && !isGoUnicodeChar(0xD800U),
         "newline and unicode_char follow the Go grammar leaves");
  expect(isGoLetter(U'_') && isGoLetter(U'\u4E2D') && !isGoLetter(U'7') && isGoDecimalDigit(U'9') &&
             !isGoDecimalDigit(U'\u0662'),
         "letter and decimal_digit remain distinct from Unicode Nd continuation");
  expect(isGoBinaryDigit(U'1') && !isGoBinaryDigit(U'2') && isGoOctalDigit(U'7') &&
             !isGoOctalDigit(U'8') && isGoHexDigit(U'F') && isGoHexDigit(U'a') &&
             !isGoHexDigit(U'g'),
         "binary, octal, and hexadecimal grammar leaves have exact ASCII bounds");

  struct ErrorFixture final {
    std::string bytes;
    UTF8DecodeError error;
  };
  const std::vector<ErrorFixture> errors{
      {std::string(1, static_cast<char>(0x80)), UTF8DecodeError::UnexpectedContinuation},
      {std::string(1, static_cast<char>(0xFF)), UTF8DecodeError::InvalidLeadingByte},
      {std::string("\xE2\x82", 2), UTF8DecodeError::TruncatedSequence},
      {std::string("\xE2(\xA1", 3), UTF8DecodeError::InvalidContinuation},
      {std::string("\xC0\xAF", 2), UTF8DecodeError::OverlongEncoding},
      {std::string("\xED\xA0\x80", 3), UTF8DecodeError::Surrogate},
      {std::string("\xF4\x90\x80\x80", 4), UTF8DecodeError::OutOfRange},
  };
  for (const ErrorFixture &fixture : errors) {
    const auto decoded = decodeUTF8(fixture.bytes, 0);
    expect(!decoded.valid() && decoded.error == fixture.error && decoded.width == 1,
           "each malformed UTF-8 class has a stable error and one-byte advance");
  }
  expect(decodeUTF8({}, 0).width == 0,
         "decoding EOF is the only operation allowed to return zero width");
}

void testUnicodeLettersAndDigits() {
  SourceManager sources;
  // Chinese letters, Greek letters, an astral Deseret letter, and an Arabic-Indic Nd digit.
  const std::string source = "\xE5\x8F\x98\xE9\x87\x8F \xCE\xB1\xCE\xB2 "
                             "\xF0\x90\x90\x80 x\xD9\xA2\n";
  auto file = sources.addVirtualFile("unicode-identifiers.go", source);
  expect(file.hasValue(), "Unicode identifier fixture registers");
  if (!file) {
    return;
  }

  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && lexed.value().isComplete() && !lexed.value().hadErrors() &&
             consumer.diagnostics().empty(),
         "Go Unicode letters and continuation digits form identifiers without diagnostics");
  if (!lexed) {
    return;
  }

  const auto tokens = lexed.value().tokens();
  expect(
      tokens.size() == 6 && tokens[0].kind() == TokenKind::Identifier &&
          tokens[1].kind() == TokenKind::Identifier && tokens[2].kind() == TokenKind::Identifier &&
          tokens[3].kind() == TokenKind::Identifier && tokens[4].kind() == TokenKind::Semicolon &&
          tokens[4].isInserted() && tokens[5].kind() == TokenKind::EndOfFile,
      "Unicode identifiers preserve ordinary identifier and semicolon token semantics");
  expect(tokens[0].span().begin().offset() == 0 && tokens[0].span().end().offset() == 6 &&
             tokens[1].span().begin().offset() == 7 && tokens[1].span().end().offset() == 11 &&
             tokens[2].span().begin().offset() == 12 && tokens[2].span().end().offset() == 16 &&
             tokens[3].span().begin().offset() == 17 && tokens[3].span().end().offset() == 20,
         "identifier spans are exact UTF-8 byte ranges");
  expect(reconstructPhysicalSource(lexed.value(), sources) == source,
         "Unicode identifier lexing remains byte-for-byte lossless");
}

void testUnicodeDigitCannotStartIdentifier() {
  SourceManager sources;
  const std::string source = "\xD9\xA2name";
  auto file = sources.addVirtualFile("digit-start.go", source);
  expect(file.hasValue(), "Unicode digit-start fixture registers");
  if (!file) {
    return;
  }

  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && lexed.value().isComplete() && lexed.value().lexicalErrorCount() == 1,
         "a Unicode digit-start identifier recovers as one bounded token");
  if (!lexed) {
    return;
  }
  expect(lexed.value().tokens()[0].kind() == TokenKind::Identifier &&
             lexed.value().tokens()[0].span().end().offset() == source.size(),
         "recovery consumes the complete identifier instead of fragmenting it");
  expectDiagnostic(consumer, 0, lions::diag::lexInvalidIdentifierCharacter.id, 0, 2,
                   "the initial Unicode digit alone is the primary diagnostic span");
  expect(reconstructPhysicalSource(lexed.value(), sources) == source,
         "digit-start recovery is lossless");
}

void testValidNonIdentifierCodePoints() {
  SourceManager sources;
  // U+0301 COMBINING ACUTE ACCENT and a validly encoded U+FFFD are Unicode
  // characters, but neither is a Go letter nor an Nd digit.
  const std::string source = "a\xCC\x81 \xEF\xBF\xBD";
  auto file = sources.addVirtualFile("non-identifiers.go", source);
  expect(file.hasValue(), "non-identifier code point fixture registers");
  if (!file) {
    return;
  }

  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && lexed.value().isComplete() && lexed.value().lexicalErrorCount() == 2,
         "valid UTF-8 outside Go identifier classes is diagnosed without an encoding error");
  if (!lexed) {
    return;
  }
  expect(lexed.value().tokens()[0].kind() == TokenKind::Identifier &&
             lexed.value().tokens()[0].span().begin().offset() == 0 &&
             lexed.value().tokens()[0].span().end().offset() == 3 &&
             lexed.value().tokens()[1].kind() == TokenKind::Identifier,
         "invalid non-ASCII identifier characters stay inside recovery identifiers");
  expectDiagnostic(consumer, 0, lions::diag::lexInvalidIdentifierCharacter.id, 1, 3,
                   "the combining mark has one decoded-code-point diagnostic span");
  expectDiagnostic(consumer, 1, lions::diag::lexInvalidIdentifierCharacter.id, 4, 7,
                   "encoded U+FFFD is distinct from malformed UTF-8");
  expect(reconstructPhysicalSource(lexed.value(), sources) == source,
         "valid non-identifier code point recovery is lossless");
}

void testMalformedUTF8ForwardProgress() {
  struct Fixture final {
    std::string name;
    std::string bytes;
    std::size_t diagnostic_count;
  };
  const std::vector<Fixture> fixtures{
      {"invalid-leading", std::string(1, static_cast<char>(0xFF)), 1},
      {"unexpected-continuation", std::string(1, static_cast<char>(0x80)), 1},
      {"overlong", std::string("\xC0\xAF", 2), 2},
      {"surrogate", std::string("\xED\xA0\x80", 3), 3},
      {"out-of-range", std::string("\xF4\x90\x80\x80", 4), 4},
      {"truncated", std::string("\xE2\x82", 2), 2},
      {"invalid-continuation", std::string("\xE2(\xA1", 3), 2},
  };

  for (const Fixture &fixture : fixtures) {
    SourceManager sources;
    auto file = sources.addVirtualFile(fixture.name + ".go", fixture.bytes);
    expect(file.hasValue(), fixture.name + " fixture registers");
    if (!file) {
      continue;
    }
    RecordingDiagnosticConsumer consumer;
    lions::DiagnosticOptions options;
    options.error_limit = 0;
    DiagnosticEngine diagnostics(sources, consumer, options);
    auto lexed = Lexer::lex(sources, diagnostics, file.value());
    expect(lexed.hasValue() && lexed.value().isComplete(), fixture.name + " always reaches EOF");
    if (!lexed) {
      continue;
    }
    expect(consumer.diagnostics().size() == fixture.diagnostic_count,
           fixture.name + " has deterministic one-byte malformed recovery");
    for (const auto &diagnostic : consumer.diagnostics()) {
      expect(diagnostic.id == lions::diag::lexInvalidUTF8.id && diagnostic.primary.has_value() &&
                 diagnostic.primary->span.end().offset() -
                         diagnostic.primary->span.begin().offset() ==
                     1,
             fixture.name + " reports a one-byte UTF-8 error span");
    }
    expect(reconstructPhysicalSource(lexed.value(), sources) == fixture.bytes,
           fixture.name + " recovery preserves all bytes");
  }
}

void testBOMAndPhysicalBytePositions() {
  SourceManager sources;
  const std::string source = "\xEF\xBB\xBF\xE5\x8F\x98\xE9\x87\x8F\r\nx "
                             "\xEF\xBB\xBF y";
  auto file = sources.addVirtualFile("positions.go", source);
  expect(file.hasValue(), "BOM and CRLF fixture registers");
  if (!file) {
    return;
  }

  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && lexed.value().isComplete() && lexed.value().lexicalErrorCount() == 1,
         "only a non-initial BOM is rejected");
  if (!lexed) {
    return;
  }
  expect(!lexed.value().trivia().empty() &&
             lexed.value().trivia().front().kind() == TriviaKind::ByteOrderMark,
         "an initial BOM is retained as lossless trivia");
  expectDiagnostic(consumer, 0, lions::diag::lexMisplacedBOM.id, 13, 16,
                   "a middle BOM has its own stable diagnostic and full byte span");

  auto x_location = sources.getLocation(file.value(), 11);
  auto bom_location = sources.getLocation(file.value(), 13);
  auto x_position = x_location
                        ? sources.resolve(x_location.value())
                        : lions::SourceResult<lions::SourcePosition>::failure(x_location.error());
  auto bom_position =
      bom_location ? sources.resolve(bom_location.value())
                   : lions::SourceResult<lions::SourcePosition>::failure(bom_location.error());
  expect(x_position.hasValue() && x_position.value().line == 2 &&
             x_position.value().byte_column == 1,
         "CRLF advances one physical line and the next token starts at byte column one");
  expect(bom_position.hasValue() && bom_position.value().line == 2 &&
             bom_position.value().byte_column == 3,
         "source coordinates are byte columns even for a multibyte BOM");
  expect(reconstructPhysicalSource(lexed.value(), sources) == source,
         "BOM handling and CRLF positions do not alter source bytes");
}

} // namespace

int main() {
  testDecoderAndPinnedTables();
  testUnicodeLettersAndDigits();
  testUnicodeDigitCannotStartIdentifier();
  testValidNonIdentifierCodePoints();
  testMalformedUTF8ForwardProgress();
  testBOMAndPhysicalBytePositions();
  if (failures != 0) {
    std::cerr << failures << " Unicode lexer assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Unicode lexer/UTF-8/BOM/source-position tests\n";
  return 0;
}
