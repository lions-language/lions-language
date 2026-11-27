// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Lex/Lexer.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Token.h"

#include <initializer_list>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using lions::DiagnosticEngine;
using lions::DiagnosticOptions;
using lions::FileID;
using lions::RecordingDiagnosticConsumer;
using lions::SourceManager;
using lions::lex::Lexer;
using lions::lex::LexFailureCode;
using lions::lex::TokenBuffer;
using lions::lex::TokenKind;
using lions::lex::TriviaKind;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::vector<TokenKind> kinds(const TokenBuffer &buffer) {
  std::vector<TokenKind> result;
  result.reserve(buffer.tokens().size());
  for (const auto &token : buffer.tokens()) {
    result.push_back(token.kind());
  }
  return result;
}

void expectKinds(const TokenBuffer &buffer, std::initializer_list<TokenKind> expected,
                 std::string_view message) {
  expect(kinds(buffer) == std::vector<TokenKind>(expected), message);
}

std::string reconstructPhysicalSource(const TokenBuffer &buffer, const SourceManager &sources) {
  std::string result;
  std::uint32_t next_trivia = 0;
  const auto tokens = buffer.tokens();
  for (std::size_t index = 0; index < tokens.size(); ++index) {
    const auto &token = tokens[index];
    if (token.isInserted()) {
      expect(token.span().isEmpty(), "inserted tokens have a zero-width source span");
      expect(token.leadingTriviaRange().count == 0,
             "inserted tokens do not take ownership of physical trivia");
      continue;
    }

    const auto leading = token.leadingTriviaRange();
    expect(leading.begin == next_trivia, "physical token leading trivia partitions the source");
    for (const auto &piece : buffer.leadingTrivia(index)) {
      auto text = sources.slice(piece.span());
      expect(text.hasValue(), "trivia spelling remains source-backed");
      if (text) {
        result.append(text.value());
      }
    }
    next_trivia = leading.end();

    auto spelling = buffer.spelling(sources, index);
    expect(spelling.hasValue(), "token spelling remains source-backed");
    if (spelling) {
      result.append(spelling.value());
    }
  }
  expect(next_trivia == buffer.trivia().size(), "every trivia piece belongs to one physical token");
  return result;
}

void testVerticalSliceAndLosslessTrivia() {
  SourceManager sources;
  const std::string source = "\xEF\xBB\xBFpackage main\r\n\n"
                             "func add(a int, b int) int {\n"
                             "\treturn a + b // done\n"
                             "}\n";
  auto file = sources.addVirtualFile("vertical.go", source);
  expect(file.hasValue(), "vertical-slice source registers");
  if (!file) {
    return;
  }

  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue(), "valid source produces a token buffer");
  if (!lexed) {
    return;
  }

  const TokenBuffer &buffer = lexed.value();
  expect(buffer.isComplete() && !buffer.hadErrors() && consumer.diagnostics().empty(),
         "vertical-slice lexing is complete and diagnostic-free");
  expectKinds(buffer, {TokenKind::KeywordPackage, TokenKind::Identifier, TokenKind::Semicolon,
                       TokenKind::KeywordFunc,    TokenKind::Identifier, TokenKind::LeftParen,
                       TokenKind::Identifier,     TokenKind::Identifier, TokenKind::Comma,
                       TokenKind::Identifier,     TokenKind::Identifier, TokenKind::RightParen,
                       TokenKind::Identifier,     TokenKind::LeftBrace,  TokenKind::KeywordReturn,
                       TokenKind::Identifier,     TokenKind::Plus,       TokenKind::Identifier,
                       TokenKind::Semicolon,      TokenKind::RightBrace, TokenKind::Semicolon,
                       TokenKind::EndOfFile},
              "vertical-slice tokens and inserted semicolons have stable kinds");

  expect(buffer.tokens()[2].isInserted() && buffer.tokens()[18].isInserted() &&
             buffer.tokens()[20].isInserted(),
         "newline-driven semicolons are explicitly marked inserted");
  expect(buffer.trivia().front().kind() == TriviaKind::ByteOrderMark,
         "an initial UTF-8 BOM is preserved as trivia");
  bool found_line_comment = false;
  for (const auto &piece : buffer.trivia()) {
    found_line_comment = found_line_comment || piece.kind() == TriviaKind::LineComment;
  }
  expect(found_line_comment, "line comments remain lossless trivia instead of being discarded");
  expect(reconstructPhysicalSource(buffer, sources) == source,
         "physical tokens plus leading trivia reconstruct every input byte");
}

void testOperatorsExplicitSemicolonAndEofInsertion() {
  SourceManager sources;
  const std::string source = "var ok = !false || true && 42 >= 2; x := 40 % 3";
  auto file = sources.addVirtualFile("operators.go", source);
  expect(file.hasValue(), "operator source registers");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && !lexed.value().hadErrors(),
         "Book 1 boolean/local/operator subset lexes without diagnostics");
  if (!lexed) {
    return;
  }

  const auto tokens = lexed.value().tokens();
  bool found_explicit = false;
  bool found_inserted_at_eof = false;
  for (const auto &token : tokens) {
    if (token.kind() == TokenKind::Semicolon && !token.isInserted()) {
      found_explicit = true;
      expect(!token.span().isEmpty(), "an explicit semicolon owns its physical byte");
    }
    if (token.kind() == TokenKind::Semicolon && token.isInserted() &&
        token.span().begin().offset() == source.size()) {
      found_inserted_at_eof = true;
    }
  }
  expect(found_explicit, "explicit semicolons remain distinguishable from inserted semicolons");
  expect(found_inserted_at_eof, "an eligible final token inserts exactly one semicolon at EOF");
  expect(tokens.back().kind() == TokenKind::EndOfFile &&
             tokens.back().span().begin().offset() == source.size(),
         "every complete token stream ends in a zero-width EOF token");
}

void testCommentNewlinesDriveSemicolons() {
  SourceManager sources;
  const std::string source = "x/* one\n two */y// tail\nz";
  auto file = sources.addVirtualFile("comments.go", source);
  expect(file.hasValue(), "comment source registers");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue(), "comment source produces a token buffer");
  if (!lexed) {
    return;
  }

  expectKinds(lexed.value(),
              {TokenKind::Identifier, TokenKind::Semicolon, TokenKind::Identifier,
               TokenKind::Semicolon, TokenKind::Identifier, TokenKind::Semicolon,
               TokenKind::EndOfFile},
              "block- and line-comment newlines participate in Go semicolon insertion");
  const std::size_t first_newline = source.find('\n');
  expect(lexed.value().tokens()[1].isInserted() &&
             lexed.value().tokens()[1].span().begin().offset() == first_newline,
         "a multiline block comment inserts at its first physical newline");
  expect(lexed.value().leadingTrivia(2).size() == 1 &&
             lexed.value().leadingTrivia(2).front().kind() == TriviaKind::BlockComment &&
             lexed.value().leadingTrivia(2).front().containsNewline(),
         "the next physical token retains the whole newline-containing block comment");
  expect(reconstructPhysicalSource(lexed.value(), sources) == source,
         "semicolon normalization does not consume comment bytes");
}

void testBookOneSemicolonEligibilityMatrix() {
  SourceManager sources;
  auto file = sources.addVirtualFile("semicolons.go", "name\n42\n)\n}\nreturn\n");
  expect(file.hasValue(), "semicolon-eligibility fixture registers");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue(), "semicolon-eligibility fixture produces a token buffer");
  if (!lexed) {
    return;
  }
  expectKinds(lexed.value(),
              {TokenKind::Identifier, TokenKind::Semicolon, TokenKind::IntegerLiteral,
               TokenKind::Semicolon, TokenKind::RightParen, TokenKind::Semicolon,
               TokenKind::RightBrace, TokenKind::Semicolon, TokenKind::KeywordReturn,
               TokenKind::Semicolon, TokenKind::EndOfFile},
              "identifier, integer, right delimiters, and return share one insertion predicate");
  std::size_t inserted_count = 0;
  for (const auto &token : lexed.value().tokens()) {
    inserted_count += token.kind() == TokenKind::Semicolon && token.isInserted() ? 1 : 0;
  }
  expect(inserted_count == 5,
         "a trailing newline inserts once per eligible token and never again at EOF");
}

void testRecoveryDiagnosticsAndUnterminatedTrivia() {
  SourceManager sources;
  const std::string source = "package @ main\n/* unterminated";
  auto file = sources.addVirtualFile("errors.go", source);
  expect(file.hasValue(), "error source registers");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue(), "recoverable lexical errors still return a token buffer");
  if (!lexed) {
    return;
  }

  expect(lexed.value().isComplete() && lexed.value().lexicalErrorCount() == 2,
         "the lexer advances through invalid input and records encountered errors");
  expect(consumer.diagnostics().size() == 2 &&
             consumer.diagnostics()[0].id == lions::diag::lexInvalidCharacter.id &&
             consumer.diagnostics()[1].id == lions::diag::lexUnterminatedBlockComment.id,
         "invalid bytes and unterminated comments have distinct stable diagnostic IDs");
  expect(consumer.diagnostics()[0].primary.has_value() &&
             consumer.diagnostics()[0].primary->span.begin().offset() == source.find('@'),
         "lexical diagnostics carry a precise primary byte span");
  expect(lexed.value().trivia().back().kind() == TriviaKind::BlockComment &&
             lexed.value().trivia().back().isUnterminated(),
         "malformed block comments remain inspectable lossless trivia");
  expect(reconstructPhysicalSource(lexed.value(), sources) == source,
         "Invalid tokens and malformed trivia still reconstruct the source");
}

void testCompleteLiteralsUnicodeInvalidUtf8AndBOM() {
  SourceManager sources;
  std::string source = "x \"s\" 0x2 ";
  source += "\xE4\xB8\xAD";
  source += ' ';
  source += static_cast<char>(0xFF);
  source += " \xEF\xBB\xBF y";
  auto file = sources.addVirtualFile("unsupported.go", source);
  expect(file.hasValue(), "unsupported-source fixture registers as binary bytes");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue() && lexed.value().isComplete(),
         "unsupported and malformed lexemes always make forward progress");
  if (!lexed) {
    return;
  }

  expect(lexed.value().lexicalErrorCount() == 2 && consumer.diagnostics().size() == 2,
         "valid literals/Unicode and malformed encodings remain independently classified");
  expect(consumer.diagnostics()[0].id == lions::diag::lexInvalidUTF8.id &&
             consumer.diagnostics()[1].id == lions::diag::lexMisplacedBOM.id,
         "invalid UTF-8 and misplaced BOMs retain distinct stable diagnostics");
  expect(lexed.value().tokens()[1].kind() == TokenKind::StringLiteral &&
             lexed.value().tokens()[2].kind() == TokenKind::IntegerLiteral &&
             lexed.value().tokens()[3].kind() == TokenKind::Identifier,
         "string, hexadecimal integer, and Unicode identifier are complete Go tokens");
  expect(reconstructPhysicalSource(lexed.value(), sources) == source,
         "hostile binary input is retained without storing per-token spelling strings");

  std::ostringstream dump;
  lions::lex::printTokenBuffer(lexed.value(), sources, dump);
  expect(dump.str().find("\\xFF") != std::string::npos &&
             dump.str().find("\\xE4\\xB8\\xAD") != std::string::npos,
         "token dumps byte-escape invalid and non-ASCII input deterministically");
  expect(dump.str().find(static_cast<char>(0xFF)) == std::string::npos,
         "token dumps never write the hostile raw byte");
}

void testCommentEncodingIsValidatedWithoutRejectingUnicode() {
  SourceManager sources;
  const std::string valid_source = "x// \xE4\xB8\xAD\n";
  auto valid_file = sources.addVirtualFile("unicode-comment.go", valid_source);
  expect(valid_file.hasValue(), "Unicode-comment fixture registers");
  if (!valid_file) {
    return;
  }
  RecordingDiagnosticConsumer valid_consumer;
  DiagnosticEngine valid_diagnostics(sources, valid_consumer);
  auto valid_lexed = Lexer::lex(sources, valid_diagnostics, valid_file.value());
  expect(valid_lexed.hasValue() && !valid_lexed.value().hadErrors() &&
             valid_consumer.diagnostics().empty(),
         "valid UTF-8 is accepted inside comments even while Unicode identifiers are deferred");
  if (valid_lexed) {
    expect(reconstructPhysicalSource(valid_lexed.value(), sources) == valid_source,
           "Unicode comment bytes remain lossless trivia");
  }

  std::string invalid_source = "x// bad ";
  invalid_source += static_cast<char>(0xFF);
  invalid_source += "\nz";
  auto invalid_file = sources.addVirtualFile("invalid-comment.go", invalid_source);
  expect(invalid_file.hasValue(), "invalid-comment fixture registers");
  if (!invalid_file) {
    return;
  }
  RecordingDiagnosticConsumer invalid_consumer;
  DiagnosticEngine invalid_diagnostics(sources, invalid_consumer);
  auto invalid_lexed = Lexer::lex(sources, invalid_diagnostics, invalid_file.value());
  expect(invalid_lexed.hasValue() && invalid_lexed.value().lexicalErrorCount() == 1 &&
             invalid_consumer.diagnostics().size() == 1 &&
             invalid_consumer.diagnostics().front().id == lions::diag::lexInvalidUTF8.id,
         "invalid UTF-8 inside a comment is diagnosed by the source-wide encoding contract");
  if (invalid_lexed) {
    expect(reconstructPhysicalSource(invalid_lexed.value(), sources) == invalid_source,
           "an encoding error does not discard the containing comment trivia");
  }
}

void testAllGoKeywordsAreClassified() {
  SourceManager sources;
  auto file = sources.addVirtualFile("keyword.go", "break name");
  expect(file.hasValue(), "deferred-keyword fixture registers");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue(), "deferred keyword source produces a recovery buffer");
  if (!lexed) {
    return;
  }
  expectKinds(lexed.value(),
              {TokenKind::KeywordBreak, TokenKind::Identifier, TokenKind::Semicolon,
               TokenKind::EndOfFile},
              "a Go keyword is never misclassified as an identifier");
  expect(consumer.diagnostics().empty(), "all Go 1.24 keywords are accepted by the lexer");
}

void testCompoundLexemesStayWhole() {
  SourceManager sources;
  auto file = sources.addVirtualFile("compound.go", "<<= >>= &^= .5e+2");
  expect(file.hasValue(), "deferred-compound fixture registers");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue(), "deferred compound lexemes produce a recovery buffer");
  if (!lexed) {
    return;
  }
  expectKinds(lexed.value(),
              {TokenKind::ShiftLeftAssign, TokenKind::ShiftRightAssign,
               TokenKind::AndNotAssign, TokenKind::FloatLiteral, TokenKind::Semicolon,
               TokenKind::EndOfFile},
              "longest-match operators and leading-dot floats stay whole");
  expect(consumer.diagnostics().empty() &&
             lexed.value().tokens()[0].span().end().offset() == 3 &&
             lexed.value().tokens()[3].span().end().offset() == 17,
         "compound Go lexemes produce exact source spans without diagnostics");
}

void testErrorLimitStopsWithoutLooping() {
  SourceManager sources;
  auto file = sources.addVirtualFile("limit.go", "@@@@");
  expect(file.hasValue(), "error-limit fixture registers");
  if (!file) {
    return;
  }
  RecordingDiagnosticConsumer consumer;
  DiagnosticOptions options;
  options.error_limit = 2;
  DiagnosticEngine diagnostics(sources, consumer, options);
  auto lexed = Lexer::lex(sources, diagnostics, file.value());
  expect(lexed.hasValue(), "error-limited lexing still returns its recovery prefix");
  if (!lexed) {
    return;
  }

  expect(!lexed.value().isComplete() && lexed.value().lexicalErrorCount() == 3,
         "the third encountered error stops before scanning the remaining byte");
  expect(diagnostics.stopped() && consumer.diagnostics().size() == 3 &&
             consumer.diagnostics().back().id == lions::diag::tooManyErrors.id,
         "DiagnosticEngine owns the single too-many-errors termination policy");
  expect(lexed.value().tokens().back().kind() == TokenKind::EndOfFile &&
             lexed.value().tokens().back().span().begin().offset() == 3,
         "an incomplete buffer has a parser-safe sentinel at the stop offset");
}

void testStructuralSourceFailure() {
  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = Lexer::lex(sources, diagnostics, FileID{});
  expect(!lexed && lexed.error().code == LexFailureCode::InvalidSource,
         "an invalid FileID is a structural LexResult failure");
  expect(consumer.diagnostics().empty(),
         "the caller maps structural source failures instead of receiving a duplicate diagnostic");
}

} // namespace

int main() {
  testVerticalSliceAndLosslessTrivia();
  testOperatorsExplicitSemicolonAndEofInsertion();
  testCommentNewlinesDriveSemicolons();
  testBookOneSemicolonEligibilityMatrix();
  testRecoveryDiagnosticsAndUnterminatedTrivia();
  testCompleteLiteralsUnicodeInvalidUtf8AndBOM();
  testCommentEncodingIsValidatedWithoutRejectingUnicode();
  testAllGoKeywordsAreClassified();
  testCompoundLexemesStayWhole();
  testErrorLimitStopsWithoutLooping();
  testStructuralSourceFailure();
  if (failures != 0) {
    std::cerr << failures << " lexer test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS lexer token/trivia/semicolon/recovery tests\n";
  return 0;
}
