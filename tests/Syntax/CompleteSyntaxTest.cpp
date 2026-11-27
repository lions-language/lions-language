// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"
#include "lions/Lex/Token.h"
#include "lions/Parse/SyntaxParser.h"

#include <array>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

lions::lex::LexResult lex(lions::SourceManager &sources, lions::DiagnosticEngine &diagnostics,
                          std::string name, std::string source) {
  auto file = sources.addVirtualFile(std::move(name), std::move(source));
  if (!file) {
    return lions::lex::LexResult::failure(
        lions::lex::LexFailure{lions::lex::LexFailureCode::InvalidSource, file.error().message});
  }
  return lions::lex::Lexer::lex(sources, diagnostics, file.value());
}

void testTokenVocabularyAndLongestMatch() {
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  const std::string source =
      "break case chan const continue default defer else fallthrough for func go goto if import "
      "interface map package range return select struct switch type var\n"
      "+ & += &= && == != ( ) - | -= |= || < <= [ ] * ^ *= ^= <- > >= { } / << /= <<= "
      "++ = := , ; % >> %= >>= -- ! ... . : &^ &^= ~";
  auto result = lex(sources, diagnostics, "tokens.go", source);
  expect(result && !result.value().hadErrors() && consumer.diagnostics().empty(),
         "all Go keywords/operators lex without fallback diagnostics");
  if (!result)
    return;
  std::size_t keywords = 0;
  for (const auto &token : result.value().tokens())
    keywords += lions::lex::isKeyword(token.kind());
  expect(keywords == 25, "the fixed Go 1.24 keyword set contains exactly 25 entries");
  bool shift_assign = false;
  bool and_not_assign = false;
  bool ellipsis = false;
  for (const auto &token : result.value().tokens()) {
    shift_assign = shift_assign || token.kind() == lions::lex::TokenKind::ShiftLeftAssign;
    and_not_assign = and_not_assign || token.kind() == lions::lex::TokenKind::AndNotAssign;
    ellipsis = ellipsis || token.kind() == lions::lex::TokenKind::Ellipsis;
  }
  expect(shift_assign && and_not_assign && ellipsis,
         "three-byte operators win before their shorter prefixes");
}

void testNumericAndQuotedLiterals() {
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  const std::string source = "0 0b1010 0o755 0755 0xCA_FE 1_000 1.5 .25 1e-3 0x1.fp+2 2i "
                             "'中' '\\u4e2d' \"a\\n\\x62\" `raw\r\ntext`";
  auto result = lex(sources, diagnostics, "literals.go", source);
  expect(result && !result.value().hadErrors(), "all Go numeric/rune/string literal families lex");
  if (!result)
    return;
  const auto tokens = result.value().tokens();
  expect(tokens[1].kind() == lions::lex::TokenKind::IntegerLiteral &&
             result.value().normalizedValue(1) == "0b1010",
         "binary integer value is normalized without losing its radix");
  expect(tokens[10].kind() == lions::lex::TokenKind::ImaginaryLiteral,
         "imaginary suffix selects ImaginaryLiteral");
  expect(result.value().normalizedValue(13) == std::string_view("a\nb", 3),
         "interpreted strings expose decoded bytes");
  expect(result.value().normalizedValue(14) == "raw\ntext",
         "raw string value discards carriage returns but preserves newlines");

  lions::SourceManager escape_sources;
  lions::RecordingDiagnosticConsumer escape_consumer;
  lions::DiagnosticEngine escape_diagnostics(escape_sources, escape_consumer);
  auto escapes = lex(escape_sources, escape_diagnostics, "escape-values.go",
                     "\"\\xff\\377\" \"\\u00ff\" '\\xff' '\\u00ff'");
  expect(escapes && !escapes.value().hadErrors(),
         "byte and Unicode escape value probes lex without diagnostics");
  if (escapes) {
    expect(escapes.value().normalizedValue(0) == std::string_view("\xFF\xFF", 2),
           "hex and octal byte escapes each contribute exactly one byte");
    expect(escapes.value().normalizedValue(1) == std::string_view("\xC3\xBF", 2),
           "Unicode escapes contribute the UTF-8 encoding of their code point");
    expect(escapes.value().normalizedValue(2) == std::string_view("\xFF", 1) &&
               escapes.value().normalizedValue(3) == std::string_view("\xC3\xBF", 2),
           "rune normalization preserves the byte/Unicode escape distinction");
  }

  lions::SourceManager invalid_sources;
  lions::RecordingDiagnosticConsumer invalid_consumer;
  lions::DiagnosticEngine invalid_diagnostics(invalid_sources, invalid_consumer);
  auto invalid = lex(invalid_sources, invalid_diagnostics, "invalid-literals.go",
                     "0b2 0x.p1 1e+ 1__2 '\\uD800' 'ab' \"\\q\"");
  expect(invalid && invalid.value().hadErrors() && invalid_consumer.diagnostics().size() >= 7,
         "invalid digits, separators, exponents, runes, and escapes are all diagnosed");
  if (invalid) {
    bool retained_literal_kind = false;
    for (const auto &token : invalid.value().tokens()) {
      retained_literal_kind =
          retained_literal_kind || (lions::lex::isLiteral(token.kind()) && token.hasInvalidValue());
    }
    expect(retained_literal_kind,
           "malformed literals retain their source token kind plus InvalidValue recovery state");
  }
}

void testDirectivesAndPresumedLocations() {
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  const std::string source = "//go:build linux && amd64\n"
                             "// +build linux,amd64\n"
                             "//go:noescape\n"
                             "//go:future value\n"
                             "//line generated.go:40:7\n"
                             "package p\n";
  auto result = lex(sources, diagnostics, "directives.go", source);
  expect(result && !result.value().hadErrors(), "valid directives do not become syntax errors");
  if (!result)
    return;
  const auto directives = result.value().directives();
  expect(directives.size() == 5 && directives[0].kind() == lions::lex::DirectiveKind::GoBuild &&
             directives[1].kind() == lions::lex::DirectiveKind::LegacyBuild &&
             directives[2].kind() == lions::lex::DirectiveKind::KnownCompiler &&
             directives[3].kind() == lions::lex::DirectiveKind::UnknownCompiler &&
             directives[4].kind() == lions::lex::DirectiveKind::Line,
         "build, known, unknown, and line directives have distinct structured kinds");
  expect(directives[0].attachmentToken() == 0 && directives[4].attachmentToken() == 0,
         "leading directives attach deterministically to the following package token");
  auto presumed = sources.resolvePresumed(result.value().tokens()[0].span().begin());
  expect(presumed && presumed.value().source_name == "generated.go" &&
             presumed.value().line == 40 && presumed.value().byte_column == 7,
         "//line changes presumed name/line/column without changing physical token spans");
}

void testCompleteParserAndLosslessTree(std::string_view input_path) {
  std::ifstream stream{std::string(input_path), std::ios::binary};
  const std::string source{std::istreambuf_iterator<char>(stream),
                           std::istreambuf_iterator<char>()};
  lions::SourceManager sources;
  auto file = sources.addVirtualFile("full.go", source);
  expect(file.hasValue(), "complete parser fixture registers");
  if (!file)
    return;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
  expect(lexed && !lexed.value().hadErrors(), "complete parser fixture lexes");
  if (!lexed)
    return;
  auto parsed = lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
  expect(parsed && parsed.value().isComplete() && !parsed.value().hadErrors(),
         "declarations, types, expressions, statements, and generics parse as Go 1.24 syntax");
  if (!parsed)
    return;
  bool found_type_parameters = false;
  bool found_select = false;
  bool found_type_assertion = false;
  bool found_type_switch = false;
  for (const auto &node : parsed.value().tree.nodes()) {
    found_type_parameters =
        found_type_parameters || node.kind() == lions::parse::SyntaxKind::TypeParameters;
    found_select = found_select || node.kind() == lions::parse::SyntaxKind::SelectStmt;
    found_type_assertion =
        found_type_assertion || node.kind() == lions::parse::SyntaxKind::TypeAssertionExpr;
    found_type_switch =
        found_type_switch || node.kind() == lions::parse::SyntaxKind::TypeSwitchStmt;
  }
  expect(found_type_parameters && found_select && found_type_assertion && found_type_switch,
         "typed syntax view records generic, concurrency, and contextual ambiguity nodes");
  auto reconstructed = parsed.value().tree.reconstructSource(lexed.value(), sources);
  expect(reconstructed && reconstructed.value() == source,
         "lossless tree proves exact single ownership of every physical source byte");
  if (reconstructed) {
    lions::SourceManager replay_sources;
    auto replay_file = replay_sources.addVirtualFile("replayed.go", reconstructed.value());
    lions::RecordingDiagnosticConsumer replay_consumer;
    lions::DiagnosticEngine replay_diagnostics(replay_sources, replay_consumer);
    auto replay_lexed =
        lions::lex::Lexer::lex(replay_sources, replay_diagnostics, replay_file.value());
    auto replay_parsed =
        lions::parse::SyntaxParser::parse(replay_lexed.value(), replay_sources, replay_diagnostics);
    bool same_kinds = replay_lexed.value().tokens().size() == lexed.value().tokens().size();
    if (same_kinds) {
      for (std::size_t index = 0; index < lexed.value().tokens().size(); ++index) {
        same_kinds = same_kinds && replay_lexed.value().tokens()[index].kind() ==
                                       lexed.value().tokens()[index].kind();
      }
    }
    expect(replay_parsed && !replay_parsed.value().hadErrors() && same_kinds,
           "reconstruct-lex-parse round trip preserves the complete token syntax");
  }
}

bool acceptsSyntax(std::string_view name, std::string_view source) {
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  auto lexed = lex(sources, diagnostics, std::string(name), std::string(source));
  if (!lexed || lexed.value().hadErrors())
    return false;
  auto parsed = lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
  return parsed && parsed.value().isComplete() && !parsed.value().hadErrors() &&
         consumer.diagnostics().empty();
}

void testContextualSyntaxRejections() {
  constexpr std::array invalid{
      std::pair{std::string_view("method-type-parameters.go"),
                std::string_view("package p\ntype T int\nfunc (T) M[P any]() {}\n")},
      std::pair{std::string_view("range-three-lhs.go"),
                std::string_view("package p\nfunc f(){ for a, b, c := range xs {} }\n")},
      std::pair{std::string_view("range-compound-assignment.go"),
                std::string_view("package p\nfunc f(){ for a += range xs {} }\n")},
      std::pair{std::string_view("empty-index.go"),
                std::string_view("package p\nfunc f(){ _ = x[] }\n")},
      std::pair{std::string_view("go-binary-expression.go"),
                std::string_view("package p\nfunc f(){ go f() + g }\n")},
      std::pair{std::string_view("go-selector.go"),
                std::string_view("package p\nfunc f(){ go f().x }\n")},
      std::pair{std::string_view("go-parenthesized-call.go"),
                std::string_view("package p\nfunc f(){ go (f()) }\n")},
      std::pair{std::string_view("send-multiple-lhs.go"),
                std::string_view("package p\nfunc f(){ a, b <- c }\n")},
      std::pair{std::string_view("type-switch-binary-guard.go"),
                std::string_view("package p\nfunc f(){ switch x := y.(type) + 1 {} }\n")},
      std::pair{std::string_view("struct-field-list-without-type.go"),
                std::string_view("package p\ntype T struct { x, y }\n")},
      std::pair{std::string_view("non-type-second-index-argument.go"),
                std::string_view("package p\nfunc f(){ _ = x[1, 2] }\n")},
      std::pair{std::string_view("multiple-low-slice-indexes.go"),
                std::string_view("package p\nfunc f(){ _ = x[a, b:c] }\n")},
      std::pair{std::string_view("multiple-incdec-operands.go"),
                std::string_view("package p\nfunc f(){ a, b++ }\n")},
      std::pair{std::string_view("multiple-expression-statement.go"),
                std::string_view("package p\nfunc f(){ a, b }\n")},
      std::pair{std::string_view("range-followed-by-for-clause.go"),
                std::string_view("package p\nfunc f(){ for _ = range x; ; {} }\n")},
      std::pair{std::string_view("double-receive-channel-type.go"),
                std::string_view("package p\nvar _ = (<-<-chan int)(nil)\n")},
      std::pair{std::string_view("receive-send-only-channel-type.go"),
                std::string_view("package p\nvar _ = (<-chan<- int)(nil)\n")},
      std::pair{std::string_view("three-index-slice-without-middle.go"),
                std::string_view("package p\nfunc f(){ _ = x[i::k] }\n")},
      std::pair{std::string_view("empty-function-type-parameters.go"),
                std::string_view("package p\nfunc F[]() {}\n")},
  };
  for (const auto &[name, source] : invalid)
    expect(!acceptsSyntax(name, source),
           "context-sensitive invalid syntax is rejected: " + std::string(name));

  constexpr std::array valid{
      std::pair{std::string_view("go-call.go"),
                std::string_view("package p\nfunc f(){ go x.M() }\n")},
      std::pair{std::string_view("go-chained-call.go"),
                std::string_view("package p\nfunc f(){ go f()() }\n")},
      std::pair{std::string_view("range-two-lhs.go"),
                std::string_view("package p\nfunc f(){ for a, b := range xs {} }\n")},
      std::pair{std::string_view("send.go"),
                std::string_view("package p\nfunc f(){ ch <- x }\n")},
      std::pair{std::string_view("type-switch.go"),
                std::string_view(
                    "package p\nfunc f(){ switch x := y.(type) { default: _ = x } }\n")},
      std::pair{std::string_view("type-switch-lhs-deferred-to-sema.go"),
                std::string_view(
                    "package p\nfunc f(){ switch main() := y.(type) { default: } }\n")},
      std::pair{std::string_view("reassociated-channel-type.go"),
                std::string_view("package p\nvar _ = (<-chan<-chan int)(nil)\n")},
      std::pair{std::string_view("empty-if-init.go"),
                std::string_view("package p\nfunc f(){ if ; true {} }\n")},
      std::pair{std::string_view("empty-switch-init.go"),
                std::string_view("package p\nfunc f(){ switch ; {} }\n")},
      std::pair{std::string_view("composite-in-array-length-in-if.go"),
                std::string_view("package p\ntype T struct{ n int }\n"
                                 "func f(){ if [T{}.n]int{} {} }\n")},
  };
  for (const auto &[name, source] : valid)
    expect(acceptsSyntax(name, source),
           "nearby valid contextual syntax remains accepted: " + std::string(name));
}

void testRecoveryAndDiagnosticLimit() {
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticOptions options;
  options.error_limit = 4;
  lions::DiagnosticEngine diagnostics(sources, consumer, options);
  auto file = sources.addVirtualFile(
      "recovery.go", "package p\nfunc broken[T any](x { if x { return }\nvar y =\n");
  expect(file.hasValue(), "recovery fixture registers");
  if (!file)
    return;
  auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
  expect(lexed && !lexed.value().hadErrors(), "recovery fixture reaches the parser");
  if (!lexed)
    return;
  auto parsed = lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
  expect(parsed && parsed.value().hadErrors(), "invalid source returns a tree with syntax errors");
  if (parsed) {
    bool error_node = false;
    for (const auto &node : parsed.value().tree.nodes()) {
      error_node = error_node || node.kind() == lions::parse::SyntaxKind::Error || node.hasError();
    }
    expect(error_node, "recovery is explicitly represented in the syntax tree");
  }
  expect(consumer.diagnostics().size() <= options.error_limit + 1,
         "diagnostics are bounded by the shared deterministic error-limit policy");
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::cerr << "usage: CompleteSyntaxTest <full.go>\n";
    return 2;
  }
  testTokenVocabularyAndLongestMatch();
  testNumericAndQuotedLiterals();
  testDirectivesAndPresumedLocations();
  testCompleteParserAndLosslessTree(argv[1]);
  testContextualSyntaxRejections();
  testRecoveryAndDiagnosticLimit();
  if (failures != 0) {
    std::cerr << failures << " complete syntax test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS complete Go 1.24 lexer/parser/lossless/directive tests\n";
  return 0;
}
