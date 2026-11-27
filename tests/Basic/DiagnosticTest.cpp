// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/TextDiagnostic.h"

#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

namespace {

using lions::DiagnosticColorMode;
using lions::DiagnosticDefinition;
using lions::DiagnosticEngine;
using lions::DiagnosticID;
using lions::DiagnosticOptions;
using lions::DiagnosticSeverity;
using lions::FixItApplicability;
using lions::RecordingDiagnosticConsumer;
using lions::SourceManager;
using lions::SourceSpan;
using lions::TextDiagnosticConsumer;
using lions::TextDiagnosticOptions;

constexpr DiagnosticDefinition kTestError{DiagnosticID(800001), DiagnosticSeverity::Error,
                                          "test-invalid-value"};
constexpr DiagnosticDefinition kTestWarning{DiagnosticID(800002), DiagnosticSeverity::Warning,
                                            "test-warning"};

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

SourceSpan span(SourceManager &sources, lions::FileID file, std::size_t begin, std::size_t end) {
  auto begin_location = sources.getLocation(file, begin);
  auto end_location = sources.getLocation(file, end);
  if (!begin_location || !end_location) {
    return {};
  }
  auto result = sources.getSpan(begin_location.value(), end_location.value());
  return result ? result.value() : SourceSpan{};
}

void testBuilderRecordAndIdentity() {
  SourceManager sources;
  const std::string text = "\tlet caf\xC3\xA9 = \xE4\xB8\xAD\nsecond line\n";
  auto file = sources.addVirtualFile("unicode.go", text);
  expect(file.hasValue(), "diagnostic source fixture registers");
  if (!file) {
    return;
  }

  const std::size_t cafe_begin = text.find("caf");
  const std::size_t wide_begin = text.find("\xE4\xB8\xAD");
  const SourceSpan cafe = span(sources, file.value(), cafe_begin, cafe_begin + 5);
  const SourceSpan wide = span(sources, file.value(), wide_begin, wide_begin + 3);
  const SourceSpan insertion = span(sources, file.value(), wide_begin + 3, wide_begin + 3);

  RecordingDiagnosticConsumer consumer;
  DiagnosticEngine engine(sources, consumer);
  auto builder = engine.report(kTestError, "invalid wide value");
  expect(builder.setPrimary(wide, "wide value"), "a diagnostic accepts one valid primary span");
  expect(!builder.setPrimary(cafe, "duplicate"), "a second primary span is rejected");
  expect(builder.addSecondary(cafe, "declared here"), "a secondary label is recorded");
  builder.addNote("values must be representable");
  expect(builder.addNoteAt(cafe, "the declaration introduced this value"),
         "a located note is recorded");
  expect(builder.addFixIt(wide, "0", FixItApplicability::MachineApplicable),
         "a non-overlapping machine-applicable fix-it is recorded");
  expect(!builder.addFixIt(wide, "1", FixItApplicability::MaybeIncorrect),
         "overlapping fix-its are rejected");
  expect(builder.addFixIt(insertion, ";", FixItApplicability::MaybeIncorrect),
         "an insertion at the replacement boundary is non-overlapping");
  expect(builder.emit(), "explicit emission reaches the consumer");
  expect(!builder.emit(), "a builder cannot emit the same diagnostic twice");

  expect(consumer.diagnostics().size() == 1, "the consumer records one immutable diagnostic");
  if (!consumer.diagnostics().empty()) {
    const auto &diagnostic = consumer.diagnostics().front();
    expect(diagnostic.id == DiagnosticID(800001) && diagnostic.code == "test-invalid-value",
           "numeric ID and stable code survive emission");
    expect(diagnostic.primary.has_value() && diagnostic.secondary.size() == 1 &&
               diagnostic.notes.size() == 2 && diagnostic.fixits.size() == 2,
           "the complete structured diagnostic reaches the consumer");
    expect(diagnostic.fixits.front().applicability == FixItApplicability::MachineApplicable,
           "fix-it applicability is not flattened into display text");
  }
  expect(engine.hadError() && engine.errorCount() == 1 && engine.emittedCount() == 1,
         "engine counters observe an emitted error");

  {
    auto automatic = engine.report(kTestWarning, "automatic builder emission");
    automatic.addNote("the destructor emits an active builder exactly once");
  }
  expect(consumer.diagnostics().size() == 2 && engine.warningCount() == 1,
         "an active builder emits at scope exit");

  RecordingDiagnosticConsumer conflict_consumer;
  DiagnosticEngine conflict_engine(sources, conflict_consumer);
  {
    auto first = conflict_engine.report(
        DiagnosticDefinition{DiagnosticID(800100), DiagnosticSeverity::Warning, "first-code"},
        "first identity");
    expect(first.emit(), "the first diagnostic identity registers");
  }
  {
    auto conflict = conflict_engine.report(
        DiagnosticDefinition{DiagnosticID(800100), DiagnosticSeverity::Error, "second-code"},
        "conflicting identity");
    expect(conflict.emit(), "identity conflict itself is emitted");
  }
  expect(conflict_engine.fatalOccurred() && conflict_engine.stopped() &&
             conflict_consumer.diagnostics().back().id == lions::diag::identityConflict.id,
         "reusing one numeric ID with another definition fails fatally");

  RecordingDiagnosticConsumer reserved_consumer;
  DiagnosticEngine reserved_engine(sources, reserved_consumer);
  auto reserved =
      reserved_engine.report(DiagnosticDefinition{lions::diag::sourceFileOpenFailed.id,
                                                  DiagnosticSeverity::Warning, "not-the-builtin"},
                             "reserved identity collision");
  static_cast<void>(reserved.emit());
  expect(reserved_engine.fatalOccurred() &&
             reserved_consumer.diagnostics().front().id == lions::diag::identityConflict.id,
         "built-in identities are reserved before their first ordinary emission");

  RecordingDiagnosticConsumer code_conflict_consumer;
  DiagnosticEngine code_conflict_engine(sources, code_conflict_consumer);
  auto code_conflict = code_conflict_engine.report(
      DiagnosticDefinition{DiagnosticID(800200), DiagnosticSeverity::Error,
                           lions::diag::sourceFileOpenFailed.code},
      "stable code collision");
  static_cast<void>(code_conflict.emit());
  expect(code_conflict_engine.fatalOccurred() &&
             code_conflict_consumer.diagnostics().front().id == lions::diag::identityConflict.id,
         "one stable code cannot silently name two numeric IDs");
}

void testErrorLimit() {
  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  DiagnosticOptions options;
  options.error_limit = 2;
  DiagnosticEngine engine(sources, consumer, options);

  for (int index = 0; index < 4; ++index) {
    auto diagnostic = engine.report(kTestError, "error " + std::to_string(index));
    static_cast<void>(diagnostic.emit());
  }

  expect(consumer.diagnostics().size() == 3,
         "two ordinary errors are followed by one terminal limit diagnostic");
  expect(consumer.diagnostics().back().id == lions::diag::tooManyErrors.id,
         "the terminal diagnostic has its own stable identity");
  expect(engine.errorCount() == 3 && engine.emittedCount() == 3 && engine.suppressedCount() == 2,
         "error-limit counters distinguish emitted and suppressed diagnostics");
  expect(engine.fatalOccurred() && engine.stopped(),
         "the error-limit diagnostic stops subsequent emission");

  RecordingDiagnosticConsumer unlimited_consumer;
  DiagnosticOptions unlimited_options;
  unlimited_options.error_limit = 0;
  DiagnosticEngine unlimited(sources, unlimited_consumer, unlimited_options);
  for (int index = 0; index < 12; ++index) {
    auto diagnostic = unlimited.report(kTestError, "unlimited");
    static_cast<void>(diagnostic.emit());
  }
  expect(unlimited_consumer.diagnostics().size() == 12 && !unlimited.stopped(),
         "error limit zero explicitly permits all diagnostics");
}

std::string renderUnicodeDiagnostic(bool colors) {
  SourceManager sources;
  const std::string text = "\tlet caf\xC3\xA9 = \xE4\xB8\xAD\nsecond line\n";
  auto file = sources.addVirtualFile("unicode.go", text);
  if (!file) {
    return {};
  }
  const std::size_t cafe_begin = text.find("caf");
  const std::size_t wide_begin = text.find("\xE4\xB8\xAD");
  const SourceSpan cafe = span(sources, file.value(), cafe_begin, cafe_begin + 5);
  const SourceSpan wide = span(sources, file.value(), wide_begin, wide_begin + 3);
  const SourceSpan insertion = span(sources, file.value(), wide_begin + 3, wide_begin + 3);

  std::ostringstream output;
  TextDiagnosticOptions text_options;
  text_options.show_colors = colors;
  text_options.tab_width = 4;
  TextDiagnosticConsumer consumer(output, text_options);
  DiagnosticEngine engine(sources, consumer);
  auto diagnostic = engine.report(kTestError, "invalid wide value");
  static_cast<void>(diagnostic.setPrimary(wide, "wide value"));
  static_cast<void>(diagnostic.addSecondary(cafe, "declared here"));
  diagnostic.addNote("values must be representable");
  static_cast<void>(diagnostic.addFixIt(insertion, ";", FixItApplicability::MachineApplicable));
  static_cast<void>(diagnostic.emit());
  return output.str();
}

void testTextRendering() {
  const std::string plain = renderUnicodeDiagnostic(false);
  expect(plain.find("unicode.go:1:14: error[L800001]: invalid wide value") != std::string::npos,
         "header reports the physical byte column and stable diagnostic ID");
  expect(plain.find("1 |     let caf\xC3\xA9 = \xE4\xB8\xAD") != std::string::npos,
         "source rendering expands tabs but preserves printable UTF-8");
  expect(plain.find("^~ wide value") != std::string::npos,
         "a CJK scalar receives a two-cell primary marker");
  expect(plain.find("--> unicode.go:1:6") != std::string::npos &&
             plain.find("declared here") != std::string::npos,
         "secondary labels retain their own source position");
  expect(plain.find("= note: values must be representable") != std::string::npos,
         "plain notes render after source labels");
  expect(plain.find("help[machine-applicable]") != std::string::npos &&
             plain.find("insert \";\"") != std::string::npos,
         "fix-it applicability and replacement are visible");
  expect(plain.find("\x1b[") == std::string::npos,
         "color-disabled rendering contains no ANSI escape sequence");

  const std::string colored = renderUnicodeDiagnostic(true);
  expect(colored.find("\x1b[1;31merror\x1b[0m[L800001]") != std::string::npos,
         "color-enabled rendering styles severity without changing its ID");

  SourceManager multiline_sources;
  const std::string lines = "one\ntwo\nthree\nfour\nfive\nsix\nseven\n";
  auto multiline_file = multiline_sources.addVirtualFile("many.go", lines);
  expect(multiline_file.hasValue(), "multiline diagnostic fixture registers");
  if (multiline_file) {
    std::ostringstream output;
    TextDiagnosticOptions options;
    options.max_snippet_lines = 3;
    TextDiagnosticConsumer consumer(output, options);
    DiagnosticEngine engine(multiline_sources, consumer);
    auto diagnostic = engine.report(kTestError, "multiline range");
    static_cast<void>(diagnostic.setPrimary(
        span(multiline_sources, multiline_file.value(), 0, lines.size()), "whole file"));
    static_cast<void>(diagnostic.emit());
    const std::string rendered = output.str();
    expect(rendered.find("1 | one") != std::string::npos &&
               rendered.find("2 | two") != std::string::npos &&
               rendered.find("... | ...") != std::string::npos &&
               rendered.find("7 | seven") != std::string::npos,
           "long multiline spans keep their edges and elide the middle");
    expect(rendered.find("3 | three") == std::string::npos,
           "elided middle lines are not accidentally rendered");
  }

  SourceManager hostile_sources;
  std::string hostile_text = "bad";
  hostile_text.push_back(static_cast<char>(0xFF));
  hostile_text.push_back('\x1B');
  auto hostile_file = hostile_sources.addVirtualFile("hostile.go", hostile_text);
  if (hostile_file) {
    std::ostringstream output;
    TextDiagnosticConsumer consumer(output);
    DiagnosticEngine engine(hostile_sources, consumer);
    auto diagnostic = engine.report(kTestError, "message\x1B\n");
    static_cast<void>(diagnostic.setPrimary(
        span(hostile_sources, hostile_file.value(), 3, hostile_text.size()), "bad bytes"));
    static_cast<void>(diagnostic.emit());
    expect(output.str().find("message\\x1B\\n") != std::string::npos &&
               output.str().find("bad\\xFF\\x1B") != std::string::npos,
           "messages, invalid UTF-8, and terminal controls are escaped deterministically");
  }

  SourceManager long_line_sources;
  const std::string long_line(64, 'x');
  auto long_line_file = long_line_sources.addVirtualFile("long.go", long_line);
  if (long_line_file) {
    std::ostringstream output;
    TextDiagnosticOptions options;
    options.max_line_bytes = 16;
    TextDiagnosticConsumer consumer(output, options);
    DiagnosticEngine engine(long_line_sources, consumer);
    auto diagnostic = engine.report(kTestError, "bounded source rendering");
    static_cast<void>(diagnostic.setPrimary(span(long_line_sources, long_line_file.value(), 48, 49),
                                            "far label"));
    static_cast<void>(diagnostic.emit());
    expect(output.str().find("<source line omitted: 64 bytes exceeds diagnostic limit 16>") !=
                   std::string::npos &&
               output.str().find("label starts at byte column 49: far label") != std::string::npos,
           "oversized source lines cannot cause unbounded diagnostic rendering");
  }
}

void testOptionNames() {
  expect(lions::diagnosticSeverityName(DiagnosticSeverity::Fatal) == "fatal error" &&
             lions::diagnosticColorModeName(DiagnosticColorMode::Auto) == "auto" &&
             lions::fixItApplicabilityName(FixItApplicability::HasPlaceholders) ==
                 "has-placeholders",
         "public diagnostic enums have stable textual spellings");
}

} // namespace

int main() {
  testBuilderRecordAndIdentity();
  testErrorLimit();
  testTextRendering();
  testOptionNames();
  if (failures != 0) {
    std::cerr << failures << " diagnostic test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS diagnostic identity/builder/limit/rendering tests\n";
  return 0;
}
