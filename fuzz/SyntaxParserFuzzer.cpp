// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/SyntaxParser.h"

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  lions::SourceManager sources;
  auto file =
      sources.addVirtualFile("fuzz.go", std::string(reinterpret_cast<const char *>(data), size));
  if (!file)
    return 0;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticOptions diagnostic_options;
  diagnostic_options.error_limit = 8;
  lions::DiagnosticEngine diagnostics(sources, consumer, diagnostic_options);
  auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
  if (!lexed || lexed.value().hadErrors())
    return 0;
  lions::parse::ParserOptions parser_options;
  parser_options.max_nesting = 64;
  auto parsed =
      lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics, parser_options);
  if (parsed) {
    static_cast<void>(parsed.value().tree.reconstructSource(lexed.value(), sources));
  }
  return 0;
}
