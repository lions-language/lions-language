// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"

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
  lions::DiagnosticOptions options;
  options.error_limit = 8;
  lions::DiagnosticEngine diagnostics(sources, consumer, options);
  static_cast<void>(lions::lex::Lexer::lex(sources, diagnostics, file.value()));
  return 0;
}
