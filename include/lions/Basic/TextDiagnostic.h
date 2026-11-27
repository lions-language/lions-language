// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_TEXTDIAGNOSTIC_H
#define LIONS_BASIC_TEXTDIAGNOSTIC_H

#include "lions/Basic/Diagnostic.h"

#include <cstdint>
#include <iosfwd>

namespace lions {

struct TextDiagnosticOptions final {
  bool show_colors = false;
  std::uint32_t tab_width = 8;
  std::uint32_t max_snippet_lines = 6;
  std::uint32_t max_line_bytes = 16 * 1024;
};

class TextDiagnosticConsumer final : public DiagnosticConsumer {
public:
  TextDiagnosticConsumer(std::ostream &output, TextDiagnosticOptions options = {});

  void handle(const Diagnostic &diagnostic, const SourceManager &sources) override;

private:
  std::ostream &output_;
  TextDiagnosticOptions options_;
};

} // namespace lions

#endif
