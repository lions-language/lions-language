// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/TextDiagnostic.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Unicode.h"

#include <algorithm>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace lions {
namespace {

constexpr std::string_view kReset = "\x1b[0m";
constexpr std::string_view kBoldRed = "\x1b[1;31m";
constexpr std::string_view kBoldYellow = "\x1b[1;33m";
constexpr std::string_view kBoldCyan = "\x1b[1;36m";
constexpr std::string_view kBoldMagenta = "\x1b[1;35m";
constexpr std::string_view kBoldGreen = "\x1b[1;32m";

std::string_view colorForSeverity(DiagnosticSeverity severity) noexcept {
  switch (severity) {
  case DiagnosticSeverity::Note:
    return kBoldCyan;
  case DiagnosticSeverity::Remark:
    return kBoldMagenta;
  case DiagnosticSeverity::Warning:
    return kBoldYellow;
  case DiagnosticSeverity::Error:
  case DiagnosticSeverity::Fatal:
    return kBoldRed;
  }
  return kBoldRed;
}

void writeStyled(std::ostream &output, std::string_view text, std::string_view color,
                 bool enabled) {
  if (enabled) {
    output << color;
  }
  output << text;
  if (enabled) {
    output << kReset;
  }
}

std::string formatID(DiagnosticID id) {
  std::ostringstream output;
  output << 'L' << std::setfill('0') << std::setw(4) << id.value();
  return output.str();
}

void appendEscapedByte(std::string &output, unsigned char byte) {
  constexpr char digits[] = "0123456789ABCDEF";
  output += "\\x";
  output.push_back(digits[(byte >> 4U) & 0xFU]);
  output.push_back(digits[byte & 0xFU]);
}

std::size_t utf8SequenceLength(unsigned char first) noexcept {
  if (first >= 0xC2U && first <= 0xDFU) {
    return 2;
  }
  if (first >= 0xE0U && first <= 0xEFU) {
    return 3;
  }
  if (first >= 0xF0U && first <= 0xF4U) {
    return 4;
  }
  return 0;
}

int unicodeWidth(std::string_view bytes) {
  return llvm::sys::unicode::columnWidthUTF8(llvm::StringRef(bytes.data(), bytes.size()));
}

bool isValidPrintableUTF8(std::string_view text, std::size_t offset, std::size_t length,
                          int &width) {
  if (length == 0 || offset + length > text.size()) {
    return false;
  }
  for (std::size_t index = 1; index < length; ++index) {
    const unsigned char continuation = static_cast<unsigned char>(text[offset + index]);
    if ((continuation & 0xC0U) != 0x80U) {
      return false;
    }
  }
  width = unicodeWidth(text.substr(offset, length));
  return width >= 0;
}

std::string sanitize(std::string_view text) {
  std::string output;
  output.reserve(text.size());
  for (std::size_t offset = 0; offset < text.size();) {
    const unsigned char byte = static_cast<unsigned char>(text[offset]);
    if (byte >= 0x20U && byte <= 0x7EU) {
      output.push_back(static_cast<char>(byte));
      ++offset;
      continue;
    }
    if (byte == '\n') {
      output += "\\n";
      ++offset;
      continue;
    }
    if (byte == '\r') {
      output += "\\r";
      ++offset;
      continue;
    }
    if (byte == '\t') {
      output += "\\t";
      ++offset;
      continue;
    }

    const std::size_t length = utf8SequenceLength(byte);
    int width = 0;
    if (isValidPrintableUTF8(text, offset, length, width)) {
      output.append(text.data() + offset, length);
      offset += length;
      continue;
    }
    appendEscapedByte(output, byte);
    ++offset;
  }
  return output;
}

struct RenderedLine final {
  std::string text;
  std::vector<std::size_t> byte_columns;
};

RenderedLine renderSourceLine(std::string_view line, std::uint32_t configured_tab_width) {
  const std::size_t tab_width = std::max<std::uint32_t>(1, configured_tab_width);
  RenderedLine rendered;
  rendered.text.reserve(line.size());
  rendered.byte_columns.assign(line.size() + 1, 0);

  std::size_t column = 0;
  for (std::size_t offset = 0; offset < line.size();) {
    rendered.byte_columns[offset] = column;
    const unsigned char byte = static_cast<unsigned char>(line[offset]);
    if (byte == '\t') {
      const std::size_t spaces = tab_width - (column % tab_width);
      rendered.text.append(spaces, ' ');
      column += spaces;
      ++offset;
      rendered.byte_columns[offset] = column;
      continue;
    }
    if (byte >= 0x20U && byte <= 0x7EU) {
      rendered.text.push_back(static_cast<char>(byte));
      ++column;
      ++offset;
      rendered.byte_columns[offset] = column;
      continue;
    }

    const std::size_t length = utf8SequenceLength(byte);
    int width = 0;
    if (isValidPrintableUTF8(line, offset, length, width)) {
      for (std::size_t index = 1; index < length; ++index) {
        rendered.byte_columns[offset + index] = column;
      }
      rendered.text.append(line.data() + offset, length);
      column += static_cast<std::size_t>(width);
      offset += length;
      rendered.byte_columns[offset] = column;
      continue;
    }

    appendEscapedByte(rendered.text, byte);
    column += 4;
    ++offset;
    rendered.byte_columns[offset] = column;
  }
  return rendered;
}

std::size_t decimalDigits(std::uint32_t value) noexcept {
  std::size_t digits = 1;
  while (value >= 10) {
    value /= 10;
    ++digits;
  }
  return digits;
}

std::vector<std::uint32_t> selectedLines(std::uint32_t first, std::uint32_t last,
                                         std::uint32_t configured_limit) {
  const std::uint32_t limit = std::max<std::uint32_t>(1, configured_limit);
  const std::uint64_t count = static_cast<std::uint64_t>(last) - first + 1;
  std::vector<std::uint32_t> lines;
  if (count <= limit) {
    lines.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t line = first; line <= last; ++line) {
      lines.push_back(static_cast<std::uint32_t>(line));
    }
    return lines;
  }

  const std::uint32_t head = (limit + 1) / 2;
  const std::uint32_t tail = limit - head;
  lines.reserve(static_cast<std::size_t>(limit) + 1);
  for (std::uint64_t line = first; line < static_cast<std::uint64_t>(first) + head; ++line) {
    lines.push_back(static_cast<std::uint32_t>(line));
  }
  lines.push_back(0);
  for (std::uint64_t line = static_cast<std::uint64_t>(last) - tail + 1; line <= last; ++line) {
    lines.push_back(static_cast<std::uint32_t>(line));
  }
  return lines;
}

bool resolveSpan(const SourceManager &sources, SourceSpan span, SourcePosition &begin,
                 SourcePosition &end) {
  auto begin_result = sources.resolve(span.begin());
  auto end_result = sources.resolve(span.end());
  if (!begin_result || !end_result) {
    return false;
  }
  begin = begin_result.value();
  end = end_result.value();
  return true;
}

void renderSnippet(std::ostream &output, const SourceManager &sources, const DiagnosticLabel &label,
                   char marker, std::string_view marker_color,
                   const TextDiagnosticOptions &options) {
  SourcePosition begin{};
  SourcePosition end{};
  if (!resolveSpan(sources, label.span, begin, end)) {
    output << "  = note: source range is unavailable\n";
    return;
  }

  std::uint32_t last_line = end.line;
  if (!label.span.isEmpty() && end.line > begin.line && end.byte_column == 1) {
    --last_line;
  }
  last_line = std::max(last_line, begin.line);
  const std::size_t gutter_width = decimalDigits(last_line);
  const std::vector<std::uint32_t> lines =
      selectedLines(begin.line, last_line, options.max_snippet_lines);
  bool showed_message = false;

  output << std::string(gutter_width + 1, ' ') << "|\n";
  for (std::uint32_t line_number : lines) {
    if (line_number == 0) {
      output << std::setw(static_cast<int>(gutter_width)) << "..." << " | ...\n";
      continue;
    }

    auto line_result = sources.getLineText(begin.file, line_number);
    if (!line_result) {
      output << std::string(gutter_width + 1, ' ') << "| <source unavailable>\n";
      continue;
    }
    const std::string_view line = line_result.value();
    if (line.size() > options.max_line_bytes) {
      output << std::setw(static_cast<int>(gutter_width)) << line_number
             << " | <source line omitted: " << line.size() << " bytes exceeds diagnostic limit "
             << options.max_line_bytes << ">\n";
      output << std::string(gutter_width + 1, ' ') << "| label starts at byte column "
             << (line_number == begin.line ? begin.byte_column : 1);
      if (!showed_message && !label.message.empty()) {
        output << ": " << sanitize(label.message);
        showed_message = true;
      }
      output << '\n';
      continue;
    }
    const RenderedLine rendered = renderSourceLine(line, options.tab_width);

    std::size_t start_byte = line_number == begin.line ? begin.byte_column - 1 : 0;
    std::size_t end_byte = line.size();
    if (label.span.isEmpty() && line_number == begin.line) {
      end_byte = start_byte;
    } else if (line_number == end.line && last_line == end.line) {
      end_byte = end.byte_column - 1;
    }
    start_byte = std::min(start_byte, line.size());
    end_byte = std::min(std::max(end_byte, start_byte), line.size());

    const std::size_t start_column = rendered.byte_columns[start_byte];
    const std::size_t end_column = rendered.byte_columns[end_byte];
    const std::size_t marker_width = std::max<std::size_t>(1, end_column - start_column);

    output << std::setw(static_cast<int>(gutter_width)) << line_number << " | " << rendered.text
           << '\n';
    output << std::string(gutter_width + 1, ' ') << "| " << std::string(start_column, ' ');
    std::string markers;
    markers.push_back(marker);
    if (marker_width > 1) {
      markers.append(marker_width - 1, '~');
    }
    writeStyled(output, markers, marker_color, options.show_colors);
    if (!showed_message && !label.message.empty()) {
      output << ' ' << sanitize(label.message);
      showed_message = true;
    }
    output << '\n';
  }
}

void renderLocatedLabel(std::ostream &output, const SourceManager &sources,
                        const DiagnosticLabel &label, std::string_view prefix, char marker,
                        std::string_view color, const TextDiagnosticOptions &options) {
  auto position = sources.resolve(label.span.begin());
  if (position) {
    output << prefix << sanitize(position.value().source_name) << ':' << position.value().line
           << ':' << position.value().byte_column << '\n';
  }
  renderSnippet(output, sources, label, marker, color, options);
}

void renderFixIt(std::ostream &output, const SourceManager &sources, const FixIt &fixit,
                 const TextDiagnosticOptions &options) {
  auto position = sources.resolve(fixit.span.begin());
  output << "  = ";
  writeStyled(output, "help", kBoldGreen, options.show_colors);
  output << '[' << fixItApplicabilityName(fixit.applicability) << ']';
  if (position) {
    output << " at " << sanitize(position.value().source_name) << ':' << position.value().line
           << ':' << position.value().byte_column;
  }
  if (fixit.span.isEmpty()) {
    output << ": insert \"" << sanitize(fixit.replacement) << '"';
  } else if (fixit.replacement.empty()) {
    output << ": remove the selected source";
  } else {
    output << ": replace the selected source with \"" << sanitize(fixit.replacement) << '"';
  }
  output << '\n';
}

} // namespace

TextDiagnosticConsumer::TextDiagnosticConsumer(std::ostream &output, TextDiagnosticOptions options)
    : output_(output), options_(options) {
  options_.tab_width = std::max<std::uint32_t>(1, options_.tab_width);
  options_.max_snippet_lines = std::max<std::uint32_t>(1, options_.max_snippet_lines);
  options_.max_line_bytes = std::max<std::uint32_t>(1, options_.max_line_bytes);
}

void TextDiagnosticConsumer::handle(const Diagnostic &diagnostic, const SourceManager &sources) {
  const std::string_view severity_color = colorForSeverity(diagnostic.severity);
  if (diagnostic.primary.has_value()) {
    auto position = sources.resolve(diagnostic.primary->span.begin());
    if (position) {
      output_ << sanitize(position.value().source_name) << ':' << position.value().line << ':'
              << position.value().byte_column << ": ";
    } else {
      output_ << "lion: ";
    }
  } else {
    output_ << "lion: ";
  }
  writeStyled(output_, diagnosticSeverityName(diagnostic.severity), severity_color,
              options_.show_colors);
  output_ << '[' << formatID(diagnostic.id) << "]: " << sanitize(diagnostic.message) << '\n';

  if (diagnostic.primary.has_value()) {
    renderSnippet(output_, sources, *diagnostic.primary, '^', severity_color, options_);
  }
  for (const DiagnosticLabel &secondary : diagnostic.secondary) {
    renderLocatedLabel(output_, sources, secondary, "  --> ", '-', kBoldCyan, options_);
  }
  for (const DiagnosticNote &note : diagnostic.notes) {
    if (!note.span.has_value()) {
      output_ << "  = ";
      writeStyled(output_, "note", kBoldCyan, options_.show_colors);
      output_ << ": " << sanitize(note.message) << '\n';
      continue;
    }
    const DiagnosticLabel note_label{*note.span, note.message};
    renderLocatedLabel(output_, sources, note_label, "  = note at ", '-', kBoldCyan, options_);
  }
  for (const FixIt &fixit : diagnostic.fixits) {
    renderFixIt(output_, sources, fixit, options_);
  }
}

} // namespace lions
