// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "Unicode.h"
#include "lions/Lex/UnicodeProperties.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace lions::lex::detail {
namespace {

struct UnicodeRange final {
  char32_t first;
  char32_t last;
};

#include "UnicodeTables.inc"

template <std::size_t Size>
bool contains(const std::array<UnicodeRange, Size> &ranges, char32_t code_point) noexcept {
  std::size_t lower = 0;
  std::size_t upper = ranges.size();
  while (lower < upper) {
    const std::size_t middle = lower + (upper - lower) / 2;
    const UnicodeRange range = ranges[middle];
    if (code_point < range.first) {
      upper = middle;
    } else if (code_point > range.last) {
      lower = middle + 1;
    } else {
      return true;
    }
  }
  return false;
}

constexpr UTF8DecodeResult valid(char32_t code_point, std::uint32_t width) noexcept {
  return UTF8DecodeResult{code_point, width, UTF8DecodeError::None};
}

constexpr UTF8DecodeResult invalid(UTF8DecodeError error, std::uint32_t width = 1) noexcept {
  return UTF8DecodeResult{U'\uFFFD', width, error};
}

} // namespace

UTF8DecodeResult decodeUTF8(std::string_view source, std::uint32_t offset) noexcept {
  if (offset >= source.size()) {
    return invalid(UTF8DecodeError::TruncatedSequence, 0);
  }
  const std::size_t remaining = source.size() - offset;
  const auto byte = [&](std::size_t index) {
    return static_cast<unsigned char>(source[offset + index]);
  };
  const auto isContinuation = [&](std::size_t index) {
    return index < remaining && (byte(index) & 0xC0U) == 0x80U;
  };

  const unsigned char first = byte(0);
  if (first <= 0x7FU) {
    return valid(static_cast<char32_t>(first), 1);
  }
  if (first >= 0x80U && first <= 0xBFU) {
    return invalid(UTF8DecodeError::UnexpectedContinuation);
  }
  if (first == 0xC0U || first == 0xC1U) {
    return invalid(UTF8DecodeError::OverlongEncoding);
  }
  if (first >= 0xF5U) {
    return invalid(first <= 0xF7U ? UTF8DecodeError::OutOfRange
                                  : UTF8DecodeError::InvalidLeadingByte);
  }

  std::uint32_t width = 0;
  if (first <= 0xDFU) {
    width = 2;
  } else if (first <= 0xEFU) {
    width = 3;
  } else if (first <= 0xF4U) {
    width = 4;
  } else {
    return invalid(UTF8DecodeError::InvalidLeadingByte);
  }
  if (remaining < width) {
    return invalid(UTF8DecodeError::TruncatedSequence);
  }
  for (std::uint32_t index = 1; index < width; ++index) {
    if (!isContinuation(index)) {
      return invalid(UTF8DecodeError::InvalidContinuation);
    }
  }

  char32_t code_point = 0;
  if (width == 2) {
    code_point = static_cast<char32_t>(((first & 0x1FU) << 6U) | (byte(1) & 0x3FU));
    if (code_point < 0x80U) {
      return invalid(UTF8DecodeError::OverlongEncoding);
    }
  } else if (width == 3) {
    code_point = static_cast<char32_t>(((first & 0x0FU) << 12U) | ((byte(1) & 0x3FU) << 6U) |
                                       (byte(2) & 0x3FU));
    if (code_point < 0x800U) {
      return invalid(UTF8DecodeError::OverlongEncoding);
    }
    if (code_point >= 0xD800U && code_point <= 0xDFFFU) {
      return invalid(UTF8DecodeError::Surrogate);
    }
  } else {
    code_point = static_cast<char32_t>(((first & 0x07U) << 18U) | ((byte(1) & 0x3FU) << 12U) |
                                       ((byte(2) & 0x3FU) << 6U) | (byte(3) & 0x3FU));
    if (code_point < 0x10000U) {
      return invalid(UTF8DecodeError::OverlongEncoding);
    }
    if (code_point > 0x10FFFFU) {
      return invalid(UTF8DecodeError::OutOfRange);
    }
  }
  return valid(code_point, width);
}

std::string_view utf8DecodeErrorName(UTF8DecodeError error) noexcept {
  switch (error) {
  case UTF8DecodeError::None:
    return "none";
  case UTF8DecodeError::UnexpectedContinuation:
    return "unexpected continuation byte";
  case UTF8DecodeError::InvalidLeadingByte:
    return "invalid leading byte";
  case UTF8DecodeError::TruncatedSequence:
    return "truncated sequence";
  case UTF8DecodeError::InvalidContinuation:
    return "invalid continuation byte";
  case UTF8DecodeError::OverlongEncoding:
    return "overlong encoding";
  case UTF8DecodeError::Surrogate:
    return "surrogate code point";
  case UTF8DecodeError::OutOfRange:
    return "code point out of range";
  }
  return "unknown decoding error";
}

bool isGoUnicodeLetter(char32_t code_point) noexcept {
  if ((code_point >= U'a' && code_point <= U'z') || (code_point >= U'A' && code_point <= U'Z')) {
    return true;
  }
  return code_point >= 0x80U && contains(kGoLetterRanges, code_point);
}

bool isGoUnicodeDigit(char32_t code_point) noexcept {
  if (code_point >= U'0' && code_point <= U'9') {
    return true;
  }
  return code_point >= 0x80U && contains(kGoDigitRanges, code_point);
}

bool isGoUnicodeUpper(char32_t code_point) noexcept {
  if (code_point >= U'A' && code_point <= U'Z') {
    return true;
  }
  return code_point >= 0x80U && contains(kGoUppercaseRanges, code_point);
}

bool isGoNewline(char32_t code_point) noexcept { return code_point == U'\n'; }

bool isGoUnicodeChar(char32_t code_point) noexcept {
  return code_point <= 0x10FFFFU && !(code_point >= 0xD800U && code_point <= 0xDFFFU) &&
         !isGoNewline(code_point);
}

bool isGoLetter(char32_t code_point) noexcept {
  return code_point == U'_' || isGoUnicodeLetter(code_point);
}

bool isGoDecimalDigit(char32_t code_point) noexcept {
  return code_point >= U'0' && code_point <= U'9';
}

bool isGoBinaryDigit(char32_t code_point) noexcept {
  return code_point == U'0' || code_point == U'1';
}

bool isGoOctalDigit(char32_t code_point) noexcept {
  return code_point >= U'0' && code_point <= U'7';
}

bool isGoHexDigit(char32_t code_point) noexcept {
  return isGoDecimalDigit(code_point) || (code_point >= U'a' && code_point <= U'f') ||
         (code_point >= U'A' && code_point <= U'F');
}

std::string_view goUnicodeVersion() noexcept { return kGoUnicodeVersion; }

std::string_view goUnicodeTableDigest() noexcept { return kGoUnicodeTableDigest; }

} // namespace lions::lex::detail

namespace lions::lex {

bool isGoExportedIdentifier(std::string_view identifier) noexcept {
  if (identifier.empty() || identifier == "_") {
    return false;
  }
  const detail::UTF8DecodeResult first = detail::decodeUTF8(identifier, 0);
  return first.valid() && detail::isGoUnicodeUpper(first.code_point);
}

} // namespace lions::lex
