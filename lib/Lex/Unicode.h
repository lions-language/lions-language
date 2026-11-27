// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_LIB_LEX_UNICODE_H
#define LIONS_LIB_LEX_UNICODE_H

#include <cstdint>
#include <string_view>

namespace lions::lex::detail {

enum class UTF8DecodeError : std::uint8_t {
  None,
  UnexpectedContinuation,
  InvalidLeadingByte,
  TruncatedSequence,
  InvalidContinuation,
  OverlongEncoding,
  Surrogate,
  OutOfRange,
};

struct UTF8DecodeResult final {
  char32_t code_point = U'\uFFFD';
  // A malformed non-empty input always consumes one byte. EOF has width zero.
  std::uint32_t width = 0;
  UTF8DecodeError error = UTF8DecodeError::TruncatedSequence;

  [[nodiscard]] constexpr bool valid() const noexcept { return error == UTF8DecodeError::None; }
};

[[nodiscard]] UTF8DecodeResult decodeUTF8(std::string_view source, std::uint32_t offset) noexcept;
[[nodiscard]] std::string_view utf8DecodeErrorName(UTF8DecodeError error) noexcept;

// These predicates intentionally implement Go 1.24.6's unicode.IsLetter and
// unicode.IsDigit behavior (Unicode 15.0.0), not C/C++ XID or the host locale.
[[nodiscard]] bool isGoUnicodeLetter(char32_t code_point) noexcept;
[[nodiscard]] bool isGoUnicodeDigit(char32_t code_point) noexcept;
[[nodiscard]] bool isGoUnicodeUpper(char32_t code_point) noexcept;
[[nodiscard]] bool isGoNewline(char32_t code_point) noexcept;
[[nodiscard]] bool isGoUnicodeChar(char32_t code_point) noexcept;
[[nodiscard]] bool isGoLetter(char32_t code_point) noexcept;
[[nodiscard]] bool isGoDecimalDigit(char32_t code_point) noexcept;
[[nodiscard]] bool isGoBinaryDigit(char32_t code_point) noexcept;
[[nodiscard]] bool isGoOctalDigit(char32_t code_point) noexcept;
[[nodiscard]] bool isGoHexDigit(char32_t code_point) noexcept;
[[nodiscard]] std::string_view goUnicodeVersion() noexcept;
[[nodiscard]] std::string_view goUnicodeTableDigest() noexcept;

} // namespace lions::lex::detail

#endif
