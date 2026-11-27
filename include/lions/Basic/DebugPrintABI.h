// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_DEBUG_PRINT_ABI_H
#define LIONS_BASIC_DEBUG_PRINT_ABI_H

#include <cstdint>

namespace lions::debugprintabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *providerSymbolV1 = "lions.rt.v1.debug_print";
inline constexpr std::uint64_t maximumStringBytesV1 = 1ULL << 30U;

enum class KindV1 : std::uint32_t {
  String = 0,
  SignedInteger = 1,
  UnsignedInteger = 2,
  Pointer = 3,
  Boolean = 4,
  Newline = 5,
};

struct FrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(FrameV1);
  KindV1 kind = KindV1::String;
  std::uint32_t flags = 0;
  std::uint64_t bits = 0;
  const void *data = nullptr;
  std::uint64_t length = 0;
};

static_assert(sizeof(FrameV1) == 40);
static_assert(alignof(FrameV1) == 8);

enum class ValidationError : std::uint8_t {
  None,
  NullFrame,
  Version,
  Size,
  Kind,
  Flags,
  String,
  Scalar,
};

[[nodiscard]] ValidationError validateFrameV1(const FrameV1 *frame) noexcept;

} // namespace lions::debugprintabi

#endif
