// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_GO_PANIC_ABI_H
#define LIONS_BASIC_GO_PANIC_ABI_H

#include <cstdint>

namespace lions::panicabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *providerSymbolV1 = "lions.rt.v1.go_panic";
inline constexpr std::int32_t statusOk = 0;
inline constexpr std::int32_t statusInvalidArgument = 1;
inline constexpr std::int32_t statusBounds = 6;
inline constexpr std::int32_t maximumRuntimeStatusV0 = 14;

enum class ReasonV1 : std::uint32_t {
  Index = 0,
  SliceLow = 1,
  SliceHigh = 2,
  MakeSliceLength = 3,
  RuntimeStatus = 4,
};

enum FlagV1 : std::uint32_t {
  SignedOperand = 1U << 0U,
};

struct FrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(FrameV1);
  ReasonV1 reason = ReasonV1::Index;
  std::uint32_t flags = SignedOperand;
  std::int64_t value = 0;
  std::int64_t bound = 0;
  std::int32_t runtime_status = statusBounds;
  std::uint32_t reserved = 0;
};

static_assert(sizeof(FrameV1) == 40);
static_assert(alignof(FrameV1) == 8);

enum class ValidationError : std::uint8_t {
  None,
  NullFrame,
  Version,
  Size,
  Reason,
  Flags,
  Reserved,
  Status,
  Operand,
};

[[nodiscard]] ValidationError validateFrameV1(const FrameV1 *frame) noexcept;

} // namespace lions::panicabi

#endif
