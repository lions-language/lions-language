// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_SLICE_ABI_H
#define LIONS_RUNTIME_SLICE_ABI_H

#include "lions/Runtime/ObjectABI.h"

#include <cstdint>

namespace lions::runtime::sliceabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *clearProviderSymbolV1 = "lions.rt.v1.slice_clear";
inline constexpr const char *copyProviderSymbolV1 = "lions.rt.v1.slice_copy";
inline constexpr const char *makePointerFreeProviderSymbolV2 =
    "lions.rt.v2.slice_make_pointer_free";

struct ClearFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(ClearFrameV1);
  Runtime *runtime = nullptr;
  const abi::TypeDescriptor *element_type = nullptr;
  void *data = nullptr;
  std::uintptr_t length = 0;
};

static_assert(sizeof(ClearFrameV1) == 40);
static_assert(alignof(ClearFrameV1) == 8);

struct CopyFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(CopyFrameV1);
  Runtime *runtime = nullptr;
  const abi::TypeDescriptor *element_type = nullptr;
  abi::Slice destination;
  abi::Slice source;
  std::uintptr_t *copied = nullptr;
};

static_assert(sizeof(CopyFrameV1) == 80);
static_assert(alignof(CopyFrameV1) == 8);

} // namespace lions::runtime::sliceabi

extern "C" std::int32_t lions_rt_v1_slice_clear(void *frame) noexcept
    __asm__("lions.rt.v1.slice_clear");
extern "C" std::int32_t lions_rt_v1_slice_copy(void *frame) noexcept
    __asm__("lions.rt.v1.slice_copy");
// Compiler-only narrow allocation entry. The element shape is deliberately
// absent: callers may use this provider only after proving that the element
// contains no managed pointers. Runtime still owns allocation publication,
// GC triggering, marking colour, rollback, and allocation statistics.
extern "C" std::int32_t lions_rt_v2_slice_make_pointer_free(
    lions::runtime::Runtime *runtime, std::uintptr_t element_size,
    std::uintptr_t element_alignment, std::uintptr_t capacity, void **result) noexcept
    __asm__("lions.rt.v2.slice_make_pointer_free");

#endif
