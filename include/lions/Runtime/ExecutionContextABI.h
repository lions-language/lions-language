// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_EXECUTION_CONTEXT_ABI_H
#define LIONS_RUNTIME_EXECUTION_CONTEXT_ABI_H

#include <cstdint>

namespace lions::runtime {

class ExecutionContext;
class Runtime;

namespace contextabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *currentProviderSymbolV1 =
    "lions.rt.v1.current_execution_context";

struct CurrentFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(CurrentFrameV1);
  Runtime *runtime = nullptr;
  ExecutionContext **result = nullptr;
  std::uint64_t *goroutine_id = nullptr;
  std::uint32_t flags = 0;
  std::uint32_t reserved = 0;
};

static_assert(sizeof(CurrentFrameV1) == 40);
static_assert(alignof(CurrentFrameV1) == 8);

} // namespace contextabi
} // namespace lions::runtime

extern "C" std::int32_t lions_rt_v1_current_execution_context(void *frame) noexcept
    __asm__("lions.rt.v1.current_execution_context");

#endif
