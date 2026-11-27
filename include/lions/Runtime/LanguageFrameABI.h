// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_LANGUAGE_FRAME_ABI_H
#define LIONS_RUNTIME_LANGUAGE_FRAME_ABI_H

#include "lions/Runtime/Core.h"

#include <cstdint>

namespace lions::runtime::frameabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *enterProviderSymbolV1 = "lions.rt.v1.enter_language_frame";
inline constexpr const char *leaveProviderSymbolV1 = "lions.rt.v1.leave_language_frame";
inline constexpr const char *registerDeferProviderSymbolV1 =
    "lions.rt.v1.register_frame_defer";
inline constexpr const char *runDefersProviderSymbolV1 = "lions.rt.v1.run_frame_defers";
inline constexpr const char *beginPanicProviderSymbolV1 = "lions.rt.v1.begin_frame_panic";
inline constexpr const char *checkpointProviderSymbolV1 =
    "lions.rt.v1.language_frame_checkpoint";
// Direct v2 providers keep the v1 state machine but accept compiler-owned
// context/token storage instead of re-decoding a general operation frame.
inline constexpr const char *enterProviderSymbolV2 = "lions.rt.v2.enter_language_frame";
inline constexpr const char *leaveProviderSymbolV2 = "lions.rt.v2.leave_language_frame";
inline constexpr const char *checkpointProviderSymbolV2 =
    "lions.rt.v2.language_frame_checkpoint";

struct HeaderV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = 0;
  Runtime *runtime = nullptr;
  ExecutionContext *context = nullptr;
  std::uint32_t flags = 0;
  std::uint32_t reserved = 0;
};

struct EnterFrameV1 final {
  HeaderV1 header;
  std::uint64_t *token = nullptr;
};

struct TokenFrameV1 final {
  HeaderV1 header;
  std::uint64_t token = 0;
};

struct RegisterDeferFrameV1 final {
  HeaderV1 header;
  std::uint64_t token = 0;
  abi::Closure closure;
};

struct BeginPanicFrameV1 final {
  HeaderV1 header;
  std::uint64_t token = 0;
  abi::EmptyInterface payload;
  std::uint64_t *recovery_owner = nullptr;
};

struct CheckpointFrameV1 final {
  HeaderV1 header;
  std::uint64_t token = 0;
  LanguageFrameDisposition *disposition = nullptr;
};

template <typename Frame> [[nodiscard]] Frame makeFrame(Runtime *runtime = nullptr) noexcept {
  Frame frame;
  frame.header.frame_size = sizeof(Frame);
  frame.header.runtime = runtime;
  return frame;
}

static_assert(sizeof(HeaderV1) == 32);
static_assert(sizeof(EnterFrameV1) == 40);
static_assert(sizeof(TokenFrameV1) == 40);
static_assert(sizeof(RegisterDeferFrameV1) == 56);
static_assert(sizeof(BeginPanicFrameV1) == 64);
static_assert(sizeof(CheckpointFrameV1) == 48);

} // namespace lions::runtime::frameabi

extern "C" std::int32_t lions_rt_v1_enter_language_frame(void *frame) noexcept
    __asm__("lions.rt.v1.enter_language_frame");
extern "C" std::int32_t lions_rt_v1_leave_language_frame(void *frame) noexcept
    __asm__("lions.rt.v1.leave_language_frame");
extern "C" std::int32_t lions_rt_v1_register_frame_defer(void *frame) noexcept
    __asm__("lions.rt.v1.register_frame_defer");
extern "C" std::int32_t lions_rt_v1_run_frame_defers(void *frame) noexcept
    __asm__("lions.rt.v1.run_frame_defers");
extern "C" std::int32_t lions_rt_v1_begin_frame_panic(void *frame) noexcept
    __asm__("lions.rt.v1.begin_frame_panic");
extern "C" std::int32_t lions_rt_v1_language_frame_checkpoint(void *frame) noexcept
    __asm__("lions.rt.v1.language_frame_checkpoint");
extern "C" std::int32_t
lions_rt_v2_enter_language_frame(lions::runtime::ExecutionContext **context,
                                 std::uint64_t *token) noexcept
    __asm__("lions.rt.v2.enter_language_frame");
extern "C" std::int32_t
lions_rt_v2_leave_language_frame(lions::runtime::ExecutionContext *context,
                                 std::uint64_t token) noexcept
    __asm__("lions.rt.v2.leave_language_frame");
extern "C" std::int32_t lions_rt_v2_language_frame_checkpoint(
    lions::runtime::ExecutionContext *context, std::uint64_t token,
    lions::runtime::LanguageFrameDisposition *disposition) noexcept
    __asm__("lions.rt.v2.language_frame_checkpoint");

#endif
