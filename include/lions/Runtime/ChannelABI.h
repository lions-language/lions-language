// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_CHANNEL_ABI_H
#define LIONS_RUNTIME_CHANNEL_ABI_H

#include "lions/Runtime/ObjectABI.h"

#include <cstdint>

namespace lions::runtime {

class Channel;
class Runtime;
class Scheduler;

namespace channelabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr std::uint32_t abiVersionV2 = 2;
inline constexpr const char *makeProviderSymbolV1 = "lions.rt.v1.channel_make";
inline constexpr const char *makeProviderSymbolV2 = "lions.rt.v2.channel_make";
inline constexpr const char *makeProviderSymbolV3 = "lions.rt.v3.channel_make";
inline constexpr const char *lengthProviderSymbolV1 = "lions.rt.v1.channel_length";
inline constexpr const char *capacityProviderSymbolV1 = "lions.rt.v1.channel_capacity";
inline constexpr const char *sendProviderSymbolV1 = "lions.rt.v1.channel_send";
inline constexpr const char *sendProviderSymbolV2 = "lions.rt.v2.channel_send";
inline constexpr const char *trySendProviderSymbolV3 = "lions.rt.v3.channel_try_send";
inline constexpr const char *receiveProviderSymbolV1 = "lions.rt.v1.channel_receive";
inline constexpr const char *closeProviderSymbolV1 = "lions.rt.v1.channel_close";
inline constexpr const char *selectProviderSymbolV1 = "lions.rt.v1.channel_select";
inline constexpr const char *selectProviderSymbolV2 = "lions.rt.v2.channel_select";
inline constexpr const char *trySelectProviderSymbolV3 = "lions.rt.v3.channel_try_select";

// Status values intentionally mirror ChannelStatus.  They are part of the
// provider contract and are not aliases for Object ABI Status values.
enum class StatusV1 : std::int32_t {
  Ok = 0,
  WouldBlock = 1,
  Closed = 2,
  InvalidArgument = 3,
  StateViolation = 4,
  AllocationFailure = 5,
};

struct MakeFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(MakeFrameV1);
  Runtime *runtime = nullptr;
  Scheduler *scheduler = nullptr;
  const abi::TypeDescriptor *element_type = nullptr;
  std::uintptr_t capacity = 0;
  Channel **result = nullptr;
};

static_assert(sizeof(MakeFrameV1) == 48);
static_assert(alignof(MakeFrameV1) == 8);

// V2 preserves the source-visible one-word Channel* and the v1 field order,
// but the returned object is Runtime-heap-owned and finalized by reachability.
// Keeping a distinct frame type prevents a v1 caller that uses `delete` from
// accidentally consuming managed storage.
struct MakeFrameV2 final {
  std::uint32_t abi_version = abiVersionV2;
  std::uint32_t frame_size = sizeof(MakeFrameV2);
  Runtime *runtime = nullptr;
  Scheduler *scheduler = nullptr;
  const abi::TypeDescriptor *element_type = nullptr;
  std::uintptr_t capacity = 0;
  Channel **result = nullptr;
};

static_assert(sizeof(MakeFrameV2) == 48);
static_assert(alignof(MakeFrameV2) == 8);

struct MeasureFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(MeasureFrameV1);
  Channel *channel = nullptr;
  std::uintptr_t *result = nullptr;
};

static_assert(sizeof(MeasureFrameV1) == 24);
static_assert(alignof(MeasureFrameV1) == 8);

struct SendFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(SendFrameV1);
  Channel *channel = nullptr;
  const void *value = nullptr;
  bool blocking = true;
  std::uint8_t reserved[7]{};
};

static_assert(sizeof(SendFrameV1) == 32);
static_assert(alignof(SendFrameV1) == 8);

struct ReceiveFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(ReceiveFrameV1);
  Channel *channel = nullptr;
  void *value = nullptr;
  bool *received = nullptr;
  bool blocking = true;
  std::uint8_t reserved[7]{};
};

static_assert(sizeof(ReceiveFrameV1) == 40);
static_assert(alignof(ReceiveFrameV1) == 8);

struct CloseFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(CloseFrameV1);
  Channel *channel = nullptr;
};

static_assert(sizeof(CloseFrameV1) == 16);
static_assert(alignof(CloseFrameV1) == 8);

enum class SelectOperationV1 : std::uint8_t {
  Send = 0,
  Receive = 1,
};

struct SelectCaseV1 final {
  Channel *channel = nullptr;
  const void *send_value = nullptr;
  void *receive_value = nullptr;
  bool *receive_ok = nullptr;
  SelectOperationV1 operation = SelectOperationV1::Receive;
  std::uint8_t reserved[7]{};
};

static_assert(sizeof(SelectCaseV1) == 40);
static_assert(alignof(SelectCaseV1) == 8);

struct SelectFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(SelectFrameV1);
  Scheduler *scheduler = nullptr;
  const SelectCaseV1 *cases = nullptr;
  std::uintptr_t case_count = 0;
  std::uintptr_t *chosen = nullptr;
  bool has_default = false;
  std::uint8_t reserved[7]{};
};

static_assert(sizeof(SelectFrameV1) == 48);
static_assert(alignof(SelectFrameV1) == 8);

} // namespace channelabi
} // namespace lions::runtime

extern "C" std::int32_t lions_rt_v1_channel_make(void *frame) noexcept
    __asm__("lions.rt.v1.channel_make");
extern "C" std::int32_t lions_rt_v2_channel_make(void *frame) noexcept
    __asm__("lions.rt.v2.channel_make");
extern "C" std::int32_t lions_rt_v3_channel_make(
    const lions::runtime::abi::TypeDescriptor *element_type, std::uintptr_t capacity,
    lions::runtime::Channel **result) noexcept __asm__("lions.rt.v3.channel_make");
extern "C" std::int32_t lions_rt_v1_channel_length(void *frame) noexcept
    __asm__("lions.rt.v1.channel_length");
extern "C" std::int32_t lions_rt_v1_channel_capacity(void *frame) noexcept
    __asm__("lions.rt.v1.channel_capacity");
extern "C" std::int32_t lions_rt_v1_channel_send(void *frame) noexcept
    __asm__("lions.rt.v1.channel_send");
extern "C" std::int32_t lions_rt_v2_channel_send(lions::runtime::Channel *channel,
                                                  const void *value,
                                                  bool blocking) noexcept
    __asm__("lions.rt.v2.channel_send");
extern "C" std::int32_t lions_rt_v3_channel_try_send(lions::runtime::Channel *channel,
                                                      const void *value) noexcept
    __asm__("lions.rt.v3.channel_try_send");
extern "C" std::int32_t lions_rt_v1_channel_receive(void *frame) noexcept
    __asm__("lions.rt.v1.channel_receive");
extern "C" std::int32_t lions_rt_v1_channel_close(void *frame) noexcept
    __asm__("lions.rt.v1.channel_close");
extern "C" std::int32_t lions_rt_v1_channel_select(void *frame) noexcept
    __asm__("lions.rt.v1.channel_select");
extern "C" std::int32_t lions_rt_v2_channel_select(
    const lions::runtime::channelabi::SelectCaseV1 *cases, std::uintptr_t case_count,
    std::uintptr_t *chosen, bool has_default) noexcept
    __asm__("lions.rt.v2.channel_select");
extern "C" std::int32_t lions_rt_v3_channel_try_select(
    const lions::runtime::channelabi::SelectCaseV1 *cases, std::uintptr_t case_count,
    std::uintptr_t *chosen) noexcept __asm__("lions.rt.v3.channel_try_select");

#endif
