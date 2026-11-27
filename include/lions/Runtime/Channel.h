// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_CHANNEL_H
#define LIONS_RUNTIME_CHANNEL_H

#include "lions/Runtime/ObjectABI.h"
#include "lions/Runtime/Scheduler.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace lions::runtime {

class Runtime;
namespace channelabi {
struct SelectCaseV1;
}

enum class ChannelStatus : std::uint8_t {
  Ok,
  WouldBlock,
  Closed,
  InvalidArgument,
  StateViolation,
  AllocationFailure,
};

[[nodiscard]] const char *channelStatusName(ChannelStatus status) noexcept;

enum class ChannelOperation : std::uint8_t {
  Send,
  Receive,
};

class Channel;

struct ChannelSelectCase final {
  Channel *channel = nullptr;
  ChannelOperation operation = ChannelOperation::Receive;
  const void *send_value = nullptr;
  void *receive_value = nullptr;
  bool *receive_ok = nullptr;
  // Runtime ABI adapters use this to preserve the original source ordinal
  // after filtering disabled nil-channel cases. Direct callers leave it unset.
  std::size_t source_index = static_cast<std::size_t>(-1);
};

class Channel final {
public:
  Channel(Scheduler &scheduler, std::size_t element_size,
          std::size_t capacity = 0) noexcept;
  Channel(Runtime &runtime, Scheduler &scheduler, const abi::TypeDescriptor &element_type,
          std::size_t capacity = 0) noexcept;
  ~Channel();

  Channel(const Channel &) = delete;
  Channel &operator=(const Channel &) = delete;
  Channel(Channel &&) = delete;

  [[nodiscard]] ChannelStatus status() const noexcept;
  [[nodiscard]] ChannelStatus send(const void *value, bool blocking = true) noexcept;
  // Readiness-only send used by compiler-generated nonparking operations. It
  // never constructs or publishes a waiter, while retaining the same closed,
  // buffered, and waiting-receiver semantics as send(value, false).
  [[nodiscard]] ChannelStatus trySend(const void *value) noexcept;
  [[nodiscard]] ChannelStatus receive(void *value, bool &received, bool blocking = true) noexcept;
  [[nodiscard]] ChannelStatus close() noexcept;
  [[nodiscard]] bool closed() const noexcept;
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t capacity() const noexcept;
  [[nodiscard]] std::size_t waitingSenders() const noexcept;
  [[nodiscard]] std::size_t waitingReceivers() const noexcept;
  // One-shot fault injection for the buffer-refill transaction tests.  It is
  // consumed by the next payload-storage attempt and never changes the
  // channel's persistent status.
  [[nodiscard]] ChannelStatus
  injectPayloadStorageFailureForTesting(ChannelStatus failure, std::uint64_t count = 1) noexcept;

  [[nodiscard]] static ChannelStatus select(Scheduler &scheduler, ChannelSelectCase *cases,
                                            std::size_t case_count, bool has_default,
                                            std::size_t &chosen) noexcept;
  // Allocation-free ABI-wire probe for the common ready case. It preserves
  // source ordinals and returns WouldBlock without publishing any waiter.
  [[nodiscard]] static ChannelStatus trySelectWire(
      Scheduler &scheduler, const channelabi::SelectCaseV1 *cases,
      std::size_t case_count, std::size_t &chosen) noexcept;
  // Production compiler counterpart: case direction/storage/reserved fields
  // are already verifier-proven, while nil channels remain runtime values and
  // are filtered normally. The v3 provider retains outer pointer/count/current
  // execution validation before entering this probe.
  [[nodiscard]] static ChannelStatus trySelectWireTrusted(
      Scheduler &scheduler, const channelabi::SelectCaseV1 *cases,
      std::size_t case_count, std::size_t &chosen) noexcept;
  // The managed ABI stores the opaque handle and its native synchronization
  // state in one Runtime allocation. These helpers keep the private Impl
  // layout out of ChannelABI while avoiding a second allocator transaction.
  // Managed-channel ABI v2 freezes this combined handle/Impl shape. Keep the
  // provider constants visible at compile time; Channel.cpp asserts that the
  // private implementation still matches them.
  [[nodiscard]] static constexpr std::size_t managedAllocationSize() noexcept { return 64; }
  [[nodiscard]] static constexpr std::size_t managedAllocationAlignment() noexcept { return 8; }
  // Production managed factory keeps the per-P allocation probe and private
  // Impl construction in one translation unit. It remains shape-generic over
  // every valid element descriptor and capacity.
  [[nodiscard]] static ChannelStatus allocateManaged(
      Runtime &runtime, Scheduler &scheduler, const abi::TypeDescriptor &element_type,
      std::size_t capacity, Channel *&result,
      PointerFreeAllocationCache *allocation_cache = nullptr) noexcept;
  [[nodiscard]] static ChannelStatus initializeManaged(void *storage, Runtime &runtime,
                                                       Scheduler &scheduler,
                                                       const abi::TypeDescriptor &element_type,
                                                       std::size_t capacity,
                                                       Channel *&result) noexcept;
  static void finalizeManagedStorage(void *object, void *context) noexcept;

  class Impl;

private:
  [[nodiscard]] Impl *implementation() const noexcept;
  [[nodiscard]] static abi::Status registerPayloadRoot(Runtime &runtime, void **slot,
                                                       std::uint64_t &token) noexcept;
  static void unregisterPayloadRoot(Runtime &runtime, std::uint64_t token) noexcept;

  // Channel values remain one machine-word pointers, while the pointed-to
  // owner embeds the complete hchan-like state. This removes a wrapper-to-Impl
  // indirection without exposing Impl in the public header and exactly fills
  // the frozen 64-byte managed allocation contract.
  static constexpr std::size_t implementationStorageSize = 64;
  alignas(8)
      std::array<std::byte, implementationStorageSize> implementation_storage_;
};

} // namespace lions::runtime

#endif
