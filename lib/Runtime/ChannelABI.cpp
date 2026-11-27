// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/ChannelABI.h"

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"
#include "lions/Runtime/Scheduler.h"

#include <algorithm>
#include <array>
#include <iterator>
#include <limits>
#include <new>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using lions::runtime::ChannelStatus;
using lions::runtime::channelabi::StatusV1;

static_assert(static_cast<std::uint8_t>(ChannelStatus::Ok) ==
              static_cast<std::int32_t>(StatusV1::Ok));
static_assert(static_cast<std::uint8_t>(ChannelStatus::AllocationFailure) ==
              static_cast<std::int32_t>(StatusV1::AllocationFailure));
static_assert(static_cast<std::uint8_t>(lions::runtime::ChannelOperation::Send) ==
              static_cast<std::uint8_t>(lions::runtime::channelabi::SelectOperationV1::Send));
static_assert(static_cast<std::uint8_t>(lions::runtime::ChannelOperation::Receive) ==
              static_cast<std::uint8_t>(lions::runtime::channelabi::SelectOperationV1::Receive));

std::int32_t status(ChannelStatus value) noexcept {
  return static_cast<std::int32_t>(static_cast<StatusV1>(value));
}

std::int32_t invalid() noexcept { return static_cast<std::int32_t>(StatusV1::InvalidArgument); }

bool reservedZero(const std::uint8_t (&bytes)[7]) noexcept {
  return std::all_of(std::begin(bytes), std::end(bytes),
                     [](std::uint8_t byte) { return byte == 0; });
}

void unlockNilChannelWait(void *) noexcept {}

ChannelStatus fromSchedulerStatus(lions::runtime::SchedulerStatus value) noexcept {
  using lions::runtime::SchedulerStatus;
  switch (value) {
  case SchedulerStatus::Ok:
    return ChannelStatus::Ok;
  case SchedulerStatus::AllocationFailure:
    return ChannelStatus::AllocationFailure;
  case SchedulerStatus::InvalidArgument:
    return ChannelStatus::InvalidArgument;
  default:
    return ChannelStatus::StateViolation;
  }
}

std::int32_t parkNilChannel(bool send, bool blocking) noexcept {
  using namespace lions::runtime;
  if (!blocking)
    return status(ChannelStatus::WouldBlock);
  Scheduler *scheduler = Scheduler::current();
  if (scheduler == nullptr)
    return invalid();
  std::uint64_t wait_node = 0;
  const schedabi::WaitReason reason =
      send ? schedabi::WaitReason::ChannelSend : schedabi::WaitReason::ChannelReceive;
  const schedabi::WaitKind kind =
      send ? schedabi::WaitKind::ChannelSend : schedabi::WaitKind::ChannelReceive;
  const SchedulerStatus prepared =
      scheduler->prepareWaitCurrent(reason, kind, nullptr, 0, false, wait_node);
  if (prepared != SchedulerStatus::Ok)
    return status(fromSchedulerStatus(prepared));
  const SchedulerStatus parked =
      scheduler->commitParkCurrent(wait_node, unlockNilChannelWait, scheduler);
  if (parked != SchedulerStatus::Ok)
    return status(fromSchedulerStatus(parked));
  return status(ChannelStatus::StateViolation);
}

std::int32_t parkNilSelect(lions::runtime::Scheduler &scheduler) noexcept {
  using namespace lions::runtime;
  std::uint64_t wait_node = 0;
  const SchedulerStatus prepared = scheduler.prepareWaitCurrent(
      schedabi::WaitReason::Select, schedabi::WaitKind::Select, nullptr, 0, true, wait_node);
  if (prepared != SchedulerStatus::Ok)
    return status(fromSchedulerStatus(prepared));
  const SchedulerStatus parked =
      scheduler.commitParkCurrent(wait_node, unlockNilChannelWait, &scheduler);
  if (parked != SchedulerStatus::Ok)
    return status(fromSchedulerStatus(parked));
  return status(ChannelStatus::StateViolation);
}

bool validElement(const lions::runtime::abi::TypeDescriptor &type) noexcept {
  using namespace lions::runtime;
  return type.abi_version == abi::object_abi_version && type.kind != abi::TypeKind::Invalid &&
         type.name != nullptr && type.size != 0 && type.alignment != 0 &&
         (type.alignment & (type.alignment - 1U)) == 0 && type.pointer_bytes <= type.size;
}

lions::runtime::Scheduler &defaultScheduler() {
  static lions::runtime::Scheduler scheduler;
  return scheduler;
}

lions::runtime::Scheduler &channelScheduler(lions::runtime::Scheduler *requested) {
  if (requested != nullptr)
    return *requested;
  if (lions::runtime::Scheduler *current = lions::runtime::Scheduler::current())
    return *current;
  return defaultScheduler();
}

void finalizeManagedChannel(void *object, void *) noexcept {
  lions::runtime::Channel::finalizeManagedStorage(object, nullptr);
}

struct ManagedChannelInitializer final {
  lions::runtime::Runtime *runtime = nullptr;
  lions::runtime::Scheduler *scheduler = nullptr;
  const lions::runtime::abi::TypeDescriptor *element_type = nullptr;
  std::size_t capacity = 0;
  lions::runtime::Channel *channel = nullptr;
  lions::runtime::ChannelStatus status = lions::runtime::ChannelStatus::AllocationFailure;
};

__attribute__((always_inline)) bool initializeManagedChannel(void *object,
                                                             void *context) noexcept {
  if (object == nullptr || context == nullptr)
    return false;
  auto &initializer = *static_cast<ManagedChannelInitializer *>(context);
  if (initializer.runtime == nullptr || initializer.scheduler == nullptr ||
      initializer.element_type == nullptr)
    return false;
  initializer.status = lions::runtime::Channel::initializeManaged(
      object, *initializer.runtime, *initializer.scheduler, *initializer.element_type,
      initializer.capacity, initializer.channel);
  return initializer.status == lions::runtime::ChannelStatus::Ok;
}

__attribute__((always_inline)) lions::runtime::abi::Status allocateManagedChannelStorage(
    lions::runtime::Runtime &runtime, lions::runtime::Scheduler &scheduler,
    ManagedChannelInitializer &initializer, void *&storage) noexcept {
  using namespace lions::runtime;
  PointerFreeAllocationCache *cache = scheduler.currentAllocationCache();
  if (cache != nullptr) {
    PointerFreeAllocationCache::Reservation reservation;
    const MemoryStatus cached = cache->tryReserveInitialized(
        &runtime, Channel::managedAllocationSize(), Channel::managedAllocationAlignment(), 1,
        finalizeManagedChannel, nullptr, reservation);
    if (cached == MemoryStatus::Ok) {
      storage = reservation.storage();
      initializer.status = Channel::initializeManaged(
          storage, runtime, scheduler, *initializer.element_type,
          initializer.capacity, initializer.channel);
      if (initializer.status != ChannelStatus::Ok)
        return abi::Status::AllocationFailure;
      reservation.publish();
      return abi::Status::Ok;
    }
    if (cached == MemoryStatus::AllocationFailure)
      return abi::Status::AllocationFailure;
    return runtime.allocatePointerFreeInitialized(
        *cache, Channel::managedAllocationSize(), Channel::managedAllocationAlignment(), 1,
        initializeManagedChannel, &initializer, finalizeManagedChannel, nullptr, storage);
  }
  return runtime.allocatePointerFreeInitialized(
      Channel::managedAllocationSize(), Channel::managedAllocationAlignment(), 1,
      initializeManagedChannel, &initializer, finalizeManagedChannel, nullptr, storage);
}

} // namespace

extern "C" std::int32_t lions_rt_v1_channel_make(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::MakeFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV1 ||
      frame->frame_size != sizeof(channelabi::MakeFrameV1) || frame->element_type == nullptr ||
      frame->result == nullptr || !validElement(*frame->element_type)) {
    return invalid();
  }
  try {
    Scheduler &scheduler = channelScheduler(frame->scheduler);
    Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
    auto *channel = new Channel(runtime, scheduler, *frame->element_type, frame->capacity);
    if (channel->status() != ChannelStatus::Ok) {
      const ChannelStatus result = channel->status();
      delete channel;
      return status(result);
    }
    *frame->result = channel;
    return static_cast<std::int32_t>(channelabi::StatusV1::Ok);
  } catch (const std::bad_alloc &) {
    return static_cast<std::int32_t>(channelabi::StatusV1::AllocationFailure);
  }
}

extern "C" std::int32_t lions_rt_v2_channel_make(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::MakeFrameV2 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV2 ||
      frame->frame_size != sizeof(channelabi::MakeFrameV2) || frame->element_type == nullptr ||
      frame->result == nullptr || !validElement(*frame->element_type)) {
    return invalid();
  }
  *frame->result = nullptr;
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  try {
    Scheduler &scheduler = channelScheduler(frame->scheduler);
    ManagedChannelInitializer initializer{&runtime, &scheduler, frame->element_type,
                                          static_cast<std::size_t>(frame->capacity)};
    void *storage = nullptr;
    const abi::Status allocated =
        allocateManagedChannelStorage(runtime, scheduler, initializer, storage);
    if (allocated != abi::Status::Ok) {
      if (initializer.status != ChannelStatus::AllocationFailure)
        return status(initializer.status);
      return status(ChannelStatus::AllocationFailure);
    }
    *frame->result = initializer.channel;
    return static_cast<std::int32_t>(channelabi::StatusV1::Ok);
  } catch (const std::bad_alloc &) {
    return status(ChannelStatus::AllocationFailure);
  }
}

extern "C" std::int32_t lions_rt_v3_channel_make(
    const lions::runtime::abi::TypeDescriptor *element_type, std::uintptr_t capacity,
    lions::runtime::Channel **result) noexcept {
  using namespace lions::runtime;
  if (element_type == nullptr || result == nullptr || !validElement(*element_type))
    return invalid();
  *result = nullptr;
  Runtime *runtime = nullptr;
  PointerFreeAllocationCache *cache = nullptr;
  Scheduler *scheduler = Scheduler::currentRuntimeContext(runtime, cache);
  if (scheduler == nullptr)
    scheduler = &channelScheduler(nullptr);
  if (runtime == nullptr)
    runtime = &abi::defaultRuntime();
  Channel *channel = nullptr;
  const ChannelStatus allocated = Channel::allocateManaged(
      *runtime, *scheduler, *element_type, static_cast<std::size_t>(capacity), channel, cache);
  if (allocated != ChannelStatus::Ok)
    return status(allocated);
  *result = channel;
  return static_cast<std::int32_t>(channelabi::StatusV1::Ok);
}

extern "C" std::int32_t lions_rt_v1_channel_length(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::MeasureFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV1 ||
      frame->frame_size != sizeof(channelabi::MeasureFrameV1) || frame->result == nullptr) {
    return invalid();
  }
  *frame->result = frame->channel == nullptr ? 0 : frame->channel->size();
  return static_cast<std::int32_t>(channelabi::StatusV1::Ok);
}

extern "C" std::int32_t lions_rt_v1_channel_capacity(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::MeasureFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV1 ||
      frame->frame_size != sizeof(channelabi::MeasureFrameV1) || frame->result == nullptr) {
    return invalid();
  }
  *frame->result = frame->channel == nullptr ? 0 : frame->channel->capacity();
  return static_cast<std::int32_t>(channelabi::StatusV1::Ok);
}

extern "C" std::int32_t lions_rt_v1_channel_send(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::SendFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV1 ||
      frame->frame_size != sizeof(channelabi::SendFrameV1) || frame->value == nullptr ||
      !reservedZero(frame->reserved)) {
    return invalid();
  }
  if (frame->channel == nullptr)
    return parkNilChannel(true, frame->blocking);
  return status(frame->channel->send(frame->value, frame->blocking));
}

extern "C" std::int32_t lions_rt_v2_channel_send(lions::runtime::Channel *channel,
                                                  const void *value,
                                                  bool blocking) noexcept {
  if (value == nullptr)
    return invalid();
  if (channel == nullptr)
    return parkNilChannel(true, blocking);
  return status(channel->send(value, blocking));
}

extern "C" std::int32_t lions_rt_v3_channel_try_send(lions::runtime::Channel *channel,
                                                      const void *value) noexcept {
  if (value == nullptr)
    return invalid();
  if (channel == nullptr)
    return status(lions::runtime::ChannelStatus::WouldBlock);
  return status(channel->trySend(value));
}

extern "C" std::int32_t lions_rt_v1_channel_receive(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::ReceiveFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV1 ||
      frame->frame_size != sizeof(channelabi::ReceiveFrameV1) || frame->value == nullptr ||
      frame->received == nullptr || !reservedZero(frame->reserved)) {
    return invalid();
  }
  if (frame->channel == nullptr)
    return parkNilChannel(false, frame->blocking);
  return status(frame->channel->receive(frame->value, *frame->received, frame->blocking));
}

extern "C" std::int32_t lions_rt_v1_channel_close(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::CloseFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV1 ||
      frame->frame_size != sizeof(channelabi::CloseFrameV1) || frame->channel == nullptr) {
    return invalid();
  }
  return status(frame->channel->close());
}

namespace {

std::int32_t selectChannels(const lions::runtime::channelabi::SelectCaseV1 *cases,
                            std::uintptr_t case_count, std::uintptr_t *chosen,
                            bool has_default,
                            lions::runtime::Scheduler *requested_scheduler) noexcept {
  using namespace lions::runtime;
  if (chosen == nullptr || case_count > 65536U || (case_count != 0 && cases == nullptr))
    return invalid();
  *chosen = std::numeric_limits<std::uintptr_t>::max();

  Scheduler *current = Scheduler::current();
  if (current == nullptr || (requested_scheduler != nullptr && requested_scheduler != current) ||
      current->currentGoroutineId() == 0)
    return invalid();

  constexpr std::size_t kInlineSelectCases = 8;
  const bool use_inline_cases = case_count <= kInlineSelectCases;
  if (case_count != 0 && use_inline_cases) {
    const ChannelStatus ready = Channel::trySelectWire(
        *current, cases, static_cast<std::size_t>(case_count), *chosen);
    if (ready != ChannelStatus::WouldBlock)
      return status(ready);
  }
  using InlineCaseStorage =
      std::aligned_storage_t<sizeof(ChannelSelectCase), alignof(ChannelSelectCase)>;
  std::array<InlineCaseStorage, kInlineSelectCases> inline_case_storage;
  auto *inline_cases = reinterpret_cast<ChannelSelectCase *>(inline_case_storage.data());
  std::size_t inline_case_count = 0;
  std::vector<ChannelSelectCase> active_cases;
  try {
    if (!use_inline_cases)
      active_cases.reserve(static_cast<std::size_t>(case_count));
    for (std::uintptr_t index = 0; index < case_count; ++index) {
      const channelabi::SelectCaseV1 &source = cases[index];
      const bool send = source.operation == channelabi::SelectOperationV1::Send;
      const bool receive = source.operation == channelabi::SelectOperationV1::Receive;
      if ((!send && !receive) || !reservedZero(source.reserved) ||
          (send && source.send_value == nullptr) || (receive && source.receive_value == nullptr)) {
        return invalid();
      }
      if (source.channel == nullptr)
        continue;
      ChannelSelectCase destination;
      destination.channel = source.channel;
      destination.operation = send ? ChannelOperation::Send : ChannelOperation::Receive;
      destination.send_value = source.send_value;
      destination.receive_value = source.receive_value;
      destination.receive_ok = source.receive_ok;
      destination.source_index = index;
      if (use_inline_cases) {
        ::new (static_cast<void *>(&inline_cases[inline_case_count++]))
            ChannelSelectCase(destination);
      } else {
        active_cases.push_back(destination);
      }
    }
  } catch (const std::bad_alloc &) {
    return status(ChannelStatus::AllocationFailure);
  }

  const std::size_t active_case_count = use_inline_cases ? inline_case_count : active_cases.size();
  if (active_case_count == 0) {
    if (has_default)
      return status(ChannelStatus::WouldBlock);
    return parkNilSelect(*current);
  }

  static_assert(sizeof(std::size_t) == sizeof(std::uintptr_t));
  ChannelSelectCase *active_case_data =
      use_inline_cases ? inline_cases : active_cases.data();
  const ChannelStatus result = Channel::select(*current, active_case_data, active_case_count,
                                               has_default, *chosen);
  return status(result);
}

} // namespace

extern "C" std::int32_t lions_rt_v1_channel_select(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<channelabi::SelectFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != channelabi::abiVersionV1 ||
      frame->frame_size != sizeof(channelabi::SelectFrameV1) || !reservedZero(frame->reserved)) {
    return invalid();
  }
  return selectChannels(frame->cases, frame->case_count, frame->chosen, frame->has_default,
                        frame->scheduler);
}

extern "C" std::int32_t lions_rt_v2_channel_select(
    const lions::runtime::channelabi::SelectCaseV1 *cases, std::uintptr_t case_count,
    std::uintptr_t *chosen, bool has_default) noexcept {
  return selectChannels(cases, case_count, chosen, has_default, nullptr);
}

extern "C" std::int32_t lions_rt_v3_channel_try_select(
    const lions::runtime::channelabi::SelectCaseV1 *cases, std::uintptr_t case_count,
    std::uintptr_t *chosen) noexcept {
  using namespace lions::runtime;
  if (chosen == nullptr || case_count > 65536U || (case_count != 0 && cases == nullptr))
    return invalid();
  *chosen = std::numeric_limits<std::uintptr_t>::max();
  Scheduler *current = Scheduler::currentExecution();
  if (current == nullptr)
    return invalid();
  constexpr std::size_t kInlineSelectCases = 8;
  if (case_count == 0)
    return status(ChannelStatus::WouldBlock);
  if (case_count <= kInlineSelectCases) {
    return status(Channel::trySelectWireTrusted(
        *current, cases, static_cast<std::size_t>(case_count), *chosen));
  }
  // Large compiler-produced selects are uncommon and use the fully validated
  // path. A v3 readiness miss will immediately enter v2's locked poll/park.
  return selectChannels(cases, case_count, chosen, true, nullptr);
}
