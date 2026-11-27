// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"

#include "lions/Runtime/ChannelABI.h"
#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <limits>
#include <linux/futex.h>
#include <mutex>
#include <new>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace lions::runtime {
namespace {

class ChannelMutex final {
public:
  void lock() noexcept {
    std::uint32_t expected = 0;
    if (state_.compare_exchange_strong(expected, 1, std::memory_order_acquire,
                                       std::memory_order_relaxed))
      return;
    // Channel critical sections are deliberately short.  A bounded active
    // spin avoids entering the kernel when the peer is about to finish a
    // payload copy or queue transition, while the futex path below still
    // bounds CPU use under sustained contention.
    constexpr std::uint32_t spin_count = 64;
    for (std::uint32_t spin = 0; spin < spin_count; ++spin) {
#if defined(__x86_64__) || defined(__i386__)
      __builtin_ia32_pause();
#elif defined(__aarch64__)
      asm volatile("yield");
#endif
      if (state_.load(std::memory_order_relaxed) != 0)
        continue;
      expected = 0;
      if (state_.compare_exchange_weak(expected, 1, std::memory_order_acquire,
                                       std::memory_order_relaxed))
        return;
    }
    // Publish the contended state and acquire the lock directly when the
    // exchange observes an intervening unlock. Retrying with a 0 -> 2 CAS
    // here can strand the caller asleep on state 2 with no current owner:
    // the previous owner may already have completed its uncontended unlock
    // before this thread changed 0 to 2.
    while (state_.exchange(2, std::memory_order_acquire) != 0)
      wait();
  }

  void unlock() noexcept {
    if (state_.fetch_sub(1, std::memory_order_release) == 1)
      return;
    state_.store(0, std::memory_order_release);
    static_cast<void>(::syscall(SYS_futex, &state_, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0));
  }

  ChannelMutex() = default;
  ChannelMutex(const ChannelMutex &) = delete;
  ChannelMutex &operator=(const ChannelMutex &) = delete;

private:
  void wait() noexcept {
    static_cast<void>(::syscall(SYS_futex, &state_, FUTEX_WAIT_PRIVATE, 2, nullptr, nullptr, 0));
  }

  std::atomic<std::uint32_t> state_{0};
};

void unlockMutex(void *raw) noexcept { static_cast<ChannelMutex *>(raw)->unlock(); }

ChannelStatus fromScheduler(SchedulerStatus status) noexcept {
  switch (status) {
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

struct UnlockSet final {
  std::vector<ChannelMutex *> mutexes;
};

void unlockSet(void *raw) noexcept {
  auto *set = static_cast<UnlockSet *>(raw);
  for (auto iterator = set->mutexes.rbegin(); iterator != set->mutexes.rend(); ++iterator) {
    (*iterator)->unlock();
  }
}

} // namespace

const char *channelStatusName(ChannelStatus status) noexcept {
  switch (status) {
  case ChannelStatus::Ok:
    return "ok";
  case ChannelStatus::WouldBlock:
    return "would-block";
  case ChannelStatus::Closed:
    return "closed";
  case ChannelStatus::InvalidArgument:
    return "invalid-argument";
  case ChannelStatus::StateViolation:
    return "state-violation";
  case ChannelStatus::AllocationFailure:
    return "allocation-failure";
  }
  return "unknown";
}

class Channel::Impl final {
public:
  enum class WaitDirection : std::uint8_t { Send, Receive };

  struct PayloadStorage final {
    static constexpr std::size_t kInlineBytes = 32;

    Runtime *runtime = nullptr;
    void *managed = nullptr;
    std::uint64_t root = 0;
    bool inline_active = false;
    alignas(std::max_align_t) std::array<std::byte, kInlineBytes> inline_raw{};
    std::vector<std::byte> raw;

    PayloadStorage() = default;
    ~PayloadStorage() {
      if (runtime != nullptr && root != 0)
        Channel::unregisterPayloadRoot(*runtime, root);
    }

    PayloadStorage(const PayloadStorage &) = delete;
    PayloadStorage &operator=(const PayloadStorage &) = delete;

    [[nodiscard]] void *data() noexcept {
      if (managed != nullptr)
        return managed;
      return inline_active ? static_cast<void *>(inline_raw.data())
                           : static_cast<void *>(raw.data());
    }
    [[nodiscard]] const void *data() const noexcept {
      if (managed != nullptr)
        return managed;
      return inline_active ? static_cast<const void *>(inline_raw.data())
                           : static_cast<const void *>(raw.data());
    }
  };

  // Keep the always-present hchan shape compact enough that the opaque handle
  // and implementation share one 64-byte allocator class. Managed type
  // descriptors are naturally aligned, so the low bit can distinguish their
  // address from the byte size used by the native compatibility constructor.
  // Larger payload storage stays in the lazy ColdState/PayloadStorage path.
  static constexpr std::size_t kInlineSingleBytes = sizeof(std::uint64_t);
  static constexpr std::uint8_t kReadinessCold = 1U << 0U;
  static constexpr std::uint8_t kReadinessClosed = 1U << 1U;

  struct Waiter;

  struct SelectState final {
    std::atomic<std::size_t> chosen{std::numeric_limits<std::size_t>::max()};
    std::uint64_t node = 0;
    ChannelStatus status = ChannelStatus::StateViolation;
    bool receive_ok = false;
    std::vector<std::unique_ptr<PayloadStorage>> staging;
    std::vector<ChannelSelectCase> cases;
    std::vector<Waiter *> queued_waiters;
    void *frame_chosen = nullptr;
  };

  struct Waiter final {
    std::uint64_t node = 0;
    WaitDirection direction = WaitDirection::Receive;
    bool direct_stack_payload = false;
    void *frame_payload = nullptr;
    void *frame_received = nullptr;
    std::unique_ptr<PayloadStorage> staging;
    std::shared_ptr<SelectState> selection;
    std::size_t select_index = std::numeric_limits<std::size_t>::max();
    ChannelStatus result = ChannelStatus::StateViolation;
    bool receive_ok = false;
    bool completion_pending = false;
    Waiter *previous = nullptr;
    std::shared_ptr<Waiter> next;
    bool linked = false;
  };

  struct WaitQueue final {
    std::shared_ptr<Waiter> head;
    Waiter *tail = nullptr;
    std::size_t size = 0;

    [[nodiscard]] bool empty() const noexcept { return head == nullptr; }
  };

  struct ColdState final {
    // Buffered channels own one contiguous ring backing.  Per-message
    // PayloadStorage allocations made a buffered send/receive pair pay two
    // native allocator operations and destroyed cache locality.  Pointer-free
    // payloads use raw backing; pointer-bearing payloads use one rooted managed
    // array and retain the ordinary typed write barrier below.
    std::unique_ptr<PayloadStorage> buffer_storage;
    std::size_t buffer_head = 0;
    std::size_t buffer_count = 0;
    WaitQueue senders;
    WaitQueue receivers;
    std::vector<std::shared_ptr<Waiter>> free_waiters;
    std::uint64_t injected_payload_failures = 0;
    ChannelStatus injected_payload_failure = ChannelStatus::AllocationFailure;
  };

  Impl(Scheduler &owner, Runtime *runtime_owner, const abi::TypeDescriptor *type, std::size_t bytes,
       std::size_t slots)
      : scheduler(&owner), runtime(runtime_owner),
        element_shape(type == nullptr ? ((static_cast<std::uintptr_t>(bytes) << 1U) | 1U)
                                      : reinterpret_cast<std::uintptr_t>(type)),
        capacity(slots),
        inline_element_size(slots == 1 && bytes <= kInlineSingleBytes &&
                                    (type == nullptr || (type->pointer_bytes == 0 &&
                                                         type->alignment <= alignof(std::uint64_t)))
                                ? static_cast<std::uint8_t>(bytes)
                                : 0) {
    if (bytes == 0 || bytes > (std::numeric_limits<std::uintptr_t>::max() >> 1U) ||
        (type != nullptr && (reinterpret_cast<std::uintptr_t>(type) & 1U) != 0) ||
        (capacity != 0 && bytes > std::numeric_limits<std::size_t>::max() / capacity)) {
      current_status = ChannelStatus::InvalidArgument;
    }
  }

  [[nodiscard]] const abi::TypeDescriptor *elementType() const noexcept {
    return (element_shape & 1U) == 0 ? reinterpret_cast<const abi::TypeDescriptor *>(element_shape)
                                     : nullptr;
  }

  [[nodiscard]] std::size_t elementSize() const noexcept {
    const abi::TypeDescriptor *type = elementType();
    return type == nullptr ? static_cast<std::size_t>(element_shape >> 1U)
                           : static_cast<std::size_t>(type->size);
  }

  ChannelStatus fromRuntime(abi::Status status) const noexcept {
    if (status == abi::Status::Ok)
      return ChannelStatus::Ok;
    if (status == abi::Status::AllocationFailure)
      return ChannelStatus::AllocationFailure;
    if (status == abi::Status::InvalidArgument || status == abi::Status::InvalidDescriptor)
      return ChannelStatus::InvalidArgument;
    return ChannelStatus::StateViolation;
  }

  ColdState &ensureCold() {
    if (cold == nullptr) {
      cold = std::make_unique<ColdState>();
      readiness_hint.store(static_cast<std::uint8_t>(
                               readiness_hint.load(std::memory_order_relaxed) | kReadinessCold),
                           std::memory_order_release);
    }
    return *cold;
  }

  void setInlineBufferEngaged(bool engaged) noexcept {
    inline_single_buffer_engaged.store(engaged, std::memory_order_release);
  }

  void setClosed() noexcept {
    is_closed = true;
    readiness_hint.store(static_cast<std::uint8_t>(readiness_hint.load(std::memory_order_relaxed) |
                                                   kReadinessClosed),
                         std::memory_order_release);
  }

  [[nodiscard]] bool wireCaseMayBeReady(bool send) const noexcept {
    if (inline_element_size == 0)
      return true;
    const std::uint8_t state = readiness_hint.load(std::memory_order_acquire);
    if ((state & (kReadinessCold | kReadinessClosed)) != 0)
      return true;
    const bool buffered = inline_single_buffer_engaged.load(std::memory_order_acquire);
    return send ? !buffered : buffered;
  }

  [[nodiscard]] WaitQueue *waitQueue(WaitDirection direction) noexcept {
    if (cold == nullptr)
      return nullptr;
    return direction == WaitDirection::Send ? &cold->senders : &cold->receivers;
  }

  [[nodiscard]] const WaitQueue *waitQueue(WaitDirection direction) const noexcept {
    if (cold == nullptr)
      return nullptr;
    return direction == WaitDirection::Send ? &cold->senders : &cold->receivers;
  }

  WaitQueue &ensureWaitQueue(WaitDirection direction) {
    ColdState &state = ensureCold();
    return direction == WaitDirection::Send ? state.senders : state.receivers;
  }

  [[nodiscard]] bool waitQueueEmpty(WaitDirection direction) const noexcept {
    const WaitQueue *queue = waitQueue(direction);
    return queue == nullptr || queue->empty();
  }

  std::shared_ptr<Waiter> acquireWaiter() {
    ColdState &state = ensureCold();
    if (state.free_waiters.empty())
      return std::make_shared<Waiter>();
    std::shared_ptr<Waiter> waiter = std::move(state.free_waiters.back());
    state.free_waiters.pop_back();
    waiter->node = 0;
    waiter->direction = WaitDirection::Receive;
    waiter->direct_stack_payload = false;
    waiter->frame_payload = nullptr;
    waiter->frame_received = nullptr;
    waiter->selection.reset();
    waiter->select_index = std::numeric_limits<std::size_t>::max();
    waiter->result = ChannelStatus::StateViolation;
    waiter->receive_ok = false;
    waiter->completion_pending = false;
    waiter->previous = nullptr;
    waiter->next.reset();
    waiter->linked = false;
    return waiter;
  }

  void recycleWaiterLocked(std::shared_ptr<Waiter> waiter) noexcept {
    if (waiter == nullptr || waiter.use_count() != 1 || waiter->linked ||
        waiter->selection != nullptr || cold == nullptr)
      return;
    waiter->frame_payload = nullptr;
    waiter->frame_received = nullptr;
    // A recycled waiter may own managed, root-registered staging storage.
    // Keeping it in the free-list would retain the last payload until the
    // channel itself is destroyed and makes failure/cancellation paths appear
    // live to the collector.  The waiter shell is cheap to retain; its rooted
    // payload is not.
    waiter->staging.reset();
    waiter->next.reset();
    try {
      cold->free_waiters.push_back(std::move(waiter));
    } catch (const std::bad_alloc &) {
      // Recycling is an optimization; dropping the last owner is valid.
    }
  }

  [[nodiscard]] std::size_t waitQueueSize(WaitDirection direction) const noexcept {
    const WaitQueue *queue = waitQueue(direction);
    return queue == nullptr ? 0 : queue->size;
  }

  void pushWaiter(WaitDirection direction, const std::shared_ptr<Waiter> &waiter) {
    WaitQueue &queue = ensureWaitQueue(direction);
    waiter->previous = queue.tail;
    waiter->next.reset();
    waiter->linked = true;
    if (queue.tail == nullptr)
      queue.head = waiter;
    else
      queue.tail->next = waiter;
    queue.tail = waiter.get();
    ++queue.size;
  }

  void removeWaiter(WaitDirection direction, Waiter &waiter) noexcept {
    if (!waiter.linked)
      return;
    WaitQueue *queue = waitQueue(direction);
    if (queue == nullptr)
      return;
    auto &owner = waiter.previous == nullptr ? queue->head : waiter.previous->next;
    auto keepalive = std::move(owner);
    owner = std::move(waiter.next);
    if (owner != nullptr)
      owner->previous = waiter.previous;
    else
      queue->tail = waiter.previous;
    waiter.previous = nullptr;
    waiter.linked = false;
    --queue->size;
  }

  void popWaiterFront(WaitDirection direction) noexcept {
    WaitQueue *queue = waitQueue(direction);
    if (queue != nullptr && queue->head != nullptr)
      removeWaiter(direction, *queue->head);
  }

  void removeWaitNode(std::uint64_t node) noexcept {
    if (cold == nullptr)
      return;
    const auto remove_node = [this, node](WaitDirection direction, WaitQueue &queue) {
      std::shared_ptr<Waiter> waiter = queue.head;
      while (waiter != nullptr) {
        std::shared_ptr<Waiter> next = waiter->next;
        if (waiter->node == node)
          removeWaiter(direction, *waiter);
        waiter = std::move(next);
      }
    };
    remove_node(WaitDirection::Send, cold->senders);
    remove_node(WaitDirection::Receive, cold->receivers);
  }

  [[nodiscard]] bool consumeInjectedPayloadFailure(ChannelStatus &failure) noexcept {
    if (cold == nullptr || cold->injected_payload_failures == 0)
      return false;
    --cold->injected_payload_failures;
    failure = cold->injected_payload_failure;
    return true;
  }

  ChannelStatus initializePayload(PayloadStorage &storage, const void *source) noexcept {
    ChannelStatus injected = ChannelStatus::Ok;
    if (consumeInjectedPayloadFailure(injected))
      return injected;
    try {
      const abi::TypeDescriptor *type = elementType();
      const std::size_t bytes = elementSize();
      storage.runtime = runtime;
      const bool requires_managed_storage =
          runtime != nullptr && type != nullptr &&
          (type->pointer_bytes != 0 || type->alignment > alignof(std::max_align_t));
      if (!requires_managed_storage) {
        storage.inline_active = bytes <= PayloadStorage::kInlineBytes;
        if (!storage.inline_active)
          storage.raw.resize(bytes);
      }
    } catch (const std::bad_alloc &) {
      return ChannelStatus::AllocationFailure;
    }
    if (runtime != nullptr && !storage.inline_active && storage.raw.empty()) {
      const abi::TypeDescriptor *type = elementType();
      if (type == nullptr)
        return ChannelStatus::StateViolation;
      abi::Status status = runtime->allocate(*type, 1, storage.managed);
      if (status != abi::Status::Ok)
        return fromRuntime(status);
      status = Channel::registerPayloadRoot(*runtime, &storage.managed, storage.root);
      if (status != abi::Status::Ok)
        return fromRuntime(status);
    }
    if (source != nullptr) {
      const ChannelStatus copied = copyPayload(storage.data(), source);
      if (copied != ChannelStatus::Ok)
        return copied;
    }
    return ChannelStatus::Ok;
  }

  ChannelStatus makePayload(const void *source, std::unique_ptr<PayloadStorage> &result) noexcept {
    result.reset();
    std::unique_ptr<PayloadStorage> storage;
    try {
      storage = std::make_unique<PayloadStorage>();
    } catch (const std::bad_alloc &) {
      return ChannelStatus::AllocationFailure;
    }
    const ChannelStatus initialized = initializePayload(*storage, source);
    if (initialized != ChannelStatus::Ok)
      return initialized;
    result = std::move(storage);
    return ChannelStatus::Ok;
  }

  [[nodiscard]] std::size_t bufferSize() const noexcept {
    return inline_element_size != 0 ? static_cast<std::size_t>(inline_single_buffer_engaged.load(
                                          std::memory_order_relaxed))
                                    : (cold == nullptr ? 0 : cold->buffer_count);
  }

  [[nodiscard]] bool bufferEmpty() const noexcept { return bufferSize() == 0; }

  [[nodiscard]] void *bufferFrontData() noexcept {
    if (inline_element_size != 0)
      return inline_single_buffer_engaged.load(std::memory_order_relaxed)
                 ? static_cast<void *>(inline_single_buffer_raw.data())
                 : nullptr;
    if (cold == nullptr || cold->buffer_count == 0 || cold->buffer_storage == nullptr)
      return nullptr;
    return static_cast<std::byte *>(cold->buffer_storage->data()) +
           cold->buffer_head * elementSize();
  }

  void popBufferFront() noexcept {
    if (inline_element_size != 0)
      setInlineBufferEngaged(false);
    else if (cold != nullptr && cold->buffer_count != 0 && cold->buffer_storage != nullptr) {
      const abi::TypeDescriptor *type = elementType();
      if (runtime != nullptr && type != nullptr && type->pointer_bytes != 0) {
        void *const slot = static_cast<std::byte *>(cold->buffer_storage->data()) +
                           cold->buffer_head * elementSize();
        // The backing object is rooted for its whole lifetime, so clearing a
        // dequeued slot needs the GC barrier but no transient external root.
        static_cast<void>(runtime->zero(*type, slot));
      }
      if (++cold->buffer_head == capacity)
        cold->buffer_head = 0;
      --cold->buffer_count;
      if (cold->buffer_count == 0)
        cold->buffer_head = 0;
    }
  }

  // Capacity-one pointer-free channels use an inline scalar ready path. When
  // no cold state exists there cannot be a
  // queued sender/receiver or an injected copy failure, so the buffered
  // operation is complete after one scalar copy.  Keep this small hchan-like
  // path ahead of the waiter machinery; callers still fall back to the full
  // path when a blocking operation has to park.
  static void copyInlineBytes(void *destination, const void *source, std::uint8_t bytes) noexcept {
    switch (bytes) {
    case 1:
      std::memcpy(destination, source, 1);
      return;
    case 2:
      std::memcpy(destination, source, 2);
      return;
    case 3:
      std::memcpy(destination, source, 3);
      return;
    case 4:
      std::memcpy(destination, source, 4);
      return;
    case 5:
      std::memcpy(destination, source, 5);
      return;
    case 6:
      std::memcpy(destination, source, 6);
      return;
    case 7:
      std::memcpy(destination, source, 7);
      return;
    case 8:
      std::memcpy(destination, source, 8);
      return;
    default:
      return;
    }
  }

  static void zeroInlineBytes(void *destination, std::uint8_t bytes) noexcept {
    switch (bytes) {
    case 1:
      std::memset(destination, 0, 1);
      return;
    case 2:
      std::memset(destination, 0, 2);
      return;
    case 3:
      std::memset(destination, 0, 3);
      return;
    case 4:
      std::memset(destination, 0, 4);
      return;
    case 5:
      std::memset(destination, 0, 5);
      return;
    case 6:
      std::memset(destination, 0, 6);
      return;
    case 7:
      std::memset(destination, 0, 7);
      return;
    case 8:
      std::memset(destination, 0, 8);
      return;
    default:
      return;
    }
  }

  bool tryInlineSendLocked(const void *source, ChannelStatus &result) noexcept {
    if (inline_element_size == 0 || cold != nullptr)
      return false;
    if (is_closed) {
      result = ChannelStatus::Closed;
      return true;
    }
    if (inline_single_buffer_engaged.load(std::memory_order_relaxed)) {
      result = ChannelStatus::WouldBlock;
      return true;
    }
    copyInlineBytes(inline_single_buffer_raw.data(), source, inline_element_size);
    setInlineBufferEngaged(true);
    result = ChannelStatus::Ok;
    return true;
  }

  bool tryInlineReceiveLocked(void *destination, ChannelStatus &result, bool &received) noexcept {
    if (inline_element_size == 0 || cold != nullptr)
      return false;
    received = false;
    if (inline_single_buffer_engaged.load(std::memory_order_relaxed)) {
      copyInlineBytes(destination, inline_single_buffer_raw.data(), inline_element_size);
      setInlineBufferEngaged(false);
      received = true;
      result = ChannelStatus::Ok;
      return true;
    }
    if (is_closed) {
      zeroInlineBytes(destination, inline_element_size);
      result = ChannelStatus::Ok;
      return true;
    }
    result = ChannelStatus::WouldBlock;
    return true;
  }

  ChannelStatus pushBuffered(const void *source) noexcept {
    if (inline_element_size != 0) {
      ChannelStatus injected = ChannelStatus::Ok;
      if (consumeInjectedPayloadFailure(injected))
        return injected;
      copyInlineBytes(inline_single_buffer_raw.data(), source, inline_element_size);
      setInlineBufferEngaged(true);
      return ChannelStatus::Ok;
    }
    try {
      ChannelStatus injected = ChannelStatus::Ok;
      if (consumeInjectedPayloadFailure(injected))
        return injected;
      ColdState &state = ensureCold();
      if (state.buffer_storage == nullptr) {
        auto storage = std::make_unique<PayloadStorage>();
        storage->runtime = runtime;
        const abi::TypeDescriptor *type = elementType();
        if (runtime != nullptr && type != nullptr &&
            (type->pointer_bytes != 0 || type->alignment > alignof(std::max_align_t))) {
          const abi::Status allocated = runtime->allocate(*type, capacity, storage->managed);
          if (allocated != abi::Status::Ok)
            return fromRuntime(allocated);
          const abi::Status rooted =
              Channel::registerPayloadRoot(*runtime, &storage->managed, storage->root);
          if (rooted != abi::Status::Ok)
            return fromRuntime(rooted);
        } else {
          storage->raw.resize(elementSize() * capacity);
        }
        state.buffer_storage = std::move(storage);
      }
      if (state.buffer_count >= capacity)
        return ChannelStatus::StateViolation;
      const std::size_t slots_to_end = capacity - state.buffer_head;
      const std::size_t tail = state.buffer_count < slots_to_end
                                   ? state.buffer_head + state.buffer_count
                                   : state.buffer_count - slots_to_end;
      void *const destination =
          static_cast<std::byte *>(state.buffer_storage->data()) + tail * elementSize();
      const abi::TypeDescriptor *type = elementType();
      const ChannelStatus copied =
          runtime != nullptr && type != nullptr && type->pointer_bytes != 0
              ? fromRuntime(runtime->typedCopy(*type, destination, source))
              : (std::memcpy(destination, source, elementSize()), ChannelStatus::Ok);
      if (copied != ChannelStatus::Ok)
        return copied;
      ++state.buffer_count;
      return ChannelStatus::Ok;
    } catch (const std::bad_alloc &) {
      return ChannelStatus::AllocationFailure;
    }
  }

  ChannelStatus copyPayload(void *destination, const void *source) noexcept {
    const abi::TypeDescriptor *type = elementType();
    if (runtime == nullptr || type == nullptr || type->pointer_bytes == 0) {
      std::memcpy(destination, source, elementSize());
      return ChannelStatus::Ok;
    }
    return fromRuntime(runtime->writeChannelPayload(*type, destination, source));
  }

  ChannelStatus zeroPayload(void *destination) noexcept {
    const abi::TypeDescriptor *type = elementType();
    if (runtime == nullptr || type == nullptr || type->pointer_bytes == 0) {
      std::memset(destination, 0, elementSize());
      return ChannelStatus::Ok;
    }
    return fromRuntime(runtime->writeChannelPayload(*type, destination, nullptr));
  }

  bool currentStackPayload(const void *pointer) const noexcept {
    return scheduler != nullptr && scheduler->currentStackContains(pointer);
  }

  void *payload(Waiter &waiter) noexcept {
    if (waiter.selection != nullptr && waiter.select_index < waiter.selection->staging.size()) {
      const auto &storage = waiter.selection->staging[waiter.select_index];
      return storage == nullptr ? nullptr : storage->data();
    }
    if (!waiter.direct_stack_payload)
      return waiter.staging == nullptr ? nullptr : waiter.staging->data();
    // prepareWaitCurrentFrameRoots registers this stable waiter field with the
    // G stack, so parked stack relocation updates it in place.  Reading it
    // here avoids a scheduler-lock round trip for every rendezvous.
    return waiter.frame_payload;
  }

  bool claimSelect(Waiter &waiter) noexcept {
    if (waiter.selection == nullptr) {
      return true;
    }
    const std::size_t chosen = waiter.selection->chosen.load(std::memory_order_acquire);
    if (chosen == waiter.select_index)
      return true;
    if (chosen != std::numeric_limits<std::size_t>::max())
      return false;
    std::size_t expected = std::numeric_limits<std::size_t>::max();
    return waiter.selection->chosen.compare_exchange_strong(
        expected, waiter.select_index, std::memory_order_acq_rel, std::memory_order_acquire);
  }

  Waiter *frontViable(WaitDirection direction) noexcept {
    WaitQueue *queue = waitQueue(direction);
    if (queue == nullptr)
      return {};
    // The queue owns this waiter until the caller removes it under the lock.
    while (Waiter *waiter = queue->head.get()) {
      if (claimSelect(*waiter)) {
        return waiter;
      }
      popWaiterFront(direction);
    }
    return {};
  }

  ChannelStatus completeWaiter(Waiter &waiter, ChannelStatus result, bool receive_ok) noexcept {
    if (!waiter.completion_pending) {
      waiter.result = result;
      waiter.receive_ok = receive_ok;
      waiter.completion_pending = true;
      if (waiter.selection != nullptr) {
        waiter.selection->status = result;
        waiter.selection->receive_ok = receive_ok;
      }
    }
    // The scheduler remembers the P on which the waiter parked and uses its
    // runnext slot.  This avoids a global enqueue without collapsing a
    // producer/consumer topology onto whichever P happened to wake the peer.
    const ChannelStatus woken = fromScheduler(scheduler->wake(waiter.node));
    if (woken == ChannelStatus::Ok)
      return ChannelStatus::Ok;
    // A claimed waiter must not depend on an unrelated future channel
    // operation to retry its wake.  cancelWait uses the same committed-node
    // transition and makes the goroutine runnable while the waiter retains the
    // already-published semantic result above.
    const ChannelStatus cancelled = fromScheduler(scheduler->cancelWait(waiter.node));
    return cancelled == ChannelStatus::Ok ? ChannelStatus::Ok : woken;
  }

  ChannelStatus retryPending(Waiter &waiter) noexcept {
    if (!waiter.completion_pending)
      return ChannelStatus::StateViolation;
    return completeWaiter(waiter, waiter.result, waiter.receive_ok);
  }

  ChannelStatus sendLocked(const void *value, bool nonblocking,
                           std::shared_ptr<Waiter> &parked) noexcept {
    if (is_closed) {
      return ChannelStatus::Closed;
    }
    while (Waiter *receiver = frontViable(WaitDirection::Receive)) {
      if (receiver->completion_pending) {
        const ChannelStatus retried = retryPending(*receiver);
        if (retried != ChannelStatus::Ok)
          return retried;
        popWaiterFront(WaitDirection::Receive);
        continue;
      }
      void *destination = payload(*receiver);
      const ChannelStatus copied =
          destination == nullptr ? ChannelStatus::StateViolation : copyPayload(destination, value);
      const ChannelStatus wake_status =
          completeWaiter(*receiver, copied, copied == ChannelStatus::Ok);
      if (wake_status == ChannelStatus::Ok)
        popWaiterFront(WaitDirection::Receive);
      return copied == ChannelStatus::Ok ? wake_status : copied;
    }
    if (bufferSize() < capacity)
      return pushBuffered(value);
    if (nonblocking) {
      return ChannelStatus::WouldBlock;
    }
    try {
      parked = acquireWaiter();
      parked->direction = WaitDirection::Send;
      parked->direct_stack_payload = runtime == nullptr && currentStackPayload(value);
      parked->frame_payload = parked->direct_stack_payload ? const_cast<void *>(value) : nullptr;
      if (!parked->direct_stack_payload) {
        const ChannelStatus stored = makePayload(value, parked->staging);
        if (stored != ChannelStatus::Ok)
          return stored;
      }
    } catch (const std::bad_alloc &) {
      return ChannelStatus::AllocationFailure;
    }
    void **frame_root = parked->direct_stack_payload ? &parked->frame_payload : nullptr;
    const SchedulerStatus prepared =
        parked->direct_stack_payload
            ? scheduler->prepareWaitCurrentFrameRoots(schedabi::WaitReason::ChannelSend,
                                                      schedabi::WaitKind::ChannelSend, &frame_root,
                                                      1, false, parked->node)
            : scheduler->prepareWaitCurrent(schedabi::WaitReason::ChannelSend,
                                            schedabi::WaitKind::ChannelSend, nullptr, 0, false,
                                            parked->node);
    if (prepared != SchedulerStatus::Ok) {
      recycleWaiterLocked(std::move(parked));
      return fromScheduler(prepared);
    }
    try {
      pushWaiter(WaitDirection::Send, parked);
    } catch (const std::bad_alloc &) {
      (void)scheduler->cancelWait(parked->node);
      recycleWaiterLocked(std::move(parked));
      return ChannelStatus::AllocationFailure;
    }
    return ChannelStatus::WouldBlock;
  }

  ChannelStatus receiveLocked(void *value, bool nonblocking, std::shared_ptr<Waiter> &parked,
                              bool &received) noexcept {
    received = false;
    if (!bufferEmpty()) {
      void *front = bufferFrontData();
      const ChannelStatus copied =
          front == nullptr ? ChannelStatus::StateViolation : copyPayload(value, front);
      if (copied != ChannelStatus::Ok)
        return copied;
      popBufferFront();
      received = true;
      while (Waiter *sender = frontViable(WaitDirection::Send)) {
        if (sender->completion_pending) {
          const ChannelStatus retried = retryPending(*sender);
          if (retried != ChannelStatus::Ok)
            return retried;
          popWaiterFront(WaitDirection::Send);
          continue;
        }
        void *source = payload(*sender);
        ChannelStatus sender_result =
            source == nullptr ? ChannelStatus::StateViolation : ChannelStatus::Ok;
        if (capacity != 0 && sender_result == ChannelStatus::Ok)
          sender_result = pushBuffered(source);
        const ChannelStatus wake_status = completeWaiter(*sender, sender_result, false);
        if (wake_status == ChannelStatus::Ok)
          popWaiterFront(WaitDirection::Send);
        if (sender_result != ChannelStatus::Ok)
          return sender_result;
        return wake_status;
      }
      return ChannelStatus::Ok;
    }
    while (Waiter *sender = frontViable(WaitDirection::Send)) {
      if (sender->completion_pending) {
        const ChannelStatus retried = retryPending(*sender);
        if (retried != ChannelStatus::Ok)
          return retried;
        popWaiterFront(WaitDirection::Send);
        continue;
      }
      void *source = payload(*sender);
      const ChannelStatus copied =
          source == nullptr ? ChannelStatus::StateViolation : copyPayload(value, source);
      const ChannelStatus wake_status = completeWaiter(*sender, copied, false);
      if (wake_status == ChannelStatus::Ok)
        popWaiterFront(WaitDirection::Send);
      received = copied == ChannelStatus::Ok;
      return copied == ChannelStatus::Ok ? wake_status : copied;
    }
    if (is_closed) {
      return zeroPayload(value);
    }
    if (nonblocking) {
      return ChannelStatus::WouldBlock;
    }
    try {
      parked = acquireWaiter();
      parked->direction = WaitDirection::Receive;
      parked->direct_stack_payload = runtime == nullptr && currentStackPayload(value);
      if (parked->direct_stack_payload)
        parked->frame_payload = value;
      if (runtime != nullptr) {
        parked->frame_payload = currentStackPayload(value) ? value : nullptr;
        parked->frame_received = currentStackPayload(&received) ? &received : nullptr;
      }
      if (!parked->direct_stack_payload) {
        const ChannelStatus stored = makePayload(nullptr, parked->staging);
        if (stored != ChannelStatus::Ok)
          return stored;
      }
    } catch (const std::bad_alloc &) {
      return ChannelStatus::AllocationFailure;
    }
    void *stack_slot = parked->direct_stack_payload ? value : nullptr;
    std::array<void **, 2> frame_roots{};
    std::size_t frame_root_count = 0;
    if (parked->frame_payload != nullptr)
      frame_roots[frame_root_count++] = &parked->frame_payload;
    if (parked->frame_received != nullptr)
      frame_roots[frame_root_count++] = &parked->frame_received;
    const SchedulerStatus prepared =
        frame_root_count == 0
            ? scheduler->prepareWaitCurrent(
                  schedabi::WaitReason::ChannelReceive, schedabi::WaitKind::ChannelReceive,
                  parked->direct_stack_payload ? &stack_slot : nullptr,
                  reinterpret_cast<std::uintptr_t>(stack_slot), false, parked->node)
            : scheduler->prepareWaitCurrentFrameRoots(
                  schedabi::WaitReason::ChannelReceive, schedabi::WaitKind::ChannelReceive,
                  frame_roots.data(), frame_root_count, false, parked->node);
    if (prepared != SchedulerStatus::Ok) {
      recycleWaiterLocked(std::move(parked));
      return fromScheduler(prepared);
    }
    try {
      pushWaiter(WaitDirection::Receive, parked);
    } catch (const std::bad_alloc &) {
      (void)scheduler->cancelWait(parked->node);
      recycleWaiterLocked(std::move(parked));
      return ChannelStatus::AllocationFailure;
    }
    return ChannelStatus::WouldBlock;
  }

  ChannelStatus pollSelectCaseLocked(const ChannelSelectCase &select_case,
                                     bool &received) noexcept {
    std::shared_ptr<Waiter> unused;
    ChannelStatus result = ChannelStatus::WouldBlock;
    if (select_case.operation == ChannelOperation::Send) {
      if (!tryInlineSendLocked(select_case.send_value, result))
        result = sendLocked(select_case.send_value, true, unused);
      return result;
    }
    if (!tryInlineReceiveLocked(select_case.receive_value, result, received))
      result = receiveLocked(select_case.receive_value, true, unused, received);
    return result;
  }

  __attribute__((always_inline)) ChannelStatus
  pollSelectWireCaseLocked(const channelabi::SelectCaseV1 &select_case, bool &received) noexcept {
    std::shared_ptr<Waiter> unused;
    ChannelStatus result = ChannelStatus::WouldBlock;
    if (select_case.operation == channelabi::SelectOperationV1::Send) {
      if (!tryInlineSendLocked(select_case.send_value, result))
        result = sendLocked(select_case.send_value, true, unused);
      return result;
    }
    if (!tryInlineReceiveLocked(select_case.receive_value, result, received))
      result = receiveLocked(select_case.receive_value, true, unused, received);
    return result;
  }

  Scheduler *scheduler = nullptr;
  Runtime *runtime = nullptr;
  std::uintptr_t element_shape = 1;
  std::unique_ptr<ColdState> cold;
  std::size_t capacity = 0;
  alignas(std::uint64_t) std::array<std::byte, kInlineSingleBytes> inline_single_buffer_raw{};
  mutable ChannelMutex mutex;
  ChannelStatus current_status = ChannelStatus::Ok;
  bool is_closed = false;
  // ColdState is allocated only when a channel needs a general buffer, wait
  // queue, or fault-injection state. Keeping three empty vector shells out of
  // the common capacity-one scalar channel halves its managed size class while
  // preserving lazy storage and FIFO semantics on the general path.
  std::uint8_t inline_element_size = 0;
  std::atomic<bool> inline_single_buffer_engaged{false};
  std::atomic<std::uint8_t> readiness_hint{0};
};

static_assert(alignof(Channel) == Channel::managedAllocationAlignment());
static_assert(sizeof(Channel) == Channel::managedAllocationSize());
static_assert(sizeof(Channel::Impl) == 64);
static_assert(alignof(Channel::Impl) <= Channel::managedAllocationAlignment());

Channel::Channel(Scheduler &scheduler, std::size_t element_size, std::size_t capacity) noexcept {
  ::new (static_cast<void *>(implementation_storage_.data()))
      Impl(scheduler, nullptr, nullptr, element_size, capacity);
}

Channel::Channel(Runtime &runtime, Scheduler &scheduler, const abi::TypeDescriptor &element_type,
                 std::size_t capacity) noexcept {
  ::new (static_cast<void *>(implementation_storage_.data())) Impl(
      scheduler, &runtime, &element_type, static_cast<std::size_t>(element_type.size), capacity);
}

Channel::Impl *Channel::implementation() const noexcept {
  return std::launder(
      reinterpret_cast<Impl *>(const_cast<std::byte *>(implementation_storage_.data())));
}

ChannelStatus Channel::initializeManaged(void *storage, Runtime &runtime, Scheduler &scheduler,
                                         const abi::TypeDescriptor &element_type,
                                         std::size_t capacity, Channel *&result) noexcept {
  result = nullptr;
  if (storage == nullptr)
    return ChannelStatus::InvalidArgument;
  Channel *channel = ::new (storage) Channel(runtime, scheduler, element_type, capacity);
  if (channel->status() != ChannelStatus::Ok) {
    const ChannelStatus status = channel->status();
    channel->~Channel();
    return status;
  }
  result = channel;
  return ChannelStatus::Ok;
}

ChannelStatus Channel::allocateManaged(Runtime &runtime, Scheduler &scheduler,
                                       const abi::TypeDescriptor &element_type,
                                       std::size_t capacity, Channel *&result,
                                       PointerFreeAllocationCache *allocation_cache) noexcept {
  struct Initializer final {
    Runtime *runtime = nullptr;
    Scheduler *scheduler = nullptr;
    const abi::TypeDescriptor *element_type = nullptr;
    std::size_t capacity = 0;
    Channel *channel = nullptr;
    ChannelStatus status = ChannelStatus::AllocationFailure;
  } initializer{&runtime, &scheduler, &element_type, capacity};

  const auto initialize = [](void *storage, void *raw) noexcept {
    if (storage == nullptr || raw == nullptr)
      return false;
    auto &state = *static_cast<Initializer *>(raw);
    Channel *channel = ::new (storage)
        Channel(*state.runtime, *state.scheduler, *state.element_type, state.capacity);
    state.status = channel->status();
    if (state.status != ChannelStatus::Ok) {
      channel->~Channel();
      return false;
    }
    state.channel = channel;
    return true;
  };

  result = nullptr;
  void *storage = nullptr;
  abi::Status allocated = abi::Status::AllocationFailure;
  PointerFreeAllocationCache *cache =
      allocation_cache == nullptr ? scheduler.currentAllocationCache() : allocation_cache;
  if (cache != nullptr) {
    const MemoryStatus cached = cache->tryAllocateInitialized(
        &runtime, managedAllocationSize(), managedAllocationAlignment(), 1, initialize,
        &initializer, finalizeManagedStorage, nullptr, storage);
    if (cached == MemoryStatus::Ok) {
      result = initializer.channel;
      return ChannelStatus::Ok;
    }
    if (cached == MemoryStatus::AllocationFailure)
      return initializer.status;
    allocated = runtime.allocatePointerFreeInitialized(
        *cache, managedAllocationSize(), managedAllocationAlignment(), 1, initialize, &initializer,
        finalizeManagedStorage, nullptr, storage);
  } else {
    allocated = runtime.allocatePointerFreeInitialized(
        managedAllocationSize(), managedAllocationAlignment(), 1, initialize, &initializer,
        finalizeManagedStorage, nullptr, storage);
  }
  if (allocated != abi::Status::Ok)
    return initializer.status == ChannelStatus::AllocationFailure ? ChannelStatus::AllocationFailure
                                                                  : initializer.status;
  result = initializer.channel;
  return ChannelStatus::Ok;
}

void Channel::finalizeManagedStorage(void *object, void *) noexcept {
  if (object != nullptr)
    static_cast<Channel *>(object)->~Channel();
}

Channel::~Channel() { implementation()->~Impl(); }

ChannelStatus Channel::status() const noexcept { return implementation()->current_status; }

ChannelStatus Channel::send(const void *value, bool blocking) noexcept {
  Impl *impl = implementation();
  if (value == nullptr) {
    return ChannelStatus::InvalidArgument;
  }
  impl->mutex.lock();
  ChannelStatus inline_result = ChannelStatus::WouldBlock;
  if (impl->tryInlineSendLocked(value, inline_result) &&
      (inline_result != ChannelStatus::WouldBlock || !blocking)) {
    impl->mutex.unlock();
    return inline_result;
  }
  std::shared_ptr<Impl::Waiter> waiter;
  const ChannelStatus result = impl->sendLocked(value, !blocking, waiter);
  if (result != ChannelStatus::WouldBlock || !blocking || waiter == nullptr) {
    impl->mutex.unlock();
    return result;
  }
  const SchedulerStatus parked =
      impl->scheduler->commitParkCurrent(waiter->node, unlockMutex, &impl->mutex);
  if (parked != SchedulerStatus::Ok) {
    return fromScheduler(parked);
  }
  const ChannelStatus waiter_result = waiter->result;
  impl->mutex.lock();
  impl->recycleWaiterLocked(std::move(waiter));
  impl->mutex.unlock();
  return waiter_result;
}

ChannelStatus Channel::trySend(const void *value) noexcept {
  Impl *impl = implementation();
  if (value == nullptr) {
    return ChannelStatus::InvalidArgument;
  }
  impl->mutex.lock();
  ChannelStatus result = ChannelStatus::WouldBlock;
  if (!impl->tryInlineSendLocked(value, result)) {
    std::shared_ptr<Impl::Waiter> unused;
    result = impl->sendLocked(value, true, unused);
  }
  impl->mutex.unlock();
  return result;
}

ChannelStatus Channel::receive(void *value, bool &received, bool blocking) noexcept {
  received = false;
  Impl *impl = implementation();
  if (value == nullptr) {
    return ChannelStatus::InvalidArgument;
  }
  impl->mutex.lock();
  ChannelStatus inline_result = ChannelStatus::WouldBlock;
  if (impl->tryInlineReceiveLocked(value, inline_result, received) &&
      (inline_result != ChannelStatus::WouldBlock || !blocking)) {
    impl->mutex.unlock();
    return inline_result;
  }
  std::shared_ptr<Impl::Waiter> waiter;
  const ChannelStatus result = impl->receiveLocked(value, !blocking, waiter, received);
  if (result != ChannelStatus::WouldBlock || !blocking || waiter == nullptr) {
    impl->mutex.unlock();
    return result;
  }
  const SchedulerStatus parked =
      impl->scheduler->commitParkCurrent(waiter->node, unlockMutex, &impl->mutex);
  if (parked != SchedulerStatus::Ok) {
    return fromScheduler(parked);
  }
  if (!waiter->direct_stack_payload && waiter->result == ChannelStatus::Ok) {
    void *destination = waiter->frame_payload == nullptr ? value : waiter->frame_payload;
    const ChannelStatus copied = impl->copyPayload(destination, waiter->staging->data());
    if (copied != ChannelStatus::Ok)
      return copied;
  }
  auto *received_slot =
      waiter->frame_received == nullptr ? &received : static_cast<bool *>(waiter->frame_received);
  *received_slot = waiter->receive_ok;
  const ChannelStatus waiter_result = waiter->result;
  impl->mutex.lock();
  impl->recycleWaiterLocked(std::move(waiter));
  impl->mutex.unlock();
  return waiter_result;
}

ChannelStatus Channel::close() noexcept {
  Impl *impl = implementation();
  std::lock_guard<ChannelMutex> lock(impl->mutex);
  const bool was_closed = impl->is_closed;
  if (was_closed && impl->waitQueueEmpty(Impl::WaitDirection::Receive) &&
      impl->waitQueueEmpty(Impl::WaitDirection::Send)) {
    return ChannelStatus::Closed;
  }
  impl->setClosed();
  ChannelStatus first_error = ChannelStatus::Ok;
  while (Impl::Waiter *receiver = impl->frontViable(Impl::WaitDirection::Receive)) {
    if (receiver->completion_pending) {
      const ChannelStatus retried = impl->retryPending(*receiver);
      if (retried != ChannelStatus::Ok)
        return first_error == ChannelStatus::Ok ? retried : first_error;
      impl->popWaiterFront(Impl::WaitDirection::Receive);
      continue;
    }
    void *destination = impl->payload(*receiver);
    const ChannelStatus zeroed =
        destination == nullptr ? ChannelStatus::StateViolation : impl->zeroPayload(destination);
    const ChannelStatus status = impl->completeWaiter(*receiver, zeroed, false);
    if (status != ChannelStatus::Ok)
      return first_error == ChannelStatus::Ok ? status : first_error;
    impl->popWaiterFront(Impl::WaitDirection::Receive);
    if (zeroed != ChannelStatus::Ok && first_error == ChannelStatus::Ok)
      first_error = zeroed;
  }
  while (Impl::Waiter *sender = impl->frontViable(Impl::WaitDirection::Send)) {
    const ChannelStatus status = sender->completion_pending
                                     ? impl->retryPending(*sender)
                                     : impl->completeWaiter(*sender, ChannelStatus::Closed, false);
    if (status != ChannelStatus::Ok)
      return first_error == ChannelStatus::Ok ? status : first_error;
    impl->popWaiterFront(Impl::WaitDirection::Send);
  }
  if (first_error != ChannelStatus::Ok)
    return first_error;
  return was_closed ? ChannelStatus::Closed : ChannelStatus::Ok;
}

bool Channel::closed() const noexcept {
  Impl *impl = implementation();
  std::lock_guard<ChannelMutex> lock(impl->mutex);
  return impl->is_closed;
}

std::size_t Channel::size() const noexcept {
  Impl *impl = implementation();
  std::lock_guard<ChannelMutex> lock(impl->mutex);
  return impl->bufferSize();
}

std::size_t Channel::capacity() const noexcept { return implementation()->capacity; }

std::size_t Channel::waitingSenders() const noexcept {
  Impl *impl = implementation();
  std::lock_guard<ChannelMutex> lock(impl->mutex);
  return impl->waitQueueSize(Impl::WaitDirection::Send);
}

std::size_t Channel::waitingReceivers() const noexcept {
  Impl *impl = implementation();
  std::lock_guard<ChannelMutex> lock(impl->mutex);
  return impl->waitQueueSize(Impl::WaitDirection::Receive);
}

ChannelStatus Channel::injectPayloadStorageFailureForTesting(ChannelStatus failure,
                                                             std::uint64_t count) noexcept {
  Impl *impl = implementation();
  if (count == 0 ||
      (failure != ChannelStatus::AllocationFailure && failure != ChannelStatus::InvalidArgument &&
       failure != ChannelStatus::StateViolation)) {
    return ChannelStatus::InvalidArgument;
  }
  std::lock_guard<ChannelMutex> lock(impl->mutex);
  try {
    Impl::ColdState &cold = impl->ensureCold();
    cold.injected_payload_failure = failure;
    cold.injected_payload_failures = count;
    return ChannelStatus::Ok;
  } catch (const std::bad_alloc &) {
    return ChannelStatus::AllocationFailure;
  }
}

ChannelStatus Channel::trySelectWire(Scheduler &scheduler, const channelabi::SelectCaseV1 *cases,
                                     std::size_t case_count, std::size_t &chosen) noexcept {
  chosen = std::numeric_limits<std::size_t>::max();
  constexpr std::size_t kInlineSelectCases = 8;
  if (cases == nullptr || case_count == 0 || case_count > kInlineSelectCases ||
      scheduler.currentGoroutineId() == 0)
    return ChannelStatus::InvalidArgument;

  std::array<std::size_t, kInlineSelectCases> poll_order{};
  std::size_t active_count = 0;
  for (std::size_t index = 0; index < case_count; ++index) {
    const channelabi::SelectCaseV1 &source = cases[index];
    bool reserved_zero = true;
    for (const std::uint8_t byte : source.reserved)
      reserved_zero = reserved_zero && byte == 0;
    const bool send = source.operation == channelabi::SelectOperationV1::Send;
    const bool receive = source.operation == channelabi::SelectOperationV1::Receive;
    if ((!send && !receive) || !reserved_zero || (send && source.send_value == nullptr) ||
        (receive && source.receive_value == nullptr))
      return ChannelStatus::InvalidArgument;
    if (source.channel == nullptr)
      continue;
    Impl *impl = source.channel->implementation();
    if (impl->scheduler != &scheduler)
      return ChannelStatus::InvalidArgument;
    poll_order[active_count++] = index;
  }
  if (active_count == 0)
    return ChannelStatus::WouldBlock;
  for (std::size_t remaining = active_count; remaining > 1; --remaining) {
    const std::size_t selected = scheduler.randomIndex(remaining);
    std::swap(poll_order[remaining - 1], poll_order[selected]);
  }
  for (std::size_t order = 0; order < active_count; ++order) {
    const std::size_t index = poll_order[order];
    const channelabi::SelectCaseV1 &source = cases[index];
    Impl &channel = *source.channel->implementation();
    if (!channel.wireCaseMayBeReady(source.operation == channelabi::SelectOperationV1::Send))
      continue;
    channel.mutex.lock();
    bool received = false;
    const ChannelStatus result = channel.pollSelectWireCaseLocked(source, received);
    channel.mutex.unlock();
    if (result == ChannelStatus::WouldBlock)
      continue;
    chosen = index;
    if (result == ChannelStatus::Ok && source.operation == channelabi::SelectOperationV1::Receive &&
        source.receive_ok != nullptr)
      *source.receive_ok = received;
    return result;
  }
  return ChannelStatus::WouldBlock;
}

ChannelStatus Channel::trySelectWireTrusted(Scheduler &scheduler,
                                            const channelabi::SelectCaseV1 *cases,
                                            std::size_t case_count, std::size_t &chosen) noexcept {
  chosen = std::numeric_limits<std::size_t>::max();
  constexpr std::size_t kInlineSelectCases = 8;
  if (cases == nullptr || case_count == 0 || case_count > kInlineSelectCases)
    return ChannelStatus::InvalidArgument;

  std::array<std::size_t, kInlineSelectCases> poll_order;
  std::size_t active_count = 0;
  for (std::size_t index = 0; index < case_count; ++index) {
    if (cases[index].channel != nullptr)
      poll_order[active_count++] = index;
  }
  if (active_count == 0)
    return ChannelStatus::WouldBlock;
  for (std::size_t remaining = active_count; remaining > 1; --remaining) {
    const std::size_t selected = scheduler.randomIndex(remaining);
    std::swap(poll_order[remaining - 1], poll_order[selected]);
  }
  for (std::size_t order = 0; order < active_count; ++order) {
    const std::size_t index = poll_order[order];
    const channelabi::SelectCaseV1 &source = cases[index];
    Impl &channel = *source.channel->implementation();
    if (!channel.wireCaseMayBeReady(source.operation == channelabi::SelectOperationV1::Send))
      continue;
    channel.mutex.lock();
    bool received = false;
    const ChannelStatus result = channel.pollSelectWireCaseLocked(source, received);
    channel.mutex.unlock();
    if (result == ChannelStatus::WouldBlock)
      continue;
    chosen = index;
    if (result == ChannelStatus::Ok && source.operation == channelabi::SelectOperationV1::Receive &&
        source.receive_ok != nullptr)
      *source.receive_ok = received;
    return result;
  }
  return ChannelStatus::WouldBlock;
}

ChannelStatus Channel::select(Scheduler &scheduler, ChannelSelectCase *cases,
                              std::size_t case_count, bool has_default,
                              std::size_t &chosen) noexcept {
  chosen = std::numeric_limits<std::size_t>::max();
  if (cases == nullptr || case_count == 0 || scheduler.currentGoroutineId() == 0) {
    return ChannelStatus::InvalidArgument;
  }
  const auto sourceIndex = [](const ChannelSelectCase &select_case, std::size_t fallback) noexcept {
    return select_case.source_index == std::numeric_limits<std::size_t>::max()
               ? fallback
               : select_case.source_index;
  };
  const auto validCase = [&scheduler](const ChannelSelectCase &select_case) noexcept {
    if (select_case.channel == nullptr ||
        select_case.channel->implementation()->scheduler != &scheduler ||
        (select_case.operation != ChannelOperation::Send &&
         select_case.operation != ChannelOperation::Receive)) {
      return false;
    }
    return select_case.operation == ChannelOperation::Send ? select_case.send_value != nullptr
                                                           : select_case.receive_value != nullptr;
  };

  // Most source-level selects have only a handful of cases and find an already
  // ready channel. Probe every small select in randomized order without
  // allocating, independent of its exact case count. A ready operation is its
  // linearization point. A miss either receives the all-channel default
  // recheck below or falls through to blocked registration, so no wakeup can
  // be lost between the optimistic scan and queue publication.
  constexpr std::size_t kInlineSelectCases = 16;
  if (case_count <= kInlineSelectCases) {
    std::array<Impl *, kInlineSelectCases> inline_channels;
    std::array<std::size_t, kInlineSelectCases> inline_poll_order;
    for (std::size_t index = 0; index < case_count; ++index) {
      if (!validCase(cases[index])) {
        return ChannelStatus::InvalidArgument;
      }
      inline_channels[index] = cases[index].channel->implementation();
      inline_poll_order[index] = index;
    }
    // Draw each next case only when the previous probe missed. This still
    // samples without replacement, and a ready first case needs one draw.
    for (std::size_t remaining = case_count; remaining != 0; --remaining) {
      const std::size_t selected = scheduler.randomIndex(remaining);
      const std::size_t index = inline_poll_order[selected];
      std::swap(inline_poll_order[remaining - 1], inline_poll_order[selected]);
      Impl &channel = *inline_channels[index];
      if (!channel.wireCaseMayBeReady(cases[index].operation == ChannelOperation::Send))
        continue;
      channel.mutex.lock();
      bool received = false;
      const ChannelStatus result = channel.pollSelectCaseLocked(cases[index], received);
      channel.mutex.unlock();
      if (result != ChannelStatus::WouldBlock) {
        chosen = sourceIndex(cases[index], index);
        if (result == ChannelStatus::Ok && cases[index].operation == ChannelOperation::Receive &&
            cases[index].receive_ok != nullptr)
          *cases[index].receive_ok = received;
        return result;
      }
    }
    if (has_default) {
      std::sort(inline_channels.begin(), inline_channels.begin() + case_count, std::less<Impl *>{});
      const auto unique_end =
          std::unique(inline_channels.begin(), inline_channels.begin() + case_count);
      const std::size_t channel_count =
          static_cast<std::size_t>(unique_end - inline_channels.begin());
      for (std::size_t index = 0; index < channel_count; ++index)
        inline_channels[index]->mutex.lock();
      for (std::size_t order = case_count; order != 0; --order) {
        const std::size_t index = inline_poll_order[order - 1];
        Impl &channel = *cases[index].channel->implementation();
        bool received = false;
        const ChannelStatus result = channel.pollSelectCaseLocked(cases[index], received);
        if (result != ChannelStatus::WouldBlock) {
          chosen = sourceIndex(cases[index], index);
          if (result == ChannelStatus::Ok && cases[index].operation == ChannelOperation::Receive &&
              cases[index].receive_ok != nullptr)
            *cases[index].receive_ok = received;
          for (std::size_t unlock = channel_count; unlock != 0; --unlock)
            inline_channels[unlock - 1]->mutex.unlock();
          return result;
        }
      }
      for (std::size_t unlock = channel_count; unlock != 0; --unlock)
        inline_channels[unlock - 1]->mutex.unlock();
      return ChannelStatus::WouldBlock;
    }
  }

  std::vector<Impl *> channels;
  try {
    channels.reserve(case_count);
    for (std::size_t index = 0; index < case_count; ++index) {
      if (!validCase(cases[index])) {
        return ChannelStatus::InvalidArgument;
      }
      channels.push_back(cases[index].channel->implementation());
    }
    std::sort(channels.begin(), channels.end(), std::less<Impl *>{});
    channels.erase(std::unique(channels.begin(), channels.end()), channels.end());
  } catch (const std::bad_alloc &) {
    return ChannelStatus::AllocationFailure;
  }

  std::vector<std::size_t> poll_order;
  try {
    poll_order.reserve(case_count);
    for (std::size_t index = 0; index < case_count; ++index) {
      poll_order.push_back(index);
    }
  } catch (const std::bad_alloc &) {
    return ChannelStatus::AllocationFailure;
  }
  for (std::size_t remaining = case_count; remaining > 1; --remaining) {
    const std::size_t selected = scheduler.randomIndex(remaining);
    std::swap(poll_order[remaining - 1], poll_order[selected]);
  }

  UnlockSet locks;
  try {
    locks.mutexes.reserve(channels.size());
  } catch (const std::bad_alloc &) {
    return ChannelStatus::AllocationFailure;
  }
  for (Impl *channel : channels) {
    channel->mutex.lock();
    locks.mutexes.push_back(&channel->mutex);
  }
  const auto unlock_now = [&]() noexcept { unlockSet(&locks); };
  for (const std::size_t index : poll_order) {
    Impl &channel = *cases[index].channel->implementation();
    bool received = false;
    const ChannelStatus result = channel.pollSelectCaseLocked(cases[index], received);
    if (result != ChannelStatus::WouldBlock) {
      chosen = sourceIndex(cases[index], index);
      if (result == ChannelStatus::Ok && cases[index].operation == ChannelOperation::Receive &&
          cases[index].receive_ok != nullptr)
        *cases[index].receive_ok = received;
      unlock_now();
      return result;
    }
  }
  if (has_default) {
    unlock_now();
    return ChannelStatus::WouldBlock;
  }

  std::shared_ptr<Impl::SelectState> selection;
  try {
    selection = std::make_shared<Impl::SelectState>();
    selection->staging.resize(case_count);
    selection->cases.assign(cases, cases + case_count);
    selection->queued_waiters.resize(case_count, nullptr);
    for (std::size_t index = 0; index < case_count; ++index) {
      Impl &channel = *cases[index].channel->implementation();
      const void *source =
          cases[index].operation == ChannelOperation::Send ? cases[index].send_value : nullptr;
      const ChannelStatus staged = channel.makePayload(source, selection->staging[index]);
      if (staged != ChannelStatus::Ok) {
        unlock_now();
        return staged;
      }
    }
  } catch (const std::bad_alloc &) {
    unlock_now();
    return ChannelStatus::AllocationFailure;
  }
  std::vector<void **> frame_roots;
  try {
    frame_roots.reserve(case_count * 2U + 1U);
    Impl &root_owner = *channels.front();
    if (root_owner.currentStackPayload(&chosen)) {
      selection->frame_chosen = &chosen;
      frame_roots.push_back(&selection->frame_chosen);
    }
    for (ChannelSelectCase &select_case : selection->cases) {
      if (select_case.operation != ChannelOperation::Receive) {
        continue;
      }
      if (root_owner.currentStackPayload(select_case.receive_value)) {
        frame_roots.push_back(&select_case.receive_value);
      }
      if (root_owner.currentStackPayload(select_case.receive_ok)) {
        frame_roots.push_back(reinterpret_cast<void **>(&select_case.receive_ok));
      }
    }
  } catch (const std::bad_alloc &) {
    unlock_now();
    return ChannelStatus::AllocationFailure;
  }
  const SchedulerStatus prepared =
      frame_roots.empty()
          ? scheduler.prepareWaitCurrent(schedabi::WaitReason::Select, schedabi::WaitKind::Select,
                                         nullptr, 0, true, selection->node)
          : scheduler.prepareWaitCurrentFrameRoots(schedabi::WaitReason::Select,
                                                   schedabi::WaitKind::Select, frame_roots.data(),
                                                   frame_roots.size(), true, selection->node);
  if (prepared != SchedulerStatus::Ok) {
    unlock_now();
    return fromScheduler(prepared);
  }
  try {
    for (std::size_t index = 0; index < case_count; ++index) {
      ChannelSelectCase &select_case = selection->cases[index];
      Impl &channel = *select_case.channel->implementation();
      auto waiter = std::make_shared<Impl::Waiter>();
      waiter->node = selection->node;
      waiter->direction = select_case.operation == ChannelOperation::Send
                              ? Impl::WaitDirection::Send
                              : Impl::WaitDirection::Receive;
      waiter->selection = selection;
      waiter->select_index = index;
      channel.pushWaiter(waiter->direction, waiter);
      selection->queued_waiters[index] = waiter.get();
    }
  } catch (const std::bad_alloc &) {
    (void)scheduler.cancelWait(selection->node);
    for (std::size_t index = 0; index < case_count; ++index) {
      Impl::Waiter *waiter = selection->queued_waiters[index];
      if (waiter == nullptr)
        continue;
      Impl &channel = *selection->cases[index].channel->implementation();
      channel.removeWaiter(waiter->direction, *waiter);
    }
    unlock_now();
    return ChannelStatus::AllocationFailure;
  }
  const SchedulerStatus parked = scheduler.commitParkCurrent(selection->node, unlockSet, &locks);
  if (parked != SchedulerStatus::Ok) {
    return fromScheduler(parked);
  }

  const std::size_t selected = selection->chosen.load(std::memory_order_acquire);
  for (Impl *channel : channels) {
    channel->mutex.lock();
  }
  for (std::size_t index = 0; index < case_count; ++index) {
    if (index == selected)
      continue;
    Impl::Waiter *waiter = selection->queued_waiters[index];
    if (waiter == nullptr)
      continue;
    Impl &channel = *selection->cases[index].channel->implementation();
    channel.removeWaiter(waiter->direction, *waiter);
  }
  unlock_now();

  if (selected >= case_count) {
    return ChannelStatus::StateViolation;
  }
  ChannelSelectCase &selected_case = selection->cases[selected];
  if (selection->status == ChannelStatus::Ok &&
      selected_case.operation == ChannelOperation::Receive) {
    Impl &channel = *selected_case.channel->implementation();
    if (selection->staging[selected] == nullptr)
      return ChannelStatus::StateViolation;
    const ChannelStatus copied =
        channel.copyPayload(selected_case.receive_value, selection->staging[selected]->data());
    if (copied != ChannelStatus::Ok)
      return copied;
    if (selected_case.receive_ok != nullptr) {
      *selected_case.receive_ok = selection->receive_ok;
    }
  }
  auto *chosen_output = selection->frame_chosen == nullptr
                            ? &chosen
                            : static_cast<std::size_t *>(selection->frame_chosen);
  *chosen_output = sourceIndex(selected_case, selected);
  return selection->status;
}

abi::Status Channel::registerPayloadRoot(Runtime &runtime, void **slot,
                                         std::uint64_t &token) noexcept {
  return runtime.registerOwnedRoot(slot, token);
}

void Channel::unregisterPayloadRoot(Runtime &runtime, std::uint64_t token) noexcept {
  runtime.unregisterOwnedRoot(token);
}

} // namespace lions::runtime
