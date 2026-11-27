// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Scheduler.h"

#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <limits>
#include <mutex>
#include <new>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lions::runtime {
namespace {

enum class QueuePlacement : std::uint8_t {
  Local,
  Global,
  RunNext,
};

enum class ExecutionAction : std::uint8_t {
  None,
  Yield,
  Park,
  Finish,
  Preempt,
};

struct ActiveExecution final {
  Scheduler *owner = nullptr;
  NativeContext *machine_context = nullptr;
  NativeContext *goroutine_context = nullptr;
  void *execution = nullptr;
  std::uint64_t machine_id = 0;
  std::uint64_t goroutine_id = 0;
  std::uint64_t processor_id = 0;
  Runtime *runtime = nullptr;
  PointerFreeAllocationCache *allocation_cache = nullptr;
};

thread_local ActiveExecution active_execution;

struct AttachedMachine final {
  Scheduler *owner = nullptr;
  std::uint64_t machine_id = 0;
  std::uint64_t processor_id = 0;
};

thread_local AttachedMachine attached_machine;

HeapConfig schedulerHeapConfig() noexcept {
  HeapConfig config;
  config.automatic_collections = false;
  return config;
}

void clearSavedRegisters(schedabi::SavedContext &context) noexcept {
  context.stack_pointer = 0;
  context.program_counter = 0;
  context.frame_pointer = 0;
  context.root_epoch = 0;
}

std::uint64_t physicalStackPointer() noexcept {
#if defined(__linux__) && defined(__x86_64__)
  std::uint64_t value = 0;
  asm volatile("movq %%rsp, %0" : "=r"(value));
  return value;
#else
  return 0;
#endif
}

std::uint16_t queueFlag(QueuePlacement placement) noexcept {
  switch (placement) {
  case QueuePlacement::Local:
    return schedabi::GoroutineInLocalQueue;
  case QueuePlacement::Global:
    return schedabi::GoroutineInGlobalQueue;
  case QueuePlacement::RunNext:
    return schedabi::GoroutineIsRunNext;
  }
  return schedabi::GoroutineNoFlags;
}

bool waitKindMatchesReason(schedabi::WaitKind kind, schedabi::WaitReason reason) noexcept {
  using schedabi::WaitKind;
  using schedabi::WaitReason;
  return (kind == WaitKind::Park && reason == WaitReason::Park) ||
         (kind == WaitKind::Semaphore && reason == WaitReason::Semaphore) ||
         (kind == WaitKind::Mutex && reason == WaitReason::Mutex) ||
         (kind == WaitKind::Notify && reason == WaitReason::Notify) ||
         (kind == WaitKind::ChannelSend && reason == WaitReason::ChannelSend) ||
         (kind == WaitKind::ChannelReceive && reason == WaitReason::ChannelReceive) ||
         (kind == WaitKind::Select && reason == WaitReason::Select) ||
         (kind == WaitKind::Timer && reason == WaitReason::Timer) ||
         (kind == WaitKind::Network && reason == WaitReason::Network);
}

} // namespace

const char *schedulerStatusName(SchedulerStatus status) noexcept {
  switch (status) {
  case SchedulerStatus::Ok:
    return "ok";
  case SchedulerStatus::InvalidArgument:
    return "invalid-argument";
  case SchedulerStatus::AllocationFailure:
    return "allocation-failure";
  case SchedulerStatus::NotFound:
    return "not-found";
  case SchedulerStatus::StateViolation:
    return "state-violation";
  case SchedulerStatus::OwnershipViolation:
    return "ownership-violation";
  case SchedulerStatus::Empty:
    return "empty";
  }
  return "unknown";
}

class Scheduler::Impl final {
public:
  class InitialStackPool final {
  public:
    explicit InitialStackPool(std::uint64_t block_bytes)
        : block_bytes_(static_cast<std::size_t>(block_bytes)) {}

    [[nodiscard]] void *acquire() {
      if (free_head_ == nullptr)
        addChunk();
      void *const block = free_head_;
      std::memcpy(&free_head_, block, sizeof(free_head_));
      return block;
    }

    static void release(void *storage, void *context) noexcept {
      auto *const pool = static_cast<InitialStackPool *>(context);
      if (pool == nullptr || storage == nullptr)
        return;
      std::memcpy(storage, &pool->free_head_, sizeof(pool->free_head_));
      pool->free_head_ = storage;
    }

  private:
    void addChunk() {
      constexpr std::size_t blocks_per_chunk = 64;
      if (block_bytes_ < sizeof(void *) ||
          block_bytes_ > std::numeric_limits<std::size_t>::max() / blocks_per_chunk)
        throw std::bad_alloc();
      // The stack ABI never promises zero-filled native stacks.  Avoid
      // make_unique<T[]> here: its value-initialization touches and clears the
      // complete chunk (4 MiB with the production defaults) even though a new
      // goroutine normally faults in only a small tail of its 64-KiB block.
      // Reserving uninitialized storage preserves lazy page population and is
      // also consistent with prepareForReuse(), which deliberately leaves old
      // stack bytes inaccessible rather than clearing the entire block.
      std::unique_ptr<std::byte[]> chunk(new std::byte[block_bytes_ * blocks_per_chunk]);
      std::byte *const begin = chunk.get();
      chunks_.push_back(std::move(chunk));
      for (std::size_t index = 0; index < blocks_per_chunk; ++index)
        release(begin + index * block_bytes_, this);
    }

    std::size_t block_bytes_ = 0;
    void *free_head_ = nullptr;
    std::vector<std::unique_ptr<std::byte[]>> chunks_;
  };

  class LocalRunQueue final {
  public:
    explicit LocalRunQueue(std::size_t capacity) : slots_(capacity, 0) {}

    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] std::size_t capacity() const noexcept { return slots_.size(); }
    [[nodiscard]] std::uint64_t front() const noexcept { return slots_[head_]; }
    [[nodiscard]] std::uint64_t back() const noexcept {
      return slots_[(head_ + size_ - 1U) % slots_.size()];
    }

    [[nodiscard]] bool pushBack(std::uint64_t id) noexcept {
      if (id == 0 || size_ == slots_.size())
        return false;
      slots_[(head_ + size_) % slots_.size()] = id;
      ++size_;
      return true;
    }

    void popFront() noexcept {
      slots_[head_] = 0;
      head_ = (head_ + 1U) % slots_.size();
      --size_;
    }

    void popBack() noexcept {
      slots_[(head_ + size_ - 1U) % slots_.size()] = 0;
      --size_;
    }

    void appendTo(std::vector<std::uint64_t> &destination) const {
      for (std::size_t index = 0; index < size_; ++index)
        destination.push_back(slots_[(head_ + index) % slots_.size()]);
    }

  private:
    std::vector<std::uint64_t> slots_;
    std::size_t head_ = 0;
    std::size_t size_ = 0;
  };

  struct Processor final {
    explicit Processor(std::size_t local_capacity, std::uint64_t selection_seed)
        : local(local_capacity), selection_random_state(selection_seed),
          allocation_cache(std::make_unique<PointerFreeAllocationCache>()) {}

    schedabi::ProcessorRecord record;
    LocalRunQueue local;
    std::uint64_t runnext = 0;
    // A P is owned by at most one executing M, so ready-select randomization
    // can advance with no shared atomic traffic while the goroutine owns its
    // P. Calls made outside an active P retain the scheduler-wide atomic
    // fallback below.
    std::uint64_t selection_random_state = 0;
    std::uint32_t consecutive_runnext = 0;
    std::unique_ptr<PointerFreeAllocationCache> allocation_cache;
  };

  struct Machine final {
    schedabi::MachineRecord record;
    std::unique_ptr<NativeContext> native_context;
    std::thread::id host_thread;
    bool attached = false;
    bool executing = false;
  };

  struct Execution final {
    NativeContext native_context;
    ContextBootstrap bootstrap;
    std::unique_ptr<GrowingStack> stack;
    Scheduler *owner = nullptr;
    ContextEntry entry = nullptr;
    void *argument = nullptr;
    ExecutionAction pending_action = ExecutionAction::None;
    schedabi::WaitReason pending_wait_reason = schedabi::WaitReason::None;
    std::uint64_t pending_wait_node = 0;
    bool pending_runnext = false;
    ParkUnlockFunction pending_unlock = nullptr;
    void *pending_unlock_argument = nullptr;
    SchedulerStatus resume_status = SchedulerStatus::Ok;
    std::uint64_t syscall_processor = 0;
    std::uint32_t critical_depth = 0;
    std::atomic<std::uint64_t> entry_count{0};
    std::atomic<std::uint64_t> return_count{0};
    std::atomic<std::uint64_t> switch_count{0};
    // execution(id) remains a stable historical query after a dead G's
    // physical stack has been transferred to another goroutine.
    std::uintptr_t retired_stack_base = 0;
    StackMetrics retired_stack_metrics;
  };

  struct Goroutine final {
    schedabi::GoroutineRecord record;
    std::unique_ptr<Execution> execution;
    std::unique_ptr<ExecutionContext> language_context;
    bool preemption_requested = false;
    std::uint64_t reusable_stack_next = 0;
    // Prepared waits are not yet representable in the public GoroutineRecord,
    // whose wait_node field is reserved for the committed Waiting state. Keep
    // the one active prepare here so duplicate detection is O(1) rather than a
    // scan over every historical wait node.
    std::uint64_t active_wait_node = 0;
  };

  struct WaitNode final {
    struct StackPointer final {
      void **slot = nullptr;
      std::uint64_t token = 0;
    };

    class StackPointerList final {
    public:
      [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
      [[nodiscard]] std::size_t size() const noexcept { return size_; }
      [[nodiscard]] StackPointer &front() noexcept { return inline_[0]; }
      [[nodiscard]] const StackPointer &front() const noexcept { return inline_[0]; }
      [[nodiscard]] StackPointer &operator[](std::size_t index) noexcept {
        return index < inline_.size() ? inline_[index] : (*overflow_)[index - inline_.size()];
      }
      [[nodiscard]] const StackPointer &operator[](std::size_t index) const noexcept {
        return index < inline_.size() ? inline_[index] : (*overflow_)[index - inline_.size()];
      }

      void reserve(std::size_t count) {
        if (count <= inline_.size())
          return;
        if (overflow_ == nullptr)
          overflow_ = std::make_unique<std::vector<StackPointer>>();
        overflow_->reserve(count - inline_.size());
      }

      void push_back(StackPointer pointer) {
        if (size_ < inline_.size())
          inline_[size_] = pointer;
        else
          overflow_->push_back(pointer);
        ++size_;
      }

      void clear() noexcept {
        for (std::size_t index = 0; index < std::min(size_, inline_.size()); ++index)
          inline_[index] = {};
        overflow_.reset();
        size_ = 0;
      }

    private:
      // Channel send/receive waits carry one relocatable pointer; the common
      // managed receive carries two.  Keep both cases allocation-free while
      // retaining an overflow path for wider select frame-root sets.
      std::array<StackPointer, 2> inline_{};
      std::unique_ptr<std::vector<StackPointer>> overflow_;
      std::size_t size_ = 0;
    };

    schedabi::WaitNodeRecord record;
    std::uint64_t preferred_processor = 0;
    void *stack_pointer = nullptr;
    GrowingStack *stack = nullptr;
    StackPointerList stack_pointers;
  };

  static void enterGoroutine(void *raw) noexcept {
    auto *execution = static_cast<Execution *>(raw);
    if (execution == nullptr || execution->entry == nullptr) {
      std::abort();
    }
    execution->entry_count.fetch_add(1, std::memory_order_relaxed);
    execution->entry(execution->argument);
  }

  static void returnGoroutine(void *raw) noexcept {
    auto *execution = static_cast<Execution *>(raw);
    if (execution == nullptr || execution->owner == nullptr) {
      std::abort();
    }
    execution->return_count.fetch_add(1, std::memory_order_relaxed);
    execution->owner->finishCurrent();
  }

  explicit Impl(SchedulerConfig selected)
      : config(selected), stack_pool(selected.initial_stack_bytes),
        random_state(selected.selection_seed) {
    if (config.processor_count == 0 || config.local_queue_capacity == 0 ||
        config.runnext_budget == 0 || config.initial_stack_bytes < 4096 ||
        config.maximum_stack_bytes < config.initial_stack_bytes) {
      fail(SchedulerStatus::InvalidArgument, "scheduler configuration contains a zero bound");
      return;
    }
    try {
      processors.reserve(config.processor_count);
      for (std::uint32_t index = 0; index < config.processor_count; ++index) {
        Processor processor(config.local_queue_capacity,
                            config.selection_seed +
                                static_cast<std::uint64_t>(index) * UINT64_C(0x9e3779b97f4a7c15));
        processor.record.id = static_cast<std::uint64_t>(index) + 1U;
        processors.push_back(std::move(processor));
      }
    } catch (const std::bad_alloc &) {
      processors.clear();
      fail(SchedulerStatus::AllocationFailure, "processor registry exhausted native memory");
    }
  }

  ~Impl() {
    for (const Machine &machine : machines) {
      if (machine.record.safepoint_token != 0) {
        safepoints.unregisterMutator(machine.record.safepoint_token);
      }
    }
  }

  SchedulerStatus fail(SchedulerStatus value, std::string message) noexcept {
    status = value;
    try {
      error = std::move(message);
    } catch (...) {
      error.clear();
    }
    return value;
  }

  SchedulerStatus succeed() noexcept {
    status = SchedulerStatus::Ok;
    error.clear();
    return SchedulerStatus::Ok;
  }

  auto findG(std::uint64_t id) noexcept {
    if (id == 0 || id > goroutines.size())
      return goroutines.end();
    auto slot = goroutines.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : goroutines.end();
  }

  auto findG(std::uint64_t id) const noexcept {
    if (id == 0 || id > goroutines.size())
      return goroutines.end();
    auto slot = goroutines.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : goroutines.end();
  }

  auto findM(std::uint64_t id) noexcept {
    if (id == 0 || id > machines.size())
      return machines.end();
    auto slot = machines.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : machines.end();
  }

  auto findM(std::uint64_t id) const noexcept {
    if (id == 0 || id > machines.size())
      return machines.end();
    auto slot = machines.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : machines.end();
  }

  auto findP(std::uint64_t id) noexcept {
    if (id == 0 || id > processors.size())
      return processors.end();
    auto slot = processors.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : processors.end();
  }

  auto findP(std::uint64_t id) const noexcept {
    if (id == 0 || id > processors.size())
      return processors.end();
    auto slot = processors.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : processors.end();
  }

  auto findWait(std::uint64_t id) noexcept {
    if (id == 0 || id > wait_nodes.size())
      return wait_nodes.end();
    auto slot = wait_nodes.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : wait_nodes.end();
  }

  auto findWait(std::uint64_t id) const noexcept {
    if (id == 0 || id > wait_nodes.size())
      return wait_nodes.end();
    auto slot = wait_nodes.begin() + static_cast<std::ptrdiff_t>(id - 1U);
    return slot->record.id == id ? slot : wait_nodes.end();
  }

  std::unique_ptr<GrowingStack> takeReusableStack() noexcept {
    while (reusable_stack_head != 0) {
      const std::uint64_t id = reusable_stack_head;
      const auto source = findG(id);
      if (source == goroutines.end()) {
        reusable_stack_head = 0;
        return nullptr;
      }
      reusable_stack_head = source->reusable_stack_next;
      source->reusable_stack_next = 0;
      if (source->record.state != schedabi::GoroutineState::Dead || source->execution == nullptr ||
          source->execution->stack == nullptr)
        continue;
      Execution &execution = *source->execution;
      const StackMetrics metrics = execution.stack->metrics();
      const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(execution.stack->base());
      if (base == 0 ||
          execution.stack->prepareForReuse(config.initial_stack_bytes) != MemoryStatus::Ok)
        continue;
      execution.retired_stack_base = base;
      execution.retired_stack_metrics = metrics;
      return std::move(execution.stack);
    }
    return nullptr;
  }

  void syncWait(WaitNode &wait) noexcept {
    if ((wait.record.flags & schedabi::WaitNodeHasStackPointer) != 0) {
      if (!wait.stack_pointers.empty() && wait.stack_pointers.front().slot != nullptr) {
        wait.record.payload_address =
            reinterpret_cast<std::uintptr_t>(*wait.stack_pointers.front().slot);
      }
    }
  }

  void consumeWait(WaitNode &wait) noexcept {
    if (wait.record.state != schedabi::WaitNodeState::Woken &&
        wait.record.state != schedabi::WaitNodeState::Cancelled) {
      return;
    }
    wait.record.state = schedabi::WaitNodeState::Consumed;
    if (wait.stack != nullptr) {
      for (std::size_t index = 0; index < wait.stack_pointers.size(); ++index) {
        const WaitNode::StackPointer &pointer = wait.stack_pointers[index];
        if (pointer.token != 0)
          wait.stack->unregisterExternalPointer(pointer.token);
      }
    }
    wait.record.stack_pointer_token = 0;
    wait.stack_pointers.clear();
    wait.stack_pointer = nullptr;
    wait.stack = nullptr;
    wait.record.flags &= ~schedabi::WaitNodeHasStackPointer;
    wait.record.payload_address = 0;
    const auto goroutine = findG(wait.record.goroutine_id);
    if (goroutine != goroutines.end() && goroutine->active_wait_node == wait.record.id)
      goroutine->active_wait_node = 0;
    ++stats.wait_nodes_consumed;
  }

  void noteTrace(SchedulerTraceKind kind, std::uint64_t goroutine_id, std::uint64_t machine_id,
                 std::uint64_t processor_id) noexcept {
    constexpr std::size_t trace_capacity = 4096;
    if (trace_events.size() >= trace_capacity) {
      ++stats.trace_events_dropped;
      return;
    }
    try {
      trace_events.push_back(
          SchedulerTraceEvent{next_trace_sequence++, kind, goroutine_id, machine_id, processor_id});
    } catch (const std::bad_alloc &) {
      ++stats.trace_events_dropped;
    }
  }

  void syncProcessor(Processor &processor) noexcept {
    processor.record.local_queue_size = processor.local.size();
    processor.record.runnext_goroutine = processor.runnext;
  }

  SchedulerStatus setQueued(Goroutine &goroutine, std::uint64_t processor_id,
                            QueuePlacement placement) noexcept {
    goroutine.record.state = schedabi::GoroutineState::Runnable;
    goroutine.record.wait_reason = schedabi::WaitReason::None;
    goroutine.record.flags =
        schedabi::GoroutineOwnsStack | schedabi::GoroutineContextSaved | queueFlag(placement);
    goroutine.record.owner_machine = 0;
    goroutine.record.owner_processor = placement == QueuePlacement::Global ? 0 : processor_id;
    goroutine.record.wait_node = 0;
    if (schedabi::validate(goroutine.record) != schedabi::Status::Ok) {
      return fail(SchedulerStatus::OwnershipViolation,
                  "queued goroutine record violates the candidate ABI");
    }
    return SchedulerStatus::Ok;
  }

  SchedulerStatus pushGlobal(Goroutine &goroutine) noexcept {
    try {
      global.push_back(goroutine.record.id);
    } catch (const std::bad_alloc &) {
      return fail(SchedulerStatus::AllocationFailure, "global run queue exhausted native memory");
    }
    if (setQueued(goroutine, 0, QueuePlacement::Global) != SchedulerStatus::Ok) {
      global.pop_back();
      return status;
    }
    ++stats.global_enqueues;
    return SchedulerStatus::Ok;
  }

  SchedulerStatus pushLocal(Processor &processor, Goroutine &goroutine) noexcept {
    if (processor.local.size() >= config.local_queue_capacity) {
      const std::size_t transfer = std::max<std::size_t>(1, processor.local.size() / 2U);
      for (std::size_t index = 0; index < transfer; ++index) {
        const std::uint64_t id = processor.local.front();
        const auto moved = findG(id);
        if (moved == goroutines.end()) {
          syncProcessor(processor);
          return fail(SchedulerStatus::OwnershipViolation,
                      "local overflow found a missing goroutine");
        }
        if (pushGlobal(*moved) != SchedulerStatus::Ok) {
          syncProcessor(processor);
          return status;
        }
        processor.local.popFront();
      }
      ++stats.overflow_batches;
    }
    if (!processor.local.pushBack(goroutine.record.id))
      return fail(SchedulerStatus::OwnershipViolation, "local run queue capacity invariant failed");
    if (setQueued(goroutine, processor.record.id, QueuePlacement::Local) != SchedulerStatus::Ok) {
      processor.local.popBack();
      return status;
    }
    ++stats.local_enqueues;
    syncProcessor(processor);
    return SchedulerStatus::Ok;
  }

  SchedulerStatus pushRunNext(Processor &processor, Goroutine &goroutine) noexcept {
    if (processor.runnext != 0) {
      const auto displaced = findG(processor.runnext);
      if (displaced == goroutines.end() ||
          pushLocal(processor, *displaced) != SchedulerStatus::Ok) {
        return fail(SchedulerStatus::OwnershipViolation,
                    "runnext displacement found a missing goroutine");
      }
    }
    if (setQueued(goroutine, processor.record.id, QueuePlacement::RunNext) != SchedulerStatus::Ok) {
      return status;
    }
    processor.runnext = goroutine.record.id;
    ++stats.runnext_enqueues;
    syncProcessor(processor);
    return SchedulerStatus::Ok;
  }

  SchedulerStatus enqueue(Goroutine &goroutine, std::uint64_t processor_id,
                          bool as_runnext) noexcept {
    if (processor_id == 0) {
      if (as_runnext) {
        return fail(SchedulerStatus::InvalidArgument, "global queue does not have a runnext slot");
      }
      return pushGlobal(goroutine);
    }
    const auto processor = findP(processor_id);
    if (processor == processors.end() ||
        processor->record.state == schedabi::ProcessorState::Dead) {
      return fail(SchedulerStatus::NotFound, "preferred processor is unavailable");
    }
    return as_runnext ? pushRunNext(*processor, goroutine) : pushLocal(*processor, goroutine);
  }

  std::uint64_t popGlobal() noexcept {
    if (global.empty()) {
      return 0;
    }
    const std::uint64_t id = global.front();
    global.pop_front();
    return id;
  }

  std::uint64_t popLocal(Processor &processor) noexcept {
    if (processor.local.empty()) {
      return 0;
    }
    const std::uint64_t id = processor.local.front();
    processor.local.popFront();
    syncProcessor(processor);
    return id;
  }

  std::uint64_t popRunNext(Processor &processor) noexcept {
    if (processor.runnext == 0) {
      return 0;
    }
    if (processor.consecutive_runnext >= config.runnext_budget) {
      const auto deferred = findG(processor.runnext);
      processor.runnext = 0;
      syncProcessor(processor);
      if (deferred == goroutines.end() || pushLocal(processor, *deferred) != SchedulerStatus::Ok) {
        fail(SchedulerStatus::OwnershipViolation, "deferred runnext goroutine is unavailable");
        return 0;
      }
      processor.consecutive_runnext = 0;
      // A runnext G shares the current scheduling turn. Once its budget is
      // exhausted, publish it as ordinary local work and give already-global
      // work the next opportunity instead of immediately selecting it again.
      return popGlobal();
    }
    const std::uint64_t id = processor.runnext;
    processor.runnext = 0;
    ++processor.consecutive_runnext;
    syncProcessor(processor);
    return id;
  }

  std::uint64_t steal(Processor &thief) noexcept {
    auto victim = processors.end();
    for (auto candidate = processors.begin(); candidate != processors.end(); ++candidate) {
      if (candidate->record.id == thief.record.id || candidate->local.empty()) {
        continue;
      }
      if (victim == processors.end() || candidate->local.size() > victim->local.size()) {
        victim = candidate;
      }
    }
    if (victim == processors.end()) {
      return 0;
    }
    const std::size_t count = std::max<std::size_t>(1, (victim->local.size() + 1U) / 2U);
    std::uint64_t selected = 0;
    for (std::size_t index = 0; index < count; ++index) {
      const std::uint64_t id = victim->local.back();
      victim->local.popBack();
      if (index + 1U == count) {
        selected = id;
        continue;
      }
      const auto goroutine = findG(id);
      if (goroutine == goroutines.end() || pushLocal(thief, *goroutine) != SchedulerStatus::Ok) {
        fail(SchedulerStatus::OwnershipViolation, "stolen goroutine is unavailable");
        return 0;
      }
    }
    syncProcessor(*victim);
    stats.stolen_goroutines += count;
    return selected;
  }

  SchedulerStatus dispatchLocked(std::uint64_t machine_id, std::uint64_t &goroutine_id) noexcept {
    const auto machine = findM(machine_id);
    if (machine == machines.end()) {
      return fail(SchedulerStatus::NotFound, "machine ID is unknown");
    }
    if (machine->record.state != schedabi::MachineState::Spinning ||
        machine->record.current_processor == 0) {
      return fail(SchedulerStatus::StateViolation, "dispatch requires a spinning M with a P");
    }
    const auto processor = findP(machine->record.current_processor);
    if (processor == processors.end() || processor->record.owner_machine != machine->record.id) {
      return fail(SchedulerStatus::OwnershipViolation, "dispatch found broken M/P ownership");
    }

    succeed();
    std::uint64_t selected = popRunNext(*processor);
    if (status != SchedulerStatus::Ok) {
      return status;
    }
    if (selected == 0) {
      selected = popLocal(*processor);
      processor->consecutive_runnext = 0;
    }
    if (selected == 0) {
      selected = popGlobal();
    }
    if (selected == 0) {
      selected = steal(*processor);
    }
    if (status != SchedulerStatus::Ok) {
      return status;
    }
    if (selected == 0) {
      status = SchedulerStatus::Empty;
      error = "no runnable goroutine is available";
      return SchedulerStatus::Empty;
    }
    const auto goroutine = findG(selected);
    if (goroutine == goroutines.end() ||
        goroutine->record.state != schedabi::GoroutineState::Runnable) {
      return fail(SchedulerStatus::OwnershipViolation,
                  "run queue selected a non-runnable goroutine");
    }
    goroutine->record.state = schedabi::GoroutineState::Running;
    goroutine->record.flags = schedabi::GoroutineOwnsStack;
    goroutine->record.owner_machine = machine->record.id;
    goroutine->record.owner_processor = processor->record.id;
    clearSavedRegisters(goroutine->record.context);
    machine->record.state = schedabi::MachineState::Running;
    machine->record.current_goroutine = goroutine->record.id;
    goroutine_id = goroutine->record.id;
    ++stats.dispatches;
    noteTrace(SchedulerTraceKind::Dispatch, goroutine->record.id, machine->record.id,
              processor->record.id);
    return succeed();
  }

  SchedulerStatus savedContext(Execution &execution, schedabi::SavedContext &saved) noexcept {
    if (execution.stack == nullptr ||
        validateContext(execution.native_context) != ContextStatus::Ok) {
      return fail(SchedulerStatus::OwnershipViolation,
                  "suspended goroutine has an invalid native context");
    }
    const StackMetrics metrics = execution.stack->metrics();
    const std::uint64_t low = reinterpret_cast<std::uintptr_t>(execution.stack->base());
    if (low == 0 || metrics.capacity > std::numeric_limits<std::uint64_t>::max() - low) {
      return fail(SchedulerStatus::OwnershipViolation, "goroutine stack range overflows");
    }
    const std::uint64_t high = low + metrics.capacity;
    if (execution.native_context.stack_pointer < low ||
        execution.native_context.stack_pointer >= high) {
      return fail(SchedulerStatus::OwnershipViolation,
                  "suspended goroutine SP is outside its owned stack");
    }
    const std::uint64_t used = high - execution.native_context.stack_pointer;
    if (execution.stack->setUsed(used) != MemoryStatus::Ok) {
      return fail(SchedulerStatus::OwnershipViolation, "goroutine stack usage cannot be published");
    }
    const std::uint64_t safepoint_epoch = heap.noteSafepoint();
    saved.stack_pointer = execution.native_context.stack_pointer;
    saved.program_counter = execution.native_context.program_counter;
    saved.frame_pointer = execution.native_context.rbp;
    saved.stack_low = low;
    saved.stack_high = high;
    saved.root_epoch = safepoint_epoch;
    return SchedulerStatus::Ok;
  }

  SchedulerStatus yieldLocked(std::uint64_t machine_id, const schedabi::SavedContext &saved_context,
                              bool runnext) noexcept {
    const auto machine = findM(machine_id);
    if (machine == machines.end()) {
      return fail(SchedulerStatus::NotFound, "machine ID is unknown");
    }
    if (machine->record.state != schedabi::MachineState::Running ||
        machine->record.current_goroutine == 0 || machine->record.current_processor == 0) {
      return fail(SchedulerStatus::StateViolation, "yield requires a running M/G/P");
    }
    const auto goroutine = findG(machine->record.current_goroutine);
    const auto processor = findP(machine->record.current_processor);
    if (goroutine == goroutines.end() || processor == processors.end()) {
      return fail(SchedulerStatus::OwnershipViolation, "yield owner is unavailable");
    }
    goroutine->record.context = saved_context;
    machine->record.state = schedabi::MachineState::Spinning;
    machine->record.current_goroutine = 0;
    if (enqueue(*goroutine, processor->record.id, runnext) != SchedulerStatus::Ok) {
      return status;
    }
    ++stats.yields;
    noteTrace(SchedulerTraceKind::Yield, goroutine->record.id, machine->record.id,
              processor->record.id);
    return succeed();
  }

  SchedulerStatus parkLocked(std::uint64_t machine_id, const schedabi::SavedContext &saved_context,
                             schedabi::WaitReason reason, std::uint64_t wait_node_id) noexcept {
    const auto machine = findM(machine_id);
    if (machine == machines.end()) {
      return fail(SchedulerStatus::NotFound, "machine ID is unknown");
    }
    if (machine->record.state != schedabi::MachineState::Running ||
        machine->record.current_goroutine == 0) {
      return fail(SchedulerStatus::StateViolation, "park requires a running goroutine");
    }
    const auto goroutine = findG(machine->record.current_goroutine);
    if (goroutine == goroutines.end()) {
      return fail(SchedulerStatus::OwnershipViolation, "park owner is unavailable");
    }
    const auto wait = findWait(wait_node_id);
    if (wait != wait_nodes.end()) {
      if (wait->record.goroutine_id != goroutine->record.id ||
          wait->record.state != schedabi::WaitNodeState::Prepared ||
          !waitKindMatchesReason(wait->record.kind, reason)) {
        ++stats.rejected_wait_transitions;
        return fail(SchedulerStatus::StateViolation,
                    "park requires the current G's prepared wait node");
      }
      wait->record.state = schedabi::WaitNodeState::Committed;
      syncWait(*wait);
      ++stats.wait_nodes_committed;
    } else {
      if (external_wait_owners.find(wait_node_id) != external_wait_owners.end()) {
        ++stats.rejected_wait_transitions;
        return fail(SchedulerStatus::OwnershipViolation,
                    "external wait-node ID already has a waiting owner");
      }
      try {
        external_wait_owners.emplace(wait_node_id, goroutine->record.id);
      } catch (const std::bad_alloc &) {
        return fail(SchedulerStatus::AllocationFailure,
                    "external wait-node owner registry exhausted native memory");
      }
    }
    goroutine->record.state = schedabi::GoroutineState::Waiting;
    goroutine->record.wait_reason = reason;
    goroutine->record.flags = schedabi::GoroutineOwnsStack | schedabi::GoroutineContextSaved |
                              schedabi::GoroutineRootsPublished;
    goroutine->record.owner_machine = 0;
    goroutine->record.owner_processor = 0;
    goroutine->record.wait_node = wait_node_id;
    goroutine->record.context = saved_context;
    machine->record.state = schedabi::MachineState::Spinning;
    machine->record.current_goroutine = 0;
    ++stats.parks;
    noteTrace(SchedulerTraceKind::Park, goroutine->record.id, machine->record.id, 0);
    return succeed();
  }

  SchedulerStatus finishLocked(std::uint64_t machine_id) noexcept {
    const auto machine = findM(machine_id);
    if (machine == machines.end()) {
      return fail(SchedulerStatus::NotFound, "machine ID is unknown");
    }
    if (machine->record.state != schedabi::MachineState::Running ||
        machine->record.current_goroutine == 0) {
      return fail(SchedulerStatus::StateViolation, "finish requires a running goroutine");
    }
    const auto goroutine = findG(machine->record.current_goroutine);
    if (goroutine == goroutines.end()) {
      return fail(SchedulerStatus::OwnershipViolation, "finish owner is unavailable");
    }
    goroutine->record.state = schedabi::GoroutineState::Dead;
    goroutine->record.wait_reason = schedabi::WaitReason::None;
    goroutine->record.flags = schedabi::GoroutineNoFlags;
    goroutine->record.owner_machine = 0;
    goroutine->record.owner_processor = 0;
    goroutine->record.wait_node = 0;
    goroutine->record.context = {};
    if (goroutine->execution != nullptr && goroutine->execution->stack != nullptr) {
      goroutine->reusable_stack_next = reusable_stack_head;
      reusable_stack_head = goroutine->record.id;
    }
    machine->record.state = schedabi::MachineState::Spinning;
    machine->record.current_goroutine = 0;
    ++stats.exits;
    noteTrace(SchedulerTraceKind::Finish, goroutine->record.id, machine->record.id,
              machine->record.current_processor);
    return succeed();
  }

  SchedulerStatus preemptLocked(std::uint64_t machine_id,
                                const schedabi::SavedContext &saved_context) noexcept {
    const auto machine = findM(machine_id);
    if (machine == machines.end() || machine->record.state != schedabi::MachineState::Running ||
        machine->record.current_goroutine == 0 || machine->record.current_processor == 0) {
      return fail(SchedulerStatus::StateViolation, "preemption requires a running M/G/P triple");
    }
    const auto goroutine = findG(machine->record.current_goroutine);
    const auto processor = findP(machine->record.current_processor);
    if (goroutine == goroutines.end() || processor == processors.end() ||
        goroutine->execution == nullptr || goroutine->execution->critical_depth != 0) {
      return fail(SchedulerStatus::StateViolation,
                  "preemption reached an unsafe runtime critical region");
    }
    goroutine->record.state = schedabi::GoroutineState::Preempted;
    goroutine->record.wait_reason = schedabi::WaitReason::Preemption;
    goroutine->record.flags = schedabi::GoroutineOwnsStack | schedabi::GoroutineContextSaved |
                              schedabi::GoroutineRootsPublished;
    goroutine->record.owner_machine = 0;
    goroutine->record.owner_processor = 0;
    goroutine->record.wait_node = 0;
    goroutine->record.context = saved_context;
    goroutine->preemption_requested = false;
    machine->record.state = schedabi::MachineState::Spinning;
    machine->record.current_goroutine = 0;
    if (enqueue(*goroutine, processor->record.id, false) != SchedulerStatus::Ok) {
      return status;
    }
    ++stats.preemptions_completed;
    noteTrace(SchedulerTraceKind::Preempt, goroutine->record.id, machine->record.id,
              processor->record.id);
    return succeed();
  }

  SchedulerStatus wakeLocked(WaitNode &wait, bool cancelled, std::uint64_t preferred_processor,
                             bool runnext) noexcept {
    if (!cancelled && injected_wake_failures != 0) {
      --injected_wake_failures;
      return fail(injected_wake_failure, "injected scheduler wake failure");
    }
    if (wait.record.state != schedabi::WaitNodeState::Committed) {
      ++stats.rejected_wait_transitions;
      return fail(SchedulerStatus::StateViolation, "wake/cancel requires one committed wait node");
    }
    const auto goroutine = findG(wait.record.goroutine_id);
    if (goroutine == goroutines.end() ||
        goroutine->record.state != schedabi::GoroutineState::Waiting ||
        goroutine->record.wait_node != wait.record.id) {
      ++stats.rejected_wait_transitions;
      return fail(SchedulerStatus::OwnershipViolation,
                  "wait node and waiting goroutine ownership diverged");
    }
    wait.record.state =
        cancelled ? schedabi::WaitNodeState::Cancelled : schedabi::WaitNodeState::Woken;
    if (enqueue(*goroutine, preferred_processor, runnext) != SchedulerStatus::Ok) {
      wait.record.state = schedabi::WaitNodeState::Committed;
      return status;
    }
    if (cancelled) {
      ++stats.wait_nodes_cancelled;
      noteTrace(SchedulerTraceKind::Cancel, goroutine->record.id, 0, preferred_processor);
    } else {
      ++stats.wait_nodes_woken;
      noteTrace(SchedulerTraceKind::Wake, goroutine->record.id, 0, preferred_processor);
    }
    ++stats.readies;
    return succeed();
  }

  void releaseMachineExecution(std::uint64_t machine_id) noexcept {
    std::lock_guard<std::mutex> lock(mutex);
    const auto machine = findM(machine_id);
    if (machine != machines.end()) {
      machine->executing = false;
    }
  }

  SchedulerConfig config;
  InitialStackPool stack_pool;
  mutable std::mutex mutex;
  SchedulerStatus status = SchedulerStatus::Ok;
  std::string error;
  SafepointCoordinator safepoints;
  Heap heap{schedulerHeapConfig()};
  std::vector<Processor> processors;
  std::vector<Machine> machines;
  std::vector<Goroutine> goroutines;
  // IDs are one-based append ordinals. A segmented owner table gives O(1)
  // lookup, amortizes storage, and keeps each node address stable because
  // stack-backed waits register an address inside their node.
  std::deque<WaitNode> wait_nodes;
  // The public park API also accepts caller-owned wait IDs that do not name a
  // prepared production WaitNode. Preserve their single-owner invariant with
  // an O(1) index instead of scanning every waiting goroutine.
  std::unordered_map<std::uint64_t, std::uint64_t> external_wait_owners;
  std::deque<std::uint64_t> global;
  LLVMStackMap physical_stack_map;
  SemanticStackMap semantic_stack_map;
  bool stack_maps_installed = false;
  std::uint64_t next_machine_id = 1;
  std::uint64_t next_goroutine_id = 1;
  // Intrusive LIFO of dead G records whose stack storage may be reused. IDs
  // remain stable and no allocation is required on the finish path.
  std::uint64_t reusable_stack_head = 0;
  std::uint64_t next_wait_node_id = 1;
  std::uint64_t next_trace_sequence = 1;
  // Selection randomization does not need the scheduler's state-machine lock.
  // An atomic SplitMix sequence preserves the fixed-seed single-thread replay
  // while allowing concurrent ready-select probes to avoid mutex contention.
  std::atomic<std::uint64_t> random_state{0};
  std::uint64_t injected_wake_failures = 0;
  SchedulerStatus injected_wake_failure = SchedulerStatus::AllocationFailure;
  SchedulerStats stats;
  std::vector<SchedulerTraceEvent> trace_events;
};

Scheduler::Scheduler(SchedulerConfig config) : impl_(std::make_unique<Impl>(config)) {}

Scheduler::~Scheduler() {
  if (attached_machine.owner == this) {
    attached_machine = {};
  }
  if (active_execution.owner == this) {
    active_execution = {};
  }
  if (execution_owner_ == this) {
    execution_owner_ = nullptr;
    execution_runtime_ = nullptr;
    execution_allocation_cache_ = nullptr;
  }
  if (selection_random_owner_ == this) {
    selection_random_owner_ = nullptr;
    selection_random_state_ = nullptr;
  }
}

SchedulerStatus Scheduler::status() const noexcept {
  if (impl_ == nullptr) {
    return SchedulerStatus::AllocationFailure;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->status;
}

std::string Scheduler::lastError() const {
  if (impl_ == nullptr) {
    return "scheduler implementation is unavailable";
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->error;
}

SchedulerStats Scheduler::stats() const noexcept {
  if (impl_ == nullptr) {
    return {};
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->stats;
}

SchedulerStatus Scheduler::installStackMaps(const LLVMStackMap &physical,
                                            const SemanticStackMap &semantic) noexcept {
  if (impl_ == nullptr) {
    return SchedulerStatus::AllocationFailure;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->stack_maps_installed || !impl_->machines.empty() || !impl_->goroutines.empty()) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "stack maps must be installed exactly once before scheduler startup");
  }
  std::uint64_t differences = 0;
  std::string error;
  if (correlateStackMaps(physical, semantic, differences, error) != MemoryStatus::Ok ||
      differences != 0) {
    return impl_->fail(SchedulerStatus::InvalidArgument, "scheduler rejected stack maps: " + error);
  }
  bool relocation_site = false;
  std::vector<std::uintptr_t> relocation_return_pcs;
  try {
    relocation_return_pcs.reserve(semantic.sites.size());
    for (const gcabi::StackMapSite &site : semantic.sites) {
      if ((site.flags & gcabi::SiteRelocatesStackPointers) == 0) {
        continue;
      }
      relocation_site = true;
      const auto record = std::find_if(physical.records.begin(), physical.records.end(),
                                       [&](const LLVMStackMapRecord &candidate) {
                                         return candidate.patchpoint_id == site.patchpoint_id;
                                       });
      if (record == physical.records.end() || record->function_index >= physical.functions.size()) {
        return impl_->fail(SchedulerStatus::InvalidArgument,
                           "stack-relocation site has invalid semantic/physical ownership");
      }
      const LLVMStackMapFunction &function = physical.functions[record->function_index];
      if (function.address == 0 || function.address > std::numeric_limits<std::uintptr_t>::max() -
                                                          record->instruction_offset) {
        return impl_->fail(SchedulerStatus::InvalidArgument,
                           "stack-relocation site has no usable runtime return PC");
      }
      const std::uintptr_t return_pc = function.address + record->instruction_offset;
      if (std::find(relocation_return_pcs.begin(), relocation_return_pcs.end(), return_pc) !=
          relocation_return_pcs.end()) {
        return impl_->fail(SchedulerStatus::InvalidArgument,
                           "stack-relocation sites share a runtime return PC");
      }
      relocation_return_pcs.push_back(return_pc);
      bool relocatable_location = false;
      for (const LLVMLocation &location : record->locations) {
        if (location.kind == LLVMLocationKind::Constant ||
            location.kind == LLVMLocationKind::ConstantIndex) {
          continue;
        }
        if (location.kind == LLVMLocationKind::Indirect && location.dwarf_register == 6 &&
            location.size == sizeof(std::uintptr_t)) {
          relocatable_location = true;
          continue;
        }
        if (location.kind == LLVMLocationKind::Register &&
            (location.dwarf_register == 3 || location.dwarf_register == 6 ||
             (location.dwarf_register >= 12 && location.dwarf_register <= 15)) &&
            location.size == sizeof(std::uintptr_t)) {
          relocatable_location = true;
          continue;
        }
        return impl_->fail(SchedulerStatus::InvalidArgument,
                           "stack-relocation site uses an unsupported physical location");
      }
      if (!relocatable_location) {
        return impl_->fail(SchedulerStatus::InvalidArgument,
                           "stack-relocation site contains no relocatable physical location");
      }
    }
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "stack-relocation site validation exhausted native memory");
  }
  if (!relocation_site) {
    return impl_->fail(SchedulerStatus::InvalidArgument,
                       "scheduler stack maps contain no relocation site");
  }
  try {
    impl_->physical_stack_map = physical;
    impl_->semantic_stack_map = semantic;
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "scheduler stack-map registry exhausted native memory");
  }
  impl_->stack_maps_installed = true;
  return impl_->succeed();
}

SchedulerStatus Scheduler::snapshotParkedRoots(ParkedRootSnapshot &snapshot) noexcept {
  snapshot = {};
  if (impl_ == nullptr) {
    return SchedulerStatus::AllocationFailure;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto reject = [&](SchedulerStatus status, const char *message) noexcept {
    snapshot = {};
    return impl_->fail(status, message);
  };

  for (const Impl::Goroutine &goroutine : impl_->goroutines) {
    switch (goroutine.record.state) {
    case schedabi::GoroutineState::Idle:
    case schedabi::GoroutineState::Dead:
      continue;
    case schedabi::GoroutineState::Runnable:
    case schedabi::GoroutineState::Running:
    case schedabi::GoroutineState::Syscall:
    case schedabi::GoroutineState::Preempted:
      return reject(SchedulerStatus::StateViolation,
                    "parked-root snapshot requires every live goroutine to be waiting");
    case schedabi::GoroutineState::Waiting:
      break;
    }

    if (!impl_->stack_maps_installed || goroutine.execution == nullptr ||
        goroutine.execution->stack == nullptr || goroutine.record.wait_node == 0) {
      return reject(SchedulerStatus::StateViolation,
                    "waiting goroutine has no installed production stack map or saved execution");
    }
    const auto wait = impl_->findWait(goroutine.record.wait_node);
    if (wait == impl_->wait_nodes.end() ||
        wait->record.state != schedabi::WaitNodeState::Committed) {
      return reject(SchedulerStatus::OwnershipViolation,
                    "waiting goroutine does not own one committed wait node");
    }

    const Impl::Execution &execution = *goroutine.execution;
    const StackMetrics metrics = execution.stack->metrics();
    const std::uintptr_t stack_base = reinterpret_cast<std::uintptr_t>(execution.stack->base());
    if (stack_base == 0 || metrics.used == 0 || metrics.used > metrics.capacity ||
        metrics.capacity > std::numeric_limits<std::uintptr_t>::max() - stack_base) {
      return reject(SchedulerStatus::OwnershipViolation,
                    "waiting goroutine has an invalid live stack range");
    }
    const std::uintptr_t stack_top = stack_base + metrics.capacity;
    const std::uintptr_t stack_live = stack_top - metrics.used;

    try {
      FrameContext frame_context;
      MemoryImage image;
      image.address = stack_live;
      image.bytes.resize(static_cast<std::size_t>(metrics.used));
      std::memcpy(image.bytes.data(), reinterpret_cast<const void *>(stack_live),
                  static_cast<std::size_t>(metrics.used));
      frame_context.memory.push_back(std::move(image));
      frame_context.registers = {
          RegisterValue{3, static_cast<std::uintptr_t>(execution.native_context.rbx)},
          RegisterValue{6, 0},
          RegisterValue{12, static_cast<std::uintptr_t>(execution.native_context.r12)},
          RegisterValue{13, static_cast<std::uintptr_t>(execution.native_context.r13)},
          RegisterValue{14, static_cast<std::uintptr_t>(execution.native_context.r14)},
          RegisterValue{15, static_cast<std::uintptr_t>(execution.native_context.r15)},
      };

      std::uint64_t matched_for_goroutine = 0;
      std::uintptr_t frame = execution.native_context.rbp;
      for (std::size_t depth = 0;
           depth < 4096 && frame >= stack_live &&
           frame <= stack_top - 2U * sizeof(std::uintptr_t) && frame % alignof(std::uintptr_t) == 0;
           ++depth) {
        std::uintptr_t previous = 0;
        std::uintptr_t return_address = 0;
        std::memcpy(&previous, reinterpret_cast<const void *>(frame), sizeof(previous));
        std::memcpy(&return_address, reinterpret_cast<const void *>(frame + sizeof(std::uintptr_t)),
                    sizeof(return_address));

        const LLVMStackMapRecord *matched_record = nullptr;
        for (const LLVMStackMapRecord &record : impl_->physical_stack_map.records) {
          if (record.function_index >= impl_->physical_stack_map.functions.size()) {
            return reject(SchedulerStatus::OwnershipViolation,
                          "installed physical stack-map ownership became invalid");
          }
          const LLVMStackMapFunction &function =
              impl_->physical_stack_map.functions[record.function_index];
          if (function.address >
              std::numeric_limits<std::uintptr_t>::max() - record.instruction_offset) {
            return reject(SchedulerStatus::OwnershipViolation,
                          "installed physical stack-map return PC overflows uintptr");
          }
          if (return_address != function.address + record.instruction_offset) {
            continue;
          }
          if (matched_record != nullptr) {
            return reject(SchedulerStatus::OwnershipViolation,
                          "waiting frame matches multiple physical stack-map records");
          }
          matched_record = &record;
        }

        if (matched_record != nullptr) {
          const auto site = std::find_if(
              impl_->semantic_stack_map.sites.begin(), impl_->semantic_stack_map.sites.end(),
              [&](const gcabi::StackMapSite &candidate) {
                return candidate.patchpoint_id == matched_record->patchpoint_id;
              });
          if (site == impl_->semantic_stack_map.sites.end() ||
              (site->flags & gcabi::SiteRelocatesStackPointers) == 0) {
            return reject(SchedulerStatus::OwnershipViolation,
                          "waiting frame lost its relocation-capable semantic site");
          }
          if (previous < stack_live || previous > stack_top - sizeof(std::uintptr_t) ||
              previous % alignof(std::uintptr_t) != 0) {
            return reject(SchedulerStatus::OwnershipViolation,
                          "waiting statepoint caller frame lies outside the live stack");
          }
          for (RegisterValue &value : frame_context.registers) {
            if (value.dwarf_register == 6) {
              value.value = previous;
              break;
            }
          }
          std::vector<ResolvedStackRoot> resolved;
          std::string error;
          if (StackWalker::roots(impl_->physical_stack_map, impl_->semantic_stack_map,
                                 matched_record->patchpoint_id, frame_context, resolved,
                                 error) != MemoryStatus::Ok) {
            return reject(SchedulerStatus::OwnershipViolation,
                          "waiting statepoint roots could not be resolved exactly");
          }
          for (const ResolvedStackRoot &root : resolved) {
            if (root.kind == gcabi::RootKind::Direct) {
              if ((root.flags & gcabi::RootDynamic) != 0)
                snapshot.dynamic_roots.push_back(root.value);
              else
                snapshot.roots.push_back(root.value);
            } else if (root.kind == gcabi::RootKind::Interior && root.base != nullptr) {
              snapshot.roots.push_back(root.base);
            } else {
              return reject(SchedulerStatus::OwnershipViolation,
                            "waiting statepoint published an invalid managed root kind");
            }
          }
          ++matched_for_goroutine;
          ++snapshot.matched_frames;
        }
        if (previous <= frame) {
          break;
        }
        frame = previous;
      }
      if (matched_for_goroutine == 0) {
        return reject(SchedulerStatus::OwnershipViolation,
                      "waiting goroutine has no matching production statepoint");
      }
      ++snapshot.waiting_goroutines;
    } catch (const std::bad_alloc &) {
      return reject(SchedulerStatus::AllocationFailure,
                    "parked-root snapshot exhausted native memory");
    } catch (const std::length_error &) {
      return reject(SchedulerStatus::AllocationFailure,
                    "parked-root snapshot exceeded native container bounds");
    }
  }
  return impl_->succeed();
}

SchedulerStatus Scheduler::registerMachine(std::uint64_t &machine_id) noexcept {
  machine_id = 0;
  if (impl_ == nullptr) {
    return SchedulerStatus::AllocationFailure;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->status == SchedulerStatus::InvalidArgument ||
      impl_->status == SchedulerStatus::AllocationFailure) {
    return impl_->status;
  }
  std::uint64_t token = 0;
  if (impl_->safepoints.registerMutator(token) != MemoryStatus::Ok) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "Book 7 safepoint coordinator rejected the machine");
  }
  try {
    Impl::Machine machine;
    machine.native_context = std::make_unique<NativeContext>();
    machine.record.id = impl_->next_machine_id;
    machine.record.state = schedabi::MachineState::Idle;
    machine.record.safepoint_token = token;
    machine_id = machine.record.id;
    impl_->machines.push_back(std::move(machine));
  } catch (const std::bad_alloc &) {
    impl_->safepoints.unregisterMutator(token);
    machine_id = 0;
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "machine registry exhausted native memory");
  }
  ++impl_->next_machine_id;
  ++impl_->stats.machines_created;
  return impl_->succeed();
}

SchedulerStatus Scheduler::acquireProcessor(std::uint64_t machine_id,
                                            std::uint64_t processor_id) noexcept {
  if (impl_ == nullptr || machine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if (machine->record.state != schedabi::MachineState::Idle) {
    return impl_->fail(SchedulerStatus::StateViolation, "only an idle M can acquire a P");
  }
  auto processor = impl_->processors.end();
  if (processor_id != 0) {
    processor = impl_->findP(processor_id);
  } else {
    processor = std::find_if(impl_->processors.begin(), impl_->processors.end(),
                             [](const Impl::Processor &value) {
                               return value.record.state == schedabi::ProcessorState::Idle;
                             });
  }
  if (processor == impl_->processors.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "no requested idle P is available");
  }
  if (processor->record.state != schedabi::ProcessorState::Idle ||
      !schedabi::validMachineTransition(machine->record.state, schedabi::MachineState::Spinning) ||
      !schedabi::validProcessorTransition(processor->record.state,
                                          schedabi::ProcessorState::Running)) {
    return impl_->fail(SchedulerStatus::StateViolation, "M/P acquire transition is illegal");
  }
  machine->record.state = schedabi::MachineState::Spinning;
  machine->record.current_processor = processor->record.id;
  processor->record.state = schedabi::ProcessorState::Running;
  processor->record.owner_machine = machine->record.id;
  return impl_->succeed();
}

SchedulerStatus Scheduler::releaseProcessor(std::uint64_t machine_id) noexcept {
  if (impl_ == nullptr || machine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if (machine->record.state != schedabi::MachineState::Spinning ||
      machine->record.current_processor == 0) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "only a spinning M without a G can release its P");
  }
  if (machine->attached || machine->executing) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "an attached or executing M cannot release its P");
  }
  const auto processor = impl_->findP(machine->record.current_processor);
  if (processor == impl_->processors.end() ||
      processor->record.owner_machine != machine->record.id) {
    return impl_->fail(SchedulerStatus::OwnershipViolation, "M/P ownership is not reciprocal");
  }
  processor->record.state = schedabi::ProcessorState::Idle;
  processor->record.owner_machine = 0;
  machine->record.state = schedabi::MachineState::Idle;
  machine->record.current_processor = 0;
  return impl_->succeed();
}

SchedulerStatus Scheduler::attachMachine(std::uint64_t machine_id) noexcept {
  if (impl_ == nullptr || machine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (attached_machine.owner != nullptr || active_execution.owner != nullptr) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "host thread already owns a scheduler execution identity");
  }
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if (machine->record.state != schedabi::MachineState::Spinning ||
      machine->record.current_processor == 0 || machine->record.current_goroutine != 0 ||
      machine->attached || machine->executing) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "attach requires an unowned spinning M/P pair");
  }
  machine->host_thread = std::this_thread::get_id();
  machine->attached = true;
  // An M may later attach to a different OS thread. Assembly registers are
  // overwritten on the next switch, while these sanitizer fields still name
  // the former host stack and must not be restored on the new thread.
  machine->native_context->stack_bottom = nullptr;
  machine->native_context->stack_size = 0;
  machine->native_context->sanitizer_fake_stack = nullptr;
  machine->native_context->pending_previous = nullptr;
  attached_machine.owner = this;
  attached_machine.machine_id = machine_id;
  attached_machine.processor_id = machine->record.current_processor;
  return impl_->succeed();
}

SchedulerStatus Scheduler::detachMachine(std::uint64_t machine_id) noexcept {
  if (impl_ == nullptr || machine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if (attached_machine.owner != this || attached_machine.machine_id != machine_id ||
      active_execution.owner != nullptr || !machine->attached || machine->executing ||
      machine->host_thread != std::this_thread::get_id()) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "detach requires the current host thread's idle M");
  }
  if (machine->record.state != schedabi::MachineState::Spinning ||
      machine->record.current_goroutine != 0) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "an M can detach only between goroutine activations");
  }
  machine->host_thread = {};
  machine->attached = false;
  attached_machine = {};
  return impl_->succeed();
}

SchedulerStatus Scheduler::spawn(const schedabi::SavedContext &initial_context,
                                 std::uint64_t &goroutine_id,
                                 std::uint64_t preferred_processor) noexcept {
  goroutine_id = 0;
  if (impl_ == nullptr || !schedabi::validSavedContext(initial_context)) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  try {
    Impl::Goroutine goroutine;
    goroutine.record.id = impl_->next_goroutine_id;
    goroutine.record.context = initial_context;
    goroutine.language_context = abi::defaultRuntime().makeExecutionContext();
    impl_->goroutines.push_back(std::move(goroutine));
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "goroutine registry exhausted native memory");
  }
  Impl::Goroutine &goroutine = impl_->goroutines.back();
  if (impl_->enqueue(goroutine, preferred_processor, false) != SchedulerStatus::Ok) {
    impl_->goroutines.pop_back();
    return impl_->status;
  }
  ++impl_->next_goroutine_id;
  goroutine_id = goroutine.record.id;
  ++impl_->stats.goroutines_created;
  impl_->noteTrace(SchedulerTraceKind::Spawn, goroutine_id, 0, preferred_processor);
  return impl_->succeed();
}

SchedulerStatus Scheduler::spawn(ContextEntry entry, void *argument, std::uint64_t &goroutine_id,
                                 std::uint64_t preferred_processor) noexcept {
  goroutine_id = 0;
  if (impl_ == nullptr || entry == nullptr) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->status == SchedulerStatus::InvalidArgument ||
      impl_->status == SchedulerStatus::AllocationFailure) {
    return impl_->status;
  }

  Impl::Goroutine goroutine;
  try {
    goroutine.language_context = abi::defaultRuntime().makeExecutionContext();
    goroutine.execution = std::make_unique<Impl::Execution>();
    goroutine.execution->stack = impl_->takeReusableStack();
    if (goroutine.execution->stack == nullptr) {
      void *const initial_stack = impl_->stack_pool.acquire();
      goroutine.execution->stack = std::make_unique<GrowingStack>(
          impl_->heap, initial_stack, impl_->config.initial_stack_bytes,
          impl_->config.maximum_stack_bytes, Impl::InitialStackPool::release, &impl_->stack_pool);
    }
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "goroutine execution allocation exhausted native memory");
  }
  if (goroutine.execution->stack->status() != MemoryStatus::Ok ||
      goroutine.execution->stack->base() == nullptr) {
    return impl_->fail(SchedulerStatus::AllocationFailure, "goroutine stack allocation failed");
  }
  goroutine.execution->owner = this;
  goroutine.execution->entry = entry;
  goroutine.execution->argument = argument;
  const StackMetrics metrics = goroutine.execution->stack->metrics();
  const ContextStatus context_status =
      initializeContext(goroutine.execution->native_context, goroutine.execution->bootstrap,
                        goroutine.execution->stack->base(), metrics.capacity, Impl::enterGoroutine,
                        goroutine.execution.get(), Impl::returnGoroutine);
  if (context_status != ContextStatus::Ok) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "goroutine initial native context is invalid");
  }

  const std::uint64_t low = reinterpret_cast<std::uintptr_t>(goroutine.execution->stack->base());
  if (metrics.capacity > std::numeric_limits<std::uint64_t>::max() - low) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "goroutine initial stack range overflows");
  }
  goroutine.record.id = impl_->next_goroutine_id;
  goroutine.record.context.stack_pointer = goroutine.execution->native_context.stack_pointer;
  goroutine.record.context.program_counter = goroutine.execution->native_context.program_counter;
  goroutine.record.context.frame_pointer = goroutine.execution->native_context.rbp;
  goroutine.record.context.stack_low = low;
  goroutine.record.context.stack_high = low + metrics.capacity;
  goroutine.record.context.root_epoch = 1;

  try {
    impl_->goroutines.push_back(std::move(goroutine));
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "goroutine registry exhausted native memory");
  }
  Impl::Goroutine &registered = impl_->goroutines.back();
  if (impl_->enqueue(registered, preferred_processor, false) != SchedulerStatus::Ok) {
    impl_->goroutines.pop_back();
    return impl_->status;
  }
  ++impl_->next_goroutine_id;
  goroutine_id = registered.record.id;
  ++impl_->stats.goroutines_created;
  impl_->noteTrace(SchedulerTraceKind::Spawn, goroutine_id, 0, preferred_processor);
  return impl_->succeed();
}

SchedulerStatus Scheduler::dispatch(std::uint64_t machine_id,
                                    std::uint64_t &goroutine_id) noexcept {
  goroutine_id = 0;
  if (impl_ == nullptr || machine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if (attached_machine.owner != nullptr &&
      (attached_machine.owner != this || attached_machine.machine_id != machine_id)) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "host thread cannot dispatch a different attached M");
  }
  if ((machine->attached && machine->host_thread != std::this_thread::get_id()) ||
      machine->executing) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "dispatch conflicts with the M's host execution owner");
  }
  return impl_->dispatchLocked(machine_id, goroutine_id);
}

SchedulerStatus Scheduler::run(std::uint64_t machine_id, GoroutineRunResult &result) noexcept {
  result = {};
  if (impl_ == nullptr || machine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  if (active_execution.owner != nullptr) {
    return SchedulerStatus::StateViolation;
  }

  std::uint64_t goroutine_id = 0;
  Impl::Execution *execution = nullptr;
  ExecutionContext *language_context = nullptr;
  NativeContext *machine_context = nullptr;
  std::uint64_t processor_id = 0;
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    const auto machine = impl_->findM(machine_id);
    if (machine == impl_->machines.end()) {
      return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
    }
    if (attached_machine.owner != nullptr &&
        (attached_machine.owner != this || attached_machine.machine_id != machine_id)) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "host thread cannot execute a different attached M");
    }
    if (machine->attached && machine->host_thread != std::this_thread::get_id()) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "attached M can run only on its owning host thread");
    }
    if (machine->executing) {
      return impl_->fail(SchedulerStatus::StateViolation,
                         "M already has an active scheduler invocation");
    }
    machine->executing = true;
    const SchedulerStatus dispatch_status = impl_->dispatchLocked(machine_id, goroutine_id);
    if (dispatch_status != SchedulerStatus::Ok) {
      machine->executing = false;
      return dispatch_status;
    }
    const auto goroutine = impl_->findG(goroutine_id);
    if (goroutine == impl_->goroutines.end() || goroutine->execution == nullptr ||
        goroutine->language_context == nullptr || machine->native_context == nullptr) {
      machine->executing = false;
      return impl_->fail(SchedulerStatus::StateViolation,
                         "run selected a goroutine without executable context");
    }
    execution = goroutine->execution.get();
    language_context = goroutine->language_context.get();
    machine_context = machine->native_context.get();
    processor_id = machine->record.current_processor;
    execution->pending_action = ExecutionAction::None;
    execution->pending_wait_reason = schedabi::WaitReason::None;
    execution->pending_wait_node = 0;
    execution->pending_runnext = false;
    execution->pending_unlock = nullptr;
    execution->pending_unlock_argument = nullptr;
    execution->resume_status = SchedulerStatus::Ok;
  }

  struct ExecutionClaim final {
    Impl *implementation = nullptr;
    std::uint64_t machine_id = 0;
    ~ExecutionClaim() {
      if (implementation != nullptr) {
        implementation->releaseMachineExecution(machine_id);
      }
    }
  } claim{impl_.get(), machine_id};

  Runtime &language_runtime = abi::defaultRuntime();
  if (language_runtime.activateExecutionContext(*language_context, goroutine_id) !=
      abi::Status::Ok) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "goroutine language execution context is already active");
  }
  active_execution.owner = this;
  active_execution.machine_context = machine_context;
  active_execution.goroutine_context = &execution->native_context;
  active_execution.execution = execution;
  active_execution.machine_id = machine_id;
  active_execution.goroutine_id = goroutine_id;
  active_execution.processor_id = processor_id;
  active_execution.runtime = &language_runtime;
  execution_owner_ = this;
  execution_runtime_ = &language_runtime;
  execution_allocation_cache_ = nullptr;
  if (processor_id != 0 && processor_id <= impl_->processors.size()) {
    Impl::Processor &processor = impl_->processors[static_cast<std::size_t>(processor_id - 1U)];
    active_execution.allocation_cache = processor.allocation_cache.get();
    execution_allocation_cache_ = active_execution.allocation_cache;
    selection_random_owner_ = this;
    selection_random_state_ = &processor.selection_random_state;
  }
  const ContextStatus context_status = switchContext(*machine_context, execution->native_context);
  // Most activations do not allocate.  Release only the cache for which this
  // worker actually acquired a mutator lease; calling releaseMutatorLease()
  // on every context switch otherwise performs an unnecessary seq_cst store.
  PointerFreeAllocationCache::releaseCurrentThreadLease();
  selection_random_owner_ = nullptr;
  selection_random_state_ = nullptr;
  execution_owner_ = nullptr;
  execution_runtime_ = nullptr;
  execution_allocation_cache_ = nullptr;
  active_execution = {};
  const abi::Status context_release =
      language_runtime.deactivateExecutionContext(*language_context, goroutine_id);
  if (context_release != abi::Status::Ok) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "goroutine language execution context lost its activation claim");
  }
  if (context_status != ContextStatus::Ok) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "native context switch rejected an executable goroutine");
  }
  execution->switch_count.fetch_add(1, std::memory_order_relaxed);

  const ExecutionAction action = execution->pending_action;
  const schedabi::WaitReason wait_reason = execution->pending_wait_reason;
  const std::uint64_t wait_node = execution->pending_wait_node;
  const bool runnext = execution->pending_runnext;
  const ParkUnlockFunction unlock = execution->pending_unlock;
  void *const unlock_argument = execution->pending_unlock_argument;
  schedabi::SavedContext saved;
  SchedulerStatus action_status = SchedulerStatus::StateViolation;
  GoroutineStopReason stop_reason = GoroutineStopReason::None;
  {
    // The suspended context, execution metadata, G/M state and queue
    // publication form one commit. Another worker cannot observe a runnable G
    // until resume_status and the pending action are ready for that G to resume.
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (action == ExecutionAction::Yield || action == ExecutionAction::Park ||
        action == ExecutionAction::Preempt) {
      const SchedulerStatus saved_status = impl_->savedContext(*execution, saved);
      if (saved_status != SchedulerStatus::Ok) {
        return saved_status;
      }
    }
    switch (action) {
    case ExecutionAction::Yield:
      action_status = impl_->yieldLocked(machine_id, saved, runnext);
      stop_reason = GoroutineStopReason::Yielded;
      break;
    case ExecutionAction::Park:
      action_status = impl_->parkLocked(machine_id, saved, wait_reason, wait_node);
      if (unlock != nullptr) {
        unlock(unlock_argument);
      }
      stop_reason = GoroutineStopReason::Parked;
      break;
    case ExecutionAction::Finish:
      action_status = impl_->finishLocked(machine_id);
      stop_reason = GoroutineStopReason::Finished;
      break;
    case ExecutionAction::Preempt:
      action_status = impl_->preemptLocked(machine_id, saved);
      stop_reason = GoroutineStopReason::Preempted;
      break;
    case ExecutionAction::None:
      return impl_->fail(SchedulerStatus::StateViolation,
                         "goroutine returned to its M without a stop action");
    }

    execution->resume_status = action_status;
    execution->pending_action = ExecutionAction::None;
    execution->pending_wait_reason = schedabi::WaitReason::None;
    execution->pending_wait_node = 0;
    execution->pending_runnext = false;
    execution->pending_unlock = nullptr;
    execution->pending_unlock_argument = nullptr;
    // The stop is fully published under this lock. Release the M's execution
    // claim here so the next activation does not need a third lock handoff.
    const auto machine = impl_->findM(machine_id);
    if (machine != impl_->machines.end())
      machine->executing = false;
    claim.implementation = nullptr;
  }
  if (action_status != SchedulerStatus::Ok) {
    return action_status;
  }
  result.goroutine_id = goroutine_id;
  result.reason = stop_reason;
  return SchedulerStatus::Ok;
}

SchedulerStatus Scheduler::runWorker(std::uint64_t machine_id, std::uint64_t maximum_activations,
                                     WorkerRunStats &worker_stats) noexcept {
  worker_stats = {};
  if (impl_ == nullptr || machine_id == 0 || maximum_activations == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  if (attached_machine.owner != this || attached_machine.machine_id != machine_id ||
      active_execution.owner != nullptr) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "worker loop requires this thread's attached M");
  }

  while (worker_stats.activations < maximum_activations) {
    GoroutineRunResult result;
    const SchedulerStatus run_status = run(machine_id, result);
    if (run_status == SchedulerStatus::Empty) {
      ++worker_stats.empty_polls;
      return SchedulerStatus::Empty;
    }
    if (run_status != SchedulerStatus::Ok) {
      return run_status;
    }
    ++worker_stats.activations;
    switch (result.reason) {
    case GoroutineStopReason::Yielded:
      ++worker_stats.yielded;
      break;
    case GoroutineStopReason::Parked:
      ++worker_stats.parked;
      break;
    case GoroutineStopReason::Finished:
      ++worker_stats.finished;
      break;
    case GoroutineStopReason::Preempted:
      ++worker_stats.preempted;
      break;
    case GoroutineStopReason::None: {
      std::lock_guard<std::mutex> lock(impl_->mutex);
      return impl_->fail(SchedulerStatus::StateViolation,
                         "worker observed an activation without a stop reason");
    }
    }
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->succeed();
}

SchedulerStatus Scheduler::yield(std::uint64_t machine_id,
                                 const schedabi::SavedContext &saved_context,
                                 bool runnext) noexcept {
  if (impl_ == nullptr || machine_id == 0 || !schedabi::validSavedContext(saved_context)) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if ((attached_machine.owner != nullptr &&
       (attached_machine.owner != this || attached_machine.machine_id != machine_id)) ||
      (machine->attached && machine->host_thread != std::this_thread::get_id()) ||
      machine->executing) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "yield conflicts with the M's host execution owner");
  }
  return impl_->yieldLocked(machine_id, saved_context, runnext);
}

SchedulerStatus Scheduler::park(std::uint64_t machine_id,
                                const schedabi::SavedContext &saved_context,
                                schedabi::WaitReason reason, std::uint64_t wait_node_id) noexcept {
  if (impl_ == nullptr || machine_id == 0 || wait_node_id == 0 ||
      !schedabi::validSavedContext(saved_context) || !schedabi::validWaitingReason(reason)) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if ((attached_machine.owner != nullptr &&
       (attached_machine.owner != this || attached_machine.machine_id != machine_id)) ||
      (machine->attached && machine->host_thread != std::this_thread::get_id()) ||
      machine->executing) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "park conflicts with the M's host execution owner");
  }
  return impl_->parkLocked(machine_id, saved_context, reason, wait_node_id);
}

SchedulerStatus Scheduler::ready(std::uint64_t goroutine_id, std::uint64_t preferred_processor,
                                 bool runnext) noexcept {
  if (impl_ == nullptr || goroutine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto goroutine = impl_->findG(goroutine_id);
  if (goroutine == impl_->goroutines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "goroutine ID is unknown");
  }
  if (goroutine->record.state != schedabi::GoroutineState::Waiting) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "ready only accepts a committed waiting goroutine");
  }
  const auto wait = impl_->findWait(goroutine->record.wait_node);
  if (wait != impl_->wait_nodes.end()) {
    return impl_->wakeLocked(*wait, false, preferred_processor, runnext);
  }
  const std::uint64_t external_wait_node = goroutine->record.wait_node;
  const auto external_owner = impl_->external_wait_owners.find(external_wait_node);
  if (external_owner == impl_->external_wait_owners.end() ||
      external_owner->second != goroutine->record.id) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "external wait-node ownership is unavailable");
  }
  if (impl_->enqueue(*goroutine, preferred_processor, runnext) != SchedulerStatus::Ok) {
    return impl_->status;
  }
  impl_->external_wait_owners.erase(external_owner);
  ++impl_->stats.readies;
  return impl_->succeed();
}

SchedulerStatus Scheduler::finish(std::uint64_t machine_id) noexcept {
  if (impl_ == nullptr || machine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(machine_id);
  if (machine == impl_->machines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "machine ID is unknown");
  }
  if ((attached_machine.owner != nullptr &&
       (attached_machine.owner != this || attached_machine.machine_id != machine_id)) ||
      (machine->attached && machine->host_thread != std::this_thread::get_id()) ||
      machine->executing) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "finish conflicts with the M's host execution owner");
  }
  return impl_->finishLocked(machine_id);
}

SchedulerStatus Scheduler::yieldCurrent(bool runnext) noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.machine_context == nullptr ||
      active_execution.goroutine_context == nullptr) {
    return SchedulerStatus::StateViolation;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  if (execution->pending_action != ExecutionAction::None) {
    return SchedulerStatus::StateViolation;
  }
  execution->pending_action = ExecutionAction::Yield;
  execution->pending_runnext = runnext;
  const ContextStatus status =
      switchContext(*active_execution.goroutine_context, *active_execution.machine_context);
  if (status != ContextStatus::Ok) {
    execution->pending_action = ExecutionAction::None;
    return SchedulerStatus::OwnershipViolation;
  }
  return execution->resume_status;
}

SchedulerStatus Scheduler::parkCurrent(schedabi::WaitReason reason,
                                       std::uint64_t wait_node_id) noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.machine_context == nullptr ||
      active_execution.goroutine_context == nullptr) {
    return SchedulerStatus::StateViolation;
  }
  if (wait_node_id == 0 || !schedabi::validWaitingReason(reason)) {
    return SchedulerStatus::InvalidArgument;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  if (execution->pending_action != ExecutionAction::None) {
    return SchedulerStatus::StateViolation;
  }
  execution->pending_action = ExecutionAction::Park;
  execution->pending_wait_reason = reason;
  execution->pending_wait_node = wait_node_id;
  const ContextStatus status =
      switchContext(*active_execution.goroutine_context, *active_execution.machine_context);
  if (status != ContextStatus::Ok) {
    execution->pending_action = ExecutionAction::None;
    execution->pending_wait_reason = schedabi::WaitReason::None;
    execution->pending_wait_node = 0;
    return SchedulerStatus::OwnershipViolation;
  }
  return execution->resume_status;
}

SchedulerStatus Scheduler::prepareWaitCurrent(schedabi::WaitReason reason, schedabi::WaitKind kind,
                                              void **stack_pointer_slot,
                                              std::uint64_t payload_address, bool select,
                                              std::uint64_t &wait_node_id) noexcept {
  void **slots[] = {stack_pointer_slot};
  return prepareWaitCurrentImpl(reason, kind, stack_pointer_slot == nullptr ? nullptr : slots,
                                stack_pointer_slot == nullptr ? 0U : 1U, payload_address, select,
                                false, wait_node_id);
}

SchedulerStatus Scheduler::prepareWaitCurrentFrameRoots(
    schedabi::WaitReason reason, schedabi::WaitKind kind, void ***stack_pointer_slots,
    std::size_t stack_pointer_slot_count, bool select, std::uint64_t &wait_node_id) noexcept {
  const std::uint64_t payload_address =
      stack_pointer_slot_count == 0 || stack_pointer_slots == nullptr ||
              stack_pointer_slots[0] == nullptr || *stack_pointer_slots[0] == nullptr
          ? 0
          : reinterpret_cast<std::uintptr_t>(*stack_pointer_slots[0]);
  return prepareWaitCurrentImpl(reason, kind, stack_pointer_slots, stack_pointer_slot_count,
                                payload_address, select, true, wait_node_id);
}

SchedulerStatus Scheduler::prepareWaitCurrentImpl(
    schedabi::WaitReason reason, schedabi::WaitKind kind, void ***stack_pointer_slots,
    std::size_t stack_pointer_slot_count, std::uint64_t payload_address, bool select,
    bool retain_external_slots, std::uint64_t &wait_node_id) noexcept {
  wait_node_id = 0;
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.goroutine_id == 0 || !schedabi::validWaitingReason(reason) ||
      !schedabi::validWaitKind(kind) || !waitKindMatchesReason(kind, reason) ||
      (select != (kind == schedabi::WaitKind::Select)) ||
      ((stack_pointer_slot_count == 0) != (payload_address == 0)) ||
      ((stack_pointer_slots == nullptr) != (stack_pointer_slot_count == 0))) {
    return SchedulerStatus::InvalidArgument;
  }
  for (std::size_t index = 0; index < stack_pointer_slot_count; ++index) {
    if (stack_pointer_slots[index] == nullptr || *stack_pointer_slots[index] == nullptr) {
      return SchedulerStatus::InvalidArgument;
    }
    for (std::size_t previous = 0; previous < index; ++previous) {
      if (stack_pointer_slots[previous] == stack_pointer_slots[index]) {
        return SchedulerStatus::InvalidArgument;
      }
    }
  }
  if (stack_pointer_slot_count != 0 &&
      reinterpret_cast<std::uintptr_t>(*stack_pointer_slots[0]) != payload_address) {
    return SchedulerStatus::InvalidArgument;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  if (execution->pending_action != ExecutionAction::None || execution->stack == nullptr) {
    return SchedulerStatus::StateViolation;
  }

  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto goroutine = impl_->findG(active_execution.goroutine_id);
  if (goroutine == impl_->goroutines.end() ||
      goroutine->record.state != schedabi::GoroutineState::Running ||
      goroutine->record.owner_machine != active_execution.machine_id) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "wait preparation requires the current running G");
  }
  if (goroutine->active_wait_node != 0) {
    ++impl_->stats.rejected_wait_transitions;
    return impl_->fail(SchedulerStatus::StateViolation,
                       "goroutine already owns an active wait node");
  }
  if (impl_->external_wait_owners.find(impl_->next_wait_node_id) !=
      impl_->external_wait_owners.end()) {
    ++impl_->stats.rejected_wait_transitions;
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "next prepared wait-node ID is owned by an external waiter");
  }

  try {
    impl_->wait_nodes.emplace_back();
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "wait-node registry exhausted native memory");
  }
  Impl::WaitNode &wait = impl_->wait_nodes.back();
  wait.record.id = impl_->next_wait_node_id;
  wait.record.goroutine_id = goroutine->record.id;
  wait.preferred_processor = active_execution.processor_id;
  wait.record.kind = kind;
  wait.record.flags = select ? schedabi::WaitNodeIsSelect : schedabi::WaitNodeNoFlags;
  if (stack_pointer_slot_count != 0) {
    wait.stack = execution->stack.get();
    try {
      wait.stack_pointers.reserve(stack_pointer_slot_count);
    } catch (const std::bad_alloc &) {
      impl_->wait_nodes.pop_back();
      return impl_->fail(SchedulerStatus::AllocationFailure,
                         "wait frame-root registry exhausted native memory");
    }
    for (std::size_t index = 0; index < stack_pointer_slot_count; ++index) {
      void **slot = stack_pointer_slots[index];
      if (!retain_external_slots) {
        wait.stack_pointer = *slot;
        slot = &wait.stack_pointer;
      }
      std::uint64_t token = 0;
      if (wait.stack->registerExternalPointer(slot, token) != MemoryStatus::Ok) {
        for (std::size_t registered = 0; registered < wait.stack_pointers.size(); ++registered)
          wait.stack->unregisterExternalPointer(wait.stack_pointers[registered].token);
        wait.stack_pointers.clear();
        wait.stack = nullptr;
        impl_->wait_nodes.pop_back();
        return impl_->fail(SchedulerStatus::OwnershipViolation,
                           "wait frame root is not owned by the current G stack");
      }
      wait.stack_pointers.push_back(Impl::WaitNode::StackPointer{slot, token});
      if (!retain_external_slots)
        break;
    }
    wait.record.stack_pointer_token = wait.stack_pointers.front().token;
    wait.record.flags |= schedabi::WaitNodeHasStackPointer;
    wait.record.payload_address = payload_address;
  }
  if (schedabi::validate(wait.record) != schedabi::Status::Ok) {
    if (wait.stack != nullptr) {
      for (std::size_t index = 0; index < wait.stack_pointers.size(); ++index)
        wait.stack->unregisterExternalPointer(wait.stack_pointers[index].token);
    }
    impl_->wait_nodes.pop_back();
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "prepared wait node violates the candidate ABI");
  }
  wait_node_id = wait.record.id;
  goroutine->active_wait_node = wait_node_id;
  ++impl_->next_wait_node_id;
  ++impl_->stats.wait_nodes_prepared;
  return impl_->succeed();
}

SchedulerStatus Scheduler::commitParkCurrent(std::uint64_t wait_node_id, ParkUnlockFunction unlock,
                                             void *unlock_argument) noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.machine_context == nullptr ||
      active_execution.goroutine_context == nullptr || wait_node_id == 0 || unlock == nullptr ||
      unlock_argument == nullptr) {
    return SchedulerStatus::InvalidArgument;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  if (execution->pending_action != ExecutionAction::None) {
    return SchedulerStatus::StateViolation;
  }
  schedabi::WaitReason reason = schedabi::WaitReason::None;
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    const auto wait = impl_->findWait(wait_node_id);
    if (wait == impl_->wait_nodes.end() ||
        wait->record.goroutine_id != active_execution.goroutine_id) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "park commit does not own the prepared wait node");
    }
    if (wait->record.state == schedabi::WaitNodeState::Cancelled) {
      unlock(unlock_argument);
      impl_->consumeWait(*wait);
      return impl_->succeed();
    }
    if (wait->record.state != schedabi::WaitNodeState::Prepared) {
      ++impl_->stats.rejected_wait_transitions;
      return impl_->fail(SchedulerStatus::StateViolation,
                         "park commit requires a prepared wait node");
    }
    reason = static_cast<schedabi::WaitReason>(static_cast<std::uint8_t>(wait->record.kind));
  }

  execution->pending_action = ExecutionAction::Park;
  execution->pending_wait_reason = reason;
  execution->pending_wait_node = wait_node_id;
  execution->pending_unlock = unlock;
  execution->pending_unlock_argument = unlock_argument;
  const ContextStatus context_status =
      switchContext(*active_execution.goroutine_context, *active_execution.machine_context);
  if (context_status != ContextStatus::Ok) {
    execution->pending_action = ExecutionAction::None;
    execution->pending_wait_reason = schedabi::WaitReason::None;
    execution->pending_wait_node = 0;
    execution->pending_unlock = nullptr;
    execution->pending_unlock_argument = nullptr;
    unlock(unlock_argument);
    return SchedulerStatus::OwnershipViolation;
  }

  const SchedulerStatus resume_status = execution->resume_status;
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto wait = impl_->findWait(wait_node_id);
  if (wait == impl_->wait_nodes.end()) {
    return impl_->fail(SchedulerStatus::OwnershipViolation, "resumed G lost its wait-node record");
  }
  if (wait->record.state != schedabi::WaitNodeState::Woken &&
      wait->record.state != schedabi::WaitNodeState::Cancelled) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "resumed G requires a terminal wake/cancel state");
  }
  impl_->consumeWait(*wait);
  return resume_status;
}

SchedulerStatus Scheduler::wake(std::uint64_t wait_node_id, std::uint64_t preferred_processor,
                                bool runnext) noexcept {
  if (impl_ == nullptr || wait_node_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto wait = impl_->findWait(wait_node_id);
  if (wait == impl_->wait_nodes.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "wait-node ID is unknown");
  }
  if (preferred_processor == 0 && wait->preferred_processor != 0) {
    preferred_processor = wait->preferred_processor;
    runnext = true;
  }
  return impl_->wakeLocked(*wait, false, preferred_processor, runnext);
}

SchedulerStatus Scheduler::cancelWait(std::uint64_t wait_node_id,
                                      std::uint64_t preferred_processor) noexcept {
  if (impl_ == nullptr || wait_node_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto wait = impl_->findWait(wait_node_id);
  if (wait == impl_->wait_nodes.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "wait-node ID is unknown");
  }
  if (wait->record.state == schedabi::WaitNodeState::Prepared) {
    wait->record.state = schedabi::WaitNodeState::Cancelled;
    ++impl_->stats.wait_nodes_cancelled;
    impl_->consumeWait(*wait);
    return impl_->succeed();
  }
  return impl_->wakeLocked(*wait, true, preferred_processor, false);
}

SchedulerStatus Scheduler::injectWakeFailureForTesting(SchedulerStatus failure,
                                                       std::uint64_t count) noexcept {
  if (impl_ == nullptr || failure == SchedulerStatus::Ok || count == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->injected_wake_failure = failure;
  impl_->injected_wake_failures = count;
  return impl_->succeed();
}

SchedulerStatus Scheduler::growParkedStack(std::uint64_t goroutine_id,
                                           std::uint64_t required_bytes) noexcept {
  if (impl_ == nullptr || goroutine_id == 0 || required_bytes == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto goroutine = impl_->findG(goroutine_id);
  if (goroutine == impl_->goroutines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "goroutine ID is unknown");
  }
  if (goroutine->record.state != schedabi::GoroutineState::Waiting ||
      goroutine->execution == nullptr || goroutine->execution->stack == nullptr ||
      goroutine->record.wait_node == 0) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "stack relocation requires a committed waiting G");
  }
  const auto wait = impl_->findWait(goroutine->record.wait_node);
  if (wait == impl_->wait_nodes.end() || wait->record.state != schedabi::WaitNodeState::Committed) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "parked stack relocation requires its committed wait node");
  }

  Impl::Execution &execution = *goroutine->execution;
  const StackMetrics before = execution.stack->metrics();
  const std::uintptr_t old_base = reinterpret_cast<std::uintptr_t>(execution.stack->base());
  if (old_base == 0 || before.used > before.capacity ||
      before.capacity > std::numeric_limits<std::uintptr_t>::max() - old_base) {
    return impl_->fail(SchedulerStatus::OwnershipViolation, "parked stack metrics are invalid");
  }
  const std::uintptr_t old_top = old_base + before.capacity;
  const std::uintptr_t old_live = old_top - before.used;
  std::vector<std::uint64_t> stack_pointer_slots;
  bool matched_relocation_site = false;
  try {
    std::uintptr_t frame = execution.native_context.rbp;
    for (std::size_t depth = 0;
         depth < 4096 && frame >= old_live && frame <= old_top - sizeof(std::uintptr_t) &&
         frame % alignof(std::uintptr_t) == 0;
         ++depth) {
      stack_pointer_slots.push_back(frame - old_base);
      std::uintptr_t previous = 0;
      std::memcpy(&previous, reinterpret_cast<const void *>(frame), sizeof(previous));
      if (impl_->stack_maps_installed && frame <= old_top - 2U * sizeof(std::uintptr_t)) {
        std::uintptr_t return_address = 0;
        std::memcpy(&return_address, reinterpret_cast<const void *>(frame + sizeof(std::uintptr_t)),
                    sizeof(return_address));
        const LLVMStackMapRecord *matched_record = nullptr;
        for (const LLVMStackMapRecord &record : impl_->physical_stack_map.records) {
          if (record.function_index >= impl_->physical_stack_map.functions.size()) {
            return impl_->fail(SchedulerStatus::OwnershipViolation,
                               "installed physical stack-map ownership became invalid");
          }
          const LLVMStackMapFunction &function =
              impl_->physical_stack_map.functions[record.function_index];
          if (function.address >
              std::numeric_limits<std::uintptr_t>::max() - record.instruction_offset) {
            return impl_->fail(SchedulerStatus::OwnershipViolation,
                               "installed physical stack-map return PC overflows uintptr");
          }
          if (return_address == function.address + record.instruction_offset) {
            if (matched_record != nullptr) {
              return impl_->fail(SchedulerStatus::OwnershipViolation,
                                 "parked frame matches multiple physical stack-map records");
            }
            matched_record = &record;
          }
        }
        if (matched_record != nullptr) {
          const auto semantic_site = std::find_if(
              impl_->semantic_stack_map.sites.begin(), impl_->semantic_stack_map.sites.end(),
              [&](const gcabi::StackMapSite &site) {
                return site.patchpoint_id == matched_record->patchpoint_id;
              });
          if (semantic_site == impl_->semantic_stack_map.sites.end()) {
            return impl_->fail(SchedulerStatus::OwnershipViolation,
                               "parked physical stack-map record lost its semantic site");
          }
          if ((semantic_site->flags & gcabi::SiteRelocatesStackPointers) != 0) {
            matched_relocation_site = true;
            if (previous < old_live || previous > old_top - sizeof(std::uintptr_t) ||
                previous % alignof(std::uintptr_t) != 0) {
              return impl_->fail(
                  SchedulerStatus::OwnershipViolation,
                  "parked stack-map caller frame pointer lies outside the live stack");
            }
            // The return PC is owned by the current (callee) frame, while the
            // stack-map DWARF registers describe the caller at the statepoint.
            // Its RBP is the previous frame pointer saved by this callee.
            const std::uintptr_t location_frame = previous;
            for (const LLVMLocation &location : matched_record->locations) {
              if (location.kind == LLVMLocationKind::Constant ||
                  location.kind == LLVMLocationKind::ConstantIndex ||
                  location.kind == LLVMLocationKind::Register) {
                continue;
              }
              if (location.kind != LLVMLocationKind::Indirect || location.dwarf_register != 6 ||
                  location.size != sizeof(std::uintptr_t)) {
                return impl_->fail(
                    SchedulerStatus::OwnershipViolation,
                    "parked stack-map relocation encountered an unsupported location");
              }
              const std::intptr_t signed_offset = location.offset_or_constant;
              std::uintptr_t slot = 0;
              if (signed_offset < 0) {
                const std::uintptr_t magnitude =
                    static_cast<std::uintptr_t>(-(signed_offset + 1)) + 1U;
                if (location_frame < magnitude) {
                  return impl_->fail(SchedulerStatus::OwnershipViolation,
                                     "parked stack-map slot underflows uintptr");
                }
                slot = location_frame - magnitude;
              } else {
                const std::uintptr_t magnitude = static_cast<std::uintptr_t>(signed_offset);
                if (location_frame > std::numeric_limits<std::uintptr_t>::max() - magnitude) {
                  return impl_->fail(SchedulerStatus::OwnershipViolation,
                                     "parked stack-map slot overflows uintptr");
                }
                slot = location_frame + magnitude;
              }
              if (slot < old_live || slot > old_top - sizeof(std::uintptr_t) ||
                  slot % alignof(std::uintptr_t) != 0) {
                return impl_->fail(SchedulerStatus::OwnershipViolation,
                                   "parked stack-map slot lies outside the live stack");
              }
              const std::uint64_t slot_offset = slot - old_base;
              if (std::find(stack_pointer_slots.begin(), stack_pointer_slots.end(), slot_offset) ==
                  stack_pointer_slots.end()) {
                stack_pointer_slots.push_back(slot_offset);
              }
            }
          }
        }
      }
      if (previous <= frame) {
        break;
      }
      frame = previous;
    }
    if (impl_->stack_maps_installed && !wait->stack_pointers.empty() && !matched_relocation_site) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "parked frame roots have no matching stack-relocation return PC");
    }
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "frame-pointer relocation metadata exhausted native memory");
  }

  std::intptr_t displacement = 0;
  const MemoryStatus growth =
      execution.stack->growDownward(required_bytes, stack_pointer_slots, displacement);
  if (growth != MemoryStatus::Ok) {
    return impl_->fail(growth == MemoryStatus::AllocationFailure
                           ? SchedulerStatus::AllocationFailure
                           : SchedulerStatus::StateViolation,
                       "Book 7 stack strategy rejected parked downward relocation");
  }
  if (displacement == 0) {
    return impl_->succeed();
  }
  const StackMetrics after = execution.stack->metrics();
  const std::uintptr_t new_base = reinterpret_cast<std::uintptr_t>(execution.stack->base());
  const std::uintptr_t new_top = new_base + after.capacity;
  const auto relocate = [&](std::uint64_t &value) noexcept {
    if (value >= old_live && value < old_top) {
      value = static_cast<std::uint64_t>(static_cast<std::intptr_t>(value) + displacement);
    }
  };
  relocate(execution.native_context.stack_pointer);
  relocate(execution.native_context.rbp);
  relocate(execution.native_context.rbx);
  relocate(execution.native_context.r12);
  relocate(execution.native_context.r13);
  relocate(execution.native_context.r14);
  relocate(execution.native_context.r15);
  execution.native_context.stack_bottom = reinterpret_cast<void *>(new_base);
  execution.native_context.stack_size = after.capacity;
  goroutine->record.context.stack_pointer = execution.native_context.stack_pointer;
  goroutine->record.context.frame_pointer = execution.native_context.rbp;
  goroutine->record.context.stack_low = new_base;
  goroutine->record.context.stack_high = new_top;
  goroutine->record.context.root_epoch = impl_->heap.safepointEpoch();
  impl_->syncWait(*wait);
  if (validateContext(execution.native_context) != ContextStatus::Ok ||
      schedabi::validate(goroutine->record) != schedabi::Status::Ok ||
      schedabi::validate(wait->record) != schedabi::Status::Ok) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "relocated parked stack failed context/ABI validation");
  }
  ++impl_->stats.parked_stack_relocations;
  return impl_->succeed();
}

SchedulerStatus Scheduler::enterSyscallCurrent() noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.machine_id == 0 || active_execution.goroutine_id == 0 ||
      active_execution.processor_id == 0) {
    return SchedulerStatus::StateViolation;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  if (execution->pending_action != ExecutionAction::None || execution->stack == nullptr) {
    return SchedulerStatus::StateViolation;
  }
  const std::uint64_t stack_pointer = physicalStackPointer();
  const std::uint64_t program_counter =
      reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
  const std::uint64_t frame_pointer = reinterpret_cast<std::uintptr_t>(__builtin_frame_address(0));

  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(active_execution.machine_id);
  const auto goroutine = impl_->findG(active_execution.goroutine_id);
  const auto processor = impl_->findP(active_execution.processor_id);
  if (machine == impl_->machines.end() || goroutine == impl_->goroutines.end() ||
      processor == impl_->processors.end() ||
      machine->record.state != schedabi::MachineState::Running ||
      machine->record.current_goroutine != goroutine->record.id ||
      machine->record.current_processor != processor->record.id ||
      processor->record.owner_machine != machine->record.id ||
      goroutine->record.state != schedabi::GoroutineState::Running) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "syscall entry requires the current running G/M/P triple");
  }
  const StackMetrics metrics = execution->stack->metrics();
  const std::uint64_t low = reinterpret_cast<std::uintptr_t>(execution->stack->base());
  const std::uint64_t high = low + metrics.capacity;
  if (stack_pointer < low || stack_pointer >= high || program_counter == 0 ||
      execution->stack->setUsed(high - stack_pointer) != MemoryStatus::Ok) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "syscall entry cannot publish a scannable stack context");
  }
  impl_->heap.noteSafepoint();
  goroutine->record.state = schedabi::GoroutineState::Syscall;
  goroutine->record.wait_reason = schedabi::WaitReason::Syscall;
  goroutine->record.flags = schedabi::GoroutineOwnsStack | schedabi::GoroutineContextSaved |
                            schedabi::GoroutineRootsPublished;
  goroutine->record.owner_processor = 0;
  goroutine->record.context.stack_pointer = stack_pointer;
  goroutine->record.context.program_counter = program_counter;
  goroutine->record.context.frame_pointer = frame_pointer;
  goroutine->record.context.stack_low = low;
  goroutine->record.context.stack_high = high;
  goroutine->record.context.root_epoch = impl_->heap.safepointEpoch();
  if (impl_->safepoints.enterNative(machine->record.safepoint_token, true) != MemoryStatus::Ok) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "Book 7 safepoint coordinator rejected syscall entry");
  }
  execution->syscall_processor = processor->record.id;
  PointerFreeAllocationCache::releaseCurrentThreadLease();
  active_execution.allocation_cache = nullptr;
  execution_allocation_cache_ = nullptr;
  selection_random_owner_ = nullptr;
  selection_random_state_ = nullptr;
  processor->record.state = schedabi::ProcessorState::Idle;
  processor->record.owner_machine = 0;
  machine->record.state = schedabi::MachineState::Blocked;
  machine->record.flags = schedabi::MachineRootsPublished;
  machine->record.current_processor = 0;
  active_execution.processor_id = 0;
  if (attached_machine.owner == this && attached_machine.machine_id == machine->record.id) {
    attached_machine.processor_id = 0;
  }
  ++impl_->stats.syscalls_entered;
  ++impl_->stats.processor_handoffs;
  impl_->noteTrace(SchedulerTraceKind::SyscallEnter, goroutine->record.id, machine->record.id,
                   execution->syscall_processor);
  return impl_->succeed();
}

SchedulerStatus Scheduler::exitSyscallCurrent() noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.machine_id == 0 || active_execution.goroutine_id == 0 ||
      active_execution.processor_id != 0) {
    return SchedulerStatus::StateViolation;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto machine = impl_->findM(active_execution.machine_id);
  const auto goroutine = impl_->findG(active_execution.goroutine_id);
  if (machine == impl_->machines.end() || goroutine == impl_->goroutines.end() ||
      machine->record.state != schedabi::MachineState::Blocked ||
      machine->record.current_goroutine != goroutine->record.id ||
      machine->record.current_processor != 0 ||
      goroutine->record.state != schedabi::GoroutineState::Syscall) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "syscall exit requires the current blocked M/G pair");
  }
  auto processor = impl_->findP(execution->syscall_processor);
  if (processor == impl_->processors.end() ||
      processor->record.state != schedabi::ProcessorState::Idle) {
    processor = std::find_if(impl_->processors.begin(), impl_->processors.end(),
                             [](const Impl::Processor &candidate) {
                               return candidate.record.state == schedabi::ProcessorState::Idle;
                             });
  }
  if (processor == impl_->processors.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "syscall return cannot reacquire an idle P");
  }
  if (impl_->safepoints.leaveNative(machine->record.safepoint_token) != MemoryStatus::Ok) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "syscall return is delayed by a requested safepoint");
  }
  processor->record.state = schedabi::ProcessorState::Running;
  processor->record.owner_machine = machine->record.id;
  machine->record.state = schedabi::MachineState::Running;
  machine->record.flags = schedabi::MachineNoFlags;
  machine->record.current_processor = processor->record.id;
  goroutine->record.state = schedabi::GoroutineState::Running;
  goroutine->record.wait_reason = schedabi::WaitReason::None;
  goroutine->record.flags = schedabi::GoroutineOwnsStack;
  goroutine->record.owner_processor = processor->record.id;
  clearSavedRegisters(goroutine->record.context);
  active_execution.processor_id = processor->record.id;
  active_execution.allocation_cache = processor->allocation_cache.get();
  execution_allocation_cache_ = active_execution.allocation_cache;
  selection_random_owner_ = this;
  selection_random_state_ = &processor->selection_random_state;
  if (attached_machine.owner == this && attached_machine.machine_id == machine->record.id) {
    attached_machine.processor_id = processor->record.id;
  }
  execution->syscall_processor = 0;
  ++impl_->stats.syscalls_exited;
  impl_->noteTrace(SchedulerTraceKind::SyscallExit, goroutine->record.id, machine->record.id,
                   processor->record.id);
  return impl_->succeed();
}

SchedulerStatus Scheduler::requestPreemption(std::uint64_t goroutine_id) noexcept {
  if (impl_ == nullptr || goroutine_id == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto goroutine = impl_->findG(goroutine_id);
  if (goroutine == impl_->goroutines.end()) {
    return impl_->fail(SchedulerStatus::NotFound, "goroutine ID is unknown");
  }
  if (goroutine->record.state == schedabi::GoroutineState::Dead ||
      goroutine->record.state == schedabi::GoroutineState::Idle ||
      goroutine->record.state == schedabi::GoroutineState::Syscall) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "preemption request requires managed runnable/running work");
  }
  if (!goroutine->preemption_requested) {
    goroutine->preemption_requested = true;
    ++impl_->stats.preemptions_requested;
  }
  return impl_->succeed();
}

SchedulerStatus Scheduler::pollPreemptionCurrent() noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.machine_context == nullptr ||
      active_execution.goroutine_context == nullptr) {
    return SchedulerStatus::StateViolation;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    const auto goroutine = impl_->findG(active_execution.goroutine_id);
    if (goroutine == impl_->goroutines.end() ||
        goroutine->record.state != schedabi::GoroutineState::Running) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "preemption poll requires the current running G");
    }
    if (!goroutine->preemption_requested) {
      return impl_->succeed();
    }
    if (execution->critical_depth != 0) {
      ++impl_->stats.preemptions_deferred;
      return impl_->succeed();
    }
  }
  if (execution->pending_action != ExecutionAction::None) {
    return SchedulerStatus::StateViolation;
  }
  execution->pending_action = ExecutionAction::Preempt;
  const ContextStatus status =
      switchContext(*active_execution.goroutine_context, *active_execution.machine_context);
  if (status != ContextStatus::Ok) {
    execution->pending_action = ExecutionAction::None;
    return SchedulerStatus::OwnershipViolation;
  }
  return execution->resume_status;
}

SchedulerStatus Scheduler::enterCriticalCurrent() noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr) {
    return SchedulerStatus::StateViolation;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto goroutine = impl_->findG(active_execution.goroutine_id);
  if (goroutine == impl_->goroutines.end() ||
      goroutine->record.state != schedabi::GoroutineState::Running ||
      execution->critical_depth == std::numeric_limits<std::uint32_t>::max()) {
    return impl_->fail(SchedulerStatus::StateViolation,
                       "runtime critical entry requires the current running G");
  }
  ++execution->critical_depth;
  return impl_->succeed();
}

SchedulerStatus Scheduler::leaveCriticalCurrent() noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr) {
    return SchedulerStatus::StateViolation;
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (execution->critical_depth == 0) {
    return impl_->fail(SchedulerStatus::StateViolation, "runtime critical depth underflow");
  }
  --execution->critical_depth;
  return impl_->succeed();
}

[[noreturn]] void Scheduler::finishCurrent() noexcept {
  if (impl_ == nullptr || active_execution.owner != this || active_execution.execution == nullptr ||
      active_execution.machine_context == nullptr ||
      active_execution.goroutine_context == nullptr) {
    std::fputs("Lions fatal: finishCurrent has no active execution\n", stderr);
    std::abort();
  }
  auto *execution = static_cast<Impl::Execution *>(active_execution.execution);
  if (execution->pending_action != ExecutionAction::None) {
    std::fputs("Lions fatal: finishCurrent found a pending action\n", stderr);
    std::abort();
  }
  execution->pending_action = ExecutionAction::Finish;
  const ContextStatus status =
      switchContext(*active_execution.goroutine_context, *active_execution.machine_context);
  if (status != ContextStatus::Ok) {
    const NativeContext &machine = *active_execution.machine_context;
    const ContextStatus machine_validation = validateContext(machine);
    const std::uint64_t stack_bottom = reinterpret_cast<std::uintptr_t>(machine.stack_bottom);
    const bool stack_range_overflows =
        machine.stack_bottom != nullptr &&
        machine.stack_size > std::numeric_limits<std::uint64_t>::max() - stack_bottom;
    const bool stack_pointer_in_range =
        machine.stack_bottom == nullptr ||
        (!stack_range_overflows && machine.stack_pointer >= stack_bottom &&
         machine.stack_pointer - stack_bottom < machine.stack_size);
    std::fprintf(stderr,
                 "Lions fatal: finishCurrent context switch: %s "
                 "(same=%s machine-validation=%s machine-pending-previous=%s "
                 "sp-zero=%s pc-zero=%s sp-aligned=%s fp-valid=%s reserved-zero=%s "
                 "stack-pair-valid=%s stack-range-valid=%s sp=0x%llx "
                 "stack-bottom=%p stack-size=%llu)\n",
                 contextStatusName(status),
                 active_execution.goroutine_context == active_execution.machine_context ? "true"
                                                                                        : "false",
                 contextStatusName(machine_validation),
                 machine.pending_previous == nullptr ? "false" : "true",
                 machine.stack_pointer == 0 ? "true" : "false",
                 machine.program_counter == 0 ? "true" : "false",
                 (machine.stack_pointer & 0x07U) == 0 ? "true" : "false",
                 (machine.mxcsr & 0xffff0000U) == 0 ? "true" : "false",
                 machine.reserved == 0 ? "true" : "false",
                 (machine.stack_bottom == nullptr) == (machine.stack_size == 0) ? "true" : "false",
                 stack_pointer_in_range ? "true" : "false",
                 static_cast<unsigned long long>(machine.stack_pointer), machine.stack_bottom,
                 static_cast<unsigned long long>(machine.stack_size));
  }
  std::abort();
}

std::uint64_t Scheduler::currentMachineId() const noexcept {
  if (active_execution.owner == this) {
    return active_execution.machine_id;
  }
  if (attached_machine.owner == this) {
    return attached_machine.machine_id;
  }
  return 0;
}

std::uint64_t Scheduler::currentGoroutineId() const noexcept {
  return active_execution.owner == this ? active_execution.goroutine_id : 0;
}

std::uint64_t Scheduler::currentProcessorId() const noexcept {
  if (active_execution.owner == this) {
    return active_execution.processor_id;
  }
  if (attached_machine.owner == this) {
    return attached_machine.processor_id;
  }
  return 0;
}

bool Scheduler::currentStackContains(const void *pointer) const noexcept {
  if (pointer == nullptr || impl_ == nullptr || active_execution.owner != this ||
      active_execution.execution == nullptr)
    return false;
  const auto *const execution = static_cast<const Impl::Execution *>(active_execution.execution);
  if (execution->stack == nullptr || execution->stack->base() == nullptr)
    return false;
  const StackMetrics metrics = execution->stack->metrics();
  const std::uintptr_t begin = reinterpret_cast<std::uintptr_t>(execution->stack->base());
  const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(pointer);
  return address >= begin && address - begin < metrics.capacity;
}

PointerFreeAllocationCache *Scheduler::currentAllocationCache() noexcept {
  return active_execution.owner == this ? active_execution.allocation_cache : nullptr;
}

Scheduler *Scheduler::current() noexcept {
  if (active_execution.owner != nullptr)
    return active_execution.owner;
  return attached_machine.owner;
}

std::size_t Scheduler::randomIndexSlow(std::size_t upper_bound) noexcept {
  if (impl_ == nullptr || upper_bound <= 1) {
    return 0;
  }
  const std::uint64_t bound = static_cast<std::uint64_t>(upper_bound);
  const std::uint64_t threshold = (std::uint64_t{0} - bound) % bound;
  for (;;) {
    std::uint64_t value =
        impl_->random_state.fetch_add(UINT64_C(0x9e3779b97f4a7c15), std::memory_order_relaxed) +
        UINT64_C(0x9e3779b97f4a7c15);
    value = (value ^ (value >> 30U)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27U)) * UINT64_C(0x94d049bb133111eb);
    value ^= value >> 31U;
    if (value >= threshold) {
      // Every power-of-two bound needs no division; rejection sampling below
      // retains unbiased results for all other bounds.
      if ((bound & (bound - 1U)) == 0)
        return static_cast<std::size_t>(value & (bound - 1U));
      return static_cast<std::size_t>(value % bound);
    }
  }
}

bool Scheduler::goroutine(std::uint64_t id, schedabi::GoroutineRecord &record) const noexcept {
  if (impl_ == nullptr || id == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto value = impl_->findG(id);
  if (value == impl_->goroutines.end()) {
    return false;
  }
  record = value->record;
  return true;
}

bool Scheduler::machine(std::uint64_t id, schedabi::MachineRecord &record) const noexcept {
  if (impl_ == nullptr || id == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto value = impl_->findM(id);
  if (value == impl_->machines.end()) {
    return false;
  }
  record = value->record;
  return true;
}

bool Scheduler::processor(std::uint64_t id, schedabi::ProcessorRecord &record) const noexcept {
  if (impl_ == nullptr || id == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto value = impl_->findP(id);
  if (value == impl_->processors.end()) {
    return false;
  }
  record = value->record;
  return true;
}

bool Scheduler::execution(std::uint64_t id, GoroutineExecutionSnapshot &snapshot) const noexcept {
  snapshot = {};
  if (impl_ == nullptr || id == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto value = impl_->findG(id);
  if (value == impl_->goroutines.end()) {
    return false;
  }
  if (value->execution == nullptr) {
    return true;
  }
  const Impl::Execution &execution = *value->execution;
  const StackMetrics metrics =
      execution.stack == nullptr ? execution.retired_stack_metrics : execution.stack->metrics();
  snapshot.executable = true;
  snapshot.stack_base = execution.stack == nullptr
                            ? execution.retired_stack_base
                            : reinterpret_cast<std::uintptr_t>(execution.stack->base());
  snapshot.stack_capacity = metrics.capacity;
  snapshot.stack_used = metrics.used;
  snapshot.native_stack_pointer = execution.native_context.stack_pointer;
  snapshot.native_program_counter = execution.native_context.program_counter;
  snapshot.entry_count = execution.entry_count.load(std::memory_order_relaxed);
  snapshot.return_count = execution.return_count.load(std::memory_order_relaxed);
  snapshot.switch_count = execution.switch_count.load(std::memory_order_relaxed);
  return true;
}

bool Scheduler::waitNode(std::uint64_t id, schedabi::WaitNodeRecord &record) const noexcept {
  if (impl_ == nullptr || id == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto value = impl_->findWait(id);
  if (value == impl_->wait_nodes.end()) {
    return false;
  }
  impl_->syncWait(*value);
  record = value->record;
  return true;
}

std::uint64_t Scheduler::runnableCount() const noexcept {
  if (impl_ == nullptr) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return static_cast<std::uint64_t>(std::count_if(
      impl_->goroutines.begin(), impl_->goroutines.end(), [](const Impl::Goroutine &value) {
        return value.record.state == schedabi::GoroutineState::Runnable;
      }));
}

SchedulerMetrics Scheduler::metrics() const noexcept {
  SchedulerMetrics result;
  if (impl_ == nullptr) {
    return result;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  for (const Impl::Goroutine &goroutine : impl_->goroutines) {
    switch (goroutine.record.state) {
    case schedabi::GoroutineState::Idle:
      ++result.idle;
      break;
    case schedabi::GoroutineState::Runnable:
      ++result.runnable;
      break;
    case schedabi::GoroutineState::Running:
      ++result.running;
      break;
    case schedabi::GoroutineState::Waiting:
      ++result.waiting;
      break;
    case schedabi::GoroutineState::Syscall:
      ++result.syscall;
      break;
    case schedabi::GoroutineState::Preempted:
      ++result.preempted;
      break;
    case schedabi::GoroutineState::Dead:
      ++result.dead;
      break;
    }
  }
  result.global_queue = impl_->global.size();
  for (const Impl::Processor &processor : impl_->processors) {
    result.local_queue += processor.local.size();
    result.runnext += processor.runnext != 0 ? 1U : 0U;
  }
  return result;
}

bool Scheduler::detectDeadlock() const noexcept {
  if (impl_ == nullptr) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  bool has_waiting = false;
  for (const Impl::Goroutine &goroutine : impl_->goroutines) {
    if (goroutine.record.state == schedabi::GoroutineState::Runnable ||
        goroutine.record.state == schedabi::GoroutineState::Running ||
        goroutine.record.state == schedabi::GoroutineState::Syscall ||
        goroutine.record.state == schedabi::GoroutineState::Preempted) {
      return false;
    }
    if (goroutine.record.state == schedabi::GoroutineState::Waiting) {
      has_waiting = true;
      if (goroutine.record.wait_reason == schedabi::WaitReason::Timer ||
          goroutine.record.wait_reason == schedabi::WaitReason::Network) {
        return false;
      }
    }
  }
  return has_waiting;
}

std::string Scheduler::goroutineDump() const {
  if (impl_ == nullptr) {
    return "scheduler unavailable\n";
  }
  const auto state_name = [](schedabi::GoroutineState state) noexcept {
    switch (state) {
    case schedabi::GoroutineState::Idle:
      return "idle";
    case schedabi::GoroutineState::Runnable:
      return "runnable";
    case schedabi::GoroutineState::Running:
      return "running";
    case schedabi::GoroutineState::Waiting:
      return "waiting";
    case schedabi::GoroutineState::Syscall:
      return "syscall";
    case schedabi::GoroutineState::Preempted:
      return "preempted";
    case schedabi::GoroutineState::Dead:
      return "dead";
    }
    return "unknown";
  };
  std::lock_guard<std::mutex> lock(impl_->mutex);
  std::ostringstream output;
  for (const Impl::Goroutine &goroutine : impl_->goroutines) {
    output << "goroutine " << goroutine.record.id << " state=" << state_name(goroutine.record.state)
           << " wait=" << static_cast<unsigned>(goroutine.record.wait_reason)
           << " m=" << goroutine.record.owner_machine << " p=" << goroutine.record.owner_processor
           << " node=" << goroutine.record.wait_node << '\n';
  }
  return output.str();
}

std::vector<SchedulerTraceEvent> Scheduler::trace() const {
  if (impl_ == nullptr) {
    return {};
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->trace_events;
}

SchedulerStatus Scheduler::validate() noexcept {
  if (impl_ == nullptr) {
    return SchedulerStatus::AllocationFailure;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  ++impl_->stats.invariant_checks;

  std::vector<std::uint64_t> queued;
  try {
    queued.insert(queued.end(), impl_->global.begin(), impl_->global.end());
    for (Impl::Processor &processor : impl_->processors) {
      impl_->syncProcessor(processor);
      if (schedabi::validate(processor.record) != schedabi::Status::Ok) {
        return impl_->fail(SchedulerStatus::OwnershipViolation,
                           "processor record fails candidate ABI validation");
      }
      processor.local.appendTo(queued);
      if (processor.runnext != 0) {
        queued.push_back(processor.runnext);
      }
      if (processor.record.state == schedabi::ProcessorState::Running) {
        const auto owner = impl_->findM(processor.record.owner_machine);
        if (owner == impl_->machines.end() ||
            owner->record.current_processor != processor.record.id) {
          return impl_->fail(SchedulerStatus::OwnershipViolation,
                             "running P does not have a reciprocal M owner");
        }
      }
    }
  } catch (const std::bad_alloc &) {
    return impl_->fail(SchedulerStatus::AllocationFailure,
                       "invariant queue snapshot exhausted native memory");
  }
  std::sort(queued.begin(), queued.end());
  if (std::adjacent_find(queued.begin(), queued.end()) != queued.end()) {
    return impl_->fail(SchedulerStatus::OwnershipViolation,
                       "a goroutine appears in more than one run queue");
  }
  std::uint64_t reusable = impl_->reusable_stack_head;
  for (std::size_t depth = 0; reusable != 0; ++depth) {
    if (depth >= impl_->goroutines.size()) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "reusable stack chain contains a cycle");
    }
    const auto owner = impl_->findG(reusable);
    if (owner == impl_->goroutines.end() || owner->record.state != schedabi::GoroutineState::Dead ||
        owner->execution == nullptr || owner->execution->stack == nullptr) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "reusable stack chain references a non-dead owner");
    }
    reusable = owner->reusable_stack_next;
  }

  for (const Impl::Machine &machine : impl_->machines) {
    if (schedabi::validate(machine.record) != schedabi::Status::Ok) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "machine record fails candidate ABI validation");
    }
    if (machine.attached != (machine.host_thread != std::thread::id{}) ||
        (machine.attached && machine.record.current_processor == 0 &&
         machine.record.state != schedabi::MachineState::Blocked)) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "host-thread attachment and M/P ownership disagree");
    }
  }
  for (const Impl::Goroutine &goroutine : impl_->goroutines) {
    if (schedabi::validate(goroutine.record) != schedabi::Status::Ok) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "goroutine record fails candidate ABI validation");
    }
    const bool in_queue = std::binary_search(queued.begin(), queued.end(), goroutine.record.id);
    if (in_queue != (goroutine.record.state == schedabi::GoroutineState::Runnable)) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "runnable state and physical queue membership disagree");
    }
    if (goroutine.record.state == schedabi::GoroutineState::Running) {
      const auto owner = impl_->findM(goroutine.record.owner_machine);
      if (owner == impl_->machines.end() ||
          owner->record.current_goroutine != goroutine.record.id ||
          owner->record.current_processor != goroutine.record.owner_processor) {
        return impl_->fail(SchedulerStatus::OwnershipViolation,
                           "running G does not have reciprocal M/P ownership");
      }
    }
    if (goroutine.record.state == schedabi::GoroutineState::Syscall) {
      const auto owner = impl_->findM(goroutine.record.owner_machine);
      if (owner == impl_->machines.end() ||
          owner->record.state != schedabi::MachineState::Blocked ||
          owner->record.current_goroutine != goroutine.record.id ||
          owner->record.current_processor != 0) {
        return impl_->fail(SchedulerStatus::OwnershipViolation,
                           "syscall G does not have a reciprocal blocked M owner");
      }
    }
    if (goroutine.record.state == schedabi::GoroutineState::Waiting &&
        impl_->findWait(goroutine.record.wait_node) == impl_->wait_nodes.end()) {
      const auto owner = impl_->external_wait_owners.find(goroutine.record.wait_node);
      if (owner == impl_->external_wait_owners.end() || owner->second != goroutine.record.id) {
        return impl_->fail(SchedulerStatus::OwnershipViolation,
                           "waiting G does not own its external wait-node ID");
      }
    }
  }
  for (Impl::WaitNode &wait : impl_->wait_nodes) {
    impl_->syncWait(wait);
    if (schedabi::validate(wait.record) != schedabi::Status::Ok) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "wait-node record fails candidate ABI validation");
    }
    const auto goroutine = impl_->findG(wait.record.goroutine_id);
    if (goroutine == impl_->goroutines.end()) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "wait node references a missing goroutine");
    }
    if (wait.record.state == schedabi::WaitNodeState::Prepared &&
        goroutine->record.state != schedabi::GoroutineState::Running) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "prepared wait node is not owned by a running G");
    }
    if (wait.record.state == schedabi::WaitNodeState::Committed &&
        (goroutine->record.state != schedabi::GoroutineState::Waiting ||
         goroutine->record.wait_node != wait.record.id)) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "committed wait node is not owned by a waiting G");
    }
    if ((wait.record.state == schedabi::WaitNodeState::Woken ||
         wait.record.state == schedabi::WaitNodeState::Cancelled) &&
        goroutine->record.state != schedabi::GoroutineState::Runnable &&
        goroutine->record.state != schedabi::GoroutineState::Running) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "terminal wait node does not own a resumed G");
    }
  }
  for (const auto &[wait_node_id, goroutine_id] : impl_->external_wait_owners) {
    const auto goroutine = impl_->findG(goroutine_id);
    if (wait_node_id == 0 || impl_->findWait(wait_node_id) != impl_->wait_nodes.end() ||
        goroutine == impl_->goroutines.end() ||
        goroutine->record.state != schedabi::GoroutineState::Waiting ||
        goroutine->record.wait_node != wait_node_id) {
      return impl_->fail(SchedulerStatus::OwnershipViolation,
                         "external wait-node index and waiting G disagree");
    }
  }
  return impl_->succeed();
}

} // namespace lions::runtime
