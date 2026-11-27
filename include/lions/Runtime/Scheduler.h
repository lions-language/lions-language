// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_SCHEDULER_H
#define LIONS_RUNTIME_SCHEDULER_H

#include "lions/Runtime/Context.h"
#include "lions/Runtime/SchedulerABI.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace lions::runtime {

class Channel;
class PointerFreeAllocationCache;
class Runtime;
struct LLVMStackMap;
struct SemanticStackMap;

enum class SchedulerStatus : std::uint8_t {
  Ok,
  InvalidArgument,
  AllocationFailure,
  NotFound,
  StateViolation,
  OwnershipViolation,
  Empty,
};

[[nodiscard]] const char *schedulerStatusName(SchedulerStatus status) noexcept;

struct SchedulerConfig final {
  std::uint32_t processor_count = 1;
  std::uint32_t local_queue_capacity = 256;
  std::uint32_t runnext_budget = 1;
  // Native runtime calls execute on the goroutine stack. Stack relocation is
  // currently safe only after a goroutine has parked, so a running C++ call
  // chain cannot transparently grow a 4-KiB stack. Keep a conservative common
  // floor in every build profile; stack pooling and lazy page population avoid
  // the former per-goroutine 64-KiB clear cost without sacrificing correctness.
  std::uint64_t initial_stack_bytes = 64U * 1024U;
  std::uint64_t maximum_stack_bytes = 1024U * 1024U;
  std::uint64_t selection_seed = 0x6a09e667f3bcc909ULL;
};

enum class GoroutineStopReason : std::uint8_t {
  None,
  Yielded,
  Parked,
  Finished,
  Preempted,
};

struct GoroutineRunResult final {
  std::uint64_t goroutine_id = 0;
  GoroutineStopReason reason = GoroutineStopReason::None;
};

struct WorkerRunStats final {
  std::uint64_t activations = 0;
  std::uint64_t yielded = 0;
  std::uint64_t parked = 0;
  std::uint64_t finished = 0;
  std::uint64_t preempted = 0;
  std::uint64_t empty_polls = 0;
};

struct GoroutineExecutionSnapshot final {
  bool executable = false;
  std::uintptr_t stack_base = 0;
  std::uint64_t stack_capacity = 0;
  std::uint64_t stack_used = 0;
  std::uint64_t native_stack_pointer = 0;
  std::uint64_t native_program_counter = 0;
  std::uint64_t entry_count = 0;
  std::uint64_t return_count = 0;
  std::uint64_t switch_count = 0;
};

struct SchedulerStats final {
  std::uint64_t goroutines_created = 0;
  std::uint64_t machines_created = 0;
  std::uint64_t dispatches = 0;
  std::uint64_t yields = 0;
  std::uint64_t parks = 0;
  std::uint64_t readies = 0;
  std::uint64_t exits = 0;
  std::uint64_t local_enqueues = 0;
  std::uint64_t global_enqueues = 0;
  std::uint64_t runnext_enqueues = 0;
  std::uint64_t overflow_batches = 0;
  std::uint64_t stolen_goroutines = 0;
  std::uint64_t wait_nodes_prepared = 0;
  std::uint64_t wait_nodes_committed = 0;
  std::uint64_t wait_nodes_woken = 0;
  std::uint64_t wait_nodes_cancelled = 0;
  std::uint64_t wait_nodes_consumed = 0;
  std::uint64_t rejected_wait_transitions = 0;
  std::uint64_t parked_stack_relocations = 0;
  std::uint64_t syscalls_entered = 0;
  std::uint64_t syscalls_exited = 0;
  std::uint64_t processor_handoffs = 0;
  std::uint64_t preemptions_requested = 0;
  std::uint64_t preemptions_completed = 0;
  std::uint64_t preemptions_deferred = 0;
  std::uint64_t trace_events_dropped = 0;
  std::uint64_t invariant_checks = 0;
};

using ParkUnlockFunction = void (*)(void *argument) noexcept;

enum class SchedulerTraceKind : std::uint8_t {
  Spawn,
  Dispatch,
  Yield,
  Park,
  Wake,
  Cancel,
  Preempt,
  SyscallEnter,
  SyscallExit,
  Finish,
};

struct SchedulerTraceEvent final {
  std::uint64_t sequence = 0;
  SchedulerTraceKind kind = SchedulerTraceKind::Spawn;
  std::uint64_t goroutine_id = 0;
  std::uint64_t machine_id = 0;
  std::uint64_t processor_id = 0;
};

struct SchedulerMetrics final {
  std::uint64_t idle = 0;
  std::uint64_t runnable = 0;
  std::uint64_t running = 0;
  std::uint64_t waiting = 0;
  std::uint64_t syscall = 0;
  std::uint64_t preempted = 0;
  std::uint64_t dead = 0;
  std::uint64_t local_queue = 0;
  std::uint64_t global_queue = 0;
  std::uint64_t runnext = 0;
};

// An exact, immutable copy of the managed roots resolved from production
// statepoints in committed waiting goroutines.  The snapshot deliberately
// carries values rather than native stack-slot addresses so a collector never
// retains pointers into a movable G stack.
struct ParkedRootSnapshot final {
  std::vector<void *> roots;
  // Dynamic interface data may contain scalar bits or a native pointer.  The
  // Runtime filters these values by heap membership instead of treating them
  // as a corrupt exact managed root.
  std::vector<void *> dynamic_roots;
  std::uint64_t waiting_goroutines = 0;
  std::uint64_t matched_frames = 0;
};

class Scheduler final {
public:
  explicit Scheduler(SchedulerConfig config = {});
  ~Scheduler();

  Scheduler(const Scheduler &) = delete;
  Scheduler &operator=(const Scheduler &) = delete;

  [[nodiscard]] SchedulerStatus status() const noexcept;
  [[nodiscard]] std::string lastError() const;
  [[nodiscard]] SchedulerStats stats() const noexcept;
  // Installs one already-relocated physical/semantic map pair for exact parked
  // stack relocation. The caller may release its copies after this returns.
  [[nodiscard]] SchedulerStatus installStackMaps(const LLVMStackMap &physical,
                                                 const SemanticStackMap &semantic) noexcept;
  // Resolves direct/interior managed roots for every committed waiting G.
  // Runnable, running, syscall, and preempted goroutines are rejected until
  // the complete safepoint coordinator can publish their contexts as well.
  [[nodiscard]] SchedulerStatus snapshotParkedRoots(ParkedRootSnapshot &snapshot) noexcept;

  [[nodiscard]] SchedulerStatus registerMachine(std::uint64_t &machine_id) noexcept;
  [[nodiscard]] SchedulerStatus acquireProcessor(std::uint64_t machine_id,
                                                 std::uint64_t processor_id = 0) noexcept;
  [[nodiscard]] SchedulerStatus releaseProcessor(std::uint64_t machine_id) noexcept;
  [[nodiscard]] SchedulerStatus attachMachine(std::uint64_t machine_id) noexcept;
  [[nodiscard]] SchedulerStatus detachMachine(std::uint64_t machine_id) noexcept;

  [[nodiscard]] SchedulerStatus spawn(const schedabi::SavedContext &initial_context,
                                      std::uint64_t &goroutine_id,
                                      std::uint64_t preferred_processor = 0) noexcept;
  [[nodiscard]] SchedulerStatus spawn(ContextEntry entry, void *argument,
                                      std::uint64_t &goroutine_id,
                                      std::uint64_t preferred_processor = 0) noexcept;
  [[nodiscard]] SchedulerStatus dispatch(std::uint64_t machine_id,
                                         std::uint64_t &goroutine_id) noexcept;
  [[nodiscard]] SchedulerStatus run(std::uint64_t machine_id, GoroutineRunResult &result) noexcept;
  [[nodiscard]] SchedulerStatus runWorker(std::uint64_t machine_id,
                                          std::uint64_t maximum_activations,
                                          WorkerRunStats &stats) noexcept;
  [[nodiscard]] SchedulerStatus yield(std::uint64_t machine_id,
                                      const schedabi::SavedContext &saved_context,
                                      bool runnext) noexcept;
  [[nodiscard]] SchedulerStatus park(std::uint64_t machine_id,
                                     const schedabi::SavedContext &saved_context,
                                     schedabi::WaitReason reason,
                                     std::uint64_t wait_node_id) noexcept;
  [[nodiscard]] SchedulerStatus ready(std::uint64_t goroutine_id,
                                      std::uint64_t preferred_processor = 0,
                                      bool runnext = false) noexcept;
  [[nodiscard]] SchedulerStatus finish(std::uint64_t machine_id) noexcept;

  [[nodiscard]] SchedulerStatus yieldCurrent(bool runnext = false) noexcept;
  [[nodiscard]] SchedulerStatus parkCurrent(schedabi::WaitReason reason,
                                            std::uint64_t wait_node_id) noexcept;
  [[nodiscard]] SchedulerStatus prepareWaitCurrent(schedabi::WaitReason reason,
                                                   schedabi::WaitKind kind,
                                                   void **stack_pointer_slot,
                                                   std::uint64_t payload_address, bool select,
                                                   std::uint64_t &wait_node_id) noexcept;
  [[nodiscard]] SchedulerStatus commitParkCurrent(std::uint64_t wait_node_id,
                                                  ParkUnlockFunction unlock,
                                                  void *unlock_argument) noexcept;
  [[nodiscard]] SchedulerStatus wake(std::uint64_t wait_node_id,
                                     std::uint64_t preferred_processor = 0,
                                     bool runnext = false) noexcept;
  [[nodiscard]] SchedulerStatus cancelWait(std::uint64_t wait_node_id,
                                           std::uint64_t preferred_processor = 0) noexcept;
  // One-shot fault injection used by runtime transaction tests.  The fault is
  // consumed before wake mutates either the wait node or its goroutine, so the
  // caller can prove that its cancellation fallback is atomic.
  [[nodiscard]] SchedulerStatus injectWakeFailureForTesting(SchedulerStatus failure,
                                                            std::uint64_t count = 1) noexcept;
  [[nodiscard]] SchedulerStatus growParkedStack(std::uint64_t goroutine_id,
                                                std::uint64_t required_bytes) noexcept;
  [[nodiscard]] SchedulerStatus enterSyscallCurrent() noexcept;
  [[nodiscard]] SchedulerStatus exitSyscallCurrent() noexcept;
  [[nodiscard]] SchedulerStatus requestPreemption(std::uint64_t goroutine_id) noexcept;
  [[nodiscard]] SchedulerStatus pollPreemptionCurrent() noexcept;
  [[nodiscard]] SchedulerStatus enterCriticalCurrent() noexcept;
  [[nodiscard]] SchedulerStatus leaveCriticalCurrent() noexcept;
  [[nodiscard]] static constexpr bool asyncPreemptionSupported() noexcept { return false; }
  [[noreturn]] void finishCurrent() noexcept;

  [[nodiscard]] std::uint64_t currentMachineId() const noexcept;
  [[nodiscard]] std::uint64_t currentGoroutineId() const noexcept;
  [[nodiscard]] std::uint64_t currentProcessorId() const noexcept;
  // Current-G ownership makes this a lock-free TLS query. It is used by
  // blocking runtime operations before publishing a movable stack pointer.
  [[nodiscard]] bool currentStackContains(const void *pointer) const noexcept;
  // Returns the allocation cache owned by the currently executing P. Attached
  // but non-executing M state deliberately has no cache ownership.
  [[nodiscard]] PointerFreeAllocationCache *currentAllocationCache() noexcept;
  [[nodiscard]] static Scheduler *current() noexcept;
  [[nodiscard]] static Scheduler *currentExecution() noexcept { return execution_owner_; }
  // Returns the active language Runtime/P allocation context in one TLS
  // query. Attached-but-not-executing machine state has no Runtime/cache and
  // continues to use current() plus the ordinary fallback paths.
  [[nodiscard]] static Scheduler *
  currentRuntimeContext(Runtime *&runtime, PointerFreeAllocationCache *&allocation_cache) noexcept {
    Scheduler *const owner = execution_owner_;
    if (owner == nullptr) {
      runtime = nullptr;
      allocation_cache = nullptr;
      return nullptr;
    }
    runtime = execution_runtime_;
    allocation_cache = execution_allocation_cache_;
    return owner;
  }

  [[nodiscard]] bool goroutine(std::uint64_t id, schedabi::GoroutineRecord &record) const noexcept;
  [[nodiscard]] bool machine(std::uint64_t id, schedabi::MachineRecord &record) const noexcept;
  [[nodiscard]] bool processor(std::uint64_t id, schedabi::ProcessorRecord &record) const noexcept;
  [[nodiscard]] bool execution(std::uint64_t id,
                               GoroutineExecutionSnapshot &snapshot) const noexcept;
  [[nodiscard]] bool waitNode(std::uint64_t id, schedabi::WaitNodeRecord &record) const noexcept;
  [[nodiscard]] std::uint64_t runnableCount() const noexcept;
  [[nodiscard]] SchedulerMetrics metrics() const noexcept;
  [[nodiscard]] bool detectDeadlock() const noexcept;
  [[nodiscard]] std::string goroutineDump() const;
  [[nodiscard]] std::vector<SchedulerTraceEvent> trace() const;
  [[nodiscard]] SchedulerStatus validate() noexcept;

  class Impl;

private:
  friend class Channel;

  [[nodiscard]] SchedulerStatus
  prepareWaitCurrentFrameRoots(schedabi::WaitReason reason, schedabi::WaitKind kind,
                               void ***stack_pointer_slots, std::size_t stack_pointer_slot_count,
                               bool select, std::uint64_t &wait_node_id) noexcept;
  [[nodiscard]] SchedulerStatus
  prepareWaitCurrentImpl(schedabi::WaitReason reason, schedabi::WaitKind kind,
                         void ***stack_pointer_slots, std::size_t stack_pointer_slot_count,
                         std::uint64_t payload_address, bool select, bool retain_external_slots,
                         std::uint64_t &wait_node_id) noexcept;
  [[nodiscard]] __attribute__((always_inline)) std::size_t
  randomIndex(std::size_t upper_bound) noexcept {
    if (upper_bound <= 1)
      return 0;
    if (selection_random_owner_ != this || selection_random_state_ == nullptr)
      return randomIndexSlow(upper_bound);

    const std::uint64_t bound = static_cast<std::uint64_t>(upper_bound);
    const std::uint64_t threshold = (std::uint64_t{0} - bound) % bound;
    for (;;) {
      std::uint64_t value = *selection_random_state_;
      if (value == 0)
        value = UINT64_C(0x9e3779b97f4a7c15);
      value ^= value >> 12U;
      value ^= value << 25U;
      value ^= value >> 27U;
      *selection_random_state_ = value;
      value *= UINT64_C(0x2545f4914f6cdd1d);
      if (value < threshold)
        continue;
      if ((bound & (bound - 1U)) == 0)
        return static_cast<std::size_t>(value & (bound - 1U));
      return static_cast<std::size_t>(value % bound);
    }
  }
  [[nodiscard]] std::size_t randomIndexSlow(std::size_t upper_bound) noexcept;

  // Minimal public-query projection of ActiveExecution. Keeping these three
  // pointers in the header makes the allocation/channel ABI fast path a true
  // TLS load instead of an out-of-line call. Scheduler.cpp remains the owner
  // of the complete context-switch record and updates both views together.
  inline static thread_local Scheduler *execution_owner_ = nullptr;
  inline static thread_local Runtime *execution_runtime_ = nullptr;
  inline static thread_local PointerFreeAllocationCache *execution_allocation_cache_ = nullptr;
  inline static thread_local Scheduler *selection_random_owner_ = nullptr;
  inline static thread_local std::uint64_t *selection_random_state_ = nullptr;

  std::unique_ptr<Impl> impl_;
};

} // namespace lions::runtime

#endif
