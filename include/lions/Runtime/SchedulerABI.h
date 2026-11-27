// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_SCHEDULER_ABI_H
#define LIONS_RUNTIME_SCHEDULER_ABI_H

#include <cstddef>
#include <cstdint>

namespace lions::runtime::schedabi {

// Book 8 begins with an in-memory candidate contract. It is intentionally not
// the final public runtime ABI: the version remains zero until channel wait
// nodes, syscall handoff, stack copying and preemption pass the Book 8 gate.
inline constexpr std::uint32_t scheduler_version = 0;
inline constexpr std::uint32_t goroutine_record_size = 96;
inline constexpr std::uint32_t machine_record_size = 48;
inline constexpr std::uint32_t processor_record_size = 48;
inline constexpr std::uint32_t wait_node_record_size = 48;

enum class Status : std::uint8_t {
  Ok,
  VersionMismatch,
  SizeMismatch,
  InvalidID,
  InvalidState,
  InvalidTransition,
  InvalidWaitReason,
  InvalidOwnership,
  InvalidContext,
  InvalidFlags,
  InvalidReserved,
};

[[nodiscard]] constexpr const char *statusName(Status status) noexcept {
  switch (status) {
  case Status::Ok:
    return "ok";
  case Status::VersionMismatch:
    return "version-mismatch";
  case Status::SizeMismatch:
    return "size-mismatch";
  case Status::InvalidID:
    return "invalid-id";
  case Status::InvalidState:
    return "invalid-state";
  case Status::InvalidTransition:
    return "invalid-transition";
  case Status::InvalidWaitReason:
    return "invalid-wait-reason";
  case Status::InvalidOwnership:
    return "invalid-ownership";
  case Status::InvalidContext:
    return "invalid-context";
  case Status::InvalidFlags:
    return "invalid-flags";
  case Status::InvalidReserved:
    return "invalid-reserved";
  }
  return "unknown";
}

enum class GoroutineState : std::uint8_t {
  Idle = 0,
  Runnable = 1,
  Running = 2,
  Waiting = 3,
  Syscall = 4,
  Preempted = 5,
  Dead = 6,
};

enum class MachineState : std::uint8_t {
  Detached = 0,
  Idle = 1,
  Running = 2,
  Blocked = 3,
  Spinning = 4,
  Dead = 5,
};

enum class ProcessorState : std::uint8_t {
  Idle = 0,
  Running = 1,
  Syscall = 2,
  GCStop = 3,
  Dead = 4,
};

enum class WaitReason : std::uint8_t {
  None = 0,
  Park = 1,
  Semaphore = 2,
  Mutex = 3,
  Notify = 4,
  ChannelSend = 5,
  ChannelReceive = 6,
  Select = 7,
  Timer = 8,
  Network = 9,
  Syscall = 10,
  Preemption = 11,
};

enum class WaitNodeState : std::uint8_t {
  Prepared = 0,
  Committed = 1,
  Woken = 2,
  Cancelled = 3,
  Consumed = 4,
};

enum class WaitKind : std::uint8_t {
  Park = 1,
  Semaphore = 2,
  Mutex = 3,
  Notify = 4,
  ChannelSend = 5,
  ChannelReceive = 6,
  Select = 7,
  Timer = 8,
  Network = 9,
};

enum GoroutineFlag : std::uint16_t {
  GoroutineNoFlags = 0,
  GoroutineOwnsStack = 1U << 0U,
  GoroutineContextSaved = 1U << 1U,
  GoroutineRootsPublished = 1U << 2U,
  GoroutineInLocalQueue = 1U << 3U,
  GoroutineInGlobalQueue = 1U << 4U,
  GoroutineIsRunNext = 1U << 5U,
};

enum MachineFlag : std::uint8_t {
  MachineNoFlags = 0,
  MachineRootsPublished = 1U << 0U,
};

enum WaitNodeFlag : std::uint16_t {
  WaitNodeNoFlags = 0,
  WaitNodeHasStackPointer = 1U << 0U,
  WaitNodeIsSelect = 1U << 1U,
};

struct SavedContext final {
  std::uint64_t stack_pointer = 0;
  std::uint64_t program_counter = 0;
  std::uint64_t frame_pointer = 0;
  std::uint64_t stack_low = 0;
  std::uint64_t stack_high = 0;
  std::uint64_t root_epoch = 0;
};

struct GoroutineRecord final {
  std::uint32_t version = scheduler_version;
  std::uint32_t record_size = goroutine_record_size;
  std::uint64_t id = 0;
  GoroutineState state = GoroutineState::Idle;
  WaitReason wait_reason = WaitReason::None;
  std::uint16_t flags = GoroutineNoFlags;
  std::uint32_t reserved = 0;
  std::uint64_t owner_machine = 0;
  std::uint64_t owner_processor = 0;
  std::uint64_t wait_node = 0;
  SavedContext context;
};

struct MachineRecord final {
  std::uint32_t version = scheduler_version;
  std::uint32_t record_size = machine_record_size;
  std::uint64_t id = 0;
  MachineState state = MachineState::Detached;
  std::uint8_t flags = MachineNoFlags;
  std::uint16_t reserved16 = 0;
  std::uint32_t reserved32 = 0;
  std::uint64_t current_goroutine = 0;
  std::uint64_t current_processor = 0;
  std::uint64_t safepoint_token = 0;
};

struct ProcessorRecord final {
  std::uint32_t version = scheduler_version;
  std::uint32_t record_size = processor_record_size;
  std::uint64_t id = 0;
  ProcessorState state = ProcessorState::Idle;
  std::uint8_t flags = 0;
  std::uint16_t reserved16 = 0;
  std::uint32_t reserved32 = 0;
  std::uint64_t owner_machine = 0;
  std::uint64_t local_queue_size = 0;
  std::uint64_t runnext_goroutine = 0;
};

struct WaitNodeRecord final {
  std::uint32_t version = scheduler_version;
  std::uint32_t record_size = wait_node_record_size;
  std::uint64_t id = 0;
  std::uint64_t goroutine_id = 0;
  WaitNodeState state = WaitNodeState::Prepared;
  WaitKind kind = WaitKind::Park;
  std::uint16_t flags = WaitNodeNoFlags;
  std::uint32_t reserved = 0;
  std::uint64_t stack_pointer_token = 0;
  std::uint64_t payload_address = 0;
};

[[nodiscard]] constexpr bool validGoroutineState(GoroutineState state) noexcept {
  return state == GoroutineState::Idle || state == GoroutineState::Runnable ||
         state == GoroutineState::Running || state == GoroutineState::Waiting ||
         state == GoroutineState::Syscall || state == GoroutineState::Preempted ||
         state == GoroutineState::Dead;
}

[[nodiscard]] constexpr bool validMachineState(MachineState state) noexcept {
  return state == MachineState::Detached || state == MachineState::Idle ||
         state == MachineState::Running || state == MachineState::Blocked ||
         state == MachineState::Spinning || state == MachineState::Dead;
}

[[nodiscard]] constexpr bool validProcessorState(ProcessorState state) noexcept {
  return state == ProcessorState::Idle || state == ProcessorState::Running ||
         state == ProcessorState::Syscall || state == ProcessorState::GCStop ||
         state == ProcessorState::Dead;
}

[[nodiscard]] constexpr bool validWaitReason(WaitReason reason) noexcept {
  return reason == WaitReason::None || reason == WaitReason::Park ||
         reason == WaitReason::Semaphore || reason == WaitReason::Mutex ||
         reason == WaitReason::Notify || reason == WaitReason::ChannelSend ||
         reason == WaitReason::ChannelReceive || reason == WaitReason::Select ||
         reason == WaitReason::Timer || reason == WaitReason::Network ||
         reason == WaitReason::Syscall || reason == WaitReason::Preemption;
}

[[nodiscard]] constexpr bool validWaitKind(WaitKind kind) noexcept {
  return kind == WaitKind::Park || kind == WaitKind::Semaphore || kind == WaitKind::Mutex ||
         kind == WaitKind::Notify || kind == WaitKind::ChannelSend ||
         kind == WaitKind::ChannelReceive || kind == WaitKind::Select ||
         kind == WaitKind::Timer || kind == WaitKind::Network;
}

[[nodiscard]] constexpr bool validWaitingReason(WaitReason reason) noexcept {
  return reason != WaitReason::None && reason != WaitReason::Syscall &&
         reason != WaitReason::Preemption && validWaitReason(reason);
}

[[nodiscard]] constexpr bool validGoroutineTransition(GoroutineState from,
                                                       GoroutineState to) noexcept {
  if (!validGoroutineState(from) || !validGoroutineState(to) || from == to) {
    return false;
  }
  switch (from) {
  case GoroutineState::Idle:
    return to == GoroutineState::Runnable;
  case GoroutineState::Runnable:
    return to == GoroutineState::Running;
  case GoroutineState::Running:
    return to == GoroutineState::Runnable || to == GoroutineState::Waiting ||
           to == GoroutineState::Syscall || to == GoroutineState::Preempted ||
           to == GoroutineState::Dead;
  case GoroutineState::Waiting:
    return to == GoroutineState::Runnable;
  case GoroutineState::Syscall:
    return to == GoroutineState::Running || to == GoroutineState::Runnable;
  case GoroutineState::Preempted:
    return to == GoroutineState::Runnable || to == GoroutineState::Waiting;
  case GoroutineState::Dead:
    return to == GoroutineState::Idle;
  }
  return false;
}

[[nodiscard]] constexpr bool validMachineTransition(MachineState from,
                                                     MachineState to) noexcept {
  if (!validMachineState(from) || !validMachineState(to) || from == to) {
    return false;
  }
  switch (from) {
  case MachineState::Detached:
    return to == MachineState::Idle;
  case MachineState::Idle:
    return to == MachineState::Running || to == MachineState::Spinning ||
           to == MachineState::Dead;
  case MachineState::Running:
    return to == MachineState::Idle || to == MachineState::Blocked ||
           to == MachineState::Spinning || to == MachineState::Dead;
  case MachineState::Blocked:
    return to == MachineState::Idle || to == MachineState::Running ||
           to == MachineState::Dead;
  case MachineState::Spinning:
    return to == MachineState::Idle || to == MachineState::Running ||
           to == MachineState::Dead;
  case MachineState::Dead:
    return false;
  }
  return false;
}

[[nodiscard]] constexpr bool validProcessorTransition(ProcessorState from,
                                                       ProcessorState to) noexcept {
  if (!validProcessorState(from) || !validProcessorState(to) || from == to) {
    return false;
  }
  switch (from) {
  case ProcessorState::Idle:
    return to == ProcessorState::Running || to == ProcessorState::GCStop ||
           to == ProcessorState::Dead;
  case ProcessorState::Running:
    return to == ProcessorState::Idle || to == ProcessorState::Syscall ||
           to == ProcessorState::GCStop || to == ProcessorState::Dead;
  case ProcessorState::Syscall:
    return to == ProcessorState::Idle || to == ProcessorState::Running ||
           to == ProcessorState::GCStop || to == ProcessorState::Dead;
  case ProcessorState::GCStop:
    return to == ProcessorState::Idle || to == ProcessorState::Running ||
           to == ProcessorState::Dead;
  case ProcessorState::Dead:
    return false;
  }
  return false;
}

[[nodiscard]] constexpr bool validWaitNodeTransition(WaitNodeState from,
                                                      WaitNodeState to) noexcept {
  if (from == to) {
    return false;
  }
  if (from == WaitNodeState::Prepared) {
    return to == WaitNodeState::Committed || to == WaitNodeState::Cancelled;
  }
  if (from == WaitNodeState::Committed) {
    return to == WaitNodeState::Woken || to == WaitNodeState::Cancelled;
  }
  return (from == WaitNodeState::Woken || from == WaitNodeState::Cancelled) &&
         to == WaitNodeState::Consumed;
}

[[nodiscard]] constexpr bool validStackBounds(const SavedContext &context) noexcept {
  return context.stack_low != 0 && context.stack_low < context.stack_high;
}

[[nodiscard]] constexpr bool validSavedContext(const SavedContext &context) noexcept {
  return validStackBounds(context) && context.stack_pointer >= context.stack_low &&
         context.stack_pointer <= context.stack_high && context.program_counter != 0 &&
         context.root_epoch != 0;
}

[[nodiscard]] constexpr Status validate(const GoroutineRecord &record) noexcept {
  if (record.version != scheduler_version) {
    return Status::VersionMismatch;
  }
  if (record.record_size != goroutine_record_size) {
    return Status::SizeMismatch;
  }
  if (record.id == 0) {
    return Status::InvalidID;
  }
  if (!validGoroutineState(record.state)) {
    return Status::InvalidState;
  }
  if (!validWaitReason(record.wait_reason)) {
    return Status::InvalidWaitReason;
  }
  if (record.reserved != 0) {
    return Status::InvalidReserved;
  }
  constexpr std::uint16_t valid_flags = GoroutineOwnsStack | GoroutineContextSaved |
                                        GoroutineRootsPublished | GoroutineInLocalQueue |
                                        GoroutineInGlobalQueue | GoroutineIsRunNext;
  if ((record.flags & ~valid_flags) != 0) {
    return Status::InvalidFlags;
  }

  const bool owns_stack = (record.flags & GoroutineOwnsStack) != 0;
  const bool saved = (record.flags & GoroutineContextSaved) != 0;
  const bool roots = (record.flags & GoroutineRootsPublished) != 0;
  const bool local = (record.flags & GoroutineInLocalQueue) != 0;
  const bool global = (record.flags & GoroutineInGlobalQueue) != 0;
  const bool runnext = (record.flags & GoroutineIsRunNext) != 0;
  const unsigned queue_placements = static_cast<unsigned>(local) +
                                    static_cast<unsigned>(global) +
                                    static_cast<unsigned>(runnext);

  if (owns_stack != validStackBounds(record.context) ||
      (saved && !validSavedContext(record.context)) ||
      (!saved && (record.context.stack_pointer != 0 || record.context.program_counter != 0 ||
                  record.context.frame_pointer != 0 || record.context.root_epoch != 0))) {
    return Status::InvalidContext;
  }

  switch (record.state) {
  case GoroutineState::Idle:
  case GoroutineState::Dead:
    return record.wait_reason == WaitReason::None && record.flags == GoroutineNoFlags &&
                   record.owner_machine == 0 && record.owner_processor == 0 &&
                   record.wait_node == 0
               ? Status::Ok
               : Status::InvalidOwnership;
  case GoroutineState::Runnable:
    if (record.wait_reason != WaitReason::None || record.owner_machine != 0 ||
        record.wait_node != 0 || !owns_stack || !saved || roots || queue_placements != 1U) {
      return Status::InvalidOwnership;
    }
    return ((global && record.owner_processor == 0) ||
            (!global && record.owner_processor != 0))
               ? Status::Ok
               : Status::InvalidOwnership;
  case GoroutineState::Running:
    return record.wait_reason == WaitReason::None && record.owner_machine != 0 &&
                   record.owner_processor != 0 && record.wait_node == 0 && owns_stack && !saved &&
                   !roots && queue_placements == 0U
               ? Status::Ok
               : Status::InvalidOwnership;
  case GoroutineState::Waiting:
    return validWaitingReason(record.wait_reason) && record.owner_machine == 0 &&
                   record.owner_processor == 0 && record.wait_node != 0 && owns_stack && saved &&
                   roots && queue_placements == 0U
               ? Status::Ok
               : Status::InvalidOwnership;
  case GoroutineState::Syscall:
    return record.wait_reason == WaitReason::Syscall && record.owner_machine != 0 &&
                   record.owner_processor == 0 && record.wait_node == 0 && owns_stack && saved &&
                   roots && queue_placements == 0U
               ? Status::Ok
               : Status::InvalidOwnership;
  case GoroutineState::Preempted:
    return record.wait_reason == WaitReason::Preemption && record.owner_machine == 0 &&
                   record.owner_processor == 0 && record.wait_node == 0 && owns_stack && saved &&
                   roots && queue_placements == 0U
               ? Status::Ok
               : Status::InvalidOwnership;
  }
  return Status::InvalidState;
}

[[nodiscard]] constexpr Status validate(const MachineRecord &record) noexcept {
  if (record.version != scheduler_version) {
    return Status::VersionMismatch;
  }
  if (record.record_size != machine_record_size) {
    return Status::SizeMismatch;
  }
  if (record.id == 0) {
    return Status::InvalidID;
  }
  if (!validMachineState(record.state)) {
    return Status::InvalidState;
  }
  if (record.reserved16 != 0 || record.reserved32 != 0) {
    return Status::InvalidReserved;
  }
  if ((record.flags & ~static_cast<std::uint8_t>(MachineRootsPublished)) != 0) {
    return Status::InvalidFlags;
  }
  switch (record.state) {
  case MachineState::Detached:
  case MachineState::Dead:
    return record.flags == MachineNoFlags && record.current_goroutine == 0 &&
                   record.current_processor == 0 && record.safepoint_token == 0
               ? Status::Ok
               : Status::InvalidOwnership;
  case MachineState::Idle:
    return record.flags == MachineNoFlags && record.current_goroutine == 0 &&
                   record.current_processor == 0 && record.safepoint_token != 0
               ? Status::Ok
               : Status::InvalidOwnership;
  case MachineState::Running:
    return record.flags == MachineNoFlags && record.current_goroutine != 0 &&
                   record.current_processor != 0 && record.safepoint_token != 0
               ? Status::Ok
               : Status::InvalidOwnership;
  case MachineState::Blocked:
    return record.flags == MachineRootsPublished && record.current_goroutine != 0 &&
                   record.current_processor == 0 && record.safepoint_token != 0
               ? Status::Ok
               : Status::InvalidOwnership;
  case MachineState::Spinning:
    return record.flags == MachineNoFlags && record.current_goroutine == 0 &&
                   record.current_processor != 0 && record.safepoint_token != 0
               ? Status::Ok
               : Status::InvalidOwnership;
  }
  return Status::InvalidState;
}

[[nodiscard]] constexpr Status validate(const ProcessorRecord &record) noexcept {
  if (record.version != scheduler_version) {
    return Status::VersionMismatch;
  }
  if (record.record_size != processor_record_size) {
    return Status::SizeMismatch;
  }
  if (record.id == 0) {
    return Status::InvalidID;
  }
  if (!validProcessorState(record.state)) {
    return Status::InvalidState;
  }
  if (record.flags != 0) {
    return Status::InvalidFlags;
  }
  if (record.reserved16 != 0 || record.reserved32 != 0) {
    return Status::InvalidReserved;
  }
  if (record.state == ProcessorState::Running) {
    return record.owner_machine != 0 ? Status::Ok : Status::InvalidOwnership;
  }
  if (record.owner_machine != 0) {
    return Status::InvalidOwnership;
  }
  if (record.state == ProcessorState::Dead &&
      (record.local_queue_size != 0 || record.runnext_goroutine != 0)) {
    return Status::InvalidOwnership;
  }
  return Status::Ok;
}

[[nodiscard]] constexpr Status validate(const WaitNodeRecord &record) noexcept {
  if (record.version != scheduler_version) {
    return Status::VersionMismatch;
  }
  if (record.record_size != wait_node_record_size) {
    return Status::SizeMismatch;
  }
  if (record.id == 0 || record.goroutine_id == 0) {
    return Status::InvalidID;
  }
  if (!validWaitKind(record.kind) || static_cast<std::uint8_t>(record.state) >
                                         static_cast<std::uint8_t>(WaitNodeState::Consumed)) {
    return Status::InvalidState;
  }
  constexpr std::uint16_t valid_flags = WaitNodeHasStackPointer | WaitNodeIsSelect;
  if ((record.flags & ~valid_flags) != 0) {
    return Status::InvalidFlags;
  }
  if (record.reserved != 0) {
    return Status::InvalidReserved;
  }
  const bool has_stack_pointer = (record.flags & WaitNodeHasStackPointer) != 0;
  if (has_stack_pointer != (record.stack_pointer_token != 0) ||
      (!has_stack_pointer && record.payload_address != 0)) {
    return Status::InvalidContext;
  }
  if (((record.flags & WaitNodeIsSelect) != 0) != (record.kind == WaitKind::Select)) {
    return Status::InvalidOwnership;
  }
  return Status::Ok;
}

static_assert(sizeof(SavedContext) == 48);
static_assert(sizeof(GoroutineRecord) == goroutine_record_size);
static_assert(sizeof(MachineRecord) == machine_record_size);
static_assert(sizeof(ProcessorRecord) == processor_record_size);
static_assert(sizeof(WaitNodeRecord) == wait_node_record_size);
static_assert(offsetof(GoroutineRecord, context) == 48);
static_assert(offsetof(MachineRecord, current_goroutine) == 24);
static_assert(offsetof(ProcessorRecord, local_queue_size) == 32);
static_assert(offsetof(WaitNodeRecord, stack_pointer_token) == 32);

} // namespace lions::runtime::schedabi

#endif
