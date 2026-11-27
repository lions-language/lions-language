// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/SchedulerABI.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace abi = lions::runtime::schedabi;

int failures = 0;
int invalid_mutations = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <typename Record>
void expectInvalid(const Record &record, abi::Status expected, std::string_view message) {
  ++invalid_mutations;
  const abi::Status actual = abi::validate(record);
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " expected=" << abi::statusName(expected)
              << " actual=" << abi::statusName(actual) << '\n';
    ++failures;
  }
}

abi::SavedContext savedContext() {
  abi::SavedContext context;
  context.stack_pointer = 0x1800;
  context.program_counter = 0x400800;
  context.frame_pointer = 0x1880;
  context.stack_low = 0x1000;
  context.stack_high = 0x2000;
  context.root_epoch = 7;
  return context;
}

abi::GoroutineRecord runnable() {
  abi::GoroutineRecord record;
  record.id = 11;
  record.state = abi::GoroutineState::Runnable;
  record.flags = abi::GoroutineOwnsStack | abi::GoroutineContextSaved |
                 abi::GoroutineInLocalQueue;
  record.owner_processor = 3;
  record.context = savedContext();
  return record;
}

abi::GoroutineRecord waiting() {
  abi::GoroutineRecord record = runnable();
  record.state = abi::GoroutineState::Waiting;
  record.wait_reason = abi::WaitReason::ChannelReceive;
  record.flags = abi::GoroutineOwnsStack | abi::GoroutineContextSaved |
                 abi::GoroutineRootsPublished;
  record.owner_processor = 0;
  record.wait_node = 17;
  return record;
}

} // namespace

int main() {
  static_assert(abi::validGoroutineTransition(abi::GoroutineState::Idle,
                                               abi::GoroutineState::Runnable));
  static_assert(abi::validGoroutineTransition(abi::GoroutineState::Running,
                                               abi::GoroutineState::Waiting));
  static_assert(abi::validGoroutineTransition(abi::GoroutineState::Syscall,
                                               abi::GoroutineState::Runnable));
  static_assert(!abi::validGoroutineTransition(abi::GoroutineState::Waiting,
                                                abi::GoroutineState::Running));
  static_assert(!abi::validGoroutineTransition(abi::GoroutineState::Runnable,
                                                abi::GoroutineState::Dead));
  static_assert(abi::validMachineTransition(abi::MachineState::Running,
                                             abi::MachineState::Blocked));
  static_assert(!abi::validMachineTransition(abi::MachineState::Dead,
                                              abi::MachineState::Idle));
  static_assert(abi::validProcessorTransition(abi::ProcessorState::Running,
                                               abi::ProcessorState::Syscall));
  static_assert(abi::validWaitNodeTransition(abi::WaitNodeState::Prepared,
                                              abi::WaitNodeState::Committed));
  static_assert(abi::validWaitNodeTransition(abi::WaitNodeState::Committed,
                                              abi::WaitNodeState::Woken));
  static_assert(!abi::validWaitNodeTransition(abi::WaitNodeState::Woken,
                                               abi::WaitNodeState::Cancelled));

  abi::GoroutineRecord runnable_record = runnable();
  abi::GoroutineRecord waiting_record = waiting();
  abi::GoroutineRecord running_record = runnable_record;
  running_record.state = abi::GoroutineState::Running;
  running_record.flags = abi::GoroutineOwnsStack;
  running_record.owner_machine = 2;
  running_record.context.stack_pointer = 0;
  running_record.context.program_counter = 0;
  running_record.context.frame_pointer = 0;
  running_record.context.root_epoch = 0;
  abi::GoroutineRecord syscall_record = waiting_record;
  syscall_record.state = abi::GoroutineState::Syscall;
  syscall_record.wait_reason = abi::WaitReason::Syscall;
  syscall_record.owner_machine = 2;
  syscall_record.wait_node = 0;
  abi::GoroutineRecord preempted_record = waiting_record;
  preempted_record.state = abi::GoroutineState::Preempted;
  preempted_record.wait_reason = abi::WaitReason::Preemption;
  preempted_record.wait_node = 0;

  expect(abi::validate(runnable_record) == abi::Status::Ok &&
             abi::validate(running_record) == abi::Status::Ok &&
             abi::validate(waiting_record) == abi::Status::Ok &&
             abi::validate(syscall_record) == abi::Status::Ok &&
             abi::validate(preempted_record) == abi::Status::Ok,
         "all stable goroutine ownership states validate");

  abi::MachineRecord idle_machine;
  idle_machine.id = 2;
  idle_machine.state = abi::MachineState::Idle;
  idle_machine.safepoint_token = 19;
  abi::MachineRecord running_machine = idle_machine;
  running_machine.state = abi::MachineState::Running;
  running_machine.current_goroutine = 11;
  running_machine.current_processor = 3;
  abi::MachineRecord blocked_machine = idle_machine;
  blocked_machine.state = abi::MachineState::Blocked;
  blocked_machine.flags = abi::MachineRootsPublished;
  blocked_machine.current_goroutine = 11;
  abi::MachineRecord spinning_machine = idle_machine;
  spinning_machine.state = abi::MachineState::Spinning;
  spinning_machine.current_processor = 3;
  expect(abi::validate(idle_machine) == abi::Status::Ok &&
             abi::validate(running_machine) == abi::Status::Ok &&
             abi::validate(blocked_machine) == abi::Status::Ok &&
             abi::validate(spinning_machine) == abi::Status::Ok,
         "machine records distinguish idle, running, blocked and spinning ownership");

  abi::ProcessorRecord idle_processor;
  idle_processor.id = 3;
  idle_processor.local_queue_size = 8;
  idle_processor.runnext_goroutine = 12;
  abi::ProcessorRecord running_processor = idle_processor;
  running_processor.state = abi::ProcessorState::Running;
  running_processor.owner_machine = 2;
  expect(abi::validate(idle_processor) == abi::Status::Ok &&
             abi::validate(running_processor) == abi::Status::Ok,
         "idle processors may retain work while running processors have exactly one M owner");

  abi::WaitNodeRecord channel_wait;
  channel_wait.id = 17;
  channel_wait.goroutine_id = 11;
  channel_wait.state = abi::WaitNodeState::Committed;
  channel_wait.kind = abi::WaitKind::ChannelReceive;
  channel_wait.flags = abi::WaitNodeHasStackPointer;
  channel_wait.stack_pointer_token = 23;
  channel_wait.payload_address = 0x1810;
  abi::WaitNodeRecord select_wait = channel_wait;
  select_wait.kind = abi::WaitKind::Select;
  select_wait.flags |= abi::WaitNodeIsSelect;
  expect(abi::validate(channel_wait) == abi::Status::Ok &&
             abi::validate(select_wait) == abi::Status::Ok,
         "committed channel/select wait nodes carry explicit stack pointer tokens");

  {
    auto value = runnable_record;
    ++value.version;
    expectInvalid(value, abi::Status::VersionMismatch, "unknown goroutine version fails closed");
  }
  {
    auto value = runnable_record;
    --value.record_size;
    expectInvalid(value, abi::Status::SizeMismatch, "short goroutine record fails closed");
  }
  {
    auto value = runnable_record;
    value.id = 0;
    expectInvalid(value, abi::Status::InvalidID, "zero goroutine ID fails closed");
  }
  {
    auto value = runnable_record;
    value.state = static_cast<abi::GoroutineState>(255);
    expectInvalid(value, abi::Status::InvalidState, "unknown goroutine state fails closed");
  }
  {
    auto value = runnable_record;
    value.wait_reason = static_cast<abi::WaitReason>(255);
    expectInvalid(value, abi::Status::InvalidWaitReason, "unknown wait reason fails closed");
  }
  {
    auto value = runnable_record;
    value.reserved = 1;
    expectInvalid(value, abi::Status::InvalidReserved, "reserved goroutine bits fail closed");
  }
  {
    auto value = runnable_record;
    value.flags |= 1U << 15U;
    expectInvalid(value, abi::Status::InvalidFlags, "unknown goroutine flag fails closed");
  }
  {
    auto value = runnable_record;
    value.flags |= abi::GoroutineInGlobalQueue;
    expectInvalid(value, abi::Status::InvalidOwnership, "duplicate queue ownership fails closed");
  }
  {
    auto value = runnable_record;
    value.owner_machine = 9;
    expectInvalid(value, abi::Status::InvalidOwnership, "runnable G cannot own an M");
  }
  {
    auto value = waiting_record;
    value.wait_node = 0;
    expectInvalid(value, abi::Status::InvalidOwnership, "waiting G requires a wait node");
  }
  {
    auto value = waiting_record;
    value.context.stack_pointer = value.context.stack_high + 1;
    expectInvalid(value, abi::Status::InvalidContext, "saved SP outside stack fails closed");
  }
  {
    auto value = running_record;
    value.flags |= abi::GoroutineContextSaved;
    expectInvalid(value, abi::Status::InvalidContext, "running G cannot claim an empty saved context");
  }
  {
    auto value = running_machine;
    value.current_processor = 0;
    expectInvalid(value, abi::Status::InvalidOwnership, "running M requires a P");
  }
  {
    auto value = blocked_machine;
    value.flags = abi::MachineNoFlags;
    expectInvalid(value, abi::Status::InvalidOwnership, "blocked M must publish roots");
  }
  {
    auto value = running_processor;
    value.owner_machine = 0;
    expectInvalid(value, abi::Status::InvalidOwnership, "running P requires an M");
  }
  {
    auto value = idle_processor;
    value.flags = 1;
    expectInvalid(value, abi::Status::InvalidFlags, "unknown P flag fails closed");
  }
  {
    auto value = channel_wait;
    value.stack_pointer_token = 0;
    expectInvalid(value, abi::Status::InvalidContext, "stack wait requires adjustment token");
  }
  {
    auto value = channel_wait;
    value.flags |= abi::WaitNodeIsSelect;
    expectInvalid(value, abi::Status::InvalidOwnership, "select flag and wait kind must agree");
  }
  {
    auto value = channel_wait;
    value.reserved = 1;
    expectInvalid(value, abi::Status::InvalidReserved, "reserved wait-node bits fail closed");
  }

  expect(invalid_mutations == 19, "invalid mutation corpus remains exact");
  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 01A scheduler ABI: G/M/P ownership, 19 invalid mutations rejected\n";
  return 0;
}
