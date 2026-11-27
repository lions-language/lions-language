// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Scheduler.h"

#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace abi = lions::runtime::schedabi;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerStatus;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

abi::SavedContext context(std::uint64_t pc, std::uint64_t epoch) {
  abi::SavedContext value;
  value.stack_pointer = 0x1800;
  value.program_counter = pc;
  value.frame_pointer = 0x1880;
  value.stack_low = 0x1000;
  value.stack_high = 0x2000;
  value.root_epoch = epoch;
  return value;
}

} // namespace

int main() {
  Scheduler scheduler;
  std::uint64_t machine = 0;
  std::uint64_t goroutine = 0;
  std::uint64_t selected = 0;
  expect(scheduler.status() == SchedulerStatus::Ok &&
             scheduler.registerMachine(machine) == SchedulerStatus::Ok && machine == 1 &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "scheduler registers M with Book 7 safepoint identity and acquires P");
  expect(scheduler.spawn(context(0x400100, 1), goroutine) == SchedulerStatus::Ok &&
             goroutine == 1 && scheduler.runnableCount() == 1 &&
             scheduler.dispatch(machine, selected) == SchedulerStatus::Ok && selected == goroutine,
         "spawn publishes runnable work before dispatch claims it");
  expect(scheduler.dispatch(machine, selected) == SchedulerStatus::StateViolation,
         "a running M cannot dispatch a second G");

  expect(scheduler.park(machine, context(0x400200, 2), abi::WaitReason::ChannelReceive, 71) ==
                 SchedulerStatus::Ok &&
             scheduler.park(machine, context(0x400200, 2), abi::WaitReason::ChannelReceive, 72) ==
                 SchedulerStatus::StateViolation,
         "park commits Running to Waiting exactly once");
  abi::GoroutineRecord waiting;
  expect(scheduler.goroutine(goroutine, waiting) &&
             waiting.state == abi::GoroutineState::Waiting && waiting.wait_node == 71 &&
             waiting.wait_reason == abi::WaitReason::ChannelReceive &&
             abi::validate(waiting) == abi::Status::Ok,
         "waiting snapshot owns one wait node and a published saved context");

  expect(scheduler.ready(goroutine, 1, true) == SchedulerStatus::Ok &&
             scheduler.ready(goroutine, 1, true) == SchedulerStatus::StateViolation &&
             scheduler.dispatch(machine, selected) == SchedulerStatus::Ok && selected == goroutine,
         "ready consumes waiting ownership before publishing one runnext entry");
  expect(scheduler.finish(machine) == SchedulerStatus::Ok &&
             scheduler.finish(machine) == SchedulerStatus::StateViolation &&
             scheduler.releaseProcessor(machine) == SchedulerStatus::Ok &&
             scheduler.validate() == SchedulerStatus::Ok,
         "goroutine exit and P release leave a valid quiescent registry");

  abi::GoroutineRecord dead;
  abi::MachineRecord idle;
  abi::ProcessorRecord processor;
  const auto stats = scheduler.stats();
  expect(scheduler.goroutine(goroutine, dead) && dead.state == abi::GoroutineState::Dead &&
             scheduler.machine(machine, idle) && idle.state == abi::MachineState::Idle &&
             scheduler.processor(1, processor) && processor.state == abi::ProcessorState::Idle &&
             stats.goroutines_created == 1 && stats.machines_created == 1 &&
             stats.dispatches == 2 && stats.parks == 1 && stats.readies == 1 &&
             stats.exits == 1 && stats.invariant_checks == 1,
         "state-machine metrics and terminal ownership are exact");

  std::uint64_t rejected = 0;
  abi::SavedContext invalid;
  expect(scheduler.spawn(invalid, rejected) == SchedulerStatus::InvalidArgument && rejected == 0 &&
             scheduler.acquireProcessor(999, 1) == SchedulerStatus::NotFound &&
             scheduler.ready(999) == SchedulerStatus::NotFound,
         "invalid context and unknown identities fail closed");

  {
    Scheduler duplicate_wait_scheduler;
    std::uint64_t owner = 0;
    std::uint64_t first_waiter = 0;
    std::uint64_t second_waiter = 0;
    expect(duplicate_wait_scheduler.registerMachine(owner) == SchedulerStatus::Ok &&
               duplicate_wait_scheduler.acquireProcessor(owner, 1) == SchedulerStatus::Ok &&
               duplicate_wait_scheduler.spawn(context(0x401000, 10), first_waiter) ==
                   SchedulerStatus::Ok &&
               duplicate_wait_scheduler.dispatch(owner, selected) == SchedulerStatus::Ok &&
               duplicate_wait_scheduler.park(owner, context(0x401100, 11),
                                             abi::WaitReason::Park, 91) ==
                   SchedulerStatus::Ok &&
               duplicate_wait_scheduler.spawn(context(0x401200, 12), second_waiter) ==
                   SchedulerStatus::Ok &&
               duplicate_wait_scheduler.dispatch(owner, selected) == SchedulerStatus::Ok &&
               duplicate_wait_scheduler.park(owner, context(0x401300, 13),
                                             abi::WaitReason::Park, 91) ==
                   SchedulerStatus::OwnershipViolation &&
               duplicate_wait_scheduler.park(owner, context(0x401300, 13),
                                             abi::WaitReason::Park, 92) ==
                   SchedulerStatus::Ok &&
               duplicate_wait_scheduler.validate() == SchedulerStatus::Ok,
           "one committed wait node cannot be owned by two waiting goroutines");
  }

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 01B scheduler registry: park/ready/exit ownership exact\n";
  return 0;
}
