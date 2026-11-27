// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Scheduler.h"

#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace abi = lions::runtime::schedabi;
using lions::runtime::GoroutineExecutionSnapshot;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;

struct YieldTask final {
  Scheduler *scheduler = nullptr;
  std::uint64_t trace = 0;
  std::uintptr_t observed_stack_pointer = 0;
  SchedulerStatus first_resume = SchedulerStatus::StateViolation;
  SchedulerStatus second_resume = SchedulerStatus::StateViolation;
};

struct ParkTask final {
  Scheduler *scheduler = nullptr;
  std::uint64_t trace = 0;
  SchedulerStatus resume = SchedulerStatus::StateViolation;
};

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void yieldingEntry(void *raw) noexcept {
  auto *task = static_cast<YieldTask *>(raw);
#if defined(__x86_64__)
  asm volatile("movq %%rsp, %0" : "=r"(task->observed_stack_pointer));
#endif
  task->trace = 1;
  task->first_resume = task->scheduler->yieldCurrent(true);
  task->trace = 12;
  task->second_resume = task->scheduler->yieldCurrent(false);
  task->trace = 123;
}

void parkingEntry(void *raw) noexcept {
  auto *task = static_cast<ParkTask *>(raw);
  task->trace = 4;
  task->resume =
      task->scheduler->parkCurrent(abi::WaitReason::ChannelReceive, 808);
  task->trace = 45;
}

void emptyEntry(void *) noexcept {}

} // namespace

int main() {
  SchedulerConfig config;
  config.initial_stack_bytes = 64U * 1024U;
  config.maximum_stack_bytes = 256U * 1024U;
  Scheduler scheduler(config);
  std::uint64_t machine = 0;
  expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok && machine == 1 &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "execution harness owns one M/P pair");

  YieldTask yield_task;
  yield_task.scheduler = &scheduler;
  ParkTask park_task;
  park_task.scheduler = &scheduler;
  std::uint64_t yielding = 0;
  std::uint64_t parking = 0;
  expect(scheduler.spawn(yieldingEntry, &yield_task, yielding, 1) == SchedulerStatus::Ok &&
             scheduler.spawn(parkingEntry, &park_task, parking) == SchedulerStatus::Ok &&
             yielding == 1 && parking == 2,
         "executable G values publish stable entry and argument ownership");

  GoroutineExecutionSnapshot initial;
  expect(scheduler.execution(yielding, initial) && initial.executable &&
             initial.stack_base != 0 && initial.stack_capacity == config.initial_stack_bytes &&
             initial.stack_used == 0 && initial.entry_count == 0 && initial.return_count == 0,
         "new G owns Book 7 stack storage before first dispatch");

  GoroutineRunResult result;
  expect(scheduler.run(machine, result) == SchedulerStatus::Ok &&
             result.goroutine_id == yielding && result.reason == GoroutineStopReason::Yielded &&
             yield_task.trace == 1 &&
             yield_task.observed_stack_pointer >= initial.stack_base &&
             yield_task.observed_stack_pointer - initial.stack_base < initial.stack_capacity &&
             scheduler.validate() == SchedulerStatus::Ok,
         "first activation enters the owned stack and yields to M");
  GoroutineExecutionSnapshot first_yield;
  expect(scheduler.execution(yielding, first_yield) && first_yield.entry_count == 1 &&
             first_yield.return_count == 0 && first_yield.switch_count == 1 &&
             first_yield.stack_used != 0 &&
             first_yield.native_stack_pointer >= first_yield.stack_base,
         "first suspension publishes exact native context and used stack bytes");

  expect(scheduler.run(machine, result) == SchedulerStatus::Ok &&
             result.goroutine_id == yielding && result.reason == GoroutineStopReason::Yielded &&
             yield_task.trace == 12 && yield_task.first_resume == SchedulerStatus::Ok &&
             scheduler.run(machine, result) == SchedulerStatus::Ok &&
             result.goroutine_id == yielding && result.reason == GoroutineStopReason::Finished &&
             yield_task.trace == 123 && yield_task.second_resume == SchedulerStatus::Ok,
         "yield continuations resume in order and normal return reaches the exit trampoline");
  GoroutineExecutionSnapshot finished_yield;
  abi::GoroutineRecord finished_record;
  expect(scheduler.execution(yielding, finished_yield) &&
             finished_yield.entry_count == 1 && finished_yield.return_count == 1 &&
             finished_yield.switch_count == 3 && scheduler.goroutine(yielding, finished_record) &&
             finished_record.state == abi::GoroutineState::Dead,
         "entry and return trampoline execute exactly once before G becomes Dead");

  expect(scheduler.run(machine, result) == SchedulerStatus::Ok &&
             result.goroutine_id == parking && result.reason == GoroutineStopReason::Parked &&
             park_task.trace == 4,
         "second G commits a channel wait and returns control to M");
  abi::GoroutineRecord waiting;
  expect(scheduler.goroutine(parking, waiting) &&
             waiting.state == abi::GoroutineState::Waiting && waiting.wait_node == 808 &&
             waiting.wait_reason == abi::WaitReason::ChannelReceive &&
             scheduler.ready(parking, 1, true) == SchedulerStatus::Ok &&
             scheduler.run(machine, result) == SchedulerStatus::Ok &&
             result.goroutine_id == parking && result.reason == GoroutineStopReason::Finished &&
             park_task.trace == 45 && park_task.resume == SchedulerStatus::Ok,
         "ready resumes the parked call before normal return finishes the G");

  GoroutineExecutionSnapshot finished_park;
  expect(scheduler.execution(parking, finished_park) && finished_park.entry_count == 1 &&
             finished_park.return_count == 1 && finished_park.switch_count == 2,
         "finished parked G publishes its final execution snapshot");
  std::uint64_t reused = 0;
  GoroutineExecutionSnapshot reused_initial;
  GoroutineExecutionSnapshot archived_park;
  expect(scheduler.spawn(emptyEntry, nullptr, reused, 1) == SchedulerStatus::Ok &&
             scheduler.execution(reused, reused_initial) &&
             reused_initial.stack_base == finished_park.stack_base &&
             scheduler.execution(parking, archived_park) &&
             archived_park.stack_base == finished_park.stack_base &&
             archived_park.entry_count == finished_park.entry_count &&
             scheduler.run(machine, result) == SchedulerStatus::Ok &&
             result.goroutine_id == reused && result.reason == GoroutineStopReason::Finished,
         "dead G stack storage is reused while its historical snapshot remains stable");
  const auto stats = scheduler.stats();
  expect(stats.goroutines_created == 3 && stats.dispatches == 6 && stats.yields == 2 &&
             stats.parks == 1 && stats.readies == 1 && stats.exits == 3 &&
             scheduler.run(machine, result) == SchedulerStatus::Empty &&
             scheduler.releaseProcessor(machine) == SchedulerStatus::Ok &&
             scheduler.validate() == SchedulerStatus::Ok,
         "execution counters, empty scheduler and final ownership are exact");

  std::uint64_t rejected = 0;
  expect(scheduler.spawn(static_cast<lions::runtime::ContextEntry>(nullptr), nullptr,
                         rejected) == SchedulerStatus::InvalidArgument &&
             scheduler.yieldCurrent() == SchedulerStatus::StateViolation &&
             scheduler.parkCurrent(abi::WaitReason::None, 0) ==
                 SchedulerStatus::StateViolation,
         "missing entry and current-G operations outside execution fail closed");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 02B goroutine: entry, yield, park, ready, return exact\n";
  return 0;
}
