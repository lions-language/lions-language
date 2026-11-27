// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Scheduler.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace abi = lions::runtime::schedabi;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

abi::SavedContext context(std::uint64_t seed) {
  abi::SavedContext value;
  value.stack_pointer = 0x1800 + seed * 8U;
  value.program_counter = 0x500000 + seed * 16U;
  value.frame_pointer = value.stack_pointer + 8U;
  value.stack_low = 0x1000;
  value.stack_high = 0x3000;
  value.root_epoch = seed + 1U;
  return value;
}

} // namespace

int main() {
  {
    SchedulerConfig config;
    config.processor_count = 2;
    config.local_queue_capacity = 4;
    Scheduler scheduler(config);
    std::uint64_t machine1 = 0;
    std::uint64_t machine2 = 0;
    expect(scheduler.registerMachine(machine1) == SchedulerStatus::Ok &&
               scheduler.registerMachine(machine2) == SchedulerStatus::Ok &&
               scheduler.acquireProcessor(machine1, 1) == SchedulerStatus::Ok &&
               scheduler.acquireProcessor(machine2, 2) == SchedulerStatus::Ok,
           "two M values acquire distinct P owners");

    std::array<std::uint64_t, 4> local{};
    bool spawned = true;
    for (std::uint64_t index = 0; index < local.size(); ++index) {
      spawned &= scheduler.spawn(context(index), local[index], 1) == SchedulerStatus::Ok;
    }
    std::uint64_t stolen = 0;
    expect(spawned && scheduler.dispatch(machine2, stolen) == SchedulerStatus::Ok &&
               stolen == local[2] && scheduler.stats().stolen_goroutines == 2 &&
               scheduler.validate() == SchedulerStatus::Ok,
           "idle P steals half of the largest victim queue without duplicate ownership");
    expect(scheduler.finish(machine2) == SchedulerStatus::Ok &&
               scheduler.releaseProcessor(machine1) == SchedulerStatus::Ok &&
               scheduler.releaseProcessor(machine2) == SchedulerStatus::Ok &&
               scheduler.validate() == SchedulerStatus::Ok,
           "steal owner exits and both workers release P ownership");
    const auto stats = scheduler.stats();
    expect(stats.goroutines_created == 4 && stats.dispatches == 1 && stats.exits == 1 &&
               stats.stolen_goroutines == 2 && stats.overflow_batches == 0,
           "steal counters are deterministic");
  }

  {
    SchedulerConfig config;
    config.local_queue_capacity = 4;
    Scheduler scheduler(config);
    std::array<std::uint64_t, 5> goroutines{};
    bool spawned = true;
    for (std::uint64_t index = 0; index < goroutines.size(); ++index) {
      spawned &= scheduler.spawn(context(index + 10U), goroutines[index], 1) ==
                 SchedulerStatus::Ok;
    }
    const auto stats = scheduler.stats();
    expect(spawned && scheduler.runnableCount() == 5 && stats.overflow_batches == 1 &&
               stats.global_enqueues == 2 && scheduler.validate() == SchedulerStatus::Ok,
           "full local queue transfers an exact half-batch to global before append");
  }

  {
    SchedulerConfig config;
    config.local_queue_capacity = 4;
    config.runnext_budget = 1;
    Scheduler scheduler(config);
    std::uint64_t machine = 0;
    std::uint64_t local = 0;
    std::uint64_t global = 0;
    expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok &&
               scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok &&
               scheduler.spawn(context(20), local, 1) == SchedulerStatus::Ok &&
               scheduler.spawn(context(21), global) == SchedulerStatus::Ok,
           "fairness scenario publishes one local and one global G");
    std::uint64_t selected = 0;
    expect(scheduler.dispatch(machine, selected) == SchedulerStatus::Ok && selected == local &&
               scheduler.yield(machine, context(22), true) == SchedulerStatus::Ok &&
               scheduler.dispatch(machine, selected) == SchedulerStatus::Ok && selected == local &&
               scheduler.yield(machine, context(23), true) == SchedulerStatus::Ok,
           "runnext may inherit one scheduling turn");
    expect(scheduler.dispatch(machine, selected) == SchedulerStatus::Ok && selected == global &&
               scheduler.finish(machine) == SchedulerStatus::Ok &&
               scheduler.dispatch(machine, selected) == SchedulerStatus::Ok && selected == local &&
               scheduler.finish(machine) == SchedulerStatus::Ok &&
               scheduler.releaseProcessor(machine) == SchedulerStatus::Ok &&
               scheduler.validate() == SchedulerStatus::Ok,
           "runnext budget gives global work a turn before returning to deferred local work");
    const auto stats = scheduler.stats();
    expect(stats.goroutines_created == 2 && stats.dispatches == 4 && stats.yields == 2 &&
               stats.exits == 2 && stats.runnext_enqueues == 2 && stats.stolen_goroutines == 0,
           "runnext fairness counters are deterministic");
  }

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 01C run queues: overflow, steal, runnext fairness exact\n";
  return 0;
}
