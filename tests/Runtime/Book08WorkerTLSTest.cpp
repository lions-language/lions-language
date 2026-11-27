// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Scheduler.h"

#include <atomic>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <thread>

namespace {

using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;
using lions::runtime::WorkerRunStats;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

struct MigrationTask final {
  Scheduler *scheduler = nullptr;
  std::uint64_t expected_goroutine = 0;
  std::thread::id first_thread;
  std::thread::id second_thread;
  std::uint64_t first_machine = 0;
  std::uint64_t first_goroutine = 0;
  std::uint64_t first_processor = 0;
  std::uint64_t second_machine = 0;
  std::uint64_t second_goroutine = 0;
  std::uint64_t second_processor = 0;
  SchedulerStatus resume_status = SchedulerStatus::StateViolation;
};

void migratingEntry(void *raw) noexcept {
  auto *task = static_cast<MigrationTask *>(raw);
  task->first_thread = std::this_thread::get_id();
  task->first_machine = task->scheduler->currentMachineId();
  task->first_goroutine = task->scheduler->currentGoroutineId();
  task->first_processor = task->scheduler->currentProcessorId();
  task->resume_status = task->scheduler->yieldCurrent(false);
  task->second_thread = std::this_thread::get_id();
  task->second_machine = task->scheduler->currentMachineId();
  task->second_goroutine = task->scheduler->currentGoroutineId();
  task->second_processor = task->scheduler->currentProcessorId();
}

struct WorkerObservation final {
  SchedulerStatus attach_status = SchedulerStatus::StateViolation;
  SchedulerStatus run_status = SchedulerStatus::StateViolation;
  SchedulerStatus detach_status = SchedulerStatus::StateViolation;
  WorkerRunStats stats;
  std::uint64_t attached_machine = 0;
  std::uint64_t attached_goroutine = 1;
  std::uint64_t attached_processor = 0;
  std::uint64_t after_machine = 1;
  std::uint64_t after_goroutine = 1;
  std::uint64_t after_processor = 1;
};

struct GateTask final {
  Scheduler *scheduler = nullptr;
  std::atomic<bool> entered{false};
  std::atomic<bool> release{false};
  std::uint64_t machine = 0;
  std::uint64_t goroutine = 0;
  std::uint64_t processor = 0;
};

void gatedEntry(void *raw) noexcept {
  auto *task = static_cast<GateTask *>(raw);
  task->machine = task->scheduler->currentMachineId();
  task->goroutine = task->scheduler->currentGoroutineId();
  task->processor = task->scheduler->currentProcessorId();
  task->entered.store(true, std::memory_order_release);
  while (!task->release.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
}

} // namespace

int main() {
  SchedulerConfig config;
  config.processor_count = 2;
  Scheduler scheduler(config);
  std::uint64_t machine_one = 0;
  std::uint64_t machine_two = 0;
  expect(scheduler.registerMachine(machine_one) == SchedulerStatus::Ok &&
             scheduler.registerMachine(machine_two) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine_one, 1) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine_two, 2) == SchedulerStatus::Ok,
         "two M/P pairs are available for host workers");

  WorkerRunStats rejected_stats;
  expect(scheduler.runWorker(machine_one, 1, rejected_stats) ==
                 SchedulerStatus::OwnershipViolation &&
             scheduler.attachMachine(machine_one) == SchedulerStatus::Ok &&
             scheduler.currentMachineId() == machine_one &&
             scheduler.currentGoroutineId() == 0 &&
             scheduler.currentProcessorId() == 1 &&
             scheduler.attachMachine(machine_two) == SchedulerStatus::StateViolation,
         "worker loop requires one explicit host-thread attachment");
  GoroutineRunResult rejected_result;
  expect(scheduler.run(machine_two, rejected_result) == SchedulerStatus::OwnershipViolation &&
             scheduler.detachMachine(machine_two) == SchedulerStatus::OwnershipViolation &&
             scheduler.detachMachine(machine_one) == SchedulerStatus::Ok &&
             scheduler.currentMachineId() == 0 && scheduler.currentProcessorId() == 0,
         "an attached thread cannot execute or detach a different M");

  MigrationTask migration;
  migration.scheduler = &scheduler;
  std::uint64_t migrating_goroutine = 0;
  expect(scheduler.spawn(migratingEntry, &migration, migrating_goroutine, 1) ==
                 SchedulerStatus::Ok &&
             migrating_goroutine == 1,
         "migration continuation starts in P1's local queue");
  migration.expected_goroutine = migrating_goroutine;

  WorkerObservation first;
  WorkerObservation second;
  std::atomic<bool> first_suspended{false};
  std::atomic<bool> allow_first_exit{false};
  std::thread first_host([&] {
    first.attach_status = scheduler.attachMachine(machine_one);
    first.attached_machine = scheduler.currentMachineId();
    first.attached_goroutine = scheduler.currentGoroutineId();
    first.attached_processor = scheduler.currentProcessorId();
    if (first.attach_status == SchedulerStatus::Ok) {
      first.run_status = scheduler.runWorker(machine_one, 1, first.stats);
      first.detach_status = scheduler.detachMachine(machine_one);
    }
    first.after_machine = scheduler.currentMachineId();
    first.after_goroutine = scheduler.currentGoroutineId();
    first.after_processor = scheduler.currentProcessorId();
    first_suspended.store(true, std::memory_order_release);
    while (!allow_first_exit.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
  });
  while (!first_suspended.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }

  std::thread second_host([&] {
    second.attach_status = scheduler.attachMachine(machine_two);
    second.attached_machine = scheduler.currentMachineId();
    second.attached_goroutine = scheduler.currentGoroutineId();
    second.attached_processor = scheduler.currentProcessorId();
    if (second.attach_status == SchedulerStatus::Ok) {
      second.run_status = scheduler.runWorker(machine_two, 8, second.stats);
      second.detach_status = scheduler.detachMachine(machine_two);
    }
    second.after_machine = scheduler.currentMachineId();
    second.after_goroutine = scheduler.currentGoroutineId();
    second.after_processor = scheduler.currentProcessorId();
  });
  second_host.join();
  allow_first_exit.store(true, std::memory_order_release);
  first_host.join();

  expect(first.attach_status == SchedulerStatus::Ok &&
             first.run_status == SchedulerStatus::Ok &&
             first.detach_status == SchedulerStatus::Ok && first.stats.activations == 1 &&
             first.stats.yielded == 1 && first.stats.finished == 0 &&
             first.stats.empty_polls == 0 && first.attached_machine == machine_one &&
             first.attached_goroutine == 0 && first.attached_processor == 1 &&
             first.after_machine == 0 && first.after_goroutine == 0 &&
             first.after_processor == 0,
         "bounded worker one suspends after exactly one activation and clears TLS on detach");
  expect(second.attach_status == SchedulerStatus::Ok &&
             second.run_status == SchedulerStatus::Empty &&
             second.detach_status == SchedulerStatus::Ok && second.stats.activations == 1 &&
             second.stats.finished == 1 && second.stats.yielded == 0 &&
             second.stats.empty_polls == 1 && second.attached_machine == machine_two &&
             second.attached_goroutine == 0 && second.attached_processor == 2 &&
             second.after_machine == 0 && second.after_goroutine == 0 &&
             second.after_processor == 0,
         "worker two drains the stolen continuation and terminates on an empty poll");
  expect(migration.resume_status == SchedulerStatus::Ok &&
             migration.first_thread != std::thread::id{} &&
             migration.second_thread != std::thread::id{} &&
             migration.first_thread != migration.second_thread &&
             migration.first_machine == machine_one && migration.first_processor == 1 &&
             migration.first_goroutine == migration.expected_goroutine &&
             migration.second_machine == machine_two && migration.second_processor == 2 &&
             migration.second_goroutine == migration.expected_goroutine &&
             scheduler.stats().stolen_goroutines == 1 && scheduler.runnableCount() == 0 &&
             scheduler.validate() == SchedulerStatus::Ok,
         "one suspended G migrates from host thread one/P1 to host thread two/P2 exactly");

  expect(scheduler.releaseProcessor(machine_one) == SchedulerStatus::Ok &&
             scheduler.releaseProcessor(machine_two) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine_two, 1) == SchedulerStatus::Ok &&
             scheduler.releaseProcessor(machine_two) == SchedulerStatus::Ok,
         "worker stop and P handoff use the shared M/P state-transition API");

  Scheduler guarded_scheduler;
  std::uint64_t guarded_machine = 0;
  std::uint64_t guarded_goroutine = 0;
  GateTask gate;
  gate.scheduler = &guarded_scheduler;
  expect(guarded_scheduler.registerMachine(guarded_machine) == SchedulerStatus::Ok &&
             guarded_scheduler.acquireProcessor(guarded_machine, 1) == SchedulerStatus::Ok &&
             guarded_scheduler.spawn(gatedEntry, &gate, guarded_goroutine, 1) ==
                 SchedulerStatus::Ok,
         "concurrent-run guard harness owns one runnable G");
  SchedulerStatus guarded_run_status = SchedulerStatus::StateViolation;
  GoroutineRunResult guarded_result;
  std::atomic<bool> guarded_done{false};
  std::thread guarded_host([&] {
    guarded_run_status = guarded_scheduler.run(guarded_machine, guarded_result);
    guarded_done.store(true, std::memory_order_release);
  });
  while (!gate.entered.load(std::memory_order_acquire) &&
         !guarded_done.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  GoroutineRunResult duplicate_result;
  SchedulerStatus duplicate_status = SchedulerStatus::StateViolation;
  SchedulerStatus duplicate_dispatch_status = SchedulerStatus::StateViolation;
  if (gate.entered.load(std::memory_order_acquire)) {
    duplicate_status = guarded_scheduler.run(guarded_machine, duplicate_result);
    std::uint64_t duplicate_goroutine = 0;
    duplicate_dispatch_status =
        guarded_scheduler.dispatch(guarded_machine, duplicate_goroutine);
  }
  gate.release.store(true, std::memory_order_release);
  guarded_host.join();
  expect(duplicate_status == SchedulerStatus::StateViolation &&
             duplicate_dispatch_status == SchedulerStatus::OwnershipViolation &&
             guarded_run_status == SchedulerStatus::Ok &&
             guarded_result.goroutine_id == guarded_goroutine &&
             guarded_result.reason == GoroutineStopReason::Finished &&
             gate.machine == guarded_machine && gate.goroutine == guarded_goroutine &&
             gate.processor == 1 && guarded_scheduler.validate() == SchedulerStatus::Ok &&
             guarded_scheduler.releaseProcessor(guarded_machine) == SchedulerStatus::Ok,
         "per-M execution claim rejects a concurrent run without losing the active G");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 02C worker: TLS, bounded loop, cross-thread steal exact\n";
  return 0;
}
