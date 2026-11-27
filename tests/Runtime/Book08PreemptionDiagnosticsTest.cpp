// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/OSRuntime.h"
#include "lions/Runtime/Sync.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>

namespace {

using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::OSRuntimeStatus;
using lions::runtime::RuntimeNote;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerStatus;
using lions::runtime::SchedulerTraceKind;
using lions::runtime::TimerQueue;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

struct PreemptTask final {
  Scheduler *scheduler = nullptr;
  std::atomic<bool> in_critical{false};
  std::atomic<bool> allow_poll{false};
  SchedulerStatus enter = SchedulerStatus::StateViolation;
  SchedulerStatus deferred_poll = SchedulerStatus::StateViolation;
  SchedulerStatus leave = SchedulerStatus::StateViolation;
  SchedulerStatus preempting_poll = SchedulerStatus::StateViolation;
  std::uint32_t finishes = 0;
};

void preemptEntry(void *raw) noexcept {
  auto *task = static_cast<PreemptTask *>(raw);
  task->enter = task->scheduler->enterCriticalCurrent();
  task->in_critical.store(true, std::memory_order_release);
  while (!task->allow_poll.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  task->deferred_poll = task->scheduler->pollPreemptionCurrent();
  task->leave = task->scheduler->leaveCriticalCurrent();
  task->preempting_poll = task->scheduler->pollPreemptionCurrent();
  ++task->finishes;
}

struct NoteTask final {
  RuntimeNote *note = nullptr;
  SchedulerStatus status = SchedulerStatus::StateViolation;
};

void noteEntry(void *raw) noexcept {
  auto *task = static_cast<NoteTask *>(raw);
  task->status = task->note->wait();
}

struct TimerTask final {
  TimerQueue *timers = nullptr;
  std::uint64_t id = 0;
  OSRuntimeStatus status = OSRuntimeStatus::StateViolation;
};

void timerEntry(void *raw) noexcept {
  auto *task = static_cast<TimerTask *>(raw);
  task->status = task->timers->waitFor(std::chrono::hours(1), task->id);
}

bool runOne(Scheduler &scheduler, std::uint64_t machine,
            GoroutineStopReason expected) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok &&
         result.reason == expected;
}

} // namespace

int main() {
  Scheduler scheduler;
  std::uint64_t machine = 0;
  expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "preemption fixture owns one M/P pair");

  PreemptTask task;
  task.scheduler = &scheduler;
  std::uint64_t goroutine = 0;
  expect(scheduler.spawn(preemptEntry, &task, goroutine, 1) == SchedulerStatus::Ok,
         "preemption workload is runnable");
  SchedulerStatus attach = SchedulerStatus::StateViolation;
  SchedulerStatus run = SchedulerStatus::StateViolation;
  SchedulerStatus detach = SchedulerStatus::StateViolation;
  GoroutineRunResult result;
  std::thread host([&] {
    attach = scheduler.attachMachine(machine);
    if (attach == SchedulerStatus::Ok) {
      run = scheduler.run(machine, result);
      detach = scheduler.detachMachine(machine);
    }
  });
  while (!task.in_critical.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  expect(scheduler.requestPreemption(goroutine) == SchedulerStatus::Ok &&
             scheduler.requestPreemption(goroutine) == SchedulerStatus::Ok,
         "duplicate cooperative request coalesces onto one running G");
  task.allow_poll.store(true, std::memory_order_release);
  host.join();
  const auto after_preempt = scheduler.metrics();
  expect(attach == SchedulerStatus::Ok && run == SchedulerStatus::Ok &&
             detach == SchedulerStatus::Ok && result.goroutine_id == goroutine &&
             result.reason == GoroutineStopReason::Preempted &&
             task.enter == SchedulerStatus::Ok && task.deferred_poll == SchedulerStatus::Ok &&
             task.leave == SchedulerStatus::Ok && task.finishes == 0 &&
             after_preempt.runnable == 1 && after_preempt.running == 0 &&
             scheduler.stats().preemptions_requested == 1 &&
             scheduler.stats().preemptions_deferred == 1 &&
             scheduler.stats().preemptions_completed == 1,
         "critical poll defers once, then safe poll publishes and requeues the continuation");

  expect(scheduler.attachMachine(machine) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             scheduler.detachMachine(machine) == SchedulerStatus::Ok &&
             task.preempting_poll == SchedulerStatus::Ok && task.finishes == 1,
         "preempted continuation resumes once and returns normally");

  RuntimeNote note(scheduler);
  NoteTask note_task{&note};
  std::uint64_t note_g = 0;
  expect(scheduler.spawn(noteEntry, &note_task, note_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             scheduler.detectDeadlock(),
         "only an unsourced synchronization wait is classified as global deadlock");
  const std::string dump = scheduler.goroutineDump();
  expect(dump.find("goroutine " + std::to_string(note_g) + " state=waiting") !=
                 std::string::npos &&
             dump.find("node=") != std::string::npos,
         "goroutine dump exposes stable ID, state, reason owner and wait node");
  expect(note.notify() == SchedulerStatus::Ok && !scheduler.detectDeadlock() &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             note_task.status == SchedulerStatus::Ok,
         "a real wake source clears the deadlock classification and resumes the note waiter");

  TimerQueue timers(scheduler);
  TimerTask timer_task{&timers};
  std::uint64_t timer_g = 0;
  expect(scheduler.spawn(timerEntry, &timer_task, timer_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             !scheduler.detectDeadlock() && timers.cancel(timer_task.id) == OSRuntimeStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Finished),
         "timer/network-class waits remain externally wakeable and are not false deadlocks");

  const auto final_metrics = scheduler.metrics();
  const auto trace = scheduler.trace();
  bool ordered = !trace.empty();
  bool saw_preempt = false;
  bool saw_park = false;
  bool saw_wake = false;
  bool saw_finish = false;
  for (std::size_t index = 0; index < trace.size(); ++index) {
    ordered &= index == 0 || trace[index - 1].sequence < trace[index].sequence;
    saw_preempt |= trace[index].kind == SchedulerTraceKind::Preempt;
    saw_park |= trace[index].kind == SchedulerTraceKind::Park;
    saw_wake |= trace[index].kind == SchedulerTraceKind::Wake ||
                trace[index].kind == SchedulerTraceKind::Cancel;
    saw_finish |= trace[index].kind == SchedulerTraceKind::Finish;
  }
  expect(final_metrics.dead == 3 && final_metrics.runnable == 0 &&
             final_metrics.running == 0 && final_metrics.waiting == 0 && ordered &&
             saw_preempt && saw_park && saw_wake && saw_finish &&
             scheduler.stats().trace_events_dropped == 0 &&
             !Scheduler::asyncPreemptionSupported() &&
             scheduler.validate() == SchedulerStatus::Ok &&
             scheduler.releaseProcessor(machine) == SchedulerStatus::Ok,
         "metrics and ordered trace close exactly; async signal injection remains explicitly unsupported");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 06 preemption/diagnostics: defer, deadlock, dump, trace exact\n";
  return 0;
}
