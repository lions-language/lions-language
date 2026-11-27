// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Sync.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <string_view>

namespace {

namespace abi = lions::runtime::schedabi;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::RuntimeMutex;
using lions::runtime::RuntimeNote;
using lions::runtime::RuntimeSemaphore;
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

void unlockMutex(void *raw) noexcept { static_cast<std::mutex *>(raw)->unlock(); }

struct DirectWait final {
  Scheduler *scheduler = nullptr;
  std::mutex condition;
  abi::WaitReason reason = abi::WaitReason::Park;
  abi::WaitKind kind = abi::WaitKind::Park;
  std::uint64_t node = 0;
  SchedulerStatus prepare = SchedulerStatus::StateViolation;
  SchedulerStatus resume = SchedulerStatus::StateViolation;
  std::uint32_t after_resume = 0;
};

void directWaitEntry(void *raw) noexcept {
  auto *wait = static_cast<DirectWait *>(raw);
  wait->condition.lock();
  wait->prepare = wait->scheduler->prepareWaitCurrent(
      wait->reason, wait->kind, nullptr, 0, false, wait->node);
  if (wait->prepare != SchedulerStatus::Ok) {
    wait->condition.unlock();
    return;
  }
  wait->resume =
      wait->scheduler->commitParkCurrent(wait->node, unlockMutex, &wait->condition);
  ++wait->after_resume;
}

struct SemaphoreTask final {
  RuntimeSemaphore *semaphore = nullptr;
  std::atomic<std::uint32_t> *completed = nullptr;
  SchedulerStatus status = SchedulerStatus::StateViolation;
};

void semaphoreEntry(void *raw) noexcept {
  auto *task = static_cast<SemaphoreTask *>(raw);
  task->status = task->semaphore->acquire();
  if (task->status == SchedulerStatus::Ok) {
    task->completed->fetch_add(1, std::memory_order_release);
  }
}

struct MutexTask final {
  Scheduler *scheduler = nullptr;
  RuntimeMutex *mutex = nullptr;
  std::uint64_t *value = nullptr;
  std::uint32_t turns = 0;
  bool exact = true;
};

void mutexEntry(void *raw) noexcept {
  auto *task = static_cast<MutexTask *>(raw);
  for (std::uint32_t turn = 0; turn < task->turns; ++turn) {
    if (task->mutex->lock() != SchedulerStatus::Ok) {
      task->exact = false;
      return;
    }
    const std::uint64_t before = *task->value;
    if (task->scheduler->yieldCurrent(false) != SchedulerStatus::Ok) {
      task->exact = false;
      return;
    }
    *task->value = before + 1U;
    if (task->mutex->unlock() != SchedulerStatus::Ok) {
      task->exact = false;
      return;
    }
  }
}

struct CrossUnlockTask final {
  Scheduler *scheduler = nullptr;
  RuntimeMutex *mutex = nullptr;
  std::uint64_t locker_goroutine = 0;
  std::uint64_t unlocker_goroutine = 0;
  SchedulerStatus lock_status = SchedulerStatus::StateViolation;
  SchedulerStatus yield_status = SchedulerStatus::StateViolation;
  SchedulerStatus unlock_status = SchedulerStatus::StateViolation;
  SchedulerStatus second_unlock_status = SchedulerStatus::Ok;
  std::uint32_t locker_resumed = 0;
};

void crossLockerEntry(void *raw) noexcept {
  auto *task = static_cast<CrossUnlockTask *>(raw);
  task->locker_goroutine = task->scheduler->currentGoroutineId();
  task->lock_status = task->mutex->lock();
  if (task->lock_status != SchedulerStatus::Ok) {
    return;
  }
  task->yield_status = task->scheduler->yieldCurrent(false);
  if (task->yield_status == SchedulerStatus::Ok) {
    ++task->locker_resumed;
  }
}

void crossUnlockerEntry(void *raw) noexcept {
  auto *task = static_cast<CrossUnlockTask *>(raw);
  task->unlocker_goroutine = task->scheduler->currentGoroutineId();
  task->unlock_status = task->mutex->unlock();
  task->second_unlock_status = task->mutex->unlock();
}

struct NoteTask final {
  RuntimeNote *note = nullptr;
  const std::uint64_t *published = nullptr;
  std::uint64_t observed = 0;
  SchedulerStatus status = SchedulerStatus::StateViolation;
};

void noteEntry(void *raw) noexcept {
  auto *task = static_cast<NoteTask *>(raw);
  task->status = task->note->wait();
  if (task->status == SchedulerStatus::Ok) {
    task->observed = *task->published;
  }
}

bool runOne(Scheduler &scheduler, std::uint64_t machine,
            GoroutineStopReason reason) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == reason;
}

bool drain(Scheduler &scheduler, std::uint64_t machine) {
  for (std::uint64_t iteration = 0; iteration < 10000; ++iteration) {
    GoroutineRunResult result;
    const SchedulerStatus status = scheduler.run(machine, result);
    if (status == SchedulerStatus::Empty) {
      return true;
    }
    if (status != SchedulerStatus::Ok) {
      return false;
    }
  }
  return false;
}

} // namespace

int main() {
  SchedulerConfig config;
  config.local_queue_capacity = 8;
  Scheduler scheduler(config);
  std::uint64_t machine = 0;
  expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "park/sync fixture owns one M/P pair");

  DirectWait woken;
  woken.scheduler = &scheduler;
  std::uint64_t woken_g = 0;
  expect(scheduler.spawn(directWaitEntry, &woken, woken_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked),
         "prepare and commit suspend one G after atomically releasing its condition lock");
  abi::WaitNodeRecord wait_record;
  expect(woken.prepare == SchedulerStatus::Ok && woken.node != 0 &&
             scheduler.waitNode(woken.node, wait_record) &&
             wait_record.state == abi::WaitNodeState::Committed &&
             wait_record.goroutine_id == woken_g &&
             scheduler.wake(woken.node, 1, true) == SchedulerStatus::Ok &&
             scheduler.wake(woken.node) == SchedulerStatus::StateViolation &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             woken.resume == SchedulerStatus::Ok && woken.after_resume == 1 &&
             scheduler.waitNode(woken.node, wait_record) &&
             wait_record.state == abi::WaitNodeState::Consumed,
         "one committed wait is woken and consumed exactly once; double wake fails closed");

  DirectWait cancelled;
  cancelled.scheduler = &scheduler;
  std::uint64_t cancelled_g = 0;
  expect(scheduler.spawn(directWaitEntry, &cancelled, cancelled_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             scheduler.cancelWait(cancelled.node, 1) == SchedulerStatus::Ok &&
             scheduler.cancelWait(cancelled.node, 1) == SchedulerStatus::StateViolation &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             cancelled.resume == SchedulerStatus::Ok && cancelled.after_resume == 1 &&
             scheduler.waitNode(cancelled.node, wait_record) &&
             wait_record.state == abi::WaitNodeState::Consumed,
         "cancellation is a single terminal wake source and resumes the waiter once");

  RuntimeSemaphore semaphore(scheduler, 0);
  std::atomic<std::uint32_t> semaphore_completed{0};
  std::array<SemaphoreTask, 12> semaphore_tasks{};
  bool semaphore_spawned = true;
  for (SemaphoreTask &task : semaphore_tasks) {
    task.semaphore = &semaphore;
    task.completed = &semaphore_completed;
    std::uint64_t goroutine = 0;
    semaphore_spawned &= scheduler.spawn(semaphoreEntry, &task, goroutine, 1) ==
                         SchedulerStatus::Ok;
  }
  bool all_parked = semaphore_spawned;
  for (std::size_t index = 0; index < semaphore_tasks.size(); ++index) {
    all_parked &= runOne(scheduler, machine, GoroutineStopReason::Parked);
  }
  expect(all_parked && semaphore.waiting() == semaphore_tasks.size() &&
             semaphore.release(semaphore_tasks.size()) == SchedulerStatus::Ok &&
             drain(scheduler, machine) && semaphore.waiting() == 0 &&
             semaphore.available() == 0 &&
             semaphore_completed.load(std::memory_order_acquire) == semaphore_tasks.size(),
         "semaphore hands twelve permits directly to FIFO parked waiters without loss");

  RuntimeMutex runtime_mutex(scheduler);
  std::uint64_t protected_value = 0;
  std::array<MutexTask, 6> mutex_tasks{};
  bool mutex_spawned = true;
  for (MutexTask &task : mutex_tasks) {
    task.scheduler = &scheduler;
    task.mutex = &runtime_mutex;
    task.value = &protected_value;
    task.turns = 9;
    std::uint64_t goroutine = 0;
    mutex_spawned &= scheduler.spawn(mutexEntry, &task, goroutine, 1) == SchedulerStatus::Ok;
  }
  bool mutex_exact = mutex_spawned && drain(scheduler, machine);
  for (const MutexTask &task : mutex_tasks) {
    mutex_exact &= task.exact;
  }
  expect(mutex_exact && protected_value == mutex_tasks.size() * mutex_tasks[0].turns &&
             runtime_mutex.waiting() == 0,
         "runtime mutex transfers the locked state in FIFO order and protects yield-spanning updates");

  RuntimeMutex cross_mutex(scheduler);
  CrossUnlockTask cross_unlock{&scheduler, &cross_mutex};
  std::uint64_t cross_locker = 0;
  std::uint64_t cross_unlocker = 0;
  const bool cross_spawned =
      scheduler.spawn(crossLockerEntry, &cross_unlock, cross_locker, 1) ==
          SchedulerStatus::Ok &&
      scheduler.spawn(crossUnlockerEntry, &cross_unlock, cross_unlocker, 1) ==
          SchedulerStatus::Ok;
  const bool cross_ran = cross_spawned &&
                         runOne(scheduler, machine, GoroutineStopReason::Yielded) &&
                         runOne(scheduler, machine, GoroutineStopReason::Finished) &&
                         drain(scheduler, machine);
  expect(cross_ran && cross_unlock.lock_status == SchedulerStatus::Ok &&
             cross_unlock.yield_status == SchedulerStatus::Ok &&
             cross_unlock.unlock_status == SchedulerStatus::Ok &&
             cross_unlock.second_unlock_status == SchedulerStatus::StateViolation &&
             cross_unlock.locker_goroutine == cross_locker &&
             cross_unlock.unlocker_goroutine == cross_unlocker &&
             cross_locker != cross_unlocker && cross_unlock.locker_resumed == 1 &&
             cross_mutex.waiting() == 0,
         "a different goroutine may unlock a mutex; unlocking an unlocked mutex fails closed");

  RuntimeNote note(scheduler);
  std::uint64_t published = 0;
  std::array<NoteTask, 5> note_tasks{};
  bool notes_spawned = true;
  for (NoteTask &task : note_tasks) {
    task.note = &note;
    task.published = &published;
    std::uint64_t goroutine = 0;
    notes_spawned &= scheduler.spawn(noteEntry, &task, goroutine, 1) == SchedulerStatus::Ok;
  }
  bool notes_parked = notes_spawned;
  for (std::size_t index = 0; index < note_tasks.size(); ++index) {
    notes_parked &= runOne(scheduler, machine, GoroutineStopReason::Parked);
  }
  published = 0xfeedfacecafebeefULL;
  bool notes_exact = notes_parked && note.notify() == SchedulerStatus::Ok &&
                     drain(scheduler, machine);
  for (const NoteTask &task : note_tasks) {
    notes_exact &= task.status == SchedulerStatus::Ok && task.observed == published;
  }
  expect(notes_exact && note.notified() && note.waiting() == 0,
         "note wake-all publishes the preceding write to every resumed waiter");
  note.clear();

  const auto stats = scheduler.stats();
  expect(stats.wait_nodes_prepared == stats.wait_nodes_committed &&
             stats.wait_nodes_committed == stats.wait_nodes_consumed &&
             stats.wait_nodes_woken + stats.wait_nodes_cancelled ==
                 stats.wait_nodes_consumed &&
             stats.rejected_wait_transitions == 2 &&
             scheduler.validate() == SchedulerStatus::Ok &&
             scheduler.releaseProcessor(machine) == SchedulerStatus::Ok,
         "wait-node counters and scheduler ownership close exactly at shutdown");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 03 park/sync: commit, cancel, semaphore, mutex, note exact\n";
  return 0;
}
