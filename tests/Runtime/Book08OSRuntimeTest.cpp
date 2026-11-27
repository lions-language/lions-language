// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/OSRuntime.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <thread>

#if defined(__linux__)
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

namespace abi = lions::runtime::schedabi;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::LinuxNetPoller;
using lions::runtime::OSRuntimeStatus;
using lions::runtime::PointerFreeAllocationCache;
using lions::runtime::PollReadable;
using lions::runtime::Runtime;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;
using lions::runtime::TimerQueue;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

bool runOne(Scheduler &scheduler, std::uint64_t machine,
            GoroutineStopReason reason) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == reason;
}

struct TimerTask final {
  TimerQueue *timers = nullptr;
  TimerQueue::TimePoint deadline;
  std::uint64_t timer_id = 0;
  OSRuntimeStatus status = OSRuntimeStatus::StateViolation;
  std::uint32_t resumes = 0;
};

void timerEntry(void *raw) noexcept {
  auto *task = static_cast<TimerTask *>(raw);
  task->status = task->timers->waitUntil(task->deadline, task->timer_id);
  ++task->resumes;
}

#if defined(__linux__)
struct PollTask final {
  LinuxNetPoller *poller = nullptr;
  int fd = -1;
  std::uint64_t generation = 0;
  OSRuntimeStatus status = OSRuntimeStatus::StateViolation;
  char byte = 0;
  bool read_ok = false;
};

void pollEntry(void *raw) noexcept {
  auto *task = static_cast<PollTask *>(raw);
  task->status = task->poller->waitCurrent(task->fd, PollReadable, task->generation);
  if (task->status == OSRuntimeStatus::Ok) {
    task->read_ok = read(task->fd, &task->byte, 1) == 1;
  }
}
#endif

struct SyscallTask final {
  Scheduler *scheduler = nullptr;
  std::atomic<bool> entered{false};
  std::atomic<bool> release{false};
  SchedulerStatus enter_status = SchedulerStatus::StateViolation;
  SchedulerStatus exit_status = SchedulerStatus::StateViolation;
  std::uint64_t processor_before = 0;
  std::uint64_t processor_native = 1;
  std::uint64_t processor_after = 0;
  Scheduler *execution_before = nullptr;
  Scheduler *execution_native = nullptr;
  Scheduler *execution_after = nullptr;
  Runtime *runtime_before = nullptr;
  Runtime *runtime_native = nullptr;
  Runtime *runtime_after = nullptr;
  PointerFreeAllocationCache *cache_before = nullptr;
  PointerFreeAllocationCache *cache_native = nullptr;
  PointerFreeAllocationCache *cache_after = nullptr;
};

void syscallEntry(void *raw) noexcept {
  auto *task = static_cast<SyscallTask *>(raw);
  task->processor_before = task->scheduler->currentProcessorId();
  task->execution_before = Scheduler::currentExecution();
  (void)Scheduler::currentRuntimeContext(task->runtime_before, task->cache_before);
  task->enter_status = task->scheduler->enterSyscallCurrent();
  task->processor_native = task->scheduler->currentProcessorId();
  task->execution_native = Scheduler::currentExecution();
  (void)Scheduler::currentRuntimeContext(task->runtime_native, task->cache_native);
  task->entered.store(true, std::memory_order_release);
  while (!task->release.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  task->exit_status = task->scheduler->exitSyscallCurrent();
  task->processor_after = task->scheduler->currentProcessorId();
  task->execution_after = Scheduler::currentExecution();
  (void)Scheduler::currentRuntimeContext(task->runtime_after, task->cache_after);
}

struct WorkTask final {
  std::uint64_t value = 0;
};

void workEntry(void *raw) noexcept {
  auto *task = static_cast<WorkTask *>(raw);
  for (std::uint64_t index = 1; index <= 10000; ++index) {
    task->value += index;
  }
}

} // namespace

int main() {
  Scheduler scheduler;
  std::uint64_t machine = 0;
  expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "timer/netpoll fixture owns one M/P pair");

  TimerQueue timers(scheduler);
  const auto base = TimerQueue::Clock::now();
  TimerTask fired{&timers, base + std::chrono::seconds(5)};
  std::uint64_t fired_g = 0;
  expect(scheduler.spawn(timerEntry, &fired, fired_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) && fired.timer_id != 0 &&
             timers.pending() == 1,
         "monotonic timer wait commits one scheduler wait node");
  std::uint64_t fired_count = 99;
  expect(timers.poll(base + std::chrono::seconds(1), fired_count) ==
                 OSRuntimeStatus::Timeout &&
             fired_count == 0 && timers.pending() == 1 &&
             timers.poll(base + std::chrono::seconds(6), fired_count) ==
                 OSRuntimeStatus::Ok &&
             fired_count == 1 && timers.pending() == 0 &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             fired.status == OSRuntimeStatus::Ok && fired.resumes == 1,
         "timer fires only after its monotonic deadline and resumes exactly once");

  TimerTask cancelled{&timers, base + std::chrono::seconds(10)};
  std::uint64_t cancelled_g = 0;
  expect(scheduler.spawn(timerEntry, &cancelled, cancelled_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             timers.cancel(cancelled.timer_id) == OSRuntimeStatus::Ok &&
             timers.cancel(cancelled.timer_id) == OSRuntimeStatus::NotFound &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             cancelled.status == OSRuntimeStatus::Ok && cancelled.resumes == 1 &&
             timers.pending() == 0,
         "timer cancellation wins once and cannot double-resume its G");

#if defined(__linux__)
  LinuxNetPoller poller(scheduler);
  int sockets[2] = {-1, -1};
  expect(poller.status() == OSRuntimeStatus::Ok &&
             socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0,
         "Linux epoll fixture creates a socketpair");
  PollTask first_poll{&poller, sockets[0]};
  std::uint64_t first_poll_g = 0;
  expect(scheduler.spawn(pollEntry, &first_poll, first_poll_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             first_poll.generation != 0 && poller.pending() == 1,
         "network read wait installs one generation-tagged EPOLLONESHOT registration");
  const char first_byte = 'L';
  std::uint64_t woken = 0;
  expect(write(sockets[1], &first_byte, 1) == 1 &&
             poller.poll(100, woken) == OSRuntimeStatus::Ok && woken == 1 &&
             poller.pending() == 0 &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             first_poll.status == OSRuntimeStatus::Ok && first_poll.read_ok &&
             first_poll.byte == first_byte,
         "epoll readiness becomes one scheduler wakeup and transfers the byte exactly");

  PollTask cancelled_poll{&poller, sockets[0]};
  std::uint64_t cancelled_poll_g = 0;
  expect(scheduler.spawn(pollEntry, &cancelled_poll, cancelled_poll_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             cancelled_poll.generation > first_poll.generation &&
             poller.cancel(cancelled_poll.generation) == OSRuntimeStatus::Ok &&
             poller.cancel(cancelled_poll.generation) == OSRuntimeStatus::NotFound,
         "re-registration receives a fresh generation and cancellation removes the fd owner");
  // Cancellation wakes the waiter; make its post-wake read complete without
  // introducing another readiness owner.
  const char cancelled_byte = 'C';
  expect(write(sockets[1], &cancelled_byte, 1) == 1 &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             cancelled_poll.status == OSRuntimeStatus::Ok && cancelled_poll.read_ok &&
             cancelled_poll.byte == cancelled_byte && poller.pending() == 0,
         "cancelled poll wait resumes once and a stale generation owns no future event");
  close(sockets[0]);
  close(sockets[1]);
#endif

  expect(scheduler.validate() == SchedulerStatus::Ok &&
             scheduler.releaseProcessor(machine) == SchedulerStatus::Ok,
         "timer/netpoll gate closes all wait ownership");

  Scheduler syscall_scheduler;
  std::uint64_t syscall_machine = 0;
  std::uint64_t handoff_machine = 0;
  expect(syscall_scheduler.registerMachine(syscall_machine) == SchedulerStatus::Ok &&
             syscall_scheduler.registerMachine(handoff_machine) == SchedulerStatus::Ok &&
             syscall_scheduler.acquireProcessor(syscall_machine, 1) == SchedulerStatus::Ok,
         "syscall handoff fixture has one P and two M values");
  SyscallTask syscall_task;
  syscall_task.scheduler = &syscall_scheduler;
  WorkTask work;
  std::uint64_t syscall_g = 0;
  std::uint64_t work_g = 0;
  expect(syscall_scheduler.spawn(syscallEntry, &syscall_task, syscall_g, 1) ==
                 SchedulerStatus::Ok &&
             syscall_scheduler.spawn(workEntry, &work, work_g, 0) == SchedulerStatus::Ok,
         "syscall and independent work are both runnable before the handoff");

  SchedulerStatus host_attach = SchedulerStatus::StateViolation;
  SchedulerStatus host_run = SchedulerStatus::StateViolation;
  SchedulerStatus host_detach = SchedulerStatus::StateViolation;
  GoroutineRunResult syscall_result;
  std::thread syscall_host([&] {
    host_attach = syscall_scheduler.attachMachine(syscall_machine);
    if (host_attach == SchedulerStatus::Ok) {
      host_run = syscall_scheduler.run(syscall_machine, syscall_result);
      host_detach = syscall_scheduler.detachMachine(syscall_machine);
    }
  });
  while (!syscall_task.entered.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  abi::GoroutineRecord syscall_record;
  abi::MachineRecord blocked_machine;
  abi::ProcessorRecord handed_off_processor;
  expect(syscall_scheduler.goroutine(syscall_g, syscall_record) &&
             syscall_scheduler.machine(syscall_machine, blocked_machine) &&
             syscall_scheduler.processor(1, handed_off_processor) &&
             syscall_record.state == abi::GoroutineState::Syscall &&
             (syscall_record.flags & abi::GoroutineRootsPublished) != 0 &&
             blocked_machine.state == abi::MachineState::Blocked &&
             handed_off_processor.state == abi::ProcessorState::Idle &&
             syscall_task.processor_before == 1 && syscall_task.processor_native == 0 &&
             syscall_task.execution_before == &syscall_scheduler &&
             syscall_task.execution_native == &syscall_scheduler &&
             syscall_task.runtime_before != nullptr &&
             syscall_task.runtime_native == syscall_task.runtime_before &&
             syscall_task.cache_before != nullptr && syscall_task.cache_native == nullptr &&
             syscall_scheduler.validate() == SchedulerStatus::Ok,
         "syscall publishes a scannable G, keeps Runtime ownership, marks M blocked, then releases P");

  expect(syscall_scheduler.acquireProcessor(handoff_machine, 1) == SchedulerStatus::Ok &&
             syscall_scheduler.attachMachine(handoff_machine) == SchedulerStatus::Ok &&
             runOne(syscall_scheduler, handoff_machine, GoroutineStopReason::Finished) &&
             syscall_scheduler.detachMachine(handoff_machine) == SchedulerStatus::Ok &&
             syscall_scheduler.releaseProcessor(handoff_machine) == SchedulerStatus::Ok &&
             work.value == 10000U * 10001U / 2U,
         "a second M runs independent work on the P while the first M blocks in native code");
  syscall_task.release.store(true, std::memory_order_release);
  syscall_host.join();
  const auto syscall_stats = syscall_scheduler.stats();
  expect(host_attach == SchedulerStatus::Ok && host_run == SchedulerStatus::Ok &&
             host_detach == SchedulerStatus::Ok &&
             syscall_result.reason == GoroutineStopReason::Finished &&
             syscall_task.enter_status == SchedulerStatus::Ok &&
             syscall_task.exit_status == SchedulerStatus::Ok &&
             syscall_task.processor_after == 1 &&
             syscall_task.execution_after == &syscall_scheduler &&
             syscall_task.runtime_after == syscall_task.runtime_before &&
             syscall_task.cache_after == syscall_task.cache_before &&
             syscall_stats.syscalls_entered == 1 &&
             syscall_stats.syscalls_exited == 1 && syscall_stats.processor_handoffs == 1 &&
             syscall_scheduler.validate() == SchedulerStatus::Ok &&
             syscall_scheduler.releaseProcessor(syscall_machine) == SchedulerStatus::Ok,
         "returning syscall reacquires the released P and restores exact G/M/P ownership");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 05 OS runtime: timer, epoll generation, syscall handoff exact\n";
  return 0;
}
