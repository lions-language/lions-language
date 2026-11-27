// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/OSRuntime.h"
#include "lions/Runtime/Sync.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string_view>
#include <vector>

namespace {

using lions::runtime::Channel;
using lions::runtime::ChannelOperation;
using lions::runtime::ChannelSelectCase;
using lions::runtime::ChannelStatus;
using lions::runtime::GoroutineRunResult;
using lions::runtime::RuntimeMutex;
using lions::runtime::OSRuntimeStatus;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerStatus;
using lions::runtime::TimerQueue;

bool drain(Scheduler &scheduler, std::uint64_t machine) {
  for (;;) {
    GoroutineRunResult result;
    const SchedulerStatus status = scheduler.run(machine, result);
    if (status == SchedulerStatus::Empty) {
      return true;
    }
    if (status != SchedulerStatus::Ok) {
      return false;
    }
  }
}

struct SumTask final {
  Scheduler *scheduler = nullptr;
  std::atomic<std::uint64_t> *sum = nullptr;
  std::uint64_t value = 0;
  std::uint32_t yields = 0;
};

void sumEntry(void *raw) noexcept {
  auto *task = static_cast<SumTask *>(raw);
  for (std::uint32_t turn = 0; turn < task->yields; ++turn) {
    if (task->scheduler->yieldCurrent(false) != SchedulerStatus::Ok) {
      return;
    }
  }
  task->sum->fetch_add(task->value, std::memory_order_relaxed);
}

struct Pipeline final {
  Channel *channel = nullptr;
  std::uint64_t count = 0;
  std::uint64_t sum = 0;
};

void produce(void *raw) noexcept {
  auto *pipeline = static_cast<Pipeline *>(raw);
  for (std::uint64_t value = 1; value <= pipeline->count; ++value) {
    if (pipeline->channel->send(&value, true) != ChannelStatus::Ok) {
      return;
    }
  }
  (void)pipeline->channel->close();
}

void consume(void *raw) noexcept {
  auto *pipeline = static_cast<Pipeline *>(raw);
  for (;;) {
    std::uint64_t value = 0;
    bool ok = false;
    if (pipeline->channel->receive(&value, ok, true) != ChannelStatus::Ok || !ok) {
      return;
    }
    pipeline->sum += value;
  }
}

struct MutexTask final {
  RuntimeMutex *mutex = nullptr;
  std::uint64_t *counter = nullptr;
  std::uint64_t turns = 0;
};

void mutexEntry(void *raw) noexcept {
  auto *task = static_cast<MutexTask *>(raw);
  for (std::uint64_t turn = 0; turn < task->turns; ++turn) {
    if (task->mutex->lock() != SchedulerStatus::Ok) {
      return;
    }
    ++*task->counter;
    if (task->mutex->unlock() != SchedulerStatus::Ok) {
      return;
    }
  }
}

struct SelectTask final {
  Scheduler *scheduler = nullptr;
  Channel *first = nullptr;
  Channel *second = nullptr;
  std::uint64_t turns = 0;
  std::uint64_t checksum = 0;
  bool exact = true;
  bool both_ready = false;
};

void selectEntry(void *raw) noexcept {
  auto *task = static_cast<SelectTask *>(raw);
  for (std::uint64_t value = 1; value <= task->turns; ++value) {
    Channel *ready = (value & 1U) == 0 ? task->first : task->second;
    if (ready->send(&value, false) != ChannelStatus::Ok ||
        (task->both_ready &&
         (ready == task->first ? task->second : task->first)->send(&value, false) !=
             ChannelStatus::Ok)) {
      task->exact = false;
      return;
    }
    std::uint64_t first_value = 0;
    std::uint64_t second_value = 0;
    bool first_ok = false;
    bool second_ok = false;
    ChannelSelectCase cases[] = {
        {task->first, ChannelOperation::Receive, nullptr, &first_value, &first_ok},
        {task->second, ChannelOperation::Receive, nullptr, &second_value, &second_ok},
    };
    std::size_t chosen = 2;
    if (Channel::select(*task->scheduler, cases, 2, false, chosen) !=
            ChannelStatus::Ok ||
        ((chosen == 0 && (!first_ok || first_value != value)) ||
         (chosen == 1 && (!second_ok || second_value != value))) ||
        chosen > 1) {
      task->exact = false;
      return;
    }
    const std::uint64_t selected = chosen == 0 ? first_value : second_value;
    task->checksum += selected;
    if (task->both_ready) {
      std::uint64_t remaining = 0;
      bool remaining_ok = false;
      Channel *loser = chosen == 0 ? task->second : task->first;
      if (loser->receive(&remaining, remaining_ok, false) != ChannelStatus::Ok ||
          !remaining_ok || remaining != value) {
        task->exact = false;
        return;
      }
      task->checksum += remaining;
    }
  }
}

struct TimerTask final {
  TimerQueue *timers = nullptr;
  TimerQueue::TimePoint deadline;
  std::uint64_t value = 0;
  std::uint64_t timer_id = 0;
  std::uint64_t *checksum = nullptr;
  bool exact = false;
};

void timerEntry(void *raw) noexcept {
  auto *task = static_cast<TimerTask *>(raw);
  if (task->timers->waitUntil(task->deadline, task->timer_id) !=
      OSRuntimeStatus::Ok) {
    return;
  }
  *task->checksum += task->value;
  task->exact = true;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    return 2;
  }
  const std::string_view kernel = argv[1];
  const std::uint64_t iterations = std::strtoull(argv[2], nullptr, 10);
  if (iterations == 0) {
    return 2;
  }
  Scheduler scheduler;
  std::uint64_t machine = 0;
  if (scheduler.registerMachine(machine) != SchedulerStatus::Ok ||
      scheduler.acquireProcessor(machine, 1) != SchedulerStatus::Ok) {
    return 1;
  }
  std::uint64_t checksum = 0;
  if (kernel == "spawn" || kernel == "yield") {
    std::atomic<std::uint64_t> sum{0};
    std::vector<SumTask> tasks(iterations);
    for (std::uint64_t index = 0; index < iterations; ++index) {
      tasks[index].scheduler = &scheduler;
      tasks[index].sum = &sum;
      tasks[index].value = index + 1U;
      tasks[index].yields = kernel == "yield" ? 4U : 0U;
      std::uint64_t goroutine = 0;
      if (scheduler.spawn(sumEntry, &tasks[index], goroutine, 1) != SchedulerStatus::Ok) {
        return 1;
      }
    }
    if (!drain(scheduler, machine)) {
      return 1;
    }
    checksum = sum.load(std::memory_order_relaxed);
  } else if (kernel == "channel" || kernel == "channel0" || kernel == "channel1" ||
             kernel == "channel16" || kernel == "channel64") {
    const std::size_t capacity = kernel == "channel0" ? 0U : kernel == "channel1" ? 1U :
                                 kernel == "channel64" ? 64U : 16U;
    Channel channel(scheduler, sizeof(std::uint64_t), capacity);
    Pipeline pipeline{&channel, iterations, 0};
    std::uint64_t producer = 0;
    std::uint64_t consumer = 0;
    if (scheduler.spawn(produce, &pipeline, producer, 1) != SchedulerStatus::Ok ||
        scheduler.spawn(consume, &pipeline, consumer, 1) != SchedulerStatus::Ok ||
        !drain(scheduler, machine)) {
      return 1;
    }
    checksum = pipeline.sum;
  } else if (kernel == "mutex") {
    RuntimeMutex mutex(scheduler);
    std::uint64_t counter = 0;
    constexpr std::uint64_t task_count = 16;
    std::vector<MutexTask> tasks(task_count);
    for (MutexTask &task : tasks) {
      task.mutex = &mutex;
      task.counter = &counter;
      task.turns = iterations;
      std::uint64_t goroutine = 0;
      if (scheduler.spawn(mutexEntry, &task, goroutine, 1) != SchedulerStatus::Ok) {
        return 1;
      }
    }
    if (!drain(scheduler, machine)) {
      return 1;
    }
    checksum = counter;
  } else if (kernel == "select" || kernel == "select-both") {
    Channel first(scheduler, sizeof(std::uint64_t), 1);
    Channel second(scheduler, sizeof(std::uint64_t), 1);
    SelectTask task{&scheduler, &first, &second, iterations};
    task.both_ready = kernel == "select-both";
    std::uint64_t goroutine = 0;
    if (scheduler.spawn(selectEntry, &task, goroutine, 1) != SchedulerStatus::Ok ||
        !drain(scheduler, machine) || !task.exact) {
      return 1;
    }
    checksum = task.checksum;
  } else if (kernel == "timer") {
    TimerQueue timers(scheduler);
    const auto base = TimerQueue::Clock::now();
    std::vector<TimerTask> tasks(iterations);
    for (std::uint64_t index = 0; index < iterations; ++index) {
      tasks[index] = TimerTask{&timers, base + std::chrono::hours(1), index + 1,
                               0, &checksum, false};
      std::uint64_t goroutine = 0;
      if (scheduler.spawn(timerEntry, &tasks[index], goroutine, 1) !=
          SchedulerStatus::Ok) {
        return 1;
      }
    }
    for (std::uint64_t index = 0; index < iterations; ++index) {
      GoroutineRunResult result;
      if (scheduler.run(machine, result) != SchedulerStatus::Ok ||
          result.reason != lions::runtime::GoroutineStopReason::Parked) {
        return 1;
      }
    }
    std::uint64_t fired = 0;
    if (timers.poll(base + std::chrono::hours(2), fired) != OSRuntimeStatus::Ok ||
        fired != iterations || !drain(scheduler, machine)) {
      return 1;
    }
    for (const TimerTask &task : tasks) {
      if (!task.exact || task.timer_id == 0) {
        return 1;
      }
    }
  } else {
    return 2;
  }
  if (scheduler.validate() != SchedulerStatus::Ok ||
      scheduler.releaseProcessor(machine) != SchedulerStatus::Ok) {
    return 1;
  }
  std::cout << checksum << '\n';
  return 0;
}
