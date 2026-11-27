// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/Scheduler.h"

#include <cstdint>
#include <cstdio>
#include <limits>

namespace {

using lions::runtime::Channel;
using lions::runtime::ChannelStatus;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerStatus;

extern "C" std::int64_t blockingSelect(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dmir$2EBlocking");
extern "C" std::int64_t defaultSelect(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dmir$2EDefault");
extern "C" std::int64_t emptySelect()
    asm("lions$book10$2Fselect$2Dmir$2EEmpty");

bool runOne(Scheduler &scheduler, std::uint64_t machine, GoroutineStopReason expected) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == expected;
}

struct SelectTask final {
  Channel *first = nullptr;
  Channel *second = nullptr;
  bool with_default = false;
  std::int64_t result = std::numeric_limits<std::int64_t>::max();
};

void selectEntry(void *raw) noexcept {
  auto *task = static_cast<SelectTask *>(raw);
  task->result = task->with_default ? defaultSelect(task->first, task->second)
                                   : blockingSelect(task->first, task->second);
}

struct EmptyTask final {
  std::int64_t result = std::numeric_limits<std::int64_t>::max();
};

void emptyEntry(void *raw) noexcept {
  auto *task = static_cast<EmptyTask *>(raw);
  task->result = emptySelect();
}

} // namespace

int main() {
  Scheduler scheduler;
  std::uint64_t machine = 0;
  if (scheduler.registerMachine(machine) != SchedulerStatus::Ok ||
      scheduler.acquireProcessor(machine, 1) != SchedulerStatus::Ok)
    return 2;

  Channel winner_first(scheduler, sizeof(std::int64_t));
  Channel winner_second(scheduler, sizeof(std::int64_t), 1);
  const std::int64_t winner_value = 83;
  if (winner_second.send(&winner_value, false) != ChannelStatus::Ok)
    return 3;
  SelectTask winner{&winner_first, &winner_second};
  std::uint64_t winner_g = 0;
  if (scheduler.spawn(selectEntry, &winner, winner_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) || winner.result != 83)
    return 4;

  Channel default_first(scheduler, sizeof(std::int64_t));
  Channel default_second(scheduler, sizeof(std::int64_t));
  SelectTask immediate_default{&default_first, &default_second, true};
  std::uint64_t default_g = 0;
  if (scheduler.spawn(selectEntry, &immediate_default, default_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) ||
      immediate_default.result != -1)
    return 5;

  Channel closed_first(scheduler, sizeof(std::int64_t));
  Channel closed_second(scheduler, sizeof(std::int64_t));
  if (closed_first.close() != ChannelStatus::Ok)
    return 6;
  SelectTask closed{&closed_first, &closed_second};
  std::uint64_t closed_g = 0;
  if (scheduler.spawn(selectEntry, &closed, closed_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) || closed.result != 0)
    return 7;

  Channel cancel_first(scheduler, sizeof(std::int64_t));
  Channel cancel_second(scheduler, sizeof(std::int64_t));
  SelectTask cancelled{&cancel_first, &cancel_second};
  std::uint64_t cancelled_g = 0;
  lions::runtime::schedabi::GoroutineRecord record;
  if (scheduler.spawn(selectEntry, &cancelled, cancelled_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Parked) ||
      !scheduler.goroutine(cancelled_g, record) || record.wait_node == 0 ||
      scheduler.cancelWait(record.wait_node) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) || cancelled.result != -2)
    return 8;

  EmptyTask empty;
  std::uint64_t empty_g = 0;
  if (scheduler.spawn(emptyEntry, &empty, empty_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Parked) ||
      !scheduler.goroutine(empty_g, record) || record.wait_node == 0 ||
      scheduler.cancelWait(record.wait_node) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) || empty.result != -2)
    return 9;

  const auto stats = scheduler.stats();
  std::printf("select-mir-ok winner=%lld default=%lld close=%lld cancel=%lld empty=%lld "
              "parks=%llu cancelled=%llu\n",
              static_cast<long long>(winner.result),
              static_cast<long long>(immediate_default.result),
              static_cast<long long>(closed.result), static_cast<long long>(cancelled.result),
              static_cast<long long>(empty.result),
              static_cast<unsigned long long>(stats.parks),
              static_cast<unsigned long long>(stats.wait_nodes_cancelled));
  return 0;
}
