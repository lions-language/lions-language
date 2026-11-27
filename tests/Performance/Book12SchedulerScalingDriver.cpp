// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/Core.h"
#include "lions/Runtime/OSRuntime.h"
#include "lions/Runtime/Scheduler.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using lions::runtime::Channel;
using lions::runtime::ChannelOperation;
using lions::runtime::ChannelSelectCase;
using lions::runtime::ChannelStatus;
using lions::runtime::OSRuntimeStatus;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStats;
using lions::runtime::SchedulerStatus;
using lions::runtime::TimerQueue;
using lions::runtime::WorkerRunStats;
namespace abi = lions::runtime::abi;
namespace schedabi = lions::runtime::schedabi;

enum class Mode : std::uint8_t {
  Yield,
  RunNextYield,
  ShortCompute,
  LocalSpawn,
  GlobalOverflow,
  CrossPReady,
  StealHeavy,
};

bool parseUnsigned(const char *text, std::uint64_t &value) {
  char *end = nullptr;
  value = std::strtoull(text, &end, 10);
  return end != text && end != nullptr && *end == '\0';
}

bool parseMode(std::string_view text, Mode &mode) {
  if (text == "yield")
    mode = Mode::Yield;
  else if (text == "runnext-yield")
    mode = Mode::RunNextYield;
  else if (text == "short-compute")
    mode = Mode::ShortCompute;
  else if (text == "local-spawn")
    mode = Mode::LocalSpawn;
  else if (text == "global-overflow")
    mode = Mode::GlobalOverflow;
  else if (text == "cross-p-ready")
    mode = Mode::CrossPReady;
  else if (text == "steal-heavy")
    mode = Mode::StealHeavy;
  else
    return false;
  return true;
}

std::uint64_t mix(std::uint64_t value) noexcept {
  for (std::uint32_t turn = 0; turn < 64; ++turn) {
    value ^= value >> 12U;
    value ^= value << 25U;
    value ^= value >> 27U;
    value *= UINT64_C(0x2545f4914f6cdd1d);
    value += static_cast<std::uint64_t>(turn) * UINT64_C(0x9e3779b97f4a7c15);
  }
  return value;
}

struct Task final {
  Scheduler *scheduler = nullptr;
  Mode mode = Mode::ShortCompute;
  std::uint64_t seed = 0;
  std::uint64_t wait_id = 0;
  std::atomic<std::uint64_t> *done = nullptr;
  std::atomic<std::uint64_t> *parked = nullptr;
  std::atomic<std::uint64_t> *checksum = nullptr;
  std::atomic<bool> *failed = nullptr;
};

void taskEntry(void *raw) noexcept {
  auto *task = static_cast<Task *>(raw);
  if (task->mode == Mode::Yield || task->mode == Mode::RunNextYield) {
    const bool runnext = task->mode == Mode::RunNextYield;
    for (std::uint32_t turn = 0; turn < 4; ++turn) {
      if (task->scheduler->yieldCurrent(runnext) != SchedulerStatus::Ok) {
        task->failed->store(true, std::memory_order_release);
        return;
      }
    }
  } else if (task->mode == Mode::CrossPReady) {
    task->parked->fetch_add(1, std::memory_order_release);
    if (task->scheduler->parkCurrent(schedabi::WaitReason::Park, task->wait_id) !=
        SchedulerStatus::Ok) {
      task->failed->store(true, std::memory_order_release);
      return;
    }
  }
  task->checksum->fetch_add(mix(task->seed), std::memory_order_relaxed);
  task->done->fetch_add(1, std::memory_order_release);
}

struct Parent final {
  Scheduler *scheduler = nullptr;
  Task *children = nullptr;
  std::uint64_t begin = 0;
  std::uint64_t end = 0;
  std::atomic<std::uint64_t> *done = nullptr;
  std::atomic<bool> *failed = nullptr;
};

void parentEntry(void *raw) noexcept {
  auto *parent = static_cast<Parent *>(raw);
  const std::uint64_t processor = parent->scheduler->currentProcessorId();
  for (std::uint64_t index = parent->begin; index < parent->end; ++index) {
    std::uint64_t goroutine = 0;
    if (parent->scheduler->spawn(taskEntry, &parent->children[index], goroutine, processor) !=
        SchedulerStatus::Ok) {
      parent->failed->store(true, std::memory_order_release);
      return;
    }
  }
  parent->done->fetch_add(1, std::memory_order_release);
}

struct WorkerObservation final {
  WorkerRunStats stats;
  bool attached = false;
  bool detached = false;
  bool failed = false;
};

void addStats(WorkerRunStats &destination, const WorkerRunStats &source) {
  destination.activations += source.activations;
  destination.yielded += source.yielded;
  destination.parked += source.parked;
  destination.finished += source.finished;
  destination.preempted += source.preempted;
  destination.empty_polls += source.empty_polls;
}

bool runPhase(Scheduler &scheduler, const std::vector<std::uint64_t> &machines,
              const std::atomic<std::uint64_t> &terminal, std::uint64_t target,
              std::atomic<bool> &task_failed, std::vector<WorkerObservation> &observations) {
  std::atomic<std::uint64_t> ready{0};
  std::atomic<bool> start{false};
  std::atomic<bool> worker_failed{false};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
  observations.assign(machines.size(), {});
  std::vector<std::thread> hosts;
  hosts.reserve(machines.size());
  for (std::size_t index = 0; index < machines.size(); ++index) {
    hosts.emplace_back([&, index] {
      WorkerObservation &observation = observations[index];
      observation.attached = scheduler.attachMachine(machines[index]) == SchedulerStatus::Ok;
      if (!observation.attached)
        worker_failed.store(true, std::memory_order_release);
      ready.fetch_add(1, std::memory_order_release);
      while (!start.load(std::memory_order_acquire))
        std::this_thread::yield();
      while (observation.attached && terminal.load(std::memory_order_acquire) < target &&
             !task_failed.load(std::memory_order_acquire) &&
             !worker_failed.load(std::memory_order_acquire)) {
        WorkerRunStats turn;
        const SchedulerStatus status = scheduler.runWorker(machines[index], 1024, turn);
        addStats(observation.stats, turn);
        if (status != SchedulerStatus::Ok && status != SchedulerStatus::Empty) {
          observation.failed = true;
          worker_failed.store(true, std::memory_order_release);
          break;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
          observation.failed = true;
          worker_failed.store(true, std::memory_order_release);
          break;
        }
        if (status == SchedulerStatus::Empty)
          std::this_thread::yield();
      }
      if (observation.attached)
        observation.detached = scheduler.detachMachine(machines[index]) == SchedulerStatus::Ok;
      if (!observation.detached)
        worker_failed.store(true, std::memory_order_release);
    });
  }
  while (ready.load(std::memory_order_acquire) != machines.size())
    std::this_thread::yield();
  start.store(true, std::memory_order_release);
  for (std::thread &host : hosts)
    host.join();
  return terminal.load(std::memory_order_acquire) == target &&
         !task_failed.load(std::memory_order_acquire) &&
         !worker_failed.load(std::memory_order_acquire);
}

bool runCrossPPhases(Scheduler &scheduler, const std::vector<std::uint64_t> &machines,
                     const std::vector<std::uint64_t> &goroutines,
                     const std::atomic<std::uint64_t> &parked,
                     const std::atomic<std::uint64_t> &done, std::atomic<bool> &task_failed,
                     std::vector<WorkerObservation> &observations) {
  std::atomic<std::uint64_t> ready{0};
  std::atomic<bool> start{false};
  std::atomic<bool> worker_failed{false};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
  observations.assign(machines.size(), {});
  std::vector<std::thread> hosts;
  hosts.reserve(machines.size());
  for (std::size_t index = 0; index < machines.size(); ++index) {
    hosts.emplace_back([&, index] {
      WorkerObservation &observation = observations[index];
      observation.attached = scheduler.attachMachine(machines[index]) == SchedulerStatus::Ok;
      if (!observation.attached)
        worker_failed.store(true, std::memory_order_release);
      ready.fetch_add(1, std::memory_order_release);
      while (!start.load(std::memory_order_acquire))
        std::this_thread::yield();
      while (observation.attached && done.load(std::memory_order_acquire) < goroutines.size() &&
             !task_failed.load(std::memory_order_acquire) &&
             !worker_failed.load(std::memory_order_acquire)) {
        WorkerRunStats turn;
        const SchedulerStatus status = scheduler.runWorker(machines[index], 1024, turn);
        addStats(observation.stats, turn);
        if (status != SchedulerStatus::Ok && status != SchedulerStatus::Empty) {
          observation.failed = true;
          worker_failed.store(true, std::memory_order_release);
          break;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
          observation.failed = true;
          worker_failed.store(true, std::memory_order_release);
          break;
        }
        if (status == SchedulerStatus::Empty)
          std::this_thread::yield();
      }
      if (observation.attached)
        observation.detached = scheduler.detachMachine(machines[index]) == SchedulerStatus::Ok;
      if (!observation.detached)
        worker_failed.store(true, std::memory_order_release);
    });
  }
  while (ready.load(std::memory_order_acquire) != machines.size())
    std::this_thread::yield();
  start.store(true, std::memory_order_release);
  while (parked.load(std::memory_order_acquire) < goroutines.size() &&
         !task_failed.load(std::memory_order_acquire) &&
         !worker_failed.load(std::memory_order_acquire) &&
         std::chrono::steady_clock::now() < deadline)
    std::this_thread::yield();
  if (parked.load(std::memory_order_acquire) == goroutines.size()) {
    for (std::size_t index = 0; index < goroutines.size(); ++index) {
      const std::uint64_t target = (index + 1U) % machines.size() + 1U;
      if (scheduler.ready(goroutines[index], target, false) != SchedulerStatus::Ok) {
        worker_failed.store(true, std::memory_order_release);
        break;
      }
    }
  } else {
    worker_failed.store(true, std::memory_order_release);
  }
  for (std::thread &host : hosts)
    host.join();
  return parked.load(std::memory_order_acquire) == goroutines.size() &&
         done.load(std::memory_order_acquire) == goroutines.size() &&
         !task_failed.load(std::memory_order_acquire) &&
         !worker_failed.load(std::memory_order_acquire);
}

enum class ChannelPayload : std::uint8_t { Scalar8, Struct64, Pointer };

struct Payload64 final {
  std::uint64_t value = 0;
  std::uint64_t padding[7]{};
};

abi::TypeDescriptor pointerType() {
  static constexpr std::uint8_t bitmap = 1;
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Pointer;
  type.alignment = alignof(void *);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(void *);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = &bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0xb012a201);
  type.name = "book12.channel.pointer";
  return type;
}

struct ChannelShared final {
  Channel *channel = nullptr;
  ChannelPayload payload = ChannelPayload::Scalar8;
  std::uint64_t messages_per_producer = 0;
  std::uint64_t *pointer_values = nullptr;
  std::atomic<std::uint64_t> remaining_producers{0};
  std::atomic<std::uint64_t> done{0};
  std::atomic<std::uint64_t> checksum{0};
  std::atomic<bool> failed{false};
};

struct ChannelTask final {
  ChannelShared *shared = nullptr;
  std::uint64_t producer_index = 0;
};

void channelProducerEntry(void *raw) noexcept {
  auto *task = static_cast<ChannelTask *>(raw);
  ChannelShared &shared = *task->shared;
  const std::uint64_t begin = task->producer_index * shared.messages_per_producer;
  const std::uint64_t end = begin + shared.messages_per_producer;
  for (std::uint64_t index = begin; index < end; ++index) {
    const std::uint64_t value = index + 1U;
    ChannelStatus status = ChannelStatus::StateViolation;
    if (shared.payload == ChannelPayload::Scalar8) {
      status = shared.channel->send(&value, true);
    } else if (shared.payload == ChannelPayload::Struct64) {
      Payload64 payload;
      payload.value = value;
      for (std::uint64_t slot = 0; slot < 7; ++slot)
        payload.padding[slot] = value ^ (slot + 1U);
      status = shared.channel->send(&payload, true);
    } else {
      void *pointer = &shared.pointer_values[index];
      status = shared.channel->send(&pointer, true);
    }
    if (status != ChannelStatus::Ok) {
      shared.failed.store(true, std::memory_order_release);
      return;
    }
  }
  if (shared.remaining_producers.fetch_sub(1, std::memory_order_acq_rel) == 1 &&
      shared.channel->close() != ChannelStatus::Ok) {
    shared.failed.store(true, std::memory_order_release);
    return;
  }
  shared.done.fetch_add(1, std::memory_order_release);
}

void channelConsumerEntry(void *raw) noexcept {
  auto *task = static_cast<ChannelTask *>(raw);
  ChannelShared &shared = *task->shared;
  std::uint64_t local_sum = 0;
  for (;;) {
    bool received = false;
    ChannelStatus status = ChannelStatus::StateViolation;
    if (shared.payload == ChannelPayload::Scalar8) {
      std::uint64_t value = 0;
      status = shared.channel->receive(&value, received, true);
      if (received)
        local_sum += value;
    } else if (shared.payload == ChannelPayload::Struct64) {
      Payload64 payload;
      status = shared.channel->receive(&payload, received, true);
      if (received) {
        bool exact = true;
        for (std::uint64_t slot = 0; slot < 7; ++slot)
          exact &= payload.padding[slot] == (payload.value ^ (slot + 1U));
        if (!exact) {
          shared.failed.store(true, std::memory_order_release);
          return;
        }
        local_sum += payload.value;
      }
    } else {
      void *pointer = nullptr;
      status = shared.channel->receive(&pointer, received, true);
      if (received) {
        if (pointer == nullptr) {
          shared.failed.store(true, std::memory_order_release);
          return;
        }
        local_sum += *static_cast<std::uint64_t *>(pointer);
      }
    }
    if (status != ChannelStatus::Ok) {
      shared.failed.store(true, std::memory_order_release);
      return;
    }
    if (!received)
      break;
  }
  shared.checksum.fetch_add(local_sum, std::memory_order_relaxed);
  shared.done.fetch_add(1, std::memory_order_release);
}

bool parseTopology(std::string_view value, std::uint64_t &producers, std::uint64_t &consumers) {
  if (value == "1x1")
    producers = consumers = 1;
  else if (value == "1x8") {
    producers = 1;
    consumers = 8;
  } else if (value == "8x1") {
    producers = 8;
    consumers = 1;
  } else if (value == "4x4")
    producers = consumers = 4;
  else if (value == "8x8")
    producers = consumers = 8;
  else
    return false;
  return true;
}

bool parsePayload(std::string_view value, ChannelPayload &payload) {
  if (value == "scalar-8")
    payload = ChannelPayload::Scalar8;
  else if (value == "struct-64")
    payload = ChannelPayload::Struct64;
  else if (value == "pointer")
    payload = ChannelPayload::Pointer;
  else
    return false;
  return true;
}

class WorkerPool final {
public:
  WorkerPool(Scheduler &scheduler, const std::vector<std::uint64_t> &machines)
      : scheduler_(scheduler), machines_(machines), observations_(machines.size()) {
    hosts_.reserve(machines.size());
    for (std::size_t index = 0; index < machines.size(); ++index) {
      hosts_.emplace_back([&, index] {
        WorkerObservation &observation = observations_[index];
        observation.attached = scheduler_.attachMachine(machines_[index]) == SchedulerStatus::Ok;
        if (!observation.attached)
          failed_.store(true, std::memory_order_release);
        ready_.fetch_add(1, std::memory_order_release);
        while (!start_.load(std::memory_order_acquire))
          std::this_thread::yield();
        while (observation.attached && !stop_.load(std::memory_order_acquire) &&
               !failed_.load(std::memory_order_acquire)) {
          WorkerRunStats turn;
          const SchedulerStatus status = scheduler_.runWorker(machines_[index], 1024, turn);
          addStats(observation.stats, turn);
          if (status != SchedulerStatus::Ok && status != SchedulerStatus::Empty) {
            observation.failed = true;
            failed_.store(true, std::memory_order_release);
            break;
          }
          if (status == SchedulerStatus::Empty)
            std::this_thread::yield();
        }
        if (observation.attached)
          observation.detached = scheduler_.detachMachine(machines_[index]) == SchedulerStatus::Ok;
        if (!observation.detached)
          failed_.store(true, std::memory_order_release);
      });
    }
    while (ready_.load(std::memory_order_acquire) != machines_.size())
      std::this_thread::yield();
    start_.store(true, std::memory_order_release);
  }

  ~WorkerPool() { stop(); }

  void stop() {
    if (joined_)
      return;
    stop_.store(true, std::memory_order_release);
    for (std::thread &host : hosts_) {
      if (host.joinable())
        host.join();
    }
    joined_ = true;
  }

  [[nodiscard]] bool failed() const noexcept { return failed_.load(std::memory_order_acquire); }

  [[nodiscard]] const std::vector<WorkerObservation> &observations() const noexcept {
    return observations_;
  }

private:
  Scheduler &scheduler_;
  const std::vector<std::uint64_t> &machines_;
  std::vector<WorkerObservation> observations_;
  std::vector<std::thread> hosts_;
  std::atomic<std::uint64_t> ready_{0};
  std::atomic<bool> start_{false};
  std::atomic<bool> stop_{false};
  std::atomic<bool> failed_{false};
  bool joined_ = false;
};

enum class BlockedWaiter : std::uint8_t { Sender, Receiver };
enum class BlockedEvent : std::uint8_t { Wake, Close };

struct BlockedShared final {
  BlockedWaiter waiter = BlockedWaiter::Sender;
  BlockedEvent event = BlockedEvent::Wake;
  std::atomic<std::uint64_t> done{0};
  std::atomic<std::uint64_t> checksum{0};
  std::atomic<bool> failed{false};
};

struct BlockedTask final {
  BlockedShared *shared = nullptr;
  Channel *channel = nullptr;
  std::uint64_t value = 0;
};

void blockedEntry(void *raw) noexcept {
  auto *task = static_cast<BlockedTask *>(raw);
  BlockedShared &shared = *task->shared;
  if (shared.waiter == BlockedWaiter::Receiver) {
    std::uint64_t value = 0;
    bool received = false;
    const ChannelStatus status = task->channel->receive(&value, received, true);
    if (shared.event == BlockedEvent::Wake) {
      if (status != ChannelStatus::Ok || !received)
        shared.failed.store(true, std::memory_order_release);
      else
        shared.checksum.fetch_add(value, std::memory_order_relaxed);
    } else if (status != ChannelStatus::Ok || received || value != 0) {
      shared.failed.store(true, std::memory_order_release);
    } else {
      shared.checksum.fetch_add(1, std::memory_order_relaxed);
    }
  } else {
    const ChannelStatus status = task->channel->send(&task->value, true);
    if (shared.event == BlockedEvent::Wake) {
      if (status != ChannelStatus::Ok)
        shared.failed.store(true, std::memory_order_release);
    } else if (status != ChannelStatus::Closed) {
      shared.failed.store(true, std::memory_order_release);
    } else {
      shared.checksum.fetch_add(1, std::memory_order_relaxed);
    }
  }
  shared.done.fetch_add(1, std::memory_order_release);
}

enum class CloseRaceMode : std::uint8_t { SendClose, ReceiveClose, SendReceiveClose };

struct CloseRaceTask final {
  Channel *channel = nullptr;
  bool sender = false;
  std::uint64_t value = 0;
  std::uint64_t observed = 0;
  bool received = false;
  ChannelStatus status = ChannelStatus::StateViolation;
  std::atomic<std::uint64_t> *done = nullptr;
};

enum class SelectReadiness : std::uint8_t { OneReady, AllReady, MostlyBlocked };

struct SelectWidthTask final {
  Scheduler *scheduler = nullptr;
  std::vector<std::unique_ptr<Channel>> *channels = nullptr;
  SelectReadiness readiness = SelectReadiness::OneReady;
  std::uint64_t iterations = 0;
  std::vector<std::uint64_t> selections;
  std::atomic<std::uint64_t> progress{0};
  std::uint64_t checksum = 0;
  bool exact = true;
};

void selectWidthEntry(void *raw) noexcept {
  auto *task = static_cast<SelectWidthTask *>(raw);
  const std::size_t width = task->channels->size();
  std::vector<std::uint64_t> values(width);
  std::unique_ptr<bool[]> received(new (std::nothrow) bool[width]);
  std::vector<ChannelSelectCase> cases(width);
  if (received == nullptr) {
    task->exact = false;
    return;
  }
  for (std::size_t index = 0; index < width; ++index) {
    cases[index] = ChannelSelectCase{(*task->channels)[index].get(), ChannelOperation::Receive,
                                     nullptr, &values[index], &received[index]};
  }
  for (std::uint64_t iteration = 0; iteration < task->iterations; ++iteration) {
    const std::size_t target = static_cast<std::size_t>(iteration % width);
    if (task->readiness != SelectReadiness::MostlyBlocked) {
      const std::size_t sends = task->readiness == SelectReadiness::AllReady ? width : 1;
      for (std::size_t offset = 0; offset < sends; ++offset) {
        const std::size_t channel_index =
            task->readiness == SelectReadiness::AllReady ? offset : target;
        const std::uint64_t value = iteration * width + channel_index + 1U;
        if ((*task->channels)[channel_index]->send(&value, false) != ChannelStatus::Ok) {
          task->exact = false;
          return;
        }
      }
    }
    std::fill(values.begin(), values.end(), 0);
    for (std::size_t index = 0; index < width; ++index)
      received[index] = false;
    std::size_t chosen = width;
    if (Channel::select(*task->scheduler, cases.data(), width, false, chosen) !=
            ChannelStatus::Ok ||
        chosen >= width || !received[chosen]) {
      task->exact = false;
      return;
    }
    const std::uint64_t expected = iteration * width + chosen + 1U;
    if (values[chosen] != expected ||
        (task->readiness != SelectReadiness::AllReady && chosen != target)) {
      task->exact = false;
      return;
    }
    ++task->selections[chosen];
    task->checksum += values[chosen];
    if (task->readiness == SelectReadiness::AllReady) {
      for (std::size_t index = 0; index < width; ++index) {
        if (index == chosen)
          continue;
        std::uint64_t value = 0;
        bool ok = false;
        if ((*task->channels)[index]->receive(&value, ok, false) != ChannelStatus::Ok || !ok ||
            value != iteration * width + index + 1U) {
          task->exact = false;
          return;
        }
        task->checksum += value;
      }
    }
    task->progress.store(iteration + 1U, std::memory_order_release);
  }
}

enum class TimerMode : std::uint8_t { Due, Cancel, Reset };

struct TimerLifecycleTask final {
  TimerQueue *timers = nullptr;
  TimerMode mode = TimerMode::Due;
  TimerQueue::TimePoint first_deadline;
  TimerQueue::TimePoint second_deadline;
  std::uint64_t value = 0;
  std::uint64_t timer_id = 0;
  std::atomic<std::uint64_t> *reset_started = nullptr;
  std::atomic<std::uint64_t> *done = nullptr;
  std::atomic<std::uint64_t> *checksum = nullptr;
  std::atomic<bool> *failed = nullptr;
};

void timerLifecycleEntry(void *raw) noexcept {
  auto *task = static_cast<TimerLifecycleTask *>(raw);
  if (task->timers->waitUntil(task->first_deadline, task->timer_id) != OSRuntimeStatus::Ok) {
    task->failed->store(true, std::memory_order_release);
    return;
  }
  if (task->mode == TimerMode::Reset) {
    task->reset_started->fetch_add(1, std::memory_order_release);
    if (task->timers->waitUntil(task->second_deadline, task->timer_id) != OSRuntimeStatus::Ok) {
      task->failed->store(true, std::memory_order_release);
      return;
    }
  }
  task->checksum->fetch_add(task->value, std::memory_order_relaxed);
  task->done->fetch_add(1, std::memory_order_release);
}

void closeRaceEntry(void *raw) noexcept {
  auto *task = static_cast<CloseRaceTask *>(raw);
  if (task->sender)
    task->status = task->channel->send(&task->value, true);
  else
    task->status = task->channel->receive(&task->observed, task->received, true);
  task->done->fetch_add(1, std::memory_order_release);
}

} // namespace

int runSchedulerScaling(int argc, char **argv) {
  if (argc != 5 || std::string_view(argv[1]) != "scheduler-scaling")
    return 2;
  std::uint64_t processor_count = 0;
  std::uint64_t goroutine_count = 0;
  Mode mode = Mode::ShortCompute;
  if (!parseUnsigned(argv[2], processor_count) || !parseUnsigned(argv[3], goroutine_count) ||
      !parseMode(argv[4], mode) || processor_count == 0 || processor_count > 64 ||
      goroutine_count == 0 || goroutine_count > std::numeric_limits<std::uint32_t>::max()) {
    return 2;
  }

  SchedulerConfig config;
  config.processor_count = static_cast<std::uint32_t>(processor_count);
  if (mode == Mode::GlobalOverflow)
    config.local_queue_capacity = 8;
  else if (mode == Mode::StealHeavy)
    config.local_queue_capacity = static_cast<std::uint32_t>(goroutine_count + 8U);
  Scheduler scheduler(config);
  std::vector<std::uint64_t> machines(processor_count);
  for (std::uint64_t index = 0; index < processor_count; ++index) {
    if (scheduler.registerMachine(machines[index]) != SchedulerStatus::Ok ||
        scheduler.acquireProcessor(machines[index], index + 1U) != SchedulerStatus::Ok)
      return 1;
  }

  std::atomic<std::uint64_t> done{0};
  std::atomic<std::uint64_t> parked{0};
  std::atomic<std::uint64_t> checksum{0};
  std::atomic<bool> failed{false};
  std::vector<Task> tasks(goroutine_count);
  for (std::uint64_t index = 0; index < goroutine_count; ++index) {
    Task &task = tasks[index];
    task.scheduler = &scheduler;
    task.mode = mode;
    task.seed = UINT64_C(0xb012000000000001) + index;
    task.wait_id = UINT64_C(0x1200000000000001) + index;
    task.done = &done;
    task.parked = &parked;
    task.checksum = &checksum;
    task.failed = &failed;
  }

  std::vector<std::uint64_t> goroutines(goroutine_count);
  std::uint64_t terminal_target = goroutine_count;
  if (mode == Mode::LocalSpawn) {
    std::vector<Parent> parents(processor_count);
    terminal_target += processor_count;
    for (std::uint64_t index = 0; index < processor_count; ++index) {
      const std::uint64_t begin = goroutine_count * index / processor_count;
      const std::uint64_t end = goroutine_count * (index + 1U) / processor_count;
      parents[index] = Parent{&scheduler, tasks.data(), begin, end, &done, &failed};
      std::uint64_t goroutine = 0;
      if (scheduler.spawn(parentEntry, &parents[index], goroutine, index + 1U) !=
          SchedulerStatus::Ok)
        return 1;
    }
    std::vector<WorkerObservation> observations;
    if (!runPhase(scheduler, machines, done, terminal_target, failed, observations))
      return 1;
    const SchedulerStats stats = scheduler.stats();
    std::cout << "{\"checksum\":" << checksum.load(std::memory_order_relaxed)
              << ",\"completed\":" << done.load(std::memory_order_relaxed)
              << ",\"activations_by_worker\":[";
    for (std::size_t index = 0; index < observations.size(); ++index) {
      if (index != 0)
        std::cout << ',';
      std::cout << observations[index].stats.activations;
    }
    std::cout << "],\"global_enqueues\":" << stats.global_enqueues
              << ",\"local_enqueues\":" << stats.local_enqueues
              << ",\"overflow_batches\":" << stats.overflow_batches
              << ",\"runnext_enqueues\":" << stats.runnext_enqueues
              << ",\"stolen_goroutines\":" << stats.stolen_goroutines << "}\n";
  } else {
    for (std::uint64_t index = 0; index < goroutine_count; ++index) {
      std::uint64_t preferred = 0;
      if (mode == Mode::GlobalOverflow || mode == Mode::StealHeavy)
        preferred = 1;
      else if (mode == Mode::CrossPReady)
        preferred = index % processor_count + 1U;
      if (scheduler.spawn(taskEntry, &tasks[index], goroutines[index], preferred) !=
          SchedulerStatus::Ok)
        return 1;
    }
    std::vector<WorkerObservation> observations;
    if (mode == Mode::CrossPReady) {
      if (!runCrossPPhases(scheduler, machines, goroutines, parked, done, failed, observations))
        return 1;
    } else if (!runPhase(scheduler, machines, done, terminal_target, failed, observations)) {
      return 1;
    }
    const SchedulerStats stats = scheduler.stats();
    if ((mode == Mode::GlobalOverflow && stats.overflow_batches == 0) ||
        (mode == Mode::RunNextYield && stats.runnext_enqueues == 0))
      return 1;
    std::cout << "{\"checksum\":" << checksum.load(std::memory_order_relaxed)
              << ",\"completed\":" << done.load(std::memory_order_relaxed)
              << ",\"activations_by_worker\":[";
    for (std::size_t index = 0; index < observations.size(); ++index) {
      if (index != 0)
        std::cout << ',';
      std::cout << observations[index].stats.activations;
    }
    std::cout << "],\"global_enqueues\":" << stats.global_enqueues
              << ",\"local_enqueues\":" << stats.local_enqueues
              << ",\"overflow_batches\":" << stats.overflow_batches
              << ",\"runnext_enqueues\":" << stats.runnext_enqueues
              << ",\"stolen_goroutines\":" << stats.stolen_goroutines << "}\n";
  }

  if (scheduler.validate() != SchedulerStatus::Ok)
    return 1;
  for (std::uint64_t machine : machines) {
    if (scheduler.releaseProcessor(machine) != SchedulerStatus::Ok)
      return 1;
  }
  return 0;
}

int runChannelTopology(int argc, char **argv) {
  if (argc != 5 || std::string_view(argv[1]) != "channel-topology")
    return 2;
  std::uint64_t producers = 0;
  std::uint64_t consumers = 0;
  std::uint64_t capacity = 0;
  ChannelPayload payload = ChannelPayload::Scalar8;
  if (!parseTopology(argv[2], producers, consumers) || !parseUnsigned(argv[3], capacity) ||
      !parsePayload(argv[4], payload) || capacity > 65536)
    return 2;

  constexpr std::uint64_t total_messages = 65536;
  SchedulerConfig config;
  config.processor_count =
      static_cast<std::uint32_t>(std::min<std::uint64_t>(8, producers + consumers));
  Scheduler scheduler(config);
  std::vector<std::uint64_t> machines(config.processor_count);
  for (std::uint64_t index = 0; index < machines.size(); ++index) {
    if (scheduler.registerMachine(machines[index]) != SchedulerStatus::Ok ||
        scheduler.acquireProcessor(machines[index], index + 1U) != SchedulerStatus::Ok)
      return 1;
  }

  lions::runtime::Runtime pointer_runtime;
  const abi::TypeDescriptor pointer_type = pointerType();
  std::unique_ptr<Channel> channel;
  if (payload == ChannelPayload::Pointer)
    channel = std::make_unique<Channel>(pointer_runtime, scheduler, pointer_type, capacity);
  else
    channel = std::make_unique<Channel>(
        scheduler, payload == ChannelPayload::Scalar8 ? sizeof(std::uint64_t) : sizeof(Payload64),
        capacity);
  if (channel->status() != ChannelStatus::Ok)
    return 1;

  std::vector<std::uint64_t> pointer_values(total_messages);
  for (std::uint64_t index = 0; index < total_messages; ++index)
    pointer_values[index] = index + 1U;
  ChannelShared shared;
  shared.channel = channel.get();
  shared.payload = payload;
  shared.messages_per_producer = total_messages / producers;
  shared.pointer_values = pointer_values.data();
  shared.remaining_producers.store(producers, std::memory_order_relaxed);
  std::vector<ChannelTask> producer_tasks(producers);
  std::vector<ChannelTask> consumer_tasks(consumers);
  for (std::uint64_t index = 0; index < consumers; ++index) {
    consumer_tasks[index] = ChannelTask{&shared, 0};
    std::uint64_t goroutine = 0;
    if (scheduler.spawn(channelConsumerEntry, &consumer_tasks[index], goroutine,
                        index % machines.size() + 1U) != SchedulerStatus::Ok)
      return 1;
  }
  for (std::uint64_t index = 0; index < producers; ++index) {
    producer_tasks[index] = ChannelTask{&shared, index};
    std::uint64_t goroutine = 0;
    if (scheduler.spawn(channelProducerEntry, &producer_tasks[index], goroutine,
                        (index + consumers) % machines.size() + 1U) != SchedulerStatus::Ok)
      return 1;
  }
  std::vector<WorkerObservation> observations;
  if (!runPhase(scheduler, machines, shared.done, producers + consumers, shared.failed,
                observations))
    return 1;
  const std::uint64_t expected = total_messages * (total_messages + 1U) / 2U;
  if (shared.checksum.load(std::memory_order_relaxed) != expected ||
      channel->waitingSenders() != 0 || channel->waitingReceivers() != 0 || channel->size() != 0 ||
      !channel->closed() || scheduler.validate() != SchedulerStatus::Ok)
    return 1;
  const SchedulerStats stats = scheduler.stats();
  std::cout << "{\"checksum\":" << shared.checksum.load(std::memory_order_relaxed)
            << ",\"completed\":" << shared.done.load(std::memory_order_relaxed)
            << ",\"activations_by_worker\":[";
  for (std::size_t index = 0; index < observations.size(); ++index) {
    if (index != 0)
      std::cout << ',';
    std::cout << observations[index].stats.activations;
  }
  std::cout << "],\"global_enqueues\":" << stats.global_enqueues
            << ",\"local_enqueues\":" << stats.local_enqueues
            << ",\"overflow_batches\":" << stats.overflow_batches
            << ",\"runnext_enqueues\":" << stats.runnext_enqueues
            << ",\"stolen_goroutines\":" << stats.stolen_goroutines << "}\n";
  channel.reset();
  for (std::uint64_t machine : machines) {
    if (scheduler.releaseProcessor(machine) != SchedulerStatus::Ok)
      return 1;
  }
  return 0;
}

int runChannelBlocked(int argc, char **argv) {
  if (argc != 5 || std::string_view(argv[1]) != "channel-blocked-queues")
    return 2;
  const std::string_view waiter_text = argv[2];
  const std::string_view event_text = argv[4];
  std::uint64_t waiter_count = 0;
  if (!parseUnsigned(argv[3], waiter_count) || (waiter_count != 4 && waiter_count != 8) ||
      (waiter_text != "sender" && waiter_text != "receiver") ||
      (event_text != "wake" && event_text != "close"))
    return 2;
  const BlockedWaiter waiter =
      waiter_text == "sender" ? BlockedWaiter::Sender : BlockedWaiter::Receiver;
  const BlockedEvent event = event_text == "wake" ? BlockedEvent::Wake : BlockedEvent::Close;
  constexpr std::uint64_t total_waiters = 4096;
  const std::uint64_t cycles = total_waiters / waiter_count;
  SchedulerConfig config;
  config.processor_count = 4;
  Scheduler scheduler(config);
  std::vector<std::uint64_t> machines(config.processor_count);
  for (std::uint64_t index = 0; index < machines.size(); ++index) {
    if (scheduler.registerMachine(machines[index]) != SchedulerStatus::Ok ||
        scheduler.acquireProcessor(machines[index], index + 1U) != SchedulerStatus::Ok)
      return 1;
  }
  BlockedShared shared;
  shared.waiter = waiter;
  shared.event = event;
  std::vector<BlockedTask> tasks(total_waiters);
  WorkerPool workers(scheduler, machines);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
  for (std::uint64_t cycle = 0; cycle < cycles; ++cycle) {
    Channel channel(scheduler, sizeof(std::uint64_t), 0);
    const std::uint64_t begin = cycle * waiter_count;
    const std::uint64_t end = begin + waiter_count;
    for (std::uint64_t index = begin; index < end; ++index) {
      tasks[index] = BlockedTask{&shared, &channel, index + 1U};
      std::uint64_t goroutine = 0;
      if (scheduler.spawn(blockedEntry, &tasks[index], goroutine, index % machines.size() + 1U) !=
          SchedulerStatus::Ok)
        return 1;
    }
    const auto waiting = [&] {
      return waiter == BlockedWaiter::Sender ? channel.waitingSenders()
                                             : channel.waitingReceivers();
    };
    while (waiting() != waiter_count && !workers.failed() &&
           !shared.failed.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < deadline)
      std::this_thread::yield();
    if (waiting() != waiter_count)
      return 1;
    if (event == BlockedEvent::Close) {
      if (channel.close() != ChannelStatus::Ok)
        return 1;
    } else if (waiter == BlockedWaiter::Receiver) {
      for (std::uint64_t index = begin; index < end; ++index) {
        const std::uint64_t value = index + 1U;
        if (channel.send(&value, false) != ChannelStatus::Ok)
          return 1;
      }
    } else {
      for (std::uint64_t index = begin; index < end; ++index) {
        std::uint64_t value = 0;
        bool received = false;
        if (channel.receive(&value, received, false) != ChannelStatus::Ok || !received)
          return 1;
        shared.checksum.fetch_add(value, std::memory_order_relaxed);
      }
    }
    while (shared.done.load(std::memory_order_acquire) != end && !workers.failed() &&
           !shared.failed.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < deadline)
      std::this_thread::yield();
    if (shared.done.load(std::memory_order_acquire) != end || channel.waitingSenders() != 0 ||
        channel.waitingReceivers() != 0)
      return 1;
  }
  workers.stop();
  if (workers.failed() || shared.failed.load(std::memory_order_acquire) ||
      scheduler.validate() != SchedulerStatus::Ok)
    return 1;
  const std::uint64_t expected =
      event == BlockedEvent::Close ? total_waiters : total_waiters * (total_waiters + 1U) / 2U;
  if (shared.checksum.load(std::memory_order_relaxed) != expected)
    return 1;
  const SchedulerStats stats = scheduler.stats();
  std::cout << "{\"checksum\":" << shared.checksum.load(std::memory_order_relaxed)
            << ",\"completed\":" << shared.done.load(std::memory_order_relaxed)
            << ",\"activations_by_worker\":[";
  for (std::size_t index = 0; index < workers.observations().size(); ++index) {
    if (index != 0)
      std::cout << ',';
    std::cout << workers.observations()[index].stats.activations;
  }
  std::cout << "],\"global_enqueues\":" << stats.global_enqueues
            << ",\"local_enqueues\":" << stats.local_enqueues
            << ",\"overflow_batches\":" << stats.overflow_batches
            << ",\"runnext_enqueues\":" << stats.runnext_enqueues
            << ",\"stolen_goroutines\":" << stats.stolen_goroutines << "}\n";
  for (std::uint64_t machine : machines) {
    if (scheduler.releaseProcessor(machine) != SchedulerStatus::Ok)
      return 1;
  }
  return 0;
}

int runChannelCloseRace(int argc, char **argv) {
  if (argc != 4 || std::string_view(argv[1]) != "channel-close-race")
    return 2;
  CloseRaceMode mode = CloseRaceMode::SendClose;
  const std::string_view race_text = argv[2];
  if (race_text == "send-close")
    mode = CloseRaceMode::SendClose;
  else if (race_text == "receive-close")
    mode = CloseRaceMode::ReceiveClose;
  else if (race_text == "send-receive-close")
    mode = CloseRaceMode::SendReceiveClose;
  else
    return 2;
  std::uint64_t capacity = 0;
  if (!parseUnsigned(argv[3], capacity) || (capacity != 0 && capacity != 16))
    return 2;

  constexpr std::uint64_t cycles = 4096;
  const std::uint64_t tasks_per_cycle = mode == CloseRaceMode::SendReceiveClose ? 2U : 1U;
  SchedulerConfig config;
  config.processor_count = 4;
  Scheduler scheduler(config);
  std::vector<std::uint64_t> machines(config.processor_count);
  for (std::uint64_t index = 0; index < machines.size(); ++index) {
    if (scheduler.registerMachine(machines[index]) != SchedulerStatus::Ok ||
        scheduler.acquireProcessor(machines[index], index + 1U) != SchedulerStatus::Ok)
      return 1;
  }
  std::atomic<std::uint64_t> done{0};
  std::vector<CloseRaceTask> tasks(cycles * tasks_per_cycle);
  WorkerPool workers(scheduler, machines);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
  std::uint64_t checksum = 0;
  std::uint64_t send_ok = 0;
  std::uint64_t send_closed = 0;
  std::uint64_t receive_value = 0;
  std::uint64_t receive_closed = 0;
  for (std::uint64_t cycle = 0; cycle < cycles; ++cycle) {
    Channel channel(scheduler, sizeof(std::uint64_t), capacity);
    CloseRaceTask *const first = &tasks[cycle * tasks_per_cycle];
    first->channel = &channel;
    first->sender = mode != CloseRaceMode::ReceiveClose;
    first->value = cycle + 1U;
    first->done = &done;
    std::uint64_t goroutine = 0;
    if (scheduler.spawn(closeRaceEntry, first, goroutine, cycle % machines.size() + 1U) !=
        SchedulerStatus::Ok)
      return 1;
    CloseRaceTask *second = nullptr;
    if (mode == CloseRaceMode::SendReceiveClose) {
      second = first + 1;
      second->channel = &channel;
      second->sender = false;
      second->done = &done;
      if (scheduler.spawn(closeRaceEntry, second, goroutine, (cycle + 1U) % machines.size() + 1U) !=
          SchedulerStatus::Ok)
        return 1;
    }
    if (channel.close() != ChannelStatus::Ok)
      return 1;
    const std::uint64_t expected_done = (cycle + 1U) * tasks_per_cycle;
    while (done.load(std::memory_order_acquire) != expected_done && !workers.failed() &&
           std::chrono::steady_clock::now() < deadline)
      std::this_thread::yield();
    if (done.load(std::memory_order_acquire) != expected_done)
      return 1;

    if (mode == CloseRaceMode::SendClose) {
      const bool valid = first->status == ChannelStatus::Closed ||
                         (capacity != 0 && first->status == ChannelStatus::Ok);
      if (!valid)
        return 1;
      first->status == ChannelStatus::Ok ? ++send_ok : ++send_closed;
    } else if (mode == CloseRaceMode::ReceiveClose) {
      if (first->status != ChannelStatus::Ok || first->received || first->observed != 0)
        return 1;
      ++receive_closed;
    } else {
      if (first->status == ChannelStatus::Ok) {
        if (second->status != ChannelStatus::Ok || !second->received ||
            second->observed != first->value)
          return 1;
        ++send_ok;
        ++receive_value;
      } else {
        if (first->status != ChannelStatus::Closed || second->status != ChannelStatus::Ok ||
            second->received || second->observed != 0)
          return 1;
        ++send_closed;
        ++receive_closed;
      }
    }
    checksum += tasks_per_cycle;
  }
  workers.stop();
  if (workers.failed() || scheduler.validate() != SchedulerStatus::Ok)
    return 1;
  const SchedulerStats stats = scheduler.stats();
  std::cout << "{\"checksum\":" << checksum
            << ",\"completed\":" << done.load(std::memory_order_relaxed)
            << ",\"activations_by_worker\":[";
  for (std::size_t index = 0; index < workers.observations().size(); ++index) {
    if (index != 0)
      std::cout << ',';
    std::cout << workers.observations()[index].stats.activations;
  }
  std::cout << "],\"global_enqueues\":" << stats.global_enqueues
            << ",\"local_enqueues\":" << stats.local_enqueues
            << ",\"overflow_batches\":" << stats.overflow_batches
            << ",\"runnext_enqueues\":" << stats.runnext_enqueues
            << ",\"stolen_goroutines\":" << stats.stolen_goroutines
            << ",\"outcomes\":{\"send_ok\":" << send_ok << ",\"send_closed\":" << send_closed
            << ",\"receive_value\":" << receive_value << ",\"receive_closed\":" << receive_closed
            << "}}\n";
  for (std::uint64_t machine : machines) {
    if (scheduler.releaseProcessor(machine) != SchedulerStatus::Ok)
      return 1;
  }
  return 0;
}

int runSelectWidth(int argc, char **argv) {
  if (argc != 4 || std::string_view(argv[1]) != "select-width-readiness")
    return 2;
  std::uint64_t width_value = 0;
  if (!parseUnsigned(argv[2], width_value) ||
      (width_value != 2 && width_value != 4 && width_value != 8 && width_value != 16))
    return 2;
  SelectReadiness readiness = SelectReadiness::OneReady;
  const std::string_view readiness_text = argv[3];
  if (readiness_text == "one-ready")
    readiness = SelectReadiness::OneReady;
  else if (readiness_text == "all-ready")
    readiness = SelectReadiness::AllReady;
  else if (readiness_text == "mostly-blocked")
    readiness = SelectReadiness::MostlyBlocked;
  else
    return 2;
  const std::size_t width = static_cast<std::size_t>(width_value);
  const std::uint64_t iterations = std::max<std::uint64_t>(1024, 65536 / width);
  Scheduler scheduler;
  std::uint64_t machine = 0;
  if (scheduler.registerMachine(machine) != SchedulerStatus::Ok ||
      scheduler.acquireProcessor(machine, 1) != SchedulerStatus::Ok)
    return 1;
  std::vector<std::unique_ptr<Channel>> channels;
  channels.reserve(width);
  for (std::size_t index = 0; index < width; ++index)
    channels.push_back(std::make_unique<Channel>(
        scheduler, sizeof(std::uint64_t), readiness == SelectReadiness::MostlyBlocked ? 0U : 1U));
  SelectWidthTask task;
  task.scheduler = &scheduler;
  task.channels = &channels;
  task.readiness = readiness;
  task.iterations = iterations;
  task.selections.resize(width);
  std::uint64_t goroutine = 0;
  if (scheduler.spawn(selectWidthEntry, &task, goroutine, 1) != SchedulerStatus::Ok)
    return 1;
  if (readiness == SelectReadiness::MostlyBlocked) {
    std::vector<std::uint64_t> machines{machine};
    WorkerPool worker(scheduler, machines);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    for (std::uint64_t iteration = 0; iteration < iterations; ++iteration) {
      for (;;) {
        bool all_waiting = true;
        for (const auto &channel : channels)
          all_waiting &= channel->waitingReceivers() == 1;
        if (all_waiting)
          break;
        if (worker.failed() || !task.exact || std::chrono::steady_clock::now() >= deadline)
          return 1;
        std::this_thread::yield();
      }
      const std::size_t target = static_cast<std::size_t>(iteration % width);
      const std::uint64_t value = iteration * width + target + 1U;
      if (channels[target]->send(&value, false) != ChannelStatus::Ok)
        return 1;
      while (task.progress.load(std::memory_order_acquire) != iteration + 1U) {
        if (worker.failed() || !task.exact || std::chrono::steady_clock::now() >= deadline)
          return 1;
        std::this_thread::yield();
      }
    }
    worker.stop();
    if (worker.failed())
      return 1;
  } else {
    lions::runtime::GoroutineRunResult result;
    if (scheduler.run(machine, result) != SchedulerStatus::Ok ||
        result.reason != lions::runtime::GoroutineStopReason::Finished)
      return 1;
  }
  if (!task.exact || task.progress.load(std::memory_order_acquire) != iterations ||
      scheduler.validate() != SchedulerStatus::Ok)
    return 1;
  std::uint64_t expected_checksum = 0;
  if (readiness == SelectReadiness::AllReady) {
    const std::uint64_t values = iterations * width;
    expected_checksum = values * (values + 1U) / 2U;
  } else {
    for (std::uint64_t iteration = 0; iteration < iterations; ++iteration)
      expected_checksum += iteration * width + iteration % width + 1U;
  }
  if (task.checksum != expected_checksum)
    return 1;
  const SchedulerStats stats = scheduler.stats();
  std::cout << "{\"checksum\":" << task.checksum << ",\"completed\":" << iterations
            << ",\"activations_by_worker\":[],\"global_enqueues\":" << stats.global_enqueues
            << ",\"local_enqueues\":" << stats.local_enqueues
            << ",\"overflow_batches\":" << stats.overflow_batches
            << ",\"runnext_enqueues\":" << stats.runnext_enqueues
            << ",\"stolen_goroutines\":" << stats.stolen_goroutines << ",\"selections\":[";
  for (std::size_t index = 0; index < task.selections.size(); ++index) {
    if (index != 0)
      std::cout << ',';
    std::cout << task.selections[index];
  }
  std::cout << "]}\n";
  if (scheduler.releaseProcessor(machine) != SchedulerStatus::Ok)
    return 1;
  return 0;
}

int runTimerLifecycle(int argc, char **argv) {
  if (argc != 4 || std::string_view(argv[1]) != "timer-lifecycle")
    return 2;
  std::uint64_t processor_count = 0;
  if (!parseUnsigned(argv[2], processor_count) || (processor_count != 1 && processor_count != 4))
    return 2;
  TimerMode mode = TimerMode::Due;
  const std::string_view operation = argv[3];
  if (operation == "due")
    mode = TimerMode::Due;
  else if (operation == "cancel")
    mode = TimerMode::Cancel;
  else if (operation == "reset")
    mode = TimerMode::Reset;
  else
    return 2;
  constexpr std::uint64_t task_count = 4096;
  SchedulerConfig config;
  config.processor_count = static_cast<std::uint32_t>(processor_count);
  Scheduler scheduler(config);
  std::vector<std::uint64_t> machines(processor_count);
  for (std::uint64_t index = 0; index < processor_count; ++index) {
    if (scheduler.registerMachine(machines[index]) != SchedulerStatus::Ok ||
        scheduler.acquireProcessor(machines[index], index + 1U) != SchedulerStatus::Ok)
      return 1;
  }
  TimerQueue timers(scheduler);
  const auto base = TimerQueue::Clock::now();
  std::atomic<std::uint64_t> reset_started{0};
  std::atomic<std::uint64_t> done{0};
  std::atomic<std::uint64_t> checksum{0};
  std::atomic<bool> failed{false};
  std::vector<TimerLifecycleTask> tasks(task_count);
  WorkerPool workers(scheduler, machines);
  for (std::uint64_t index = 0; index < task_count; ++index) {
    tasks[index] = TimerLifecycleTask{&timers,
                                      mode,
                                      base + std::chrono::hours(1),
                                      base + std::chrono::hours(2),
                                      index + 1U,
                                      0,
                                      &reset_started,
                                      &done,
                                      &checksum,
                                      &failed};
    std::uint64_t goroutine = 0;
    if (scheduler.spawn(timerLifecycleEntry, &tasks[index], goroutine,
                        index % processor_count + 1U) != SchedulerStatus::Ok)
      return 1;
  }
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
  while (timers.pending() != task_count && !workers.failed() &&
         !failed.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline)
    std::this_thread::yield();
  if (timers.pending() != task_count)
    return 1;
  std::vector<std::uint64_t> first_ids(task_count);
  for (std::uint64_t index = 0; index < task_count; ++index) {
    first_ids[index] = tasks[index].timer_id;
    if (first_ids[index] == 0)
      return 1;
  }
  if (mode == TimerMode::Due) {
    std::uint64_t fired = 0;
    if (timers.poll(base + std::chrono::hours(3), fired) != OSRuntimeStatus::Ok ||
        fired != task_count)
      return 1;
  } else {
    for (std::uint64_t timer_id : first_ids) {
      if (timers.cancel(timer_id) != OSRuntimeStatus::Ok)
        return 1;
    }
    if (mode == TimerMode::Reset) {
      while ((reset_started.load(std::memory_order_acquire) != task_count ||
              timers.pending() != task_count) &&
             !workers.failed() && !failed.load(std::memory_order_acquire) &&
             std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
      if (reset_started.load(std::memory_order_acquire) != task_count ||
          timers.pending() != task_count)
        return 1;
      std::uint64_t fired = 0;
      if (timers.poll(base + std::chrono::hours(3), fired) != OSRuntimeStatus::Ok ||
          fired != task_count)
        return 1;
    }
  }
  while (done.load(std::memory_order_acquire) != task_count && !workers.failed() &&
         !failed.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline)
    std::this_thread::yield();
  workers.stop();
  const std::uint64_t expected = task_count * (task_count + 1U) / 2U;
  if (done.load(std::memory_order_acquire) != task_count ||
      checksum.load(std::memory_order_relaxed) != expected || timers.pending() != 0 ||
      workers.failed() || failed.load(std::memory_order_acquire) ||
      scheduler.validate() != SchedulerStatus::Ok)
    return 1;
  const SchedulerStats stats = scheduler.stats();
  std::cout << "{\"checksum\":" << checksum.load(std::memory_order_relaxed)
            << ",\"completed\":" << done.load(std::memory_order_relaxed)
            << ",\"activations_by_worker\":[";
  for (std::size_t index = 0; index < workers.observations().size(); ++index) {
    if (index != 0)
      std::cout << ',';
    std::cout << workers.observations()[index].stats.activations;
  }
  std::cout << "],\"global_enqueues\":" << stats.global_enqueues
            << ",\"local_enqueues\":" << stats.local_enqueues
            << ",\"overflow_batches\":" << stats.overflow_batches
            << ",\"runnext_enqueues\":" << stats.runnext_enqueues
            << ",\"stolen_goroutines\":" << stats.stolen_goroutines << "}\n";
  for (std::uint64_t machine : machines) {
    if (scheduler.releaseProcessor(machine) != SchedulerStatus::Ok)
      return 1;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2)
    return 2;
  if (std::string_view(argv[1]) == "scheduler-scaling")
    return runSchedulerScaling(argc, argv);
  if (std::string_view(argv[1]) == "channel-topology")
    return runChannelTopology(argc, argv);
  if (std::string_view(argv[1]) == "channel-blocked-queues")
    return runChannelBlocked(argc, argv);
  if (std::string_view(argv[1]) == "channel-close-race")
    return runChannelCloseRace(argc, argv);
  if (std::string_view(argv[1]) == "select-width-readiness")
    return runSelectWidth(argc, argv);
  if (std::string_view(argv[1]) == "timer-lifecycle")
    return runTimerLifecycle(argc, argv);
  return 2;
}
