// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Scheduler.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;
using lions::runtime::WorkerRunStats;

constexpr std::size_t processor_count = 4;
constexpr std::size_t goroutine_count = 128;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

[[gnu::noinline]] std::uint64_t deepMix(std::uint64_t value, std::uint32_t depth) noexcept {
  volatile std::uint64_t frame_words[8] = {
      value, value + 1U, value + 2U, value + 3U,
      value + 4U, value + 5U, value + 6U, value + 7U,
  };
  if (depth == 0) {
    return frame_words[value & 7U] ^ 0x9e3779b97f4a7c15ULL;
  }
  return deepMix(value ^ (static_cast<std::uint64_t>(depth) << 17U), depth - 1U) +
         frame_words[(value + depth) & 7U];
}

struct Task final {
  Scheduler *scheduler = nullptr;
  std::uint64_t seed = 0;
  std::uint32_t yield_count = 0;
  std::atomic<std::uint32_t> activations{0};
  std::atomic<std::uint32_t> finishes{0};
  std::atomic<std::uint64_t> checksum{0};
};

void stressEntry(void *raw) noexcept {
  auto *task = static_cast<Task *>(raw);
  std::uint64_t value = task->seed;
  for (std::uint32_t turn = 0; turn <= task->yield_count; ++turn) {
    task->activations.fetch_add(1, std::memory_order_relaxed);
    value = deepMix(value + turn * 0x10001U, 24U + static_cast<std::uint32_t>(task->seed & 7U));
    if (turn != task->yield_count) {
      const bool runnext = ((task->seed + turn) % 5U) == 0;
      if (task->scheduler->yieldCurrent(runnext) != SchedulerStatus::Ok) {
        return;
      }
    }
  }
  task->checksum.store(value, std::memory_order_relaxed);
  task->finishes.fetch_add(1, std::memory_order_release);
}

struct Worker final {
  SchedulerStatus attach = SchedulerStatus::StateViolation;
  SchedulerStatus run = SchedulerStatus::StateViolation;
  SchedulerStatus detach = SchedulerStatus::StateViolation;
  WorkerRunStats stats;
};

} // namespace

int main() {
  SchedulerConfig config;
  config.processor_count = processor_count;
  config.local_queue_capacity = 8;
  config.runnext_budget = 2;
  config.initial_stack_bytes = 64U * 1024U;
  config.maximum_stack_bytes = 1024U * 1024U;
  Scheduler scheduler(config);

  std::array<std::uint64_t, processor_count> machines{};
  bool bootstrapped = true;
  for (std::size_t index = 0; index < machines.size(); ++index) {
    bootstrapped &= scheduler.registerMachine(machines[index]) == SchedulerStatus::Ok;
    bootstrapped &= scheduler.acquireProcessor(machines[index], index + 1U) ==
                    SchedulerStatus::Ok;
  }
  expect(bootstrapped, "four M/P pairs bootstrap before concurrent execution");

  std::array<Task, goroutine_count> tasks{};
  std::uint64_t expected_activations = 0;
  bool spawned = true;
  WorkerRunStats steal_preflight;
  bool preflight_exact = false;
  for (std::size_t index = 0; index < tasks.size(); ++index) {
    if (index == 4) {
      // Four P1-local G values are below the overflow threshold and there is
      // no global work yet, so P4's first dispatch must take the steal path.
      preflight_exact = scheduler.attachMachine(machines[3]) == SchedulerStatus::Ok &&
                        scheduler.runWorker(machines[3], 1, steal_preflight) ==
                            SchedulerStatus::Ok &&
                        scheduler.detachMachine(machines[3]) == SchedulerStatus::Ok &&
                        steal_preflight.activations == 1 &&
                        scheduler.stats().stolen_goroutines != 0;
    }
    tasks[index].scheduler = &scheduler;
    tasks[index].seed = 0x12345678ULL + index * 0x9e3779b9ULL;
    tasks[index].yield_count = 2U + static_cast<std::uint32_t>((index * 17U + 3U) % 7U);
    expected_activations += tasks[index].yield_count + 1U;
    std::uint64_t goroutine = 0;
    const std::uint64_t preferred = index < 4 ? 1 :
        (index % 5U == 0 ? 0 : (index % processor_count) + 1U);
    spawned &= scheduler.spawn(stressEntry, &tasks[index], goroutine, preferred) ==
               SchedulerStatus::Ok;
    spawned &= goroutine == index + 1U;
  }
  expect(spawned && preflight_exact && scheduler.runnableCount() == goroutine_count,
         "fixed-seed workload publishes every G exactly once");

  std::atomic<std::uint32_t> ready{0};
  std::atomic<bool> start{false};
  std::array<Worker, processor_count> workers{};
  std::vector<std::thread> hosts;
  hosts.reserve(processor_count);
  for (std::size_t index = 0; index < processor_count; ++index) {
    hosts.emplace_back([&, index] {
      workers[index].attach = scheduler.attachMachine(machines[index]);
      ready.fetch_add(1, std::memory_order_release);
      while (!start.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
      if (workers[index].attach == SchedulerStatus::Ok) {
        // Empty is the expected terminal result. A worker may become empty
        // while another M owns the final activation, so bounded retries keep
        // all P values available until the shared runnable count reaches zero.
        for (;;) {
          WorkerRunStats turn;
          const SchedulerStatus status = scheduler.runWorker(machines[index], 4096, turn);
          workers[index].stats.activations += turn.activations;
          workers[index].stats.yielded += turn.yielded;
          workers[index].stats.parked += turn.parked;
          workers[index].stats.finished += turn.finished;
          workers[index].stats.empty_polls += turn.empty_polls;
          workers[index].run = status;
          if (status != SchedulerStatus::Empty || scheduler.runnableCount() == 0) {
            break;
          }
          std::this_thread::yield();
        }
        workers[index].detach = scheduler.detachMachine(machines[index]);
      }
    });
  }
  while (ready.load(std::memory_order_acquire) != processor_count) {
    std::this_thread::yield();
  }
  start.store(true, std::memory_order_release);
  for (std::thread &host : hosts) {
    host.join();
  }

  std::uint64_t observed_activations = 0;
  std::uint64_t observed_finishes = 0;
  std::uint64_t combined_checksum = 0;
  bool task_counts_exact = true;
  for (const Task &task : tasks) {
    const std::uint32_t activations = task.activations.load(std::memory_order_acquire);
    const std::uint32_t finishes = task.finishes.load(std::memory_order_acquire);
    task_counts_exact &= activations == task.yield_count + 1U && finishes == 1U;
    observed_activations += activations;
    observed_finishes += finishes;
    combined_checksum ^= task.checksum.load(std::memory_order_relaxed);
  }
  expect(task_counts_exact && observed_activations == expected_activations &&
             observed_finishes == goroutine_count && combined_checksum != 0,
         "every continuation activation and finish is observed exactly once");

  std::uint64_t worker_activations = steal_preflight.activations;
  std::uint64_t worker_finishes = steal_preflight.finished;
  bool workers_clean = true;
  for (const Worker &worker : workers) {
    workers_clean &= worker.attach == SchedulerStatus::Ok &&
                     worker.run == SchedulerStatus::Empty &&
                     worker.detach == SchedulerStatus::Ok && worker.stats.parked == 0;
    worker_activations += worker.stats.activations;
    worker_finishes += worker.stats.finished;
  }
  const auto stats = scheduler.stats();
  expect(workers_clean && worker_activations == expected_activations &&
             worker_finishes == goroutine_count && stats.dispatches == expected_activations &&
             stats.yields == expected_activations - goroutine_count &&
             stats.exits == goroutine_count && stats.overflow_batches != 0 &&
             stats.global_enqueues != 0 && stats.runnext_enqueues != 0 &&
             stats.stolen_goroutines != 0 && scheduler.runnableCount() == 0 &&
             scheduler.validate() == SchedulerStatus::Ok,
         "multi-M/P drain preserves queue ownership and exercises every placement path");

  bool released = true;
  for (const std::uint64_t machine : machines) {
    released &= scheduler.releaseProcessor(machine) == SchedulerStatus::Ok;
  }
  expect(released && scheduler.validate() == SchedulerStatus::Ok,
         "all P ownership is released after deterministic shutdown");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 02D M:N stress: 128 G, fixed seed, exact completion\n";
  return 0;
}
