// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/ExecutionContextABI.h"
#include "lions/Runtime/Scheduler.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <thread>

namespace {

namespace abi = lions::runtime::abi;
namespace contextabi = lions::runtime::contextabi;

int failures = 0;
int rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expectRejected(std::int32_t status, std::string_view message) {
  const bool is_rejected =
      status == static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  expect(is_rejected, message);
  if (is_rejected)
    ++rejected;
}

struct GoroutineProbe final {
  lions::runtime::Scheduler *scheduler = nullptr;
  lions::runtime::ExecutionContext *contexts[2] = {nullptr, nullptr};
  std::uint64_t goroutine_ids[2] = {0, 0};
  std::int32_t statuses[2] = {-1, -1};
};

void goroutineEntry(void *raw) noexcept {
  auto *probe = static_cast<GoroutineProbe *>(raw);
  if (probe == nullptr || probe->scheduler == nullptr)
    return;
  for (std::size_t index = 0; index < 2; ++index) {
    contextabi::CurrentFrameV1 frame;
    frame.result = &probe->contexts[index];
    frame.goroutine_id = &probe->goroutine_ids[index];
    probe->statuses[index] = lions_rt_v1_current_execution_context(&frame);
    if (index == 0 && probe->scheduler->yieldCurrent() !=
                          lions::runtime::SchedulerStatus::Ok)
      return;
  }
}

} // namespace

int main() {
  expect(sizeof(contextabi::CurrentFrameV1) == 40 &&
             alignof(contextabi::CurrentFrameV1) == 8 &&
             offsetof(contextabi::CurrentFrameV1, abi_version) == 0 &&
             offsetof(contextabi::CurrentFrameV1, frame_size) == 4 &&
             offsetof(contextabi::CurrentFrameV1, runtime) == 8 &&
             offsetof(contextabi::CurrentFrameV1, result) == 16 &&
             offsetof(contextabi::CurrentFrameV1, goroutine_id) == 24 &&
             offsetof(contextabi::CurrentFrameV1, flags) == 32 &&
             offsetof(contextabi::CurrentFrameV1, reserved) == 36,
         "current execution-context provider v1 layout is frozen");
  expect(&lions_rt_v1_current_execution_context != nullptr,
         "Runtime exports the current execution-context provider v1 symbol");

  lions::runtime::Runtime runtime;
  lions::runtime::ExecutionContext *bootstrap = nullptr;
  std::uint64_t bootstrap_goroutine = 99;
  contextabi::CurrentFrameV1 current;
  current.runtime = &runtime;
  current.result = &bootstrap;
  current.goroutine_id = &bootstrap_goroutine;
  expect(lions_rt_v1_current_execution_context(&current) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             bootstrap != nullptr && bootstrap_goroutine == 0,
         "bootstrap host thread lazily receives a non-goroutine execution context");
  lions::runtime::ExecutionContext *bootstrap_again = nullptr;
  current.result = &bootstrap_again;
  expect(lions_rt_v1_current_execution_context(&current) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             bootstrap_again == bootstrap,
         "bootstrap execution context is stable for one Runtime and host thread");

  std::unique_ptr<lions::runtime::ExecutionContext> claimed = runtime.makeExecutionContext();
  expect(runtime.activateExecutionContext(*claimed, 41) == abi::Status::Ok,
         "a goroutine identity claims its execution context");
  lions::runtime::ExecutionContext *active = nullptr;
  std::uint64_t active_goroutine = 0;
  current.result = &active;
  current.goroutine_id = &active_goroutine;
  expect(lions_rt_v1_current_execution_context(&current) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             active == claimed.get() && active_goroutine == 41,
         "provider returns the installed goroutine context instead of the bootstrap context");

  std::atomic<std::int32_t> conflicting_status{-1};
  std::thread conflicting([&] {
    conflicting_status.store(
        static_cast<std::int32_t>(runtime.activateExecutionContext(*claimed, 42)),
        std::memory_order_release);
  });
  conflicting.join();
  expect(conflicting_status.load(std::memory_order_acquire) ==
             static_cast<std::int32_t>(abi::Status::InvalidArgument),
         "the same execution context cannot be active on two host threads");
  expect(runtime.deactivateExecutionContext(*claimed, 41) == abi::Status::Ok,
         "the exact goroutine identity releases its execution context");

  std::atomic<bool> migrated{false};
  std::thread migration([&] {
    if (runtime.activateExecutionContext(*claimed, 42) != abi::Status::Ok)
      return;
    lions::runtime::ExecutionContext *observed = nullptr;
    std::uint64_t observed_goroutine = 0;
    contextabi::CurrentFrameV1 frame;
    frame.runtime = &runtime;
    frame.result = &observed;
    frame.goroutine_id = &observed_goroutine;
    const bool correct = lions_rt_v1_current_execution_context(&frame) ==
                             static_cast<std::int32_t>(abi::Status::Ok) &&
                         observed == claimed.get() && observed_goroutine == 42;
    migrated.store(correct &&
                       runtime.deactivateExecutionContext(*claimed, 42) == abi::Status::Ok,
                   std::memory_order_release);
  });
  migration.join();
  expect(migrated.load(std::memory_order_acquire),
         "a released execution context can migrate to another host thread");

  lions::runtime::Runtime other_runtime;
  expect(other_runtime.activateExecutionContext(*claimed, 7) == abi::Status::InvalidArgument,
         "a Runtime cannot activate another Runtime's execution context");

  lions::runtime::Scheduler scheduler;
  std::uint64_t machine = 0;
  std::uint64_t goroutine = 0;
  GoroutineProbe probe{&scheduler};
  expect(scheduler.registerMachine(machine) == lions::runtime::SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine) == lions::runtime::SchedulerStatus::Ok &&
             scheduler.spawn(goroutineEntry, &probe, goroutine) ==
                 lions::runtime::SchedulerStatus::Ok,
         "scheduler fixture creates one executable goroutine");
  lions::runtime::GoroutineRunResult first;
  lions::runtime::GoroutineRunResult second;
  expect(scheduler.run(machine, first) == lions::runtime::SchedulerStatus::Ok &&
             first.reason == lions::runtime::GoroutineStopReason::Yielded &&
             scheduler.run(machine, second) == lions::runtime::SchedulerStatus::Ok &&
             second.reason == lions::runtime::GoroutineStopReason::Finished,
         "scheduler goroutine yields and resumes through two activations");
  expect(probe.statuses[0] == static_cast<std::int32_t>(abi::Status::Ok) &&
             probe.statuses[1] == static_cast<std::int32_t>(abi::Status::Ok) &&
             probe.contexts[0] != nullptr && probe.contexts[0] == probe.contexts[1] &&
             probe.goroutine_ids[0] == goroutine && probe.goroutine_ids[1] == goroutine,
         "scheduler activations publish one stable G-owned execution context");

  contextabi::CurrentFrameV1 valid;
  lions::runtime::ExecutionContext *result = nullptr;
  std::uint64_t result_goroutine = 0;
  valid.runtime = &runtime;
  valid.result = &result;
  valid.goroutine_id = &result_goroutine;
  expectRejected(lions_rt_v1_current_execution_context(nullptr),
                 "null current-context frame is rejected");
  auto mutation = valid;
  ++mutation.abi_version;
  expectRejected(lions_rt_v1_current_execution_context(&mutation),
                 "unknown current-context ABI version is rejected");
  mutation = valid;
  --mutation.frame_size;
  expectRejected(lions_rt_v1_current_execution_context(&mutation),
                 "wrong current-context frame size is rejected");
  mutation = valid;
  mutation.result = nullptr;
  expectRejected(lions_rt_v1_current_execution_context(&mutation),
                 "missing current-context result slot is rejected");
  mutation = valid;
  mutation.goroutine_id = nullptr;
  expectRejected(lions_rt_v1_current_execution_context(&mutation),
                 "missing goroutine identity slot is rejected");
  mutation = valid;
  mutation.flags = 1;
  expectRejected(lions_rt_v1_current_execution_context(&mutation),
                 "unknown current-context flags are rejected");
  mutation = valid;
  mutation.reserved = 1;
  expectRejected(lions_rt_v1_current_execution_context(&mutation),
                 "nonzero current-context reserved field is rejected");

  if (failures != 0)
    return 1;
  std::cout << "PASS Book 10 current execution-context provider ABI v1: 40-byte frame, "
            << "bootstrap/G/migration exact, " << rejected << " invalid mutations\n";
  return 0;
}
