// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"
#include "lions/Runtime/Scheduler.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <vector>

namespace {

using lions::runtime::Channel;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::LLVMStackMap;
using lions::runtime::Runtime;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;
using lions::runtime::SemanticStackMap;
namespace abi = lions::runtime::abi;

struct Node final {
  Node *next = nullptr;
  std::int64_t value = 0;
};

struct DenseNode final {
  DenseNode *next = nullptr;
  DenseNode *left = nullptr;
  DenseNode *right = nullptr;
  DenseNode *back = nullptr;
  std::int64_t value = 0;
};

extern "C" std::int64_t sliceWork(std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2ESliceWork");
extern "C" std::int64_t mapWork(std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2EMapWork");
extern "C" Node *buildGraph(std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2EBuildGraph");
extern "C" std::int64_t graphChecksum(Node *) asm("lions$book10$2Fcore$2Dcapsules$2EGraphChecksum");
extern "C" DenseNode *
buildDenseGraph(std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2EBuildDenseGraph");
extern "C" std::int64_t
denseGraphChecksum(DenseNode *) asm("lions$book10$2Fcore$2Dcapsules$2EDenseGraphChecksum");
extern "C" std::int64_t
largeObjectChecksum(std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2ELargeObjectChecksum");
extern "C" Channel *makeChannel(std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2EMakeChannel");
extern "C" void sendValue(Channel *, std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2ESend");
extern "C" std::int64_t receiveValue(Channel *) asm("lions$book10$2Fcore$2Dcapsules$2EReceive");
extern "C" std::int64_t
selectReceive(Channel *, Channel *) asm("lions$book10$2Fcore$2Dcapsules$2ESelectReceive");
extern "C" [[noreturn]] void capsuleGoPanic(const void *) noexcept asm("lions.rt.v1.go_panic");
extern "C" [[noreturn]] void capsuleGoPanic(const void *) noexcept { std::_Exit(98); }

std::vector<std::byte> readBytes(const char *path) {
  std::ifstream stream(path, std::ios::binary | std::ios::ate);
  if (!stream)
    return {};
  const std::streamsize size = stream.tellg();
  if (size <= 0)
    return {};
  std::vector<std::byte> bytes(static_cast<std::size_t>(size));
  stream.seekg(0);
  if (!stream.read(reinterpret_cast<char *>(bytes.data()), size))
    return {};
  return bytes;
}

bool runOne(Scheduler &scheduler, std::uint64_t machine, GoroutineStopReason reason) {
  GoroutineRunResult result;
  const SchedulerStatus status = scheduler.run(machine, result);
  if (status != SchedulerStatus::Ok || result.reason != reason) {
    const std::string detail = scheduler.lastError();
    std::fprintf(stderr,
                 "runOne status=%u expected-reason=%u actual-reason=%u goroutine=%llu "
                 "scheduler=%.*s\n",
                 static_cast<unsigned>(status), static_cast<unsigned>(reason),
                 static_cast<unsigned>(result.reason),
                 static_cast<unsigned long long>(result.goroutine_id),
                 static_cast<int>(detail.size()), detail.data());
    return false;
  }
  return true;
}

enum class Operation : std::uint8_t { Make, Send, Receive, Select };

struct Task final {
  Operation operation = Operation::Make;
  Channel *first = nullptr;
  Channel *second = nullptr;
  std::int64_t input = 0;
  std::int64_t output = std::numeric_limits<std::int64_t>::min();
  Channel *channel = nullptr;
};

void taskEntry(void *raw) noexcept {
  auto *task = static_cast<Task *>(raw);
  switch (task->operation) {
  case Operation::Make:
    task->channel = makeChannel(task->input);
    return;
  case Operation::Send:
    sendValue(task->first, task->input);
    task->output = task->input;
    return;
  case Operation::Receive:
    task->output = receiveValue(task->first);
    return;
  case Operation::Select:
    task->output = selectReceive(task->first, task->second);
    return;
  }
}

bool execute(Scheduler &scheduler, std::uint64_t machine, Task &task,
             GoroutineStopReason reason = GoroutineStopReason::Finished) {
  std::uint64_t goroutine = 0;
  return scheduler.spawn(taskEntry, &task, goroutine, 1) == SchedulerStatus::Ok &&
         runOne(scheduler, machine, reason);
}

bool reap(Runtime &runtime) {
  return runtime.collectStopTheWorld() == abi::Status::Ok &&
         runtime.runFinalizers() == abi::Status::Ok &&
         runtime.collectStopTheWorld() == abi::Status::Ok;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3)
    return 2;
  const std::vector<std::byte> physical_bytes = readBytes(argv[1]);
  const std::vector<std::byte> semantic_bytes = readBytes(argv[2]);
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  if (physical_bytes.empty() || semantic_bytes.empty() ||
      lions::runtime::parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical,
                                        error) != lions::runtime::MemoryStatus::Ok ||
      lions::runtime::parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(), semantic,
                                            error) != lions::runtime::MemoryStatus::Ok)
    return 3;
  const std::uintptr_t functions[] = {
      reinterpret_cast<std::uintptr_t>(&sliceWork),
      reinterpret_cast<std::uintptr_t>(&mapWork),
      reinterpret_cast<std::uintptr_t>(&buildGraph),
      reinterpret_cast<std::uintptr_t>(&buildDenseGraph),
      reinterpret_cast<std::uintptr_t>(&largeObjectChecksum),
      reinterpret_cast<std::uintptr_t>(&makeChannel),
      reinterpret_cast<std::uintptr_t>(&sendValue),
      reinterpret_cast<std::uintptr_t>(&receiveValue),
      reinterpret_cast<std::uintptr_t>(&selectReceive),
  };
  if (physical.functions.size() != std::size(functions))
    return 4;
  for (std::size_t index = 0; index < physical.functions.size(); ++index)
    physical.functions[index].address = functions[index];

  Runtime &runtime = abi::defaultRuntime();
  std::array<void *, 8> roots{};
  const std::array<std::uint8_t, 8> bitmap{1, 1, 1, 1, 1, 1, 1, 1};
  abi::RootRange range;
  range.begin = roots.data();
  range.bytes = sizeof(roots);
  range.pointer_bitmap = bitmap.data();
  range.pointer_bitmap_bytes = bitmap.size();
  abi::ModuleDescriptor module;
  module.module_name = "book10.core-capsule-driver";
  module.roots = &range;
  module.root_count = 1;
  if (runtime.registerModule(module) != abi::Status::Ok)
    return 5;

  constexpr std::int64_t slice_n = 64;
  constexpr std::int64_t map_n = 64;
  constexpr std::int64_t graph_depth = 256;
  constexpr std::int64_t churn_rounds = 24;
  constexpr std::int64_t churn_nodes = 48;
  constexpr std::int64_t dense_nodes = 96;
  constexpr std::int64_t large_elements = 4096;
  constexpr std::int64_t rounds = 64;
  const std::int64_t slice_checksum = sliceWork(slice_n);
  const auto live_after_slice = runtime.allocationStats().live_bytes;
  const std::int64_t map_checksum = mapWork(map_n);
  const auto live_after_map = runtime.allocationStats().live_bytes;
  Node *graph = buildGraph(graph_depth);
  roots[0] = graph;
  if (graph == nullptr || runtime.collectStopTheWorld() != abi::Status::Ok)
    return 6;
  const std::int64_t deep_checksum = graphChecksum(graph);
  const auto steady_live_bytes = runtime.allocationStats().live_bytes;
  std::int64_t churn_checksum = 0;
  for (std::int64_t index = 0; index < churn_rounds; ++index) {
    roots[1] = buildGraph(churn_nodes);
    if (roots[1] == nullptr || runtime.collectStopTheWorld() != abi::Status::Ok)
      return 6;
    churn_checksum =
        (churn_checksum * 31 + graphChecksum(static_cast<Node *>(roots[1]))) % 1000000007;
    roots[1] = nullptr;
    if (runtime.collectStopTheWorld() != abi::Status::Ok ||
        runtime.allocationStats().live_bytes != steady_live_bytes)
      return 6;
  }
  DenseNode *dense = buildDenseGraph(dense_nodes);
  roots[1] = dense;
  if (dense == nullptr || runtime.collectStopTheWorld() != abi::Status::Ok)
    return 6;
  const std::int64_t dense_checksum = denseGraphChecksum(dense);
  const auto dense_live_bytes = runtime.allocationStats().live_bytes;
  const std::int64_t large_checksum = largeObjectChecksum(large_elements);
  if (runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.allocationStats().live_bytes != dense_live_bytes)
    return 6;
  std::int64_t gc_checksum = deep_checksum;
  gc_checksum = (gc_checksum * 1009 + churn_checksum) % 1000000007;
  gc_checksum = (gc_checksum * 1009 + dense_checksum) % 1000000007;
  gc_checksum = (gc_checksum * 1009 + large_checksum) % 1000000007;
  roots[1] = nullptr;
  if (runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.allocationStats().live_bytes != steady_live_bytes)
    return 6;
  const auto live_after_graph = runtime.allocationStats().live_bytes;

  SchedulerConfig config;
  config.processor_count = 2;
  config.local_queue_capacity = 4;
  config.selection_seed = UINT64_C(0x10c0a5e);
  Scheduler scheduler(config);
  if (scheduler.installStackMaps(physical, semantic) != SchedulerStatus::Ok)
    return 7;
  std::uint64_t machine = 0;
  if (scheduler.registerMachine(machine) != SchedulerStatus::Ok ||
      scheduler.acquireProcessor(machine, 1) != SchedulerStatus::Ok)
    return 8;

  std::int64_t scheduler_checksum = 0;
  std::uint64_t first_wins = 0;
  std::uint64_t second_wins = 0;
  for (std::int64_t index = 0; index < rounds; ++index) {
    Task make_first{Operation::Make, nullptr, nullptr, 1};
    Task make_second{Operation::Make, nullptr, nullptr, 1};
    if (!execute(scheduler, machine, make_first) || !execute(scheduler, machine, make_second))
      return 9;
    Channel *first = make_first.channel;
    Channel *second = make_second.channel;
    roots[1] = first;
    roots[2] = second;
    Task send{Operation::Send, index % 2 == 0 ? first : second, nullptr, index + 11};
    if (!execute(scheduler, machine, send))
      return 10;
    Task selected{Operation::Select, first, second};
    if (!execute(scheduler, machine, selected))
      return 11;
    scheduler_checksum += (index + 1) * selected.output;
    roots[1] = nullptr;
    roots[2] = nullptr;
    if (!reap(runtime))
      return 12;
  }

  // Both-ready rounds provide a deterministic fairness/cancellation audit but
  // do not enter the cross-runtime checksum (Go intentionally randomizes it).
  for (std::int64_t index = 0; index < 64; ++index) {
    Task make_first{Operation::Make, nullptr, nullptr, 1};
    Task make_second{Operation::Make, nullptr, nullptr, 1};
    if (!execute(scheduler, machine, make_first) || !execute(scheduler, machine, make_second))
      return 13;
    roots[1] = make_first.channel;
    roots[2] = make_second.channel;
    Task send_first{Operation::Send, make_first.channel, nullptr, 1000 + index};
    Task send_second{Operation::Send, make_second.channel, nullptr, 2000 + index};
    Task selected{Operation::Select, make_first.channel, make_second.channel};
    if (!execute(scheduler, machine, send_first) || !execute(scheduler, machine, send_second) ||
        !execute(scheduler, machine, selected))
      return 14;
    if (selected.output == (1000 + index) * 3 + 1) {
      ++first_wins;
      Task drain{Operation::Receive, make_second.channel};
      if (!execute(scheduler, machine, drain))
        return 15;
    } else if (selected.output == (2000 + index) * 5 + 2) {
      ++second_wins;
      Task drain{Operation::Receive, make_first.channel};
      if (!execute(scheduler, machine, drain))
        return 16;
    } else {
      return 17;
    }
    roots[1] = nullptr;
    roots[2] = nullptr;
    if (!reap(runtime))
      return 18;
  }
  if (first_wins == 0 || second_wins == 0)
    return 19;

  // One committed select waiter must wake exactly once and cancel its loser.
  Task make_first{Operation::Make, nullptr, nullptr, 0};
  Task make_second{Operation::Make, nullptr, nullptr, 0};
  if (!execute(scheduler, machine, make_first) || !execute(scheduler, machine, make_second))
    return 20;
  roots[1] = make_first.channel;
  roots[2] = make_second.channel;
  Task blocked{Operation::Select, make_first.channel, make_second.channel};
  if (!execute(scheduler, machine, blocked, GoroutineStopReason::Parked))
    return 21;
  Task wake{Operation::Send, make_first.channel, nullptr, 73};
  if (!execute(scheduler, machine, wake) ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) || blocked.output != 220)
    return 22;
  const auto stats = scheduler.stats();
  if (stats.wait_nodes_committed == 0 || stats.wait_nodes_woken == 0 ||
      stats.wait_nodes_consumed == 0 || stats.rejected_wait_transitions != 0 ||
      scheduler.validate() != SchedulerStatus::Ok) {
    return 23;
  }
  roots[1] = nullptr;
  roots[2] = nullptr;
  roots[0] = nullptr;
  bool reaped = true;
  for (std::uint32_t pass = 0; pass < 8 && runtime.allocationStats().live_bytes != 0; ++pass)
    reaped = reap(runtime) && reaped;
  const auto final_live = runtime.allocationStats().live_bytes;
  const auto allocation_stats = runtime.allocationStats();
  const auto released = scheduler.releaseProcessor(machine);
  if (!reaped || final_live != 0 || released != SchedulerStatus::Ok) {
    std::fprintf(
        stderr,
        "final reaped=%d live=%llu slice=%llu map=%llu graph=%llu release=%u runtime=%.*s\n",
        reaped, static_cast<unsigned long long>(final_live),
        static_cast<unsigned long long>(live_after_slice),
        static_cast<unsigned long long>(live_after_map),
        static_cast<unsigned long long>(live_after_graph), static_cast<unsigned>(released),
        static_cast<int>(runtime.lastError().size()), runtime.lastError().data());
    return 24;
  }

  std::printf("CAPSULE %lld %lld %lld %lld\n", static_cast<long long>(slice_checksum),
              static_cast<long long>(map_checksum), static_cast<long long>(gc_checksum),
              static_cast<long long>(scheduler_checksum));
  std::printf(
      "EVIDENCE fairness=%llu/%llu parks=%llu wakes=%llu shared-select-wait=%llu "
      "gc-churn=%lld gc-steady-live=%llu gc-dense-nodes=%lld gc-large-elements=%lld "
      "gc-depth=%lld live=0\n",
      static_cast<unsigned long long>(first_wins), static_cast<unsigned long long>(second_wins),
      static_cast<unsigned long long>(stats.parks),
      static_cast<unsigned long long>(stats.wait_nodes_woken),
      static_cast<unsigned long long>(stats.wait_nodes_consumed),
      static_cast<long long>(churn_rounds * churn_nodes),
      static_cast<unsigned long long>(steady_live_bytes), static_cast<long long>(dense_nodes),
      static_cast<long long>(large_elements), static_cast<long long>(graph_depth));
  std::printf("COUNTERS allocations=%llu allocated-bytes=%llu peak-live-bytes=%llu live-bytes=%llu "
              "goroutines=%llu dispatches=%llu readies=%llu exits=%llu local-enqueues=%llu "
              "global-enqueues=%llu stolen=%llu parks=%llu wait-prepared=%llu wait-committed=%llu "
              "wait-woken=%llu wait-cancelled=%llu wait-consumed=%llu stack-relocations=%llu "
              "rejected-wait-transitions=%llu invariant-checks=%llu\n",
              static_cast<unsigned long long>(allocation_stats.allocation_count),
              static_cast<unsigned long long>(allocation_stats.allocated_bytes),
              static_cast<unsigned long long>(allocation_stats.peak_live_bytes),
              static_cast<unsigned long long>(allocation_stats.live_bytes),
              static_cast<unsigned long long>(stats.goroutines_created),
              static_cast<unsigned long long>(stats.dispatches),
              static_cast<unsigned long long>(stats.readies),
              static_cast<unsigned long long>(stats.exits),
              static_cast<unsigned long long>(stats.local_enqueues),
              static_cast<unsigned long long>(stats.global_enqueues),
              static_cast<unsigned long long>(stats.stolen_goroutines),
              static_cast<unsigned long long>(stats.parks),
              static_cast<unsigned long long>(stats.wait_nodes_prepared),
              static_cast<unsigned long long>(stats.wait_nodes_committed),
              static_cast<unsigned long long>(stats.wait_nodes_woken),
              static_cast<unsigned long long>(stats.wait_nodes_cancelled),
              static_cast<unsigned long long>(stats.wait_nodes_consumed),
              static_cast<unsigned long long>(stats.parked_stack_relocations),
              static_cast<unsigned long long>(stats.rejected_wait_transitions),
              static_cast<unsigned long long>(stats.invariant_checks));
  return 0;
}
