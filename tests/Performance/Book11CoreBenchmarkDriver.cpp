// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"
#include "lions/Runtime/Scheduler.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <unistd.h>
#include <vector>

namespace {

using lions::runtime::Channel;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::LLVMStackMap;
using lions::runtime::Runtime;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStats;
using lions::runtime::SchedulerStatus;
using lions::runtime::SemanticStackMap;
namespace abi = lions::runtime::abi;

constexpr std::int64_t kSliceChecksum = 257923704;
constexpr std::int64_t kMapChecksum = 294155693;
constexpr std::int64_t kGcChecksum = 599423733;
constexpr std::int64_t kSchedulerChecksum = 446496;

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
extern "C" std::int64_t denseGraphChecksum(
    DenseNode *) asm("lions$book10$2Fcore$2Dcapsules$2EDenseGraphChecksum");
extern "C" std::int64_t largeObjectChecksum(
    std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2ELargeObjectChecksum");
extern "C" Channel *makeChannel(std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2EMakeChannel");
extern "C" void sendValue(Channel *, std::int64_t) asm("lions$book10$2Fcore$2Dcapsules$2ESend");
extern "C" std::int64_t receiveValue(Channel *) asm("lions$book10$2Fcore$2Dcapsules$2EReceive");
extern "C" std::int64_t selectReceive(
    Channel *, Channel *) asm("lions$book10$2Fcore$2Dcapsules$2ESelectReceive");
extern "C" [[noreturn]] void benchmarkGoPanic(const void *) noexcept asm("lions.rt.v1.go_panic");
extern "C" [[noreturn]] void benchmarkGoPanic(const void *) noexcept { std::_Exit(98); }

volatile std::int64_t benchmark_sink = 0;
const std::array<std::uint8_t, 8> benchmark_root_bitmap{1, 1, 1, 1, 1, 1, 1, 1};
abi::RootRange benchmark_root_range;
abi::ModuleDescriptor benchmark_module;

double percentile(std::vector<double> values, double probability) {
  if (values.empty())
    return 0.0;
  std::sort(values.begin(), values.end());
  if (values.size() == 1)
    return values.front();
  const double position = static_cast<double>(values.size() - 1) * probability;
  const auto lower = static_cast<std::size_t>(std::floor(position));
  const auto upper = static_cast<std::size_t>(std::ceil(position));
  const double fraction = position - static_cast<double>(lower);
  return values[lower] * (1.0 - fraction) + values[upper] * fraction;
}

struct ResourceSnapshot final {
  double cpu_ns = 0.0;
  double max_rss_bytes = 0.0;
};

ResourceSnapshot resourceSnapshot() {
  rusage usage{};
  if (getrusage(RUSAGE_SELF, &usage) != 0)
    return {};
  const auto timeval_ns = [](const timeval &value) {
    return static_cast<double>(value.tv_sec) * 1.0e9 +
           static_cast<double>(value.tv_usec) * 1.0e3;
  };
  return ResourceSnapshot{timeval_ns(usage.ru_utime) + timeval_ns(usage.ru_stime),
                          static_cast<double>(usage.ru_maxrss) * 1024.0};
}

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

using StartupClock = std::chrono::steady_clock;

struct StartupPhases final {
  std::uint64_t runtime_init_ns = 0;
  std::uint64_t metadata_acquire_ns = 0;
  std::uint64_t metadata_parse_ns = 0;
  std::uint64_t address_patch_ns = 0;
  std::uint64_t module_register_ns = 0;
  std::uint64_t slice_ns = 0;
  std::uint64_t map_ns = 0;
  std::uint64_t gc_ns = 0;
  std::uint64_t scheduler_init_ns = 0;
  std::uint64_t scheduler_work_ns = 0;
  std::uint64_t cleanup_ns = 0;
};

std::uint64_t elapsedNanos(StartupClock::time_point started) {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(StartupClock::now() - started).count());
}

bool runOne(Scheduler &scheduler, std::uint64_t machine, GoroutineStopReason reason) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == reason;
}

enum class Operation : std::uint8_t {
  Noop,
  Make,
  Send,
  Receive,
  Select,
  Kernel,
  SteadyYield,
  SteadyChannel,
};

struct Task final {
  Operation operation = Operation::Make;
  Channel *first = nullptr;
  Channel *second = nullptr;
  std::int64_t input = 0;
  std::int64_t output = std::numeric_limits<std::int64_t>::min();
  Channel *channel = nullptr;
  std::uint64_t first_selections = 0;
  std::uint64_t second_selections = 0;
  std::vector<double> *operation_ns = nullptr;
  Scheduler *scheduler = nullptr;
  std::atomic<bool> *stop = nullptr;
};

void taskEntry(void *raw) noexcept {
  auto *task = static_cast<Task *>(raw);
  switch (task->operation) {
  case Operation::Noop:
    return;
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
  case Operation::Kernel: {
    std::int64_t checksum = 0;
    for (std::uint64_t index = 0; index < static_cast<std::uint64_t>(task->input); ++index) {
      const auto started = std::chrono::steady_clock::now();
      Channel *first = makeChannel(1);
      Channel *second = makeChannel(1);
      const std::int64_t value = static_cast<std::int64_t>(index) + 11;
      if (index % 2 == 0) {
        sendValue(first, value);
        ++task->first_selections;
      } else {
        sendValue(second, value);
        ++task->second_selections;
      }
      const std::int64_t selected = selectReceive(first, second);
      checksum = (checksum +
                  (static_cast<std::int64_t>(index + 1) * selected) % 1000000007) %
                 1000000007;
      if (task->operation_ns != nullptr) {
        task->operation_ns->push_back(
            std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - started)
                .count());
      }
    }
    task->output = checksum;
    return;
  }
  case Operation::SteadyYield:
    task->output = 0;
    while (!task->stop->load(std::memory_order_acquire)) {
      ++task->output;
      if (task->scheduler->yieldCurrent(false) != SchedulerStatus::Ok) {
        task->output = -1;
        return;
      }
    }
    return;
  case Operation::SteadyChannel: {
    Channel *first = makeChannel(1);
    Channel *second = makeChannel(1);
    if (first == nullptr || second == nullptr) {
      task->output = -1;
      return;
    }
    while (!task->stop->load(std::memory_order_acquire)) {
      std::int64_t checksum = 0;
      for (std::uint64_t index = 0; index < static_cast<std::uint64_t>(task->input); ++index) {
        const std::int64_t value = static_cast<std::int64_t>(index) + 11;
        if (index % 2 == 0)
          sendValue(first, value);
        else
          sendValue(second, value);
        const std::int64_t selected = selectReceive(first, second);
        checksum = (checksum +
                    (static_cast<std::int64_t>(index + 1) * selected) % 1000000007) %
                   1000000007;
      }
      task->output = checksum;
      if (task->scheduler->yieldCurrent(false) != SchedulerStatus::Ok) {
        task->output = -1;
        return;
      }
    }
    return;
  }
  }
}

bool execute(Scheduler &scheduler, std::uint64_t machine, Task &task,
             GoroutineStopReason reason) {
  std::uint64_t goroutine = 0;
  return scheduler.spawn(taskEntry, &task, goroutine, 1) == SchedulerStatus::Ok &&
         runOne(scheduler, machine, reason);
}

bool execute(Scheduler &scheduler, std::uint64_t machine, Task &task) {
  return execute(scheduler, machine, task, GoroutineStopReason::Finished);
}

struct GcObservation final {
  std::vector<double> forced_collection_ns;
  double deep_ns = 0.0;
  double churn_ns = 0.0;
  double dense_ns = 0.0;
  double large_ns = 0.0;
  double cleanup_ns = 0.0;
  std::uint64_t peak_live_bytes = 0;
  std::uint64_t peak_committed_bytes = 0;

  void sample(Runtime &runtime) {
    const auto stats = runtime.memoryStats();
    peak_live_bytes = std::max(peak_live_bytes, stats.live_bytes);
    peak_committed_bytes = std::max(peak_committed_bytes, stats.committed_bytes);
  }
};

bool collectOne(Runtime &runtime, GcObservation *observation) {
  const auto started = std::chrono::steady_clock::now();
  const bool ok = runtime.collectStopTheWorld() == abi::Status::Ok;
  const auto completed = std::chrono::steady_clock::now();
  if (observation != nullptr) {
    observation->forced_collection_ns.push_back(
        std::chrono::duration<double, std::nano>(completed - started).count());
    observation->sample(runtime);
  }
  return ok;
}

bool collect(Runtime &runtime, GcObservation *observation = nullptr) {
  return collectOne(runtime, observation) &&
         runtime.runFinalizers() == abi::Status::Ok &&
         collectOne(runtime, observation);
}

bool collectUntilEmpty(Runtime &runtime, GcObservation *observation = nullptr) {
  for (std::uint32_t pass = 0; pass < 8 && runtime.allocationStats().live_bytes != 0; ++pass) {
    if (!collect(runtime, observation))
      return false;
  }
  return runtime.allocationStats().live_bytes == 0;
}

std::int64_t runGc(Runtime &runtime, std::array<void *, 8> &roots, bool &ok,
                   GcObservation *observation = nullptr) {
  constexpr std::int64_t graph_depth = 256;
  constexpr std::int64_t churn_rounds = 24;
  constexpr std::int64_t churn_nodes = 48;
  constexpr std::int64_t dense_nodes = 96;
  constexpr std::int64_t large_elements = 4096;

  const auto deep_started = std::chrono::steady_clock::now();
  Node *graph = buildGraph(graph_depth);
  roots[0] = graph;
  if (graph == nullptr || !collectOne(runtime, observation)) {
    ok = false;
    return 0;
  }
  const std::int64_t deep_checksum = graphChecksum(graph);
  if (observation != nullptr)
    observation->deep_ns += std::chrono::duration<double, std::nano>(
                                std::chrono::steady_clock::now() - deep_started)
                                .count();
  const auto steady_live_bytes = runtime.allocationStats().live_bytes;
  const auto churn_started = std::chrono::steady_clock::now();
  std::int64_t churn_checksum = 0;
  for (std::int64_t index = 0; index < churn_rounds; ++index) {
    roots[1] = buildGraph(churn_nodes);
    if (roots[1] == nullptr || !collectOne(runtime, observation)) {
      ok = false;
      return 0;
    }
    churn_checksum =
        (churn_checksum * 31 + graphChecksum(static_cast<Node *>(roots[1]))) % 1000000007;
    roots[1] = nullptr;
    if (!collectOne(runtime, observation) ||
        runtime.allocationStats().live_bytes != steady_live_bytes) {
      ok = false;
      return 0;
    }
  }
  if (observation != nullptr)
    observation->churn_ns += std::chrono::duration<double, std::nano>(
                                 std::chrono::steady_clock::now() - churn_started)
                                 .count();
  const auto dense_started = std::chrono::steady_clock::now();
  roots[1] = buildDenseGraph(dense_nodes);
  if (roots[1] == nullptr || !collectOne(runtime, observation)) {
    ok = false;
    return 0;
  }
  const std::int64_t dense_checksum = denseGraphChecksum(static_cast<DenseNode *>(roots[1]));
  const auto dense_live_bytes = runtime.allocationStats().live_bytes;
  if (observation != nullptr)
    observation->dense_ns += std::chrono::duration<double, std::nano>(
                                 std::chrono::steady_clock::now() - dense_started)
                                 .count();
  const auto large_started = std::chrono::steady_clock::now();
  const std::int64_t large_checksum = largeObjectChecksum(large_elements);
  if (!collectOne(runtime, observation) ||
      runtime.allocationStats().live_bytes != dense_live_bytes) {
    ok = false;
    return 0;
  }
  if (observation != nullptr)
    observation->large_ns += std::chrono::duration<double, std::nano>(
                                 std::chrono::steady_clock::now() - large_started)
                                 .count();

  std::int64_t checksum = deep_checksum;
  checksum = (checksum * 1009 + churn_checksum) % 1000000007;
  checksum = (checksum * 1009 + dense_checksum) % 1000000007;
  checksum = (checksum * 1009 + large_checksum) % 1000000007;
  roots[0] = nullptr;
  roots[1] = nullptr;
  const auto cleanup_started = std::chrono::steady_clock::now();
  if (!collectUntilEmpty(runtime, observation)) {
    ok = false;
    return 0;
  }
  if (observation != nullptr)
    observation->cleanup_ns += std::chrono::duration<double, std::nano>(
                                   std::chrono::steady_clock::now() - cleanup_started)
                                   .count();
  return checksum;
}

class SchedulerKernel final {
public:
  SchedulerKernel(const LLVMStackMap &physical, const SemanticStackMap &semantic)
      : scheduler_(configuration()) {
    ok_ = scheduler_.installStackMaps(physical, semantic) == SchedulerStatus::Ok &&
          scheduler_.registerMachine(machine_) == SchedulerStatus::Ok &&
          scheduler_.acquireProcessor(machine_, 1) == SchedulerStatus::Ok;
  }

  ~SchedulerKernel() {
    if (steady_active_)
      (void)endSteady();
    if (ok_)
      (void)scheduler_.releaseProcessor(machine_);
  }

  bool ok() const { return ok_; }

  struct Observation final {
    std::vector<double> operation_ns;
    std::uint64_t first_selections = 0;
    std::uint64_t second_selections = 0;
    SchedulerStats before;
    SchedulerStats after;
  };

  struct BlockingObservation final {
    double wall_ns = 0.0;
    std::int64_t outcome = 0;
    SchedulerStats before;
    SchedulerStats after;
  };

  double calibrateAdapter(std::uint64_t rounds) {
    Task noop;
    noop.operation = Operation::Noop;
    const auto started = std::chrono::steady_clock::now();
    if (!execute(scheduler_, machine_, noop)) {
      ok_ = false;
      return 0.0;
    }
    return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - started)
               .count() /
           static_cast<double>(rounds);
  }

  std::int64_t run(std::uint64_t rounds, std::array<void *, 8> &roots,
                   Observation *observation = nullptr) {
    if (!ok_)
      return 0;
    Task kernel;
    kernel.operation = Operation::Kernel;
    kernel.input = static_cast<std::int64_t>(rounds);
    if (observation != nullptr) {
      observation->before = scheduler_.stats();
      kernel.operation_ns = &observation->operation_ns;
    }
    if (!execute(scheduler_, machine_, kernel)) {
      ok_ = false;
      return 0;
    }
    roots[1] = nullptr;
    roots[2] = nullptr;
    if (observation != nullptr) {
      observation->after = scheduler_.stats();
      observation->first_selections = kernel.first_selections;
      observation->second_selections = kernel.second_selections;
    }
    return kernel.output;
  }

  bool beginSteady(Operation operation) {
    if (!ok_ || steady_active_ ||
        (operation != Operation::SteadyYield && operation != Operation::SteadyChannel))
      return false;
    steady_stop_.store(false, std::memory_order_release);
    steady_task_.operation = operation;
    steady_task_.input = 1;
    steady_task_.output = 0;
    steady_task_.scheduler = &scheduler_;
    steady_task_.stop = &steady_stop_;
    if (scheduler_.spawn(taskEntry, &steady_task_, steady_goroutine_, 1) !=
        SchedulerStatus::Ok) {
      ok_ = false;
      return false;
    }
    steady_active_ = true;
    return true;
  }

  std::int64_t runSteadyYields(std::uint64_t rounds) {
    if (!steady_active_ || steady_task_.operation != Operation::SteadyYield)
      return -1;
    for (std::uint64_t index = 0; index < rounds; ++index) {
      if (!runOne(scheduler_, machine_, GoroutineStopReason::Yielded)) {
        ok_ = false;
        return -1;
      }
    }
    const auto modulus = UINT64_C(1000000007);
    const auto second = rounds + 1;
    const auto product = rounds % 2 == 0
                             ? (rounds / 2) % modulus * (second % modulus)
                             : (rounds % modulus) * ((second / 2) % modulus);
    return static_cast<std::int64_t>(product % modulus);
  }

  std::int64_t runSteadyChannel(std::uint64_t rounds) {
    if (!steady_active_ || steady_task_.operation != Operation::SteadyChannel)
      return -1;
    steady_task_.input = static_cast<std::int64_t>(rounds);
    if (!runOne(scheduler_, machine_, GoroutineStopReason::Yielded)) {
      ok_ = false;
      return -1;
    }
    return steady_task_.output;
  }

  bool endSteady() {
    if (!steady_active_)
      return ok_;
    steady_stop_.store(true, std::memory_order_release);
    const bool finished = runOne(scheduler_, machine_, GoroutineStopReason::Finished);
    steady_active_ = false;
    ok_ = ok_ && finished && steady_task_.output >= 0 &&
          scheduler_.validate() == SchedulerStatus::Ok;
    return ok_;
  }

  bool runBlockingDiagnostic(std::array<void *, 8> &roots,
                             BlockingObservation &observation) {
    observation.before = scheduler_.stats();
    const auto started = std::chrono::steady_clock::now();
    Task make_first;
    make_first.operation = Operation::Make;
    make_first.input = 1;
    Task make_second;
    make_second.operation = Operation::Make;
    make_second.input = 1;
    if (!execute(scheduler_, machine_, make_first) ||
        !execute(scheduler_, machine_, make_second)) {
      ok_ = false;
      return false;
    }
    roots[1] = make_first.channel;
    roots[2] = make_second.channel;
    Task blocked;
    blocked.operation = Operation::Select;
    blocked.first = make_first.channel;
    blocked.second = make_second.channel;
    if (!execute(scheduler_, machine_, blocked, GoroutineStopReason::Parked)) {
      ok_ = false;
      return false;
    }
    Task wake;
    wake.operation = Operation::Send;
    wake.first = make_first.channel;
    wake.input = 73;
    if (!execute(scheduler_, machine_, wake) ||
        !runOne(scheduler_, machine_, GoroutineStopReason::Finished)) {
      ok_ = false;
      return false;
    }
    observation.wall_ns = std::chrono::duration<double, std::nano>(
                              std::chrono::steady_clock::now() - started)
                              .count();
    observation.outcome = blocked.output;
    roots[1] = nullptr;
    roots[2] = nullptr;
    const bool valid = observation.outcome == 220 &&
                       scheduler_.validate() == SchedulerStatus::Ok;
    observation.after = scheduler_.stats();
    return valid;
  }

private:
  static SchedulerConfig configuration() {
    SchedulerConfig config;
    config.processor_count = 2;
    config.local_queue_capacity = 4;
    config.selection_seed = UINT64_C(0x10c0a5e);
    return config;
  }

  Scheduler scheduler_;
  std::uint64_t machine_ = 0;
  bool ok_ = false;
  Task steady_task_;
  std::atomic<bool> steady_stop_{false};
  std::uint64_t steady_goroutine_ = 0;
  bool steady_active_ = false;
};

bool initializeBytes(Runtime &runtime, const std::byte *physical_bytes,
                     std::size_t physical_size, const std::byte *semantic_bytes,
                     std::size_t semantic_size, LLVMStackMap &physical,
                     SemanticStackMap &semantic, std::array<void *, 8> &roots,
                     StartupPhases *phases = nullptr) {
  std::string error;
  const auto parse_started = phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  if (physical_bytes == nullptr || physical_size == 0 || semantic_bytes == nullptr ||
      semantic_size == 0 ||
      lions::runtime::parseLLVMStackMap(physical_bytes, physical_size, physical, error) !=
          lions::runtime::MemoryStatus::Ok ||
      lions::runtime::parseSemanticStackMap(semantic_bytes, semantic_size, semantic, error) !=
          lions::runtime::MemoryStatus::Ok)
    return false;
  if (phases != nullptr)
    phases->metadata_parse_ns = elapsedNanos(parse_started);
  const auto patch_started = phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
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
    return false;
  for (std::size_t index = 0; index < physical.functions.size(); ++index)
    physical.functions[index].address = functions[index];
  if (phases != nullptr)
    phases->address_patch_ns = elapsedNanos(patch_started);

  const auto register_started =
      phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  benchmark_root_range.begin = roots.data();
  benchmark_root_range.bytes = sizeof(roots);
  benchmark_root_range.pointer_bitmap = benchmark_root_bitmap.data();
  benchmark_root_range.pointer_bitmap_bytes = benchmark_root_bitmap.size();
  benchmark_module.module_name = "book11.core-benchmark-driver";
  benchmark_module.roots = &benchmark_root_range;
  benchmark_module.root_count = 1;
  const bool registered = runtime.registerModule(benchmark_module) == abi::Status::Ok;
  if (phases != nullptr)
    phases->module_register_ns = elapsedNanos(register_started);
  return registered;
}

bool initializeExternal(Runtime &runtime, const char *physical_path, const char *semantic_path,
                        LLVMStackMap &physical, SemanticStackMap &semantic,
                        std::array<void *, 8> &roots, StartupPhases *phases = nullptr) {
  const auto acquire_started =
      phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  const std::vector<std::byte> physical_bytes = readBytes(physical_path);
  const std::vector<std::byte> semantic_bytes = readBytes(semantic_path);
  if (phases != nullptr)
    phases->metadata_acquire_ns = elapsedNanos(acquire_started);
  return initializeBytes(runtime, physical_bytes.data(), physical_bytes.size(),
                         semantic_bytes.data(), semantic_bytes.size(), physical, semantic, roots,
                         phases);
}

bool initializeEmbedded(Runtime &runtime, LLVMStackMap &physical, SemanticStackMap &semantic,
                        std::array<void *, 8> &roots, StartupPhases *phases = nullptr) {
  const auto acquire_started =
      phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  lions::runtime::EmbeddedStackMapBytes embedded;
  std::string error;
  const bool viewed = lions::runtime::embeddedStackMapBytes(embedded, error) ==
                      lions::runtime::MemoryStatus::Ok;
  if (phases != nullptr)
    phases->metadata_acquire_ns = elapsedNanos(acquire_started);
  return viewed && initializeBytes(runtime, embedded.physical, embedded.physical_size,
                                   embedded.semantic, embedded.semantic_size, physical, semantic,
                                   roots, phases);
}

const char *benchmarkName(std::string_view family) {
  if (family == "slice")
    return "BenchmarkBook11Slice";
  if (family == "map")
    return "BenchmarkBook11Map";
  if (family == "gc")
    return "BenchmarkBook11GC";
  if (family == "scheduler")
    return "BenchmarkBook11Scheduler";
  return nullptr;
}

bool parseIterations(const char *text, std::uint64_t &value) {
  char *end = nullptr;
  const unsigned long long parsed = std::strtoull(text, &end, 10);
  if (text == end || *end != '\0' || parsed == 0 || parsed > 1000000ULL)
    return false;
  value = static_cast<std::uint64_t>(parsed);
  return true;
}

int runCorrectness(Runtime &runtime, const LLVMStackMap &physical,
                   const SemanticStackMap &semantic, std::array<void *, 8> &roots,
                   StartupPhases *phases = nullptr) {
  const auto slice_started = phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  const std::int64_t slice = sliceWork(64);
  if (phases != nullptr)
    phases->slice_ns = elapsedNanos(slice_started);
  const auto map_started = phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  const std::int64_t map = mapWork(64);
  if (phases != nullptr)
    phases->map_ns = elapsedNanos(map_started);
  bool gc_ok = true;
  const auto gc_started = phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  const std::int64_t gc = runGc(runtime, roots, gc_ok);
  if (phases != nullptr)
    phases->gc_ns = elapsedNanos(gc_started);
  const auto scheduler_init_started =
      phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  SchedulerKernel scheduler(physical, semantic);
  if (phases != nullptr)
    phases->scheduler_init_ns = elapsedNanos(scheduler_init_started);
  const auto scheduler_work_started =
      phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  const std::int64_t scheduled = scheduler.run(64, roots);
  if (phases != nullptr)
    phases->scheduler_work_ns = elapsedNanos(scheduler_work_started);
  const auto cleanup_started =
      phases != nullptr ? StartupClock::now() : StartupClock::time_point{};
  roots.fill(nullptr);
  const bool cleaned = collectUntilEmpty(runtime);
  if (phases != nullptr)
    phases->cleanup_ns = elapsedNanos(cleanup_started);
  if (!gc_ok || !scheduler.ok() || !cleaned || slice != kSliceChecksum ||
      map != kMapChecksum || gc != kGcChecksum || scheduled != kSchedulerChecksum)
    return 1;
  std::printf("CAPSULE %lld %lld %lld %lld\n", static_cast<long long>(slice),
              static_cast<long long>(map), static_cast<long long>(gc),
              static_cast<long long>(scheduled));
  return 0;
}

int runBenchmark(Runtime &runtime, const LLVMStackMap &physical,
                 const SemanticStackMap &semantic, std::array<void *, 8> &roots,
                 std::string_view family, std::uint64_t iterations) {
  const char *name = benchmarkName(family);
  if (name == nullptr)
    return 2;
  std::unique_ptr<SchedulerKernel> scheduler;
  if (family == "scheduler") {
    scheduler = std::make_unique<SchedulerKernel>(physical, semantic);
    if (!scheduler->ok())
      return 1;
  }
  if (!collectUntilEmpty(runtime))
    return 1;
  const auto allocations_before = runtime.allocationStats();
  const auto memory_before = runtime.memoryStats();
  const auto resources_before = resourceSnapshot();
  bool ok = true;
  std::int64_t checksum = 0;
  double adapter_calibration_ns = 0.0;
  std::vector<double> operation_ns;
  operation_ns.reserve(static_cast<std::size_t>(iterations));
  GcObservation gc_observation;
  SchedulerKernel::Observation scheduler_observation;
  SchedulerKernel::BlockingObservation blocking_observation;
  if (family == "scheduler")
    adapter_calibration_ns = scheduler->calibrateAdapter(iterations);
  const auto started = std::chrono::steady_clock::now();
  if (family == "slice") {
    for (std::uint64_t index = 0; index < iterations; ++index) {
      const auto operation_started = std::chrono::steady_clock::now();
      checksum = (checksum * 31 + sliceWork(64)) % 1000000007;
      operation_ns.push_back(std::chrono::duration<double, std::nano>(
                                 std::chrono::steady_clock::now() - operation_started)
                                 .count());
    }
  } else if (family == "map") {
    for (std::uint64_t index = 0; index < iterations; ++index) {
      const auto operation_started = std::chrono::steady_clock::now();
      checksum = (checksum * 31 + mapWork(64)) % 1000000007;
      operation_ns.push_back(std::chrono::duration<double, std::nano>(
                                 std::chrono::steady_clock::now() - operation_started)
                                 .count());
    }
  } else if (family == "gc") {
    for (std::uint64_t index = 0; index < iterations; ++index) {
      const auto operation_started = std::chrono::steady_clock::now();
      checksum = (checksum * 31 + runGc(runtime, roots, ok, &gc_observation)) % 1000000007;
      operation_ns.push_back(std::chrono::duration<double, std::nano>(
                                 std::chrono::steady_clock::now() - operation_started)
                                 .count());
    }
  } else {
    checksum = scheduler->run(iterations, roots, &scheduler_observation);
    operation_ns = scheduler_observation.operation_ns;
    ok = scheduler->ok();
  }
  const auto completed = std::chrono::steady_clock::now();
  const auto resources_after = resourceSnapshot();
  const auto allocations_after = runtime.allocationStats();
  const auto memory_after = runtime.memoryStats();
  if (family == "scheduler" &&
      !scheduler->runBlockingDiagnostic(roots, blocking_observation))
    ok = false;
  benchmark_sink = checksum;
  roots.fill(nullptr);
  if (!ok || operation_ns.size() != iterations || !collectUntilEmpty(runtime))
    return 1;

  const double elapsed_ns =
      std::chrono::duration<double, std::nano>(completed - started).count();
  const double denominator = static_cast<double>(iterations);
  const double bytes_per_operation = static_cast<double>(
      allocations_after.allocated_bytes - allocations_before.allocated_bytes) / denominator;
  const double allocations_per_operation = static_cast<double>(
      allocations_after.allocation_count - allocations_before.allocation_count) / denominator;
  const double cpu_ns_per_operation =
      (resources_after.cpu_ns - resources_before.cpu_ns) / denominator;
  std::printf(
      "%s %llu %.9f ns/op %.9f B/op %.9f allocs/op %.9f cpu-ns/op %.9f max-rss-B "
      "%.9f op-p50-ns %.9f op-p95-ns %.9f op-p99-ns %.9f op-max-ns",
      name, static_cast<unsigned long long>(iterations), elapsed_ns / denominator,
      bytes_per_operation, allocations_per_operation, cpu_ns_per_operation,
      resources_after.max_rss_bytes, percentile(operation_ns, 0.50),
      percentile(operation_ns, 0.95), percentile(operation_ns, 0.99),
      *std::max_element(operation_ns.begin(), operation_ns.end()));
  if (family == "gc") {
    const auto counter_delta = [denominator](std::uint64_t after, std::uint64_t before) {
      return static_cast<double>(after - before) / denominator;
    };
    double collection_total_ns = 0.0;
    for (double value : gc_observation.forced_collection_ns)
      collection_total_ns += value;
    std::printf(
        " %.9f forced-gc-count/op %.9f forced-gc-wall-ns/op %.9f forced-gc-p50-ns "
        "%.9f forced-gc-p95-ns %.9f forced-gc-p99-ns %.9f forced-gc-max-ns "
        "%.9f deep-ns/op %.9f churn-ns/op %.9f dense-ns/op %.9f large-ns/op "
        "%.9f cleanup-ns/op %.9f provider-collections/op %.9f provider-reclaimed-objects/op "
        "%.9f provider-reclaimed-B/op %.9f provider-scanned-objects/op "
        "%.9f provider-pause-total-ns/op %.9f provider-pause-p50-ns "
        "%.9f provider-pause-p95-ns %.9f provider-pause-p99-ns "
        "%.9f provider-pause-max-ns %.9f heap-live-peak-B %.9f heap-committed-peak-B",
        static_cast<double>(gc_observation.forced_collection_ns.size()) / denominator,
        collection_total_ns / denominator, percentile(gc_observation.forced_collection_ns, 0.50),
        percentile(gc_observation.forced_collection_ns, 0.95),
        percentile(gc_observation.forced_collection_ns, 0.99),
        *std::max_element(gc_observation.forced_collection_ns.begin(),
                          gc_observation.forced_collection_ns.end()),
        gc_observation.deep_ns / denominator, gc_observation.churn_ns / denominator,
        gc_observation.dense_ns / denominator, gc_observation.large_ns / denominator,
        gc_observation.cleanup_ns / denominator,
        counter_delta(memory_after.collections, memory_before.collections),
        counter_delta(memory_after.reclaimed_objects, memory_before.reclaimed_objects),
        counter_delta(memory_after.reclaimed_bytes, memory_before.reclaimed_bytes),
        counter_delta(memory_after.scanned_objects, memory_before.scanned_objects),
        collection_total_ns / denominator, percentile(gc_observation.forced_collection_ns, 0.50),
        percentile(gc_observation.forced_collection_ns, 0.95),
        percentile(gc_observation.forced_collection_ns, 0.99),
        *std::max_element(gc_observation.forced_collection_ns.begin(),
                          gc_observation.forced_collection_ns.end()),
        static_cast<double>(gc_observation.peak_live_bytes),
        static_cast<double>(gc_observation.peak_committed_bytes));
  } else if (family == "scheduler") {
    const auto delta = [denominator](std::uint64_t after, std::uint64_t before) {
      return static_cast<double>(after - before) / denominator;
    };
    const double first = static_cast<double>(scheduler_observation.first_selections);
    const double second = static_cast<double>(scheduler_observation.second_selections);
    std::printf(
        " %.9f operations/s %.9f adapter-calibration-ns/op %.9f select-first/op "
        "%.9f select-second/op %.9f fairness-imbalance %.9f scheduler-spawns/op "
        "%.9f scheduler-dispatches/op %.9f scheduler-parks/op %.9f scheduler-wakes/op "
        "%.9f scheduler-cancels/op %.9f scheduler-local-enqueues/op "
        "%.9f scheduler-global-enqueues/op %.9f scheduler-runnext-enqueues/op "
        "%.9f blocked-select-wall-ns %.9f blocked-select-outcome "
        "%.9f blocking-provider-parks %.9f blocking-provider-wakes "
        "%.9f blocking-provider-consumed %.9f blocking-provider-cancels "
        "%.9f blocking-provider-rejected-transitions",
        denominator * 1.0e9 / elapsed_ns, adapter_calibration_ns, first / denominator,
        second / denominator, std::abs(first - second) / denominator,
        delta(scheduler_observation.after.goroutines_created,
              scheduler_observation.before.goroutines_created),
        delta(scheduler_observation.after.dispatches, scheduler_observation.before.dispatches),
        delta(scheduler_observation.after.parks, scheduler_observation.before.parks),
        delta(scheduler_observation.after.wait_nodes_woken,
              scheduler_observation.before.wait_nodes_woken),
        delta(scheduler_observation.after.wait_nodes_cancelled,
              scheduler_observation.before.wait_nodes_cancelled),
        delta(scheduler_observation.after.local_enqueues,
              scheduler_observation.before.local_enqueues),
        delta(scheduler_observation.after.global_enqueues,
              scheduler_observation.before.global_enqueues),
        delta(scheduler_observation.after.runnext_enqueues,
              scheduler_observation.before.runnext_enqueues),
        blocking_observation.wall_ns, static_cast<double>(blocking_observation.outcome),
        static_cast<double>(blocking_observation.after.parks -
                            blocking_observation.before.parks),
        static_cast<double>(blocking_observation.after.wait_nodes_woken -
                            blocking_observation.before.wait_nodes_woken),
        static_cast<double>(blocking_observation.after.wait_nodes_consumed -
                            blocking_observation.before.wait_nodes_consumed),
        static_cast<double>(blocking_observation.after.wait_nodes_cancelled -
                            blocking_observation.before.wait_nodes_cancelled),
        static_cast<double>(blocking_observation.after.rejected_wait_transitions -
                            blocking_observation.before.rejected_wait_transitions));
  }
  std::printf("\n");
  std::printf("SINK %lld\n", static_cast<long long>(benchmark_sink));
  return 0;
}

std::uint64_t currentRssBytes() {
  std::ifstream stream("/proc/self/statm");
  std::uint64_t virtual_pages = 0;
  std::uint64_t resident_pages = 0;
  if (!(stream >> virtual_pages >> resident_pages))
    return 0;
  const long page_bytes = sysconf(_SC_PAGESIZE);
  return page_bytes > 0 ? resident_pages * static_cast<std::uint64_t>(page_bytes) : 0;
}

std::int64_t triangularChecksum(std::uint64_t rounds) {
  const auto modulus = UINT64_C(1000000007);
  const auto first = rounds;
  const auto second = rounds + 1;
  const auto product = first % 2 == 0 ? (first / 2) % modulus * (second % modulus)
                                          : (first % modulus) * ((second / 2) % modulus);
  return static_cast<std::int64_t>(product % modulus);
}

std::int64_t channelChecksum(std::uint64_t rounds) {
  std::int64_t checksum = 0;
  for (std::uint64_t index = 0; index < rounds; ++index) {
    const std::int64_t value = static_cast<std::int64_t>(index) + 11;
    const std::int64_t selected = index % 2 == 0 ? value * 3 + 1 : value * 5 + 2;
    checksum = (checksum +
                (static_cast<std::int64_t>(index + 1) * selected) % 1000000007) %
               1000000007;
  }
  return checksum;
}

bool steadyBatch(Runtime &runtime, std::array<void *, 8> &roots,
                 SchedulerKernel *scheduler, std::string_view family,
                 std::uint64_t rounds, std::int64_t &checksum) {
  checksum = 0;
  bool ok = true;
  if (family == "slice") {
    for (std::uint64_t index = 0; index < rounds; ++index) {
      const std::int64_t value = sliceWork(64);
      if (value != kSliceChecksum)
        ok = false;
      checksum = (checksum * 31 + value) % 1000000007;
    }
  } else if (family == "map") {
    for (std::uint64_t index = 0; index < rounds; ++index) {
      const std::int64_t value = mapWork(64);
      if (value != kMapChecksum)
        ok = false;
      checksum = (checksum * 31 + value) % 1000000007;
    }
  } else if (family == "gc") {
    for (std::uint64_t index = 0; index < rounds; ++index) {
      const std::int64_t value = runGc(runtime, roots, ok);
      if (value != kGcChecksum)
        ok = false;
      checksum = (checksum * 31 + value) % 1000000007;
    }
  } else if (family == "scheduler") {
    if (scheduler == nullptr)
      return false;
    checksum = scheduler->runSteadyYields(rounds);
    ok = scheduler->ok() && checksum == triangularChecksum(rounds);
  } else if (family == "channel") {
    if (scheduler == nullptr)
      return false;
    checksum = scheduler->runSteadyChannel(rounds);
    ok = scheduler->ok() && checksum == channelChecksum(rounds);
  } else {
    return false;
  }
  return ok;
}

template <typename T>
void printJsonArray(const char *name, const std::vector<T> &values) {
  std::printf("\"%s\":[", name);
  for (std::size_t index = 0; index < values.size(); ++index) {
    if (index != 0)
      std::printf(",");
    std::printf("%llu", static_cast<unsigned long long>(values[index]));
  }
  std::printf("]");
}

int runSteady(Runtime &runtime, const LLVMStackMap &physical,
              const SemanticStackMap &semantic, std::array<void *, 8> &roots,
              std::string_view family, std::uint64_t duration_seconds,
              std::uint64_t minimum_windows) {
  if (family != "scheduler" && family != "channel" && family != "map" &&
      family != "slice" && family != "gc")
    return 2;
  if (!collectUntilEmpty(runtime))
    return 1;
  std::unique_ptr<SchedulerKernel> scheduler;
  if (family == "scheduler" || family == "channel") {
    scheduler = std::make_unique<SchedulerKernel>(physical, semantic);
    const Operation operation = family == "scheduler" ? Operation::SteadyYield
                                                        : Operation::SteadyChannel;
    if (!scheduler->ok() || !scheduler->beginSteady(operation))
      return 1;
  }

  constexpr std::uint64_t target_window_ns = UINT64_C(10000000);
  constexpr std::uint64_t maximum_batch = UINT64_C(8192);
  std::uint64_t batch = 1;
  for (std::uint32_t calibration = 0; calibration < 8; ++calibration) {
    std::int64_t warmup_checksum = 0;
    const auto calibration_started = std::chrono::steady_clock::now();
    if (!steadyBatch(runtime, roots, scheduler.get(), family, batch, warmup_checksum))
      return 1;
    const auto calibration_ns = static_cast<std::uint64_t>(std::max<std::int64_t>(
        1, std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now() - calibration_started)
               .count()));
    if ((calibration_ns >= target_window_ns / 2 &&
         calibration_ns <= target_window_ns * 2) ||
        batch == maximum_batch)
      break;
    const std::uint64_t scaled = static_cast<std::uint64_t>(
        static_cast<long double>(batch) * static_cast<long double>(target_window_ns) /
        static_cast<long double>(calibration_ns));
    batch = std::max<std::uint64_t>(1, std::min<std::uint64_t>(maximum_batch, scaled));
  }
  roots.fill(nullptr);
  if ((family == "slice" || family == "map") && !collectUntilEmpty(runtime))
    return 1;

  std::vector<std::uint64_t> window_elapsed_ns;
  std::vector<std::uint64_t> window_operations;
  std::vector<std::uint64_t> window_end_ns;
  std::vector<std::uint64_t> rss_samples;
  std::vector<std::uint64_t> live_heap_samples;
  window_elapsed_ns.reserve(200000);
  window_operations.reserve(200000);
  window_end_ns.reserve(200000);
  rss_samples.reserve(static_cast<std::size_t>(duration_seconds * 10 + 4));
  live_heap_samples.reserve(static_cast<std::size_t>(duration_seconds * 10 + 4));

  rss_samples.push_back(currentRssBytes());
  live_heap_samples.push_back(runtime.allocationStats().live_bytes);
  const ResourceSnapshot resources_before = resourceSnapshot();
  const auto started = std::chrono::steady_clock::now();
  const auto requested_deadline = started + std::chrono::seconds(duration_seconds);
  auto maintenance_deadline = started + std::chrono::milliseconds(100);
  std::uint64_t operations = 0;
  std::uint64_t oracle_failures = 0;
  std::int64_t rolling_checksum = 0;
  while (std::chrono::steady_clock::now() < requested_deadline ||
         window_elapsed_ns.size() < minimum_windows) {
    std::int64_t checksum = 0;
    const auto window_started = std::chrono::steady_clock::now();
    if (!steadyBatch(runtime, roots, scheduler.get(), family, batch, checksum))
      ++oracle_failures;
    const auto window_stopped = std::chrono::steady_clock::now();
    const auto elapsed = static_cast<std::uint64_t>(std::max<std::int64_t>(
        1, std::chrono::duration_cast<std::chrono::nanoseconds>(window_stopped - window_started)
               .count()));
    window_elapsed_ns.push_back(elapsed);
    window_operations.push_back(batch);
    window_end_ns.push_back(static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(window_stopped - started).count()));
    operations += batch;
    rolling_checksum = (rolling_checksum * 1009 + checksum) % 1000000007;
    if (window_stopped >= maintenance_deadline) {
      roots.fill(nullptr);
      if ((family == "slice" || family == "map") && !collectUntilEmpty(runtime))
        ++oracle_failures;
      rss_samples.push_back(currentRssBytes());
      live_heap_samples.push_back(runtime.allocationStats().live_bytes);
      do {
        maintenance_deadline += std::chrono::milliseconds(100);
      } while (maintenance_deadline <= window_stopped);
    }
  }
  if (scheduler != nullptr && !scheduler->endSteady())
    ++oracle_failures;
  roots.fill(nullptr);
  if (!collectUntilEmpty(runtime))
    ++oracle_failures;
  const auto completed = std::chrono::steady_clock::now();
  rss_samples.push_back(currentRssBytes());
  live_heap_samples.push_back(runtime.allocationStats().live_bytes);
  const ResourceSnapshot resources_after = resourceSnapshot();
  const auto elapsed_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(completed - started).count());
  benchmark_sink = rolling_checksum;

  std::printf("{");
  std::printf("\"schema_id\":\"lions.performance.book-12-steady-runtime-observation.v1\",");
  std::printf("\"implementation\":\"lions\",\"family\":\"%.*s\",",
              static_cast<int>(family.size()), family.data());
  std::printf("\"duration_requested_seconds\":%llu,\"elapsed_ns\":%llu,",
              static_cast<unsigned long long>(duration_seconds),
              static_cast<unsigned long long>(elapsed_ns));
  std::printf("\"minimum_windows\":%llu,\"window_count\":%llu,",
              static_cast<unsigned long long>(minimum_windows),
              static_cast<unsigned long long>(window_elapsed_ns.size()));
  std::printf("\"batch_size\":%llu,\"operations\":%llu,",
              static_cast<unsigned long long>(batch),
              static_cast<unsigned long long>(operations));
  std::printf("\"oracle_failures\":%llu,\"rolling_checksum\":%lld,",
              static_cast<unsigned long long>(oracle_failures),
              static_cast<long long>(rolling_checksum));
  std::printf("\"cpu_ns\":%.0f,", resources_after.cpu_ns - resources_before.cpu_ns);
  printJsonArray("window_elapsed_ns", window_elapsed_ns);
  std::printf(",");
  printJsonArray("window_operations", window_operations);
  std::printf(",");
  printJsonArray("window_end_ns", window_end_ns);
  std::printf(",");
  printJsonArray("rss_samples_bytes", rss_samples);
  std::printf(",");
  printJsonArray("live_heap_samples_bytes", live_heap_samples);
  std::printf("}\n");
  return oracle_failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char **argv) {
  const bool embedded = argc >= 2 &&
                        (std::string_view(argv[1]) == "correctness" ||
                         std::string_view(argv[1]) == "benchmark" ||
                         std::string_view(argv[1]) == "steady" ||
                         std::string_view(argv[1]) == "startup-phases");
  const int command_index = embedded ? 1 : 3;
  if ((!embedded && argc < 4) || (embedded && argc < 2)) {
    std::fprintf(stderr,
                 "usage: book11-core-benchmark [<physical-stackmap> <semantic-stackmap>] "
                 "correctness | startup-phases | benchmark FAMILY ITERATIONS | "
                 "steady FAMILY SECONDS MIN_WINDOWS\n");
    return 2;
  }
  StartupPhases phases;
  const bool profile = std::string_view(argv[command_index]) == "startup-phases";
  const auto runtime_started = profile ? StartupClock::now() : StartupClock::time_point{};
  Runtime &runtime = abi::defaultRuntime();
  if (profile)
    phases.runtime_init_ns = elapsedNanos(runtime_started);
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::array<void *, 8> roots{};
  if (!(embedded ? initializeEmbedded(runtime, physical, semantic, roots,
                                      profile ? &phases : nullptr)
                 : initializeExternal(runtime, argv[1], argv[2], physical, semantic, roots,
                                      profile ? &phases : nullptr)))
    return 3;
  const std::string_view command(argv[command_index]);
  if (command == "correctness" && argc == command_index + 1)
    return runCorrectness(runtime, physical, semantic, roots);
  if (command == "startup-phases" && argc == command_index + 1) {
    const int status = runCorrectness(runtime, physical, semantic, roots, &phases);
    if (status == 0) {
      std::printf(
          "STARTUP_PHASE runtime-init-ns=%llu metadata-acquire-ns=%llu "
          "metadata-parse-ns=%llu address-patch-ns=%llu module-register-ns=%llu "
          "slice-ns=%llu map-ns=%llu gc-ns=%llu scheduler-init-ns=%llu "
          "scheduler-work-ns=%llu cleanup-ns=%llu\n",
          static_cast<unsigned long long>(phases.runtime_init_ns),
          static_cast<unsigned long long>(phases.metadata_acquire_ns),
          static_cast<unsigned long long>(phases.metadata_parse_ns),
          static_cast<unsigned long long>(phases.address_patch_ns),
          static_cast<unsigned long long>(phases.module_register_ns),
          static_cast<unsigned long long>(phases.slice_ns),
          static_cast<unsigned long long>(phases.map_ns),
          static_cast<unsigned long long>(phases.gc_ns),
          static_cast<unsigned long long>(phases.scheduler_init_ns),
          static_cast<unsigned long long>(phases.scheduler_work_ns),
          static_cast<unsigned long long>(phases.cleanup_ns));
    }
    return status;
  }
  if (command == "benchmark" && argc == command_index + 3) {
    std::uint64_t iterations = 0;
    if (!parseIterations(argv[command_index + 2], iterations))
      return 2;
    return runBenchmark(runtime, physical, semantic, roots, argv[command_index + 1], iterations);
  }
  if (command == "steady" && argc == command_index + 4) {
    std::uint64_t duration_seconds = 0;
    std::uint64_t minimum_windows = 0;
    if (!parseIterations(argv[command_index + 2], duration_seconds) ||
        duration_seconds > 3600 ||
        !parseIterations(argv[command_index + 3], minimum_windows))
      return 2;
    return runSteady(runtime, physical, semantic, roots, argv[command_index + 1],
                     duration_seconds, minimum_windows);
  }
  return 2;
}
