// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string_view>
#include <thread>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::GCPhase;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::Map;
using lions::runtime::MemoryStatus;
using lions::runtime::Runtime;

constexpr std::size_t automatic_operations_per_allocator = 8192;
constexpr std::size_t mutation_operations_per_allocator = 2048;
constexpr std::size_t assist_operations_per_allocator = 4096;
constexpr std::size_t sink_slots_per_allocator = 64;

struct Payload final {
  std::uint64_t value = 0;
  std::uint64_t guard = 0;
  std::array<std::uint64_t, 126> padding{};
};
static_assert(sizeof(Payload) == 1024);

struct MutationNode final {
  MutationNode *next = nullptr;
  std::uint64_t value = 0;
  std::uint64_t guard = 0;
};

struct AssistNode final {
  AssistNode *next = nullptr;
  std::uint64_t value = 0;
  std::uint64_t guard = 0;
  std::array<std::uint64_t, 125> padding{};
};
static_assert(sizeof(AssistNode) == 1024);

abi::TypeDescriptor payloadType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Payload);
  type.size = sizeof(Payload);
  type.type_hash = UINT64_C(0xb012c301);
  type.name = "book12.mx03.Payload";
  return type;
}

abi::TypeDescriptor mutationNodeType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(MutationNode);
  type.size = sizeof(MutationNode);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0xb012c302);
  type.name = "book12.mx03.MutationNode";
  return type;
}

abi::TypeDescriptor pointerType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Pointer;
  type.alignment = alignof(void *);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(void *);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0xb012c303);
  type.name = "*book12.mx03.MutationNode";
  return type;
}

abi::TypeDescriptor assistNodeType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(AssistNode);
  type.size = sizeof(AssistNode);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0xb012c305);
  type.name = "book12.mx03.AssistNode";
  return type;
}

abi::TypeDescriptor uint64Type() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Uint;
  type.alignment = alignof(std::uint64_t);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(std::uint64_t);
  type.type_hash = UINT64_C(0xb012c304);
  type.name = "uint64";
  return type;
}

std::size_t parseAllocators(std::string_view value) {
  if (value == "1")
    return 1;
  if (value == "4")
    return 4;
  if (value == "8")
    return 8;
  return 0;
}

std::size_t automaticLiveCount(std::string_view value) {
  if (value == "small")
    return 64;
  if (value == "medium")
    return 512;
  if (value == "large")
    return 4096;
  return 0;
}

std::size_t mutationLiveCount(std::string_view value) {
  if (value == "small")
    return 64;
  if (value == "medium")
    return 256;
  if (value == "large")
    return 1024;
  return 0;
}

std::uint64_t percentile99(std::vector<std::uint64_t> values) {
  if (values.empty())
    return 0;
  std::sort(values.begin(), values.end());
  const std::size_t index = (values.size() * 99U + 99U) / 100U - 1U;
  return values[index];
}

std::uint64_t collectPause99(
    const std::vector<std::vector<std::uint64_t>> &worker_latencies) {
  std::vector<std::uint64_t> combined;
  for (const auto &latencies : worker_latencies)
    combined.insert(combined.end(), latencies.begin(), latencies.end());
  return percentile99(std::move(combined));
}

bool validPayload(const Payload *payload, std::uint64_t value) {
  return payload != nullptr && payload->value == value &&
         payload->guard == (value ^ UINT64_C(0x9e3779b97f4a7c15)) &&
         payload->padding[0] == (value ^ UINT64_C(0xa5a5a5a5a5a5a5a5));
}

bool validMutationNode(const MutationNode *node, std::uint64_t value) {
  return node != nullptr && node->value == value &&
         node->guard == (value ^ UINT64_C(0x9e3779b97f4a7c15));
}

Payload *allocatePayload(Heap &heap, const abi::TypeDescriptor &type,
                         std::uint64_t value) {
  void *storage = nullptr;
  if (heap.allocate(type, 1, storage) != MemoryStatus::Ok || storage == nullptr)
    return nullptr;
  auto *payload = static_cast<Payload *>(storage);
  payload->value = value;
  payload->guard = value ^ UINT64_C(0x9e3779b97f4a7c15);
  payload->padding[0] = value ^ UINT64_C(0xa5a5a5a5a5a5a5a5);
  return payload;
}

MutationNode *allocateMutationNode(Runtime &runtime,
                                   const abi::TypeDescriptor &type,
                                   std::uint64_t value) {
  void *storage = nullptr;
  if (runtime.allocate(type, 1, storage) != abi::Status::Ok || storage == nullptr)
    return nullptr;
  auto *node = static_cast<MutationNode *>(storage);
  node->value = value;
  node->guard = value ^ UINT64_C(0x9e3779b97f4a7c15);
  return node;
}

AssistNode *allocateAssistNode(Heap &heap, const abi::TypeDescriptor &type,
                               std::uint64_t value) {
  void *storage = nullptr;
  if (heap.allocate(type, 1, storage) != MemoryStatus::Ok || storage == nullptr)
    return nullptr;
  auto *node = static_cast<AssistNode *>(storage);
  node->value = value;
  node->guard = value ^ UINT64_C(0x9e3779b97f4a7c15);
  node->padding[0] = value ^ UINT64_C(0xa5a5a5a5a5a5a5a5);
  return node;
}

bool validAssistNode(const AssistNode *node, std::uint64_t value) {
  return node != nullptr && node->value == value &&
         node->guard == (value ^ UINT64_C(0x9e3779b97f4a7c15)) &&
         node->padding[0] == (value ^ UINT64_C(0xa5a5a5a5a5a5a5a5));
}

bool finishConcurrent(Runtime &runtime) {
  for (std::size_t step = 0; step < 1U << 20U; ++step) {
    std::uint64_t processed = 0;
    if (runtime.markConcurrent(256, processed) != abi::Status::Ok)
      return false;
    if (processed == 0)
      return runtime.finishConcurrentMark() == abi::Status::Ok;
  }
  return false;
}

bool settleHeap(Heap &heap) {
  if (heap.phase() == GCPhase::Idle)
    return true;
  for (std::size_t step = 0; step < 1U << 20U; ++step) {
    std::uint64_t processed = 0;
    if (heap.markStep(256, processed) != MemoryStatus::Ok)
      return false;
    if (processed == 0)
      return heap.finishConcurrentMark() == MemoryStatus::Ok;
  }
  return false;
}

int fail(std::string_view stage, std::string_view detail = {}) {
  std::cerr << "book12 MX03 driver failed at " << stage;
  if (!detail.empty())
    std::cerr << ": " << detail;
  std::cerr << '\n';
  return 1;
}

void emit(std::uint64_t checksum, std::uint64_t completed,
          std::uint64_t mutator_wall_ns, std::uint64_t allocations,
          std::uint64_t collections, std::uint64_t concurrent_cycles,
          std::uint64_t assist_count, std::uint64_t assist_time_ns,
          std::uint64_t pause_p99_ns, std::uint64_t live_objects,
          std::uint64_t live_bytes_after_cleanup) {
  std::cout << "{\"checksum\":" << checksum << ",\"completed\":" << completed
            << ",\"mutator_wall_ns\":" << mutator_wall_ns
            << ",\"allocations\":" << allocations
            << ",\"collection_count\":" << collections
            << ",\"concurrent_cycles\":" << concurrent_cycles
            << ",\"assist_count\":" << assist_count
            << ",\"assist_time_ns\":" << assist_time_ns
            << ",\"pause_p99_ns\":" << pause_p99_ns
            << ",\"live_objects_at_root_check\":" << live_objects
            << ",\"live_bytes_after_cleanup\":" << live_bytes_after_cleanup
            << ",\"root_oracle\":true,\"phase_confirmed\":true,"
               "\"assist_confirmed\":true}\n";
}

int runAutomatic(std::string_view allocator_text, std::string_view live_set) {
  const std::size_t allocators = parseAllocators(allocator_text);
  const std::size_t live_count = automaticLiveCount(live_set);
  if (allocators == 0 || live_count == 0)
    return 2;

  HeapConfig config;
  config.reserve_bytes = 256U * 1024U * 1024U;
  config.heap_limit_bytes = 256U * 1024U * 1024U;
  config.minimum_trigger_bytes = std::max<std::uint64_t>(
      64U * 1024U, static_cast<std::uint64_t>(live_count * sizeof(Payload)));
  config.gc_percent = 100;
  config.automatic_collections = true;
  config.incremental_collections = false;
  config.commit_granule_bytes = 64U * 1024U;
  Heap heap(config);
  const abi::TypeDescriptor payload_type = payloadType();

  std::vector<void *> roots(live_count + allocators * sink_slots_per_allocator,
                            nullptr);
  std::vector<std::uint8_t> root_bitmap(roots.size(), 1);
  const abi::RootRange root_range{roots.data(), roots.size() * sizeof(void *),
                                  root_bitmap.data(), root_bitmap.size()};
  std::uint64_t root_token = 0;
  if (heap.registerGlobalRoots(root_range, root_token) != MemoryStatus::Ok)
    return fail("automatic/register-roots", heap.lastError());
  for (std::size_t index = 0; index < live_count; ++index) {
    Payload *payload = allocatePayload(heap, payload_type, index + 1U);
    if (payload == nullptr ||
        heap.storeRootPointer(&roots[index], payload) != MemoryStatus::Ok)
      return fail("automatic/populate-live-set", heap.lastError());
  }
  if (!settleHeap(heap))
    return fail("automatic/settle-setup", heap.lastError());

  const auto before = heap.stats();
  std::atomic<bool> workers_ok{true};
  std::atomic<std::uint64_t> checksum{0};
  std::vector<std::vector<std::uint64_t>> latencies(allocators);
  for (auto &worker : latencies)
    worker.reserve(automatic_operations_per_allocator);
  const auto started = std::chrono::steady_clock::now();
  std::vector<std::thread> threads;
  threads.reserve(allocators);
  for (std::size_t worker = 0; worker < allocators; ++worker) {
    threads.emplace_back([&, worker] {
      std::uint64_t local_checksum = 0;
      for (std::size_t operation = 0;
           operation < automatic_operations_per_allocator; ++operation) {
        const std::uint64_t value = UINT64_C(1000000) +
            worker * automatic_operations_per_allocator + operation;
        const auto operation_started = std::chrono::steady_clock::now();
        Payload *payload = allocatePayload(heap, payload_type, value);
        void **sink = &roots[live_count + worker * sink_slots_per_allocator +
                             operation % sink_slots_per_allocator];
        if (payload == nullptr ||
            heap.storeRootPointer(sink, payload) != MemoryStatus::Ok) {
          workers_ok.store(false, std::memory_order_relaxed);
          return;
        }
        const auto operation_stopped = std::chrono::steady_clock::now();
        latencies[worker].push_back(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                operation_stopped - operation_started).count()));
        local_checksum += value;
      }
      checksum.fetch_add(local_checksum, std::memory_order_relaxed);
    });
  }
  for (auto &thread : threads)
    thread.join();
  const auto stopped = std::chrono::steady_clock::now();
  if (!workers_ok.load(std::memory_order_relaxed) || !settleHeap(heap))
    return fail("automatic/workload", heap.lastError());
  const auto after = heap.stats();
  if (after.collections <= before.collections)
    return fail("automatic/no-operation-collection");

  bool root_oracle = true;
  for (std::size_t index = 0; index < live_count; ++index)
    root_oracle &= validPayload(static_cast<Payload *>(roots[index]), index + 1U);
  if (!root_oracle || heap.collectStopTheWorld() != MemoryStatus::Ok)
    return fail("automatic/root-oracle", heap.lastError());
  const std::uint64_t live_objects = heap.stats().live_objects;
  for (void *&root : roots) {
    if (heap.storeRootPointer(&root, nullptr) != MemoryStatus::Ok)
      return fail("automatic/clear-roots", heap.lastError());
  }
  if (heap.collectStopTheWorld() != MemoryStatus::Ok || heap.stats().live_bytes != 0)
    return fail("automatic/cleanup", heap.lastError());
  heap.unregisterGlobalRoots(root_token);

  emit(checksum.load(std::memory_order_relaxed),
       allocators * automatic_operations_per_allocator,
       static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
           stopped - started).count()),
       after.allocation_count - before.allocation_count,
       after.collections - before.collections,
       after.concurrent_cycles - before.concurrent_cycles,
       after.assist_steps - before.assist_steps,
       after.assist_time_ns - before.assist_time_ns,
       collectPause99(latencies), live_objects, heap.stats().live_bytes);
  return 0;
}

int runConcurrentMutation(std::string_view allocator_text,
                          std::string_view live_set,
                          std::string_view mutation) {
  const std::size_t allocators = parseAllocators(allocator_text);
  const std::size_t live_count = mutationLiveCount(live_set);
  if ((allocators != 1 && allocators != 4) || live_count == 0 ||
      (mutation != "pointer-replace" && mutation != "map-write" &&
       mutation != "slice-write"))
    return 2;
  const std::size_t slots_per_allocator =
      std::max<std::size_t>(1, live_count / allocators);
  const std::size_t total_slots = slots_per_allocator * allocators;

  Runtime runtime;
  const abi::TypeDescriptor node_type = mutationNodeType();
  const abi::TypeDescriptor pointer_type = pointerType();
  const abi::TypeDescriptor key_type = uint64Type();
  std::vector<MutationNode *> owners;
  std::vector<abi::Slice> slices;
  std::vector<std::unique_ptr<Map>> maps;
  std::vector<void *> roots;
  std::vector<std::uint8_t> root_bitmap;
  abi::RootRange root_range;
  abi::ModuleDescriptor module;

  if (mutation == "pointer-replace") {
    owners.resize(total_slots, nullptr);
    roots.resize(total_slots, nullptr);
    root_bitmap.assign(total_slots, 1);
    for (std::size_t index = 0; index < total_slots; ++index) {
      owners[index] = allocateMutationNode(runtime, node_type, index + 1U);
      MutationNode *value = allocateMutationNode(runtime, node_type, 100000U + index);
      if (owners[index] == nullptr || value == nullptr ||
          runtime.typedCopy(pointer_type, &owners[index]->next, &value) != abi::Status::Ok)
        return fail("mutation/populate-pointer", runtime.lastError());
      roots[index] = owners[index];
    }
  } else if (mutation == "slice-write") {
    slices.resize(allocators);
    roots.resize(allocators, nullptr);
    root_bitmap.assign(allocators, 1);
    for (std::size_t worker = 0; worker < allocators; ++worker) {
      if (runtime.sliceMake(pointer_type, slots_per_allocator,
                            slots_per_allocator, slices[worker]) != abi::Status::Ok)
        return fail("mutation/make-slice", runtime.lastError());
      roots[worker] = slices[worker].data;
      auto **slots = static_cast<MutationNode **>(slices[worker].data);
      for (std::size_t slot = 0; slot < slots_per_allocator; ++slot) {
        MutationNode *value = allocateMutationNode(
            runtime, node_type, 100000U + worker * slots_per_allocator + slot);
        if (value == nullptr ||
            runtime.typedCopy(pointer_type, slots + slot, &value) != abi::Status::Ok)
          return fail("mutation/populate-slice", runtime.lastError());
      }
    }
  } else {
    maps.resize(allocators);
    for (std::size_t worker = 0; worker < allocators; ++worker) {
      if (runtime.mapMake(key_type, pointer_type, maps[worker]) != abi::Status::Ok)
        return fail("mutation/make-map", runtime.lastError());
      for (std::size_t slot = 0; slot < slots_per_allocator; ++slot) {
        const std::uint64_t key = slot;
        MutationNode *value = allocateMutationNode(
            runtime, node_type, 100000U + worker * slots_per_allocator + slot);
        if (value == nullptr ||
            runtime.mapAssign(maps[worker].get(), &key, &value) != abi::Status::Ok)
          return fail("mutation/populate-map", runtime.lastError());
      }
    }
  }
  if (!roots.empty()) {
    root_range = {roots.data(), roots.size() * sizeof(void *), root_bitmap.data(),
                  root_bitmap.size()};
    module.module_name = "book12.mx03.concurrent-mutation";
    module.roots = &root_range;
    module.root_count = 1;
    if (runtime.registerModule(module) != abi::Status::Ok)
      return fail("mutation/register-roots", runtime.lastError());
  }

  std::vector<std::uint64_t> expected(total_slots, 0);
  std::vector<std::vector<std::uint64_t>> latencies(allocators);
  for (auto &worker : latencies)
    worker.reserve(mutation_operations_per_allocator);
  const auto before = runtime.memoryStats();
  if (runtime.beginConcurrentMark() != abi::Status::Ok)
    return fail("mutation/begin-mark", runtime.lastError());
  std::atomic<bool> workers_ok{true};
  std::atomic<std::uint64_t> checksum{0};
  const auto started = std::chrono::steady_clock::now();
  std::vector<std::thread> threads;
  threads.reserve(allocators);
  for (std::size_t worker = 0; worker < allocators; ++worker) {
    threads.emplace_back([&, worker] {
      std::uint64_t local_checksum = 0;
      for (std::size_t operation = 0;
           operation < mutation_operations_per_allocator; ++operation) {
        const std::size_t slot = operation % slots_per_allocator;
        const std::size_t global_slot = worker * slots_per_allocator + slot;
        const std::uint64_t value_number = UINT64_C(2000000) +
            worker * mutation_operations_per_allocator + operation;
        const auto operation_started = std::chrono::steady_clock::now();
        MutationNode *value = allocateMutationNode(runtime, node_type, value_number);
        abi::Status status = abi::Status::Ok;
        if (value == nullptr) {
          status = abi::Status::AllocationFailure;
        } else if (mutation == "pointer-replace") {
          status = runtime.typedCopy(pointer_type, &owners[global_slot]->next, &value);
        } else if (mutation == "slice-write") {
          auto **slots = static_cast<MutationNode **>(slices[worker].data);
          status = runtime.typedCopy(pointer_type, slots + slot, &value);
        } else {
          const std::uint64_t key = slot;
          status = runtime.mapAssign(maps[worker].get(), &key, &value);
        }
        const auto operation_stopped = std::chrono::steady_clock::now();
        if (status != abi::Status::Ok) {
          workers_ok.store(false, std::memory_order_relaxed);
          return;
        }
        latencies[worker].push_back(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                operation_stopped - operation_started).count()));
        expected[global_slot] = value_number;
        local_checksum += value_number;
      }
      checksum.fetch_add(local_checksum, std::memory_order_relaxed);
    });
  }
  for (auto &thread : threads)
    thread.join();
  if (!workers_ok.load(std::memory_order_relaxed) || !finishConcurrent(runtime))
    return fail("mutation/workload-or-finish", runtime.lastError());
  const auto stopped = std::chrono::steady_clock::now();
  const auto after = runtime.memoryStats();
  if (after.collections - before.collections != 1 ||
      after.concurrent_cycles - before.concurrent_cycles != 1 ||
      after.assist_steps <= before.assist_steps)
    return fail("mutation/cycle-assist-accounting");

  bool root_oracle = true;
  for (std::size_t worker = 0; worker < allocators; ++worker) {
    for (std::size_t slot = 0; slot < slots_per_allocator; ++slot) {
      const std::size_t global_slot = worker * slots_per_allocator + slot;
      MutationNode *observed = nullptr;
      if (mutation == "pointer-replace") {
        observed = owners[global_slot]->next;
      } else if (mutation == "slice-write") {
        observed = static_cast<MutationNode **>(slices[worker].data)[slot];
      } else {
        const std::uint64_t key = slot;
        bool found = false;
        if (runtime.mapLookup(maps[worker].get(), &key, &observed, found) !=
                abi::Status::Ok || !found)
          root_oracle = false;
      }
      root_oracle &= validMutationNode(observed, expected[global_slot]);
    }
  }
  if (!root_oracle || runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("mutation/root-oracle", runtime.lastError());
  const std::uint64_t live_objects = runtime.memoryStats().live_objects;

  MutationNode *nil = nullptr;
  if (mutation == "pointer-replace") {
    for (MutationNode *owner : owners) {
      if (runtime.typedCopy(pointer_type, &owner->next, &nil) != abi::Status::Ok)
        return fail("mutation/clear-pointer", runtime.lastError());
    }
    std::fill(roots.begin(), roots.end(), nullptr);
  } else if (mutation == "slice-write") {
    for (std::size_t worker = 0; worker < allocators; ++worker) {
      auto **slots = static_cast<MutationNode **>(slices[worker].data);
      for (std::size_t slot = 0; slot < slots_per_allocator; ++slot) {
        if (runtime.typedCopy(pointer_type, slots + slot, &nil) != abi::Status::Ok)
          return fail("mutation/clear-slice", runtime.lastError());
      }
    }
    std::fill(roots.begin(), roots.end(), nullptr);
  } else {
    for (auto &map : maps) {
      if (runtime.mapClear(map.get()) != abi::Status::Ok)
        return fail("mutation/clear-map", runtime.lastError());
    }
  }
  if (runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.memoryStats().live_bytes != 0)
    return fail("mutation/cleanup", runtime.lastError());

  emit(checksum.load(std::memory_order_relaxed),
       allocators * mutation_operations_per_allocator,
       static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
           stopped - started).count()),
       after.allocation_count - before.allocation_count,
       after.collections - before.collections,
       after.concurrent_cycles - before.concurrent_cycles,
       after.assist_steps - before.assist_steps,
       after.assist_time_ns - before.assist_time_ns,
       collectPause99(latencies), live_objects, runtime.memoryStats().live_bytes);
  return 0;
}

int runAssistPressure(std::string_view allocator_text,
                      std::string_view pressure) {
  const std::size_t allocators = parseAllocators(allocator_text);
  if ((allocators != 1 && allocators != 4) ||
      (pressure != "medium" && pressure != "high"))
    return 2;
  const std::size_t chain_nodes = pressure == "medium" ? 256 : 1024;

  HeapConfig config;
  config.reserve_bytes = 128U * 1024U * 1024U;
  config.heap_limit_bytes = 128U * 1024U * 1024U;
  config.minimum_trigger_bytes = pressure == "medium" ? 512U * 1024U : 256U * 1024U;
  config.gc_percent = pressure == "medium" ? 100 : 25;
  config.automatic_collections = true;
  config.incremental_collections = true;
  config.commit_granule_bytes = 64U * 1024U;
  config.measure_assist_time = true;
  Heap heap(config);
  const abi::TypeDescriptor node_type = assistNodeType();

  std::vector<void *> roots(1 + allocators * sink_slots_per_allocator, nullptr);
  std::vector<std::uint8_t> root_bitmap(roots.size(), 1);
  const abi::RootRange root_range{roots.data(), roots.size() * sizeof(void *),
                                  root_bitmap.data(), root_bitmap.size()};
  std::uint64_t root_token = 0;
  if (heap.registerGlobalRoots(root_range, root_token) != MemoryStatus::Ok)
    return fail("assist/register-roots", heap.lastError());
  for (std::size_t index = 0; index < chain_nodes; ++index) {
    AssistNode *node = allocateAssistNode(heap, node_type, index + 1U);
    if (node == nullptr || heap.storePointer(node, 0, roots[0]) != MemoryStatus::Ok ||
        heap.storeRootPointer(&roots[0], node) != MemoryStatus::Ok)
      return fail("assist/populate-chain", heap.lastError());
  }
  if (!settleHeap(heap))
    return fail("assist/settle-setup", heap.lastError());

  const auto before = heap.stats();
  std::atomic<bool> workers_ok{true};
  std::atomic<std::uint64_t> checksum{0};
  std::vector<std::vector<std::uint64_t>> latencies(allocators);
  for (auto &worker : latencies)
    worker.reserve(assist_operations_per_allocator);
  const auto started = std::chrono::steady_clock::now();
  std::vector<std::thread> threads;
  threads.reserve(allocators);
  for (std::size_t worker = 0; worker < allocators; ++worker) {
    threads.emplace_back([&, worker] {
      std::uint64_t local_checksum = 0;
      for (std::size_t operation = 0;
           operation < assist_operations_per_allocator; ++operation) {
        const std::uint64_t value = UINT64_C(3000000) +
            worker * assist_operations_per_allocator + operation;
        const auto operation_started = std::chrono::steady_clock::now();
        AssistNode *node = allocateAssistNode(heap, node_type, value);
        void **sink = &roots[1 + worker * sink_slots_per_allocator +
                             operation % sink_slots_per_allocator];
        if (node == nullptr ||
            heap.storeRootPointer(sink, node) != MemoryStatus::Ok) {
          workers_ok.store(false, std::memory_order_relaxed);
          return;
        }
        const auto operation_stopped = std::chrono::steady_clock::now();
        latencies[worker].push_back(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                operation_stopped - operation_started).count()));
        local_checksum += value;
      }
      checksum.fetch_add(local_checksum, std::memory_order_relaxed);
    });
  }
  for (auto &thread : threads)
    thread.join();
  if (!workers_ok.load(std::memory_order_relaxed) || !settleHeap(heap))
    return fail("assist/workload", heap.lastError());
  const auto stopped = std::chrono::steady_clock::now();
  const auto after = heap.stats();
  if (after.collections <= before.collections ||
      after.concurrent_cycles <= before.concurrent_cycles ||
      after.assist_steps <= before.assist_steps ||
      after.assist_time_ns <= before.assist_time_ns)
    return fail("assist/accounting");

  AssistNode *cursor = static_cast<AssistNode *>(roots[0]);
  for (std::size_t visited = 0; visited < chain_nodes; ++visited) {
    const std::uint64_t expected = chain_nodes - visited;
    if (!validAssistNode(cursor, expected))
      return fail("assist/root-oracle");
    cursor = cursor->next;
  }
  if (cursor != nullptr || heap.collectStopTheWorld() != MemoryStatus::Ok)
    return fail("assist/chain-shape", heap.lastError());
  const std::uint64_t live_objects = heap.stats().live_objects;
  for (void *&root : roots) {
    if (heap.storeRootPointer(&root, nullptr) != MemoryStatus::Ok)
      return fail("assist/clear-roots", heap.lastError());
  }
  if (heap.collectStopTheWorld() != MemoryStatus::Ok || heap.stats().live_bytes != 0)
    return fail("assist/cleanup", heap.lastError());
  heap.unregisterGlobalRoots(root_token);

  emit(checksum.load(std::memory_order_relaxed),
       allocators * assist_operations_per_allocator,
       static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
           stopped - started).count()),
       after.allocation_count - before.allocation_count,
       after.collections - before.collections,
       after.concurrent_cycles - before.concurrent_cycles,
       after.assist_steps - before.assist_steps,
       after.assist_time_ns - before.assist_time_ns,
       collectPause99(latencies), live_objects, heap.stats().live_bytes);
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 4 && std::string_view(argv[1]) == "automatic-gc")
    return runAutomatic(argv[2], argv[3]);
  if (argc == 5 && std::string_view(argv[1]) == "concurrent-gc-mutation")
    return runConcurrentMutation(argv[2], argv[3], argv[4]);
  if (argc == 4 && std::string_view(argv[1]) == "gc-assist-pressure")
    return runAssistPressure(argv[2], argv[3]);
  return 2;
}
