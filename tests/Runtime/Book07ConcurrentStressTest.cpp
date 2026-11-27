// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <thread>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::GCPhase;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::Root;

struct Node final {
  Node *next = nullptr;
  std::uint64_t value = 0;
};

const abi::TypeDescriptor node_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Node);
  type.size = sizeof(Node);
  type.pointer_bytes = sizeof(void *);
  static const std::uint8_t bitmap[] = {1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = 0x70040007U;
  type.name = "book07.StressNode";
  return type;
}();

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

Node *allocateNode(Heap &heap, std::uint64_t value) {
  void *storage = nullptr;
  if (heap.allocate(node_type, 1, storage) != MemoryStatus::Ok) {
    return nullptr;
  }
  auto *node = static_cast<Node *>(storage);
  node->value = value;
  return node;
}

std::uint64_t drain(Heap &heap) {
  std::uint64_t total = 0;
  std::uint64_t processed = 0;
  do {
    if (heap.markStep(64, processed) != MemoryStatus::Ok) {
      return total;
    }
    total += processed;
  } while (processed != 0);
  return total;
}

void checkAutomaticPacer() {
  HeapConfig config;
  config.reserve_bytes = 4096;
  config.heap_limit_bytes = 4096;
  config.minimum_trigger_bytes = sizeof(Node);
  config.automatic_collections = true;
  config.incremental_collections = true;
  Heap heap(config);
  Node *first = allocateNode(heap, 1);
  Node *second = allocateNode(heap, 2);
  const auto stats = heap.stats();
  expect(first != nullptr && second == first && heap.phase() == GCPhase::Idle &&
             heap.objectCount() == 1 && stats.concurrent_cycles == 1 && stats.collections == 1 &&
             stats.reclaimed_objects == 1 && stats.assist_steps == 0,
         "incremental pacer starts at trigger, terminates empty work, and reuses the span");
}

void checkForcedConcurrentStress() {
  constexpr std::uint64_t chain_nodes = 32;
  constexpr std::uint64_t target_nodes = 32;
  constexpr std::uint64_t rounds = 32;
  constexpr std::uint64_t workers = 4;
  constexpr std::uint64_t allocations_per_worker = 64;
  constexpr std::uint64_t allocations_per_round = workers * allocations_per_worker;
  constexpr std::uint64_t workload = rounds * allocations_per_round;

  HeapConfig config;
  config.reserve_bytes = 16U * 1024U;
  config.heap_limit_bytes = 16U * 1024U;
  config.minimum_trigger_bytes = 16U * 1024U;
  config.automatic_collections = false;
  Heap heap(config);
  {
    Root<Node> head(heap);
    for (std::uint64_t index = 0; index < chain_nodes; ++index) {
      Node *node = allocateNode(heap, index);
      if (node == nullptr || heap.storePointer(node, 0, head.get()) != MemoryStatus::Ok ||
          head.reset(node) != MemoryStatus::Ok) {
        expect(false, "stress root chain initializes");
        return;
      }
    }
    std::vector<Node *> targets;
    targets.reserve(target_nodes);
    for (std::uint64_t index = 0; index < target_nodes; ++index) {
      targets.push_back(allocateNode(heap, 1000 + index));
    }
    expect(targets.size() == target_nodes && targets.back() != nullptr,
           "stress target corpus initializes");

    for (std::uint64_t round = 0; round < rounds; ++round) {
      expect(heap.beginConcurrentMark() == MemoryStatus::Ok,
             "forced stress cycle begins from idle");
      std::atomic<bool> workers_ok{true};
      std::vector<std::thread> threads;
      threads.reserve(workers);
      for (std::uint64_t worker = 0; worker < workers; ++worker) {
        threads.emplace_back([&, worker] {
          for (std::uint64_t index = 0; index < allocations_per_worker; ++index) {
            Node *node = allocateNode(heap, 100000 + round * allocations_per_round +
                                                worker * allocations_per_worker + index);
            Node *target = targets[static_cast<std::size_t>(index % target_nodes)];
            if (node == nullptr || heap.storePointer(node, 0, target) != MemoryStatus::Ok) {
              workers_ok.store(false, std::memory_order_relaxed);
              return;
            }
          }
        });
      }
      for (std::thread &thread : threads) {
        thread.join();
      }
      expect(workers_ok.load(std::memory_order_relaxed) && drain(heap) == 0 &&
                 heap.finishConcurrentMark() == MemoryStatus::Ok &&
                 heap.objectCount() == chain_nodes + target_nodes + allocations_per_round,
             "multi-thread mutators preserve roots and sweep the previous floating generation");
    }

    expect(heap.beginConcurrentMark() == MemoryStatus::Ok && drain(heap) == chain_nodes &&
               heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == chain_nodes,
           "post-stress forced cycle sweeps targets and the last black allocation generation");
  }
  expect(heap.beginConcurrentMark() == MemoryStatus::Ok && drain(heap) == 0 &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 0,
         "final forced cycle releases the stress root chain");

  const auto stats = heap.stats();
  expect(stats.allocation_count == chain_nodes + target_nodes + workload &&
             stats.concurrent_cycles == rounds + 2 && stats.collections == rounds + 2 &&
             stats.reclaimed_objects == chain_nodes + target_nodes + workload &&
             stats.scanned_objects == rounds * (chain_nodes + target_nodes) + chain_nodes &&
             stats.barrier_shades == rounds * target_nodes &&
             stats.assist_steps == rounds * (chain_nodes + target_nodes) && stats.live_objects == 0,
         "stress counters account every allocation, shade, assist, scan, cycle, and reclaim");
}

} // namespace

int main() {
  checkAutomaticPacer();
  checkForcedConcurrentStress();
  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 04D stress: 8192 allocations, 32 cycles, 4 threads exact\n";
  return 0;
}
