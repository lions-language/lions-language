// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::GrowingStack;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::Root;
using lions::runtime::SafepointCoordinator;
using lions::runtime::SafepointReason;
using lions::runtime::StackStrategy;

constexpr std::uint64_t frame_bytes = 32;
constexpr std::uint64_t frame_count = 80;

const abi::TypeDescriptor value_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(std::uint64_t);
  type.size = sizeof(std::uint64_t);
  type.type_hash = 0x70050003U;
  type.name = "book07.StackIntegrationValue";
  return type;
}();

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void writePointer(GrowingStack &stack, std::uint64_t offset, void *value) {
  std::memcpy(stack.at(offset), &value, sizeof(value));
}

void *readPointer(const GrowingStack &stack, std::uint64_t offset) {
  void *value = nullptr;
  std::memcpy(&value, stack.at(offset), sizeof(value));
  return value;
}

} // namespace

int main() {
  HeapConfig config;
  config.reserve_bytes = 64U * 1024U;
  config.heap_limit_bytes = config.reserve_bytes;
  config.automatic_collections = false;
  Heap heap(config);
  GrowingStack stack(heap, 64, 8192, StackStrategy::Copying);
  SafepointCoordinator coordinator;
  std::uint64_t mutator = 0;
  expect(stack.status() == MemoryStatus::Ok &&
             coordinator.registerMutator(mutator) == MemoryStatus::Ok,
         "deep recursion model initializes its stack and mutator identity");

  void *managed_value = nullptr;
  expect(heap.allocate(value_type, 1, managed_value) == MemoryStatus::Ok &&
             managed_value != nullptr,
         "deep recursion model allocates a managed frame value");

  std::vector<std::uint64_t> pointer_slots;
  pointer_slots.reserve(frame_count * 2U);
  void *external_top = nullptr;
  std::uint64_t external_token = 0;
  for (std::uint64_t depth = 0; depth < frame_count; ++depth) {
    const std::uint64_t required = (depth + 1U) * frame_bytes;
    if (required > stack.metrics().capacity) {
      expect(coordinator.request(SafepointReason::StackGrowth) == MemoryStatus::Ok &&
                 coordinator.poll(mutator) == MemoryStatus::SafepointRequired &&
                 coordinator.allStopped() &&
                 stack.grow(required, pointer_slots) == MemoryStatus::Ok,
             "capacity transition parks the mutator before copying live frames");
      coordinator.resume();
    }
    expect(stack.setUsed(required) == MemoryStatus::Ok,
           "deep recursion extends the live stack extent");
    const std::uint64_t offset = depth * frame_bytes;
    void *parent = depth == 0 ? nullptr : stack.at(offset - frame_bytes + 8U);
    writePointer(stack, offset, parent);
    writePointer(stack, offset + 8U, managed_value);
    pointer_slots.push_back(offset);
    pointer_slots.push_back(offset + 8U);
    external_top = stack.at(offset + 8U);
    if (depth == 0) {
      expect(stack.registerExternalPointer(&external_top, external_token) == MemoryStatus::Ok,
             "external traceback identity registers on the first frame");
    }
  }

  bool chain_exact = true;
  for (std::uint64_t depth = 0; depth < frame_count; ++depth) {
    const std::uint64_t offset = depth * frame_bytes;
    void *expected_parent = depth == 0 ? nullptr : stack.at(offset - frame_bytes + 8U);
    chain_exact &= readPointer(stack, offset) == expected_parent;
    chain_exact &= readPointer(stack, offset + 8U) == managed_value;
  }
  const auto deep_metrics = stack.metrics();
  expect(chain_exact && external_top == stack.at((frame_count - 1U) * frame_bytes + 8U) &&
             deep_metrics.capacity == 4096 && deep_metrics.growth_count == 6 &&
             deep_metrics.copied_bytes == 4032 && deep_metrics.adjusted_stack_pointers == 120 &&
             deep_metrics.adjusted_external_pointers == 6,
         "80-frame recursion preserves every interior link and exact growth metric");

  std::uint64_t frame_roots = 0;
  expect(heap.registerFrameRoots(std::vector<void *>{managed_value}, frame_roots) ==
                 MemoryStatus::Ok &&
             heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 1,
         "published stack-map roots retain the managed frame value across GC");
  {
    Root<std::byte> root(heap, static_cast<std::byte *>(managed_value));
    expect(root.status() == MemoryStatus::Ok && heap.beginConcurrentMark() == MemoryStatus::Ok &&
               stack.grow(4097, pointer_slots) == MemoryStatus::SafepointRequired,
           "stack relocation rejects an active collector phase");
    std::uint64_t processed = 0;
    expect(heap.markStep(8, processed) == MemoryStatus::Ok && processed == 1 &&
               heap.finishConcurrentMark() == MemoryStatus::Ok,
           "collector completes after the rejected stack transition");
  }

  expect(stack.setUsed(8U * frame_bytes) == MemoryStatus::Ok,
         "panic-style unwind reduces the live stack to eight frames");
  pointer_slots.resize(16);
  external_top = stack.at(7U * frame_bytes + 8U);
  expect(coordinator.request(SafepointReason::StackGrowth) == MemoryStatus::Ok &&
             coordinator.poll(mutator) == MemoryStatus::SafepointRequired &&
             coordinator.allStopped() && stack.grow(4097, pointer_slots) == MemoryStatus::Ok,
         "post-unwind growth copies only the remaining live frames at a safepoint");
  coordinator.resume();
  const auto unwind_metrics = stack.metrics();
  expect(unwind_metrics.capacity == 8192 && unwind_metrics.growth_count == 7 &&
             unwind_metrics.copied_bytes == 4288 && unwind_metrics.adjusted_stack_pointers == 127 &&
             unwind_metrics.adjusted_external_pointers == 7 &&
             external_top == stack.at(7U * frame_bytes + 8U),
         "post-unwind copy and pointer adjustments account only eight live frames");

  heap.unregisterFrameRoots(frame_roots);
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             stack.grow(8193, pointer_slots) == MemoryStatus::StackOverflow,
         "missing published roots permit collection and maximum stack overflow is stable");
  stack.unregisterExternalPointer(external_token);
  coordinator.unregisterMutator(mutator);

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 05D2 integration: recursion, unwind, GC, overflow exact\n";
  return 0;
}
