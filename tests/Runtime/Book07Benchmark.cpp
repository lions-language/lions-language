// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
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
using lions::runtime::StackStrategy;

const abi::TypeDescriptor value_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(std::uint64_t);
  type.size = sizeof(std::uint64_t);
  type.type_hash = 0x70070001U;
  type.name = "book07.BenchmarkValue";
  return type;
}();

HeapConfig config() {
  HeapConfig value;
  value.reserve_bytes = 16U * 1024U * 1024U;
  value.heap_limit_bytes = value.reserve_bytes;
  value.minimum_trigger_bytes = value.reserve_bytes;
  value.automatic_collections = false;
  return value;
}

std::uint64_t allocationKernel(Heap &heap, std::uint64_t iterations, bool collect, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    void *storage = nullptr;
    if (heap.allocate(value_type, 1, storage) != MemoryStatus::Ok || storage == nullptr) {
      ok = false;
      return 0;
    }
    const std::uint64_t value = index + 1U;
    std::memcpy(storage, &value, sizeof(value));
    checksum += value;
  }
  if (collect && heap.collectStopTheWorld() != MemoryStatus::Ok) {
    ok = false;
    return 0;
  }
  return checksum;
}

std::uint64_t stackKernel(Heap &heap, std::uint64_t iterations, bool &ok) {
  constexpr std::uint64_t frame_bytes = 16;
  constexpr std::uint64_t maximum_bytes = 16U * 1024U * 1024U;
  if (iterations > maximum_bytes / frame_bytes) {
    ok = false;
    return 0;
  }
  GrowingStack stack(heap, 64, maximum_bytes, StackStrategy::Copying);
  if (stack.status() != MemoryStatus::Ok) {
    ok = false;
    return 0;
  }
  std::vector<std::uint64_t> pointer_slots;
  pointer_slots.reserve(static_cast<std::size_t>(iterations));
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    const std::uint64_t required = (index + 1U) * frame_bytes;
    if (required > stack.metrics().capacity &&
        stack.grow(required, pointer_slots) != MemoryStatus::Ok) {
      ok = false;
      return 0;
    }
    if (stack.setUsed(required) != MemoryStatus::Ok) {
      ok = false;
      return 0;
    }
    const std::uint64_t offset = index * frame_bytes;
    void *parent = index == 0 ? nullptr : stack.at(offset - frame_bytes + sizeof(void *));
    std::memcpy(stack.at(offset), &parent, sizeof(parent));
    const std::uint64_t value = index + 1U;
    std::memcpy(stack.at(offset + sizeof(void *)), &value, sizeof(value));
    pointer_slots.push_back(offset);
    checksum += value;
  }
  return checksum;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::cerr << "usage: lions-book07-benchmark KERNEL ITERATIONS\n";
    return 2;
  }
  char *end = nullptr;
  const std::uint64_t iterations = std::strtoull(argv[2], &end, 10);
  if (end == argv[2] || *end != '\0' || iterations == 0) {
    std::cerr << "invalid iteration count\n";
    return 2;
  }
  Heap heap(config());
  bool ok = heap.status() == MemoryStatus::Ok;
  const std::string_view kernel(argv[1]);
  std::uint64_t checksum = 0;
  if (kernel == "allocation") {
    checksum = allocationKernel(heap, iterations, false, ok);
  } else if (kernel == "collection") {
    checksum = allocationKernel(heap, iterations, true, ok);
  } else if (kernel == "stack") {
    checksum = stackKernel(heap, iterations, ok);
  } else {
    std::cerr << "unknown kernel\n";
    return 2;
  }
  if (!ok) {
    std::cerr << "runtime status: " << lions::runtime::memoryStatusName(heap.status()) << '\n';
    return 1;
  }
  std::cout << "checksum=" << checksum << " allocations=" << heap.stats().allocation_count << '\n';
  return 0;
}
