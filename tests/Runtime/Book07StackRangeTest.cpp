// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <string_view>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::Root;

struct Shape final {
  void *pointer = nullptr;
  std::uintptr_t scalar = 0;
};

const abi::TypeDescriptor shape_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Shape);
  type.size = sizeof(Shape);
  type.pointer_bytes = sizeof(Shape);
  static const std::uint8_t bitmap[] = {1, 0};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 2;
  type.type_hash = 0x70050001U;
  type.name = "book07.StackRangeShape";
  return type;
}();

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

} // namespace

int main() {
  HeapConfig config;
  config.reserve_bytes = 64U * 1024U;
  config.heap_limit_bytes = config.reserve_bytes;
  config.automatic_collections = false;
  Heap heap(config);

  std::array<std::byte, 96> stack{};
  std::uint64_t first_token = 0;
  std::uint64_t adjacent_token = 0;
  std::uint64_t rejected_token = 99;
  expect(heap.registerStackRange(stack.data(), 32, first_token) == MemoryStatus::Ok &&
             first_token != 0 &&
             heap.registerStackRange(stack.data() + 32, 32, adjacent_token) == MemoryStatus::Ok &&
             adjacent_token != 0 && adjacent_token != first_token,
         "adjacent nonempty stack ranges register with stable distinct tokens");
  expect(heap.registerStackRange(stack.data() + 16, 32, rejected_token) ==
                 MemoryStatus::RootViolation &&
             rejected_token == 0 &&
             heap.registerStackRange(nullptr, 1, rejected_token) == MemoryStatus::InvalidArgument &&
             heap.registerStackRange(stack.data(), 0, rejected_token) ==
                 MemoryStatus::InvalidArgument &&
             heap.registerStackRange(
                 reinterpret_cast<void *>(std::numeric_limits<std::uintptr_t>::max() - 7U), 16,
                 rejected_token) == MemoryStatus::InvalidArgument,
         "overlap, empty, null, and overflowing stack ranges fail closed");
  expect(
      heap.updateStackRange(adjacent_token, stack.data() + 16, 16) == MemoryStatus::RootViolation &&
          heap.updateStackRange(999999, stack.data() + 64, 16) == MemoryStatus::InvalidArgument &&
          heap.updateStackRange(adjacent_token, stack.data() + 64, 32) == MemoryStatus::Ok,
      "stack range update preserves overlap and token invariants");

  void *storage = nullptr;
  expect(heap.allocate(shape_type, 1, storage) == MemoryStatus::Ok && storage != nullptr,
         "managed pointer-shape fixture allocates");
  auto *shape = static_cast<Shape *>(storage);
  Root<Shape> root(heap, shape);
  shape->scalar = reinterpret_cast<std::uintptr_t>(stack.data() + 8);
  expect(root.status() == MemoryStatus::Ok &&
             heap.verifyNoHeapToStackPointers() == MemoryStatus::Ok,
         "non-pointer bitmap words never create a numeric-range false positive");
  expect(heap.storePointer(shape, 0, stack.data()) == MemoryStatus::Ok &&
             heap.verifyNoHeapToStackPointers() == MemoryStatus::RootViolation &&
             heap.storePointer(shape, 0, stack.data() + 31) == MemoryStatus::Ok &&
             heap.verifyNoHeapToStackPointers() == MemoryStatus::RootViolation,
         "direct and interior heap-to-stack pointers are both rejected");
  expect(heap.storePointer(shape, 0, nullptr) == MemoryStatus::Ok &&
             heap.verifyNoHeapToStackPointers() == MemoryStatus::Ok &&
             heap.storePointer(shape, 0, shape) == MemoryStatus::Ok &&
             heap.verifyNoHeapToStackPointers() == MemoryStatus::Ok,
         "nil and managed-heap pointer fields remain valid");

  expect(heap.storePointer(shape, 0, stack.data() + 8) == MemoryStatus::Ok &&
             heap.beginConcurrentMark() == MemoryStatus::Ok,
         "phase-guard fixture enters incremental marking");
  rejected_token = 99;
  expect(heap.registerStackRange(stack.data() + 64, 16, rejected_token) ==
                 MemoryStatus::PhaseViolation &&
             rejected_token == 0 &&
             heap.updateStackRange(first_token, stack.data(), 16) == MemoryStatus::PhaseViolation,
         "stack registry mutation rejects marking phase");
  std::uint64_t processed = 0;
  expect(heap.markStep(8, processed) == MemoryStatus::Ok && processed == 1 &&
             heap.finishConcurrentMark() == MemoryStatus::Ok &&
             heap.verifyNoHeapToStackPointers() == MemoryStatus::RootViolation,
         "rejected registry mutation leaves the original identity intact");
  heap.unregisterStackRange(first_token);
  expect(heap.verifyNoHeapToStackPointers() == MemoryStatus::Ok,
         "idle unregister removes the exact stack identity");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 05A stack ranges: tokens, bounds, phase, prohibition exact\n";
  return 0;
}
