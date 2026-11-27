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
using lions::runtime::StackStrategy;

const abi::TypeDescriptor pointer_holder_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(void *);
  type.size = sizeof(void *);
  type.pointer_bytes = sizeof(void *);
  static const std::uint8_t bitmap[] = {1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = 0x70050002U;
  type.name = "book07.StackPointerHolder";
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

  GrowingStack stack(heap, 64, 256, StackStrategy::Copying);
  expect(stack.status() == MemoryStatus::Ok && stack.setUsed(64) == MemoryStatus::Ok,
         "copy-adjust fixture initializes a fully used stack");
  void *heap_object = nullptr;
  expect(heap.allocate(pointer_holder_type, 1, heap_object) == MemoryStatus::Ok,
         "copy-adjust fixture allocates an external managed pointer target");
  writePointer(stack, 0, stack.at(40));
  writePointer(stack, 8, heap_object);
  writePointer(stack, 16, nullptr);
  auto *marker = static_cast<std::byte *>(stack.at(40));
  *marker = std::byte{0x5a};

  void *external_direct = stack.base();
  void *external_interior = stack.at(41);
  void *external_nil = nullptr;
  void *external_invalid = heap_object;
  std::uint64_t direct_token = 0;
  std::uint64_t interior_token = 0;
  std::uint64_t nil_token = 0;
  std::uint64_t rejected_token = 99;
  expect(stack.registerExternalPointer(&external_direct, direct_token) == MemoryStatus::Ok &&
             stack.registerExternalPointer(&external_interior, interior_token) ==
                 MemoryStatus::Ok &&
             stack.registerExternalPointer(&external_nil, nil_token) == MemoryStatus::Ok &&
             stack.registerExternalPointer(&external_invalid, rejected_token) ==
                 MemoryStatus::RootViolation &&
             rejected_token == 0,
         "external direct/interior/nil pointers register and outside identity is rejected");
  expect(stack.registerExternalPointer(&external_direct, rejected_token) ==
                 MemoryStatus::RootViolation &&
             rejected_token == 0,
         "duplicate external slot registration fails closed");

  void *old_base = stack.base();
  expect(stack.grow(65, std::vector<std::uint64_t>{0, 8, 16}) == MemoryStatus::Ok &&
             stack.base() != old_base && readPointer(stack, 0) == stack.at(40) &&
             readPointer(stack, 8) == heap_object && readPointer(stack, 16) == nullptr &&
             external_direct == stack.base() && external_interior == stack.at(41) &&
             external_nil == nullptr && *static_cast<std::byte *>(stack.at(40)) == std::byte{0x5a},
         "copy adjusts only explicit stack and registered external interior identities");
  const auto first_metrics = stack.metrics();
  expect(first_metrics.adjusted_stack_pointers == 1 &&
             first_metrics.adjusted_external_pointers == 2 && first_metrics.copied_bytes == 64,
         "pointer-adjustment metrics count direct identities exactly");

  old_base = stack.base();
  expect(stack.grow(129, std::vector<std::uint64_t>{0, 0}) == MemoryStatus::InvalidStackMap &&
             stack.base() == old_base &&
             stack.grow(129, std::vector<std::uint64_t>{1}) == MemoryStatus::InvalidStackMap &&
             stack.grow(129, std::vector<std::uint64_t>{64}) == MemoryStatus::InvalidStackMap &&
             stack.base() == old_base,
         "duplicate, unaligned, and out-of-used pointer metadata reject before copying");

  external_direct = heap_object;
  expect(stack.grow(129, std::vector<std::uint64_t>{0, 8, 16}) == MemoryStatus::RootViolation &&
             stack.base() == old_base,
         "mutated external identity outside the stack blocks relocation");
  external_direct = stack.base();

  expect(heap.storePointer(heap_object, 0, stack.at(40)) == MemoryStatus::Ok &&
             stack.grow(129, std::vector<std::uint64_t>{0, 8, 16}) == MemoryStatus::RootViolation &&
             stack.base() == old_base,
         "heap-to-stack pointer prohibition blocks a copying transition");
  expect(heap.storePointer(heap_object, 0, nullptr) == MemoryStatus::Ok &&
             stack.grow(129, std::vector<std::uint64_t>{0, 8, 16}) == MemoryStatus::Ok &&
             stack.metrics().capacity == 256 && readPointer(stack, 0) == stack.at(40) &&
             external_direct == stack.base() && external_interior == stack.at(41),
         "clearing the prohibited edge permits the exact second relocation");

  stack.unregisterExternalPointer(direct_token);
  stack.unregisterExternalPointer(interior_token);
  stack.unregisterExternalPointer(nil_token);

  GrowingStack reusable(heap, 64, 256, StackStrategy::Copying);
  void *reuse_external = reusable.at(16);
  std::uint64_t reuse_token = 0;
  expect(reusable.setUsed(32) == MemoryStatus::Ok &&
             reusable.registerExternalPointer(&reuse_external, reuse_token) == MemoryStatus::Ok &&
             reusable.prepareForReuse(64) == MemoryStatus::RootViolation &&
             reusable.metrics().used == 32,
         "stack reuse rejects storage with a published external address");
  reusable.unregisterExternalPointer(reuse_token);
  expect(reusable.prepareForReuse(64) == MemoryStatus::Ok &&
             reusable.metrics().used == 0 && reusable.base() != nullptr,
         "initial-size copying stack resets after external ownership is released");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 05C stack adjustment: interior, external, metadata exact\n";
  return 0;
}
