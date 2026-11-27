// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::ObjectColor;
using lions::runtime::Root;

struct Node final {
  Node *next = nullptr;
  std::uint64_t value = 0;
};

struct Pair final {
  Node *left = nullptr;
  Node *right = nullptr;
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
  type.type_hash = 0x70040002U;
  type.name = "book07.BarrierNode";
  return type;
}();

const abi::TypeDescriptor pair_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Pair);
  type.size = sizeof(Pair);
  type.pointer_bytes = 2U * sizeof(void *);
  static const std::uint8_t bitmap[] = {1, 1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 2;
  type.type_hash = 0x70040003U;
  type.name = "book07.BarrierPair";
  return type;
}();

const abi::TypeDescriptor scalar_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Uint;
  type.alignment = alignof(std::uint64_t);
  type.size = sizeof(std::uint64_t);
  type.type_hash = 0x70040004U;
  type.name = "book07.BarrierScalar";
  return type;
}();

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

HeapConfig config() {
  HeapConfig value;
  value.reserve_bytes = 64U * 1024U;
  value.heap_limit_bytes = 64U * 1024U;
  value.minimum_trigger_bytes = 64U;
  value.automatic_collections = false;
  return value;
}

template <typename Value>
Value *allocate(Heap &heap, const abi::TypeDescriptor &type, std::uint64_t value = 0) {
  void *storage = nullptr;
  if (heap.allocate(type, 1, storage) != MemoryStatus::Ok) {
    return nullptr;
  }
  auto *result = static_cast<Value *>(storage);
  if constexpr (requires { result->value; }) {
    result->value = value;
  }
  return result;
}

std::uint64_t drain(Heap &heap, std::uint64_t budget = 2) {
  std::uint64_t total = 0;
  std::uint64_t processed = 0;
  do {
    if (heap.markStep(budget, processed) != MemoryStatus::Ok) {
      return total;
    }
    total += processed;
  } while (processed != 0);
  return total;
}

void checkSinglePointerBarrier() {
  Heap heap(config());
  Node *owner = allocate<Node>(heap, node_type, 1);
  Node *old_target = allocate<Node>(heap, node_type, 2);
  Node *new_target = allocate<Node>(heap, node_type, 3);
  Node *late_target = allocate<Node>(heap, node_type, 4);
  Node *garbage = allocate<Node>(heap, node_type, 5);
  expect(owner != nullptr && old_target != nullptr && new_target != nullptr &&
             late_target != nullptr && garbage != nullptr &&
             heap.storePointer(owner, 0, old_target) == MemoryStatus::Ok,
         "single-pointer fixture initializes one old edge");
  {
    Root<Node> root(heap, owner);
    expect(heap.beginConcurrentMark() == MemoryStatus::Ok &&
               heap.storePointer(owner, 0, new_target) == MemoryStatus::Ok &&
               owner->next == new_target && heap.stats().barrier_shades == 2 &&
               heap.color(old_target) == ObjectColor::Grey &&
               heap.color(new_target) == ObjectColor::Grey,
           "hybrid pre-write barrier shades both deleted and inserted targets");
    expect(drain(heap) == 3 && heap.color(owner) == ObjectColor::Black &&
               heap.color(late_target) == ObjectColor::White,
           "initial barrier work drains with the snapshotted owner");
    expect(heap.storePointer(owner, 0, late_target) == MemoryStatus::Ok &&
               heap.stats().barrier_shades == 3 &&
               heap.finishConcurrentMark() == MemoryStatus::PhaseViolation && drain(heap, 1) == 1 &&
               heap.color(late_target) == ObjectColor::Black,
           "black-to-white insertion reopens mark work and blocks early termination");
    expect(heap.storePointer(owner, 0, nullptr) == MemoryStatus::Ok && owner->next == nullptr &&
               heap.stats().barrier_shades == 3 &&
               heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 4,
           "nil store adds no shade and unrelated white garbage is swept");
  }
  expect(heap.beginConcurrentMark() == MemoryStatus::Ok && drain(heap) == 0 &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             heap.stats().reclaimed_objects == 5,
         "floating barrier retention lasts only through the current GC cycle");
}

void checkRootBarrier() {
  Heap heap(config());
  Node *direct_old = allocate<Node>(heap, node_type, 1);
  Node *direct_new = allocate<Node>(heap, node_type, 2);
  Node *global_old = allocate<Node>(heap, node_type, 3);
  Node *global_new = allocate<Node>(heap, node_type, 4);
  Node *garbage = allocate<Node>(heap, node_type, 5);
  void *global_slot = global_old;
  const std::uint8_t bitmap[] = {1};
  const abi::RootRange range{&global_slot, sizeof(global_slot), bitmap, 1};
  std::uint64_t global_token = 0;
  {
    Root<Node> direct(heap, direct_old);
    expect(direct.status() == MemoryStatus::Ok &&
               heap.registerGlobalRoots(range, global_token) == MemoryStatus::Ok &&
               heap.beginConcurrentMark() == MemoryStatus::Ok &&
               direct.reset(direct_new) == MemoryStatus::Ok && direct.get() == direct_new &&
               heap.storeRootPointer(&global_slot, global_new) == MemoryStatus::Ok &&
               global_slot == global_new && heap.stats().barrier_shades == 2,
           "registered direct and global root stores shade newly published targets");
    void *unregistered = garbage;
    expect(heap.storeRootPointer(&unregistered, direct_new) == MemoryStatus::RootViolation &&
               unregistered == garbage && drain(heap) == 4 &&
               heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 4,
           "unregistered root write fails closed and cannot retain unrelated garbage");
    heap.unregisterGlobalRoots(global_token);
  }
  expect(heap.beginConcurrentMark() == MemoryStatus::Ok &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             heap.stats().barrier_shades == 2,
         "root barrier retains old/new values for one cycle and no longer");
}

void checkBulkBarrier() {
  Heap heap(config());
  Pair *copy_owner = allocate<Pair>(heap, pair_type, 1);
  Pair *zero_owner = allocate<Pair>(heap, pair_type, 2);
  Node *copy_old_left = allocate<Node>(heap, node_type, 3);
  Node *copy_old_right = allocate<Node>(heap, node_type, 4);
  Node *copy_new_left = allocate<Node>(heap, node_type, 5);
  Node *copy_new_right = allocate<Node>(heap, node_type, 6);
  Node *zero_old_left = allocate<Node>(heap, node_type, 7);
  Node *zero_old_right = allocate<Node>(heap, node_type, 8);
  Node *garbage = allocate<Node>(heap, node_type, 9);
  const Pair copy_initial{copy_old_left, copy_old_right, 11};
  const Pair zero_initial{zero_old_left, zero_old_right, 12};
  expect(copy_owner != nullptr && zero_owner != nullptr && garbage != nullptr &&
             heap.typedCopy(pair_type, copy_owner, &copy_initial) == MemoryStatus::Ok &&
             heap.typedCopy(pair_type, zero_owner, &zero_initial) == MemoryStatus::Ok,
         "bulk fixture initializes two descriptor-visible pointer pairs");
  {
    Root<Pair> copy_root(heap, copy_owner);
    Root<Pair> zero_root(heap, zero_owner);
    const Pair replacement{copy_new_left, copy_new_right, 99};
    expect(heap.beginConcurrentMark() == MemoryStatus::Ok &&
               heap.typedCopy(pair_type, copy_owner, &replacement) == MemoryStatus::Ok &&
               copy_owner->left == copy_new_left && copy_owner->right == copy_new_right &&
               copy_owner->value == 99 &&
               heap.zeroObject(pair_type, zero_owner) == MemoryStatus::Ok &&
               zero_owner->left == nullptr && zero_owner->right == nullptr &&
               zero_owner->value == 0 && heap.stats().barrier_shades == 6,
           "typed copy shades old/new pointer words and typed zero shades deleted words");

    std::uint64_t scalar_destination = 1;
    const std::uint64_t scalar_source = 42;
    Pair registered_external{copy_old_left, copy_old_right, 7};
    std::uint64_t external_left_root = 0;
    std::uint64_t external_right_root = 0;
    Pair external{copy_old_left, copy_old_right, 7};
    expect(heap.typedCopy(scalar_type, &scalar_destination, &scalar_source) == MemoryStatus::Ok &&
               scalar_destination == 42 &&
               heap.registerRootSlot(reinterpret_cast<void **>(&registered_external.left),
                                     external_left_root) == MemoryStatus::Ok &&
               heap.registerRootSlot(reinterpret_cast<void **>(&registered_external.right),
                                     external_right_root) == MemoryStatus::Ok &&
               heap.typedCopy(pair_type, &registered_external, &replacement) == MemoryStatus::Ok &&
               registered_external.left == copy_new_left &&
               registered_external.right == copy_new_right && registered_external.value == 99 &&
               heap.typedCopy(pair_type, &external, &replacement) == MemoryStatus::PhaseViolation &&
               external.left == copy_old_left && external.right == copy_old_right,
           "pointer-bearing external copy requires every descriptor pointer slot to be rooted");
    heap.unregisterRootSlot(external_left_root);
    heap.unregisterRootSlot(external_right_root);
    expect(drain(heap, 3) == 8 && heap.finishConcurrentMark() == MemoryStatus::Ok &&
               heap.objectCount() == 8 && heap.stats().reclaimed_objects == 1,
           "bulk pre-write shades are all visible before sweep");

    expect(heap.beginConcurrentMark() == MemoryStatus::Ok && drain(heap, 3) == 4 &&
               heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 4 &&
               heap.stats().reclaimed_objects == 5,
           "next cycle keeps only current copy edges and rooted zero owner");
  }
  expect(heap.beginConcurrentMark() == MemoryStatus::Ok &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             heap.stats().barrier_shades == 6,
         "bulk barrier floating garbage disappears after roots leave scope");
}

} // namespace

int main() {
  checkSinglePointerBarrier();
  checkRootBarrier();
  checkBulkBarrier();
  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 04B barriers: deletion, insertion, root, bulk, zero exact\n";
  return 0;
}
