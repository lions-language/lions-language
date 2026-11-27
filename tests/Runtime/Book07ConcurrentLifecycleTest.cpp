// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::AddressClass;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::ObjectColor;
using lions::runtime::Root;
using lions::runtime::RootRegistration;
using lions::runtime::WeakRegistration;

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
  type.type_hash = 0x70040005U;
  type.name = "book07.LifecycleNode";
  return type;
}();

const abi::TypeDescriptor large_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Array;
  type.alignment = 16;
  type.size = 8192;
  type.type_hash = 0x70040006U;
  type.name = "book07.ScavengePages";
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
    if (heap.markStep(8, processed) != MemoryStatus::Ok) {
      return total;
    }
    total += processed;
  } while (processed != 0);
  return total;
}

void checkAllocationAssist() {
  Heap heap(config());
  Node *a = allocateNode(heap, 1);
  Node *b = allocateNode(heap, 2);
  Node *c = allocateNode(heap, 3);
  expect(a != nullptr && b != nullptr && c != nullptr &&
             heap.storePointer(a, 0, b) == MemoryStatus::Ok &&
             heap.storePointer(b, 0, c) == MemoryStatus::Ok,
         "assist fixture initializes a three-object chain");
  {
    Root<Node> root(heap, a);
    expect(heap.beginConcurrentMark() == MemoryStatus::Ok && heap.color(a) == ObjectColor::Grey,
           "assist cycle begins with one grey root");
    Node *black_one = allocateNode(heap, 4);
    expect(black_one != nullptr && heap.color(black_one) == ObjectColor::Black &&
               heap.color(a) == ObjectColor::Black && heap.color(b) == ObjectColor::Grey &&
               heap.stats().assist_steps == 1,
           "first concurrent allocation is black and scans one debt unit");
    Node *black_two = allocateNode(heap, 5);
    expect(black_two != nullptr && heap.color(black_two) == ObjectColor::Black &&
               heap.color(b) == ObjectColor::Black && heap.color(c) == ObjectColor::Grey &&
               heap.stats().assist_steps == 2,
           "second concurrent allocation deterministically pays the next mark unit");
    expect(drain(heap) == 1 && heap.finishConcurrentMark() == MemoryStatus::Ok &&
               heap.objectCount() == 5 && heap.stats().scanned_objects == 3,
           "manual termination drains only residual work; black allocations survive unscanned");
  }
  expect(heap.beginConcurrentMark() == MemoryStatus::Ok &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 0,
         "black allocation is cycle-local and is reclaimed without a later root");
}

struct FinalizerContext final {
  void **resurrection_slot = nullptr;
  std::uint32_t calls = 0;
};

void resurrect(void *object, void *opaque) noexcept {
  auto *context = static_cast<FinalizerContext *>(opaque);
  ++context->calls;
  *context->resurrection_slot = object;
}

void checkConcurrentFinalizerAndWeak() {
  Heap heap(config());
  Node *object = allocateNode(heap, 1);
  void *weak = object;
  void *resurrection = nullptr;
  WeakRegistration weak_registration(heap, &weak);
  RootRegistration resurrection_root(heap, &resurrection);
  FinalizerContext context{&resurrection, 0};
  expect(object != nullptr && weak_registration.status() == MemoryStatus::Ok &&
             resurrection_root.status() == MemoryStatus::Ok &&
             heap.setFinalizer(object, resurrect, &context) == MemoryStatus::Ok &&
             heap.beginConcurrentMark() == MemoryStatus::Ok &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 1 &&
             heap.stats().finalizers_queued == 1 && weak == object,
         "concurrent sweep queues and retains a first-observed finalizable object");
  expect(heap.runFinalizers() == MemoryStatus::Ok && context.calls == 1 && resurrection == object &&
             heap.beginConcurrentMark() == MemoryStatus::Ok && drain(heap) == 1 &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 1,
         "idle finalizer resurrection is visible to the next concurrent root snapshot");
  expect(heap.storeRootPointer(&resurrection, nullptr) == MemoryStatus::Ok &&
             heap.beginConcurrentMark() == MemoryStatus::Ok &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             weak == nullptr && heap.stats().weak_slots_cleared == 1 && context.calls == 1 &&
             heap.stats().finalizers_run == 1,
         "post-finalizer concurrent sweep reclaims once and clears weak identity");
}

void checkScavenger() {
  Heap heap(config());
  void *retained = nullptr;
  void *garbage = nullptr;
  expect(heap.allocate(large_type, 1, retained) == MemoryStatus::Ok &&
             heap.allocate(large_type, 1, garbage) == MemoryStatus::Ok && retained != nullptr &&
             garbage != nullptr && retained != garbage,
         "scavenger fixture commits two page-aligned large spans");
  {
    Root<std::byte> root(heap, static_cast<std::byte *>(retained));
    expect(heap.beginConcurrentMark() == MemoryStatus::Ok && drain(heap) == 1 &&
               heap.scavenge() == MemoryStatus::PhaseViolation &&
               heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 1 &&
               heap.classify(garbage) == AddressClass::Committed &&
               heap.stats().committed_bytes == 16384,
           "sweep creates a committed free span and scavenging rejects marking phase");
    expect(heap.scavenge() == MemoryStatus::Ok &&
               heap.classify(garbage) == AddressClass::Reserved &&
               heap.stats().committed_bytes == 8192 && heap.stats().scavenged_bytes == 8192 &&
               heap.scavenge() == MemoryStatus::Ok && heap.stats().scavenged_bytes == 8192,
           "scavenger decommits each fully free page exactly once");
    void *replacement = nullptr;
    expect(heap.allocate(large_type, 1, replacement) == MemoryStatus::Ok &&
               replacement == garbage && heap.classify(replacement) == AddressClass::ObjectStart &&
               heap.stats().committed_bytes == 16384,
           "allocation recommits and reuses a scavenged free span at the same address");
  }
}

} // namespace

int main() {
  checkAllocationAssist();
  checkConcurrentFinalizerAndWeak();
  checkScavenger();
  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 04C lifecycle: assist, finalizer, weak, scavenge exact\n";
  return 0;
}
