// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::AddressClass;
using lions::runtime::GCPhase;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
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
  type.type_hash = 0x70020001U;
  type.name = "book07.Node";
  return type;
}();

int failures = 0;

void expect(bool condition, const char *message) {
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

struct FinalizerContext final {
  void **resurrection_slot = nullptr;
  std::uint32_t calls = 0;
};

void resurrect(void *object, void *opaque) noexcept {
  auto *context = static_cast<FinalizerContext *>(opaque);
  ++context->calls;
  *context->resurrection_slot = object;
}

} // namespace

int main() {
  HeapConfig config;
  config.reserve_bytes = 64U * 1024U;
  config.heap_limit_bytes = 64U * 1024U;
  config.minimum_trigger_bytes = 64U;
  config.automatic_collections = false;
  Heap heap(config);

  Node *left = allocateNode(heap, 1);
  Node *right = allocateNode(heap, 2);
  expect(left != nullptr && right != nullptr &&
             heap.storePointer(left, 0, right) == MemoryStatus::Ok &&
             heap.storePointer(right, 0, left) == MemoryStatus::Ok,
         "descriptor-checked pointer stores build a managed cycle");
  void *weak_cycle = right;
  WeakRegistration weak_registration(heap, &weak_cycle);
  {
    Root<Node> root(heap, left);
    expect(root.status() == MemoryStatus::Ok && heap.collectStopTheWorld() == MemoryStatus::Ok &&
               heap.objectCount() == 2 && heap.phase() == GCPhase::Idle,
           "one direct root keeps an entire cyclic graph alive");
  }
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             weak_cycle == nullptr,
         "unrooted cycle is reclaimed and weak interior identity is cleared");

  Node *reused = allocateNode(heap, 3);
  expect(reused == left && heap.stats().reclaimed_objects == 2,
         "sweep coalesces and reuses the first free size-class span");
  {
    auto *interior = reinterpret_cast<std::byte *>(reused) + sizeof(void *);
    Root<std::byte> root(heap, interior);
    expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 1,
           "an interior root resolves to its owning object");
  }
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0,
         "interior-root owner is reclaimed after root scope exits");

  Node *global_node = allocateNode(heap, 4);
  void *global_slot = global_node;
  const std::uint8_t global_bitmap[] = {1};
  const abi::RootRange global_range{&global_slot, sizeof(global_slot), global_bitmap, 1};
  std::uint64_t global_token = 0;
  expect(heap.registerGlobalRoots(global_range, global_token) == MemoryStatus::Ok &&
             heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 1,
         "module-shaped global bitmap roots are scanned precisely");
  heap.unregisterGlobalRoots(global_token);
  global_slot = nullptr;
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0,
         "unregistered global range stops retaining its object");

  Node *frame_node = allocateNode(heap, 5);
  std::uint64_t frame_token = 0;
  expect(heap.registerFrameRoots(std::vector<void *>{frame_node}, frame_token) ==
                 MemoryStatus::Ok &&
             heap.stats().frame_roots == 1 && heap.collectStopTheWorld() == MemoryStatus::Ok &&
             heap.objectCount() == 1,
         "parked-frame root snapshot participates in the same mark queue");
  heap.unregisterFrameRoots(frame_token);
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0,
         "frame root lifetime is explicit");

  void *array_storage = nullptr;
  Node *array_child = allocateNode(heap, 6);
  expect(heap.allocate(node_type, 2, array_storage) == MemoryStatus::Ok &&
             heap.storePointer(array_storage, 2, array_child) == MemoryStatus::Ok,
         "array element pointer shape is repeated for every element");
  {
    Root<Node> array_root(heap, static_cast<Node *>(array_storage));
    expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 2,
           "second array element retains its child through descriptor scanning");
  }
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0,
         "unrooted pointer array and child are swept together");

  Node *copy_target = allocateNode(heap, 7);
  Node *copy_owner = allocateNode(heap, 8);
  Node source{copy_target, 99};
  expect(heap.typedCopy(node_type, copy_owner, &source) == MemoryStatus::Ok,
         "typed copy preserves descriptor-visible pointer fields");
  {
    Root<Node> root(heap, copy_owner);
    expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 2 &&
               copy_owner->next == copy_target && copy_owner->value == 99,
           "typed-copy edge is followed by exact mark");
    expect(heap.zeroObject(node_type, copy_owner) == MemoryStatus::Ok &&
               copy_owner->next == nullptr && copy_owner->value == 0,
           "typed zero clears the full object");
    expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 1,
           "cleared pointer no longer retains its former target");
  }
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0,
         "typed-copy owner is swept after root scope");

  Node *finalized = allocateNode(heap, 9);
  void *resurrection_slot = nullptr;
  RootRegistration resurrection_root(heap, &resurrection_slot);
  FinalizerContext finalizer_context{&resurrection_slot, 0};
  expect(heap.setFinalizer(finalized, resurrect, &finalizer_context) == MemoryStatus::Ok &&
             heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 1 &&
             heap.stats().finalizers_queued == 1,
         "first unreachable observation queues a finalizer and retains the object");
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 1 &&
             heap.stats().finalizers_queued == 1,
         "a queued finalizer remains alive across another collection until it runs");
  expect(heap.runFinalizers() == MemoryStatus::Ok && finalizer_context.calls == 1 &&
             resurrection_slot == finalized && heap.collectStopTheWorld() == MemoryStatus::Ok &&
             heap.objectCount() == 1,
         "one-shot finalizer can resurrect through an explicit native root");
  resurrection_slot = nullptr;
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             finalizer_context.calls == 1,
         "finalized object is reclaimed without running its finalizer twice");

  Node *native = allocateNode(heap, 10);
  const std::uint64_t observed_epoch = heap.safepointEpoch();
  {
    Root<Node> root(heap, native);
    heap.noteSafepoint();
    expect(heap.validateNativePointer(native, observed_epoch) == MemoryStatus::Ok,
           "stale native raw pointer is valid while its object has an explicit Root<T>");
  }
  expect(heap.validateNativePointer(native, observed_epoch) == MemoryStatus::RootViolation,
         "stale unrooted native raw pointer fails the safepoint discipline");
  expect(heap.collectStopTheWorld() == MemoryStatus::Ok,
         "native-discipline negative test leaves collector usable");

  std::uint8_t invalid_global_bitmap[] = {2};
  abi::RootRange invalid_range{&global_slot, sizeof(global_slot), invalid_global_bitmap, 1};
  expect(heap.registerGlobalRoots(invalid_range, global_token) == MemoryStatus::InvalidArgument,
         "global root bitmap rejects non-binary shape before registration");
  expect(heap.storePointer(reinterpret_cast<void *>(0x1), 0, nullptr) ==
                 MemoryStatus::UnknownObject &&
             heap.storePointer(array_storage, 99, nullptr) == MemoryStatus::UnknownObject,
         "pointer store rejects non-managed and already-swept owners");

  HeapConfig automatic_config = config;
  automatic_config.reserve_bytes = 4096;
  automatic_config.heap_limit_bytes = 4096;
  automatic_config.minimum_trigger_bytes = sizeof(Node);
  automatic_config.automatic_collections = true;
  Heap automatic_heap(automatic_config);
  Node *automatic_first = allocateNode(automatic_heap, 11);
  Node *automatic_second = allocateNode(automatic_heap, 12);
  expect(automatic_first != nullptr && automatic_second == automatic_first &&
             automatic_heap.objectCount() == 1 && automatic_heap.stats().collections == 1,
         "tiny automatic trigger collects an unrooted object before reusing its span");

  const auto stats = heap.stats();
  const bool accounting_complete = stats.collections == 18 && stats.reclaimed_objects == 11 &&
                                   stats.scanned_objects == 11 && stats.finalizers_run == 1 &&
                                   stats.weak_slots_cleared == 1;
  if (!accounting_complete) {
    std::cerr << "counters collections=" << stats.collections
              << " reclaimed=" << stats.reclaimed_objects << " scanned=" << stats.scanned_objects
              << " finalizers=" << stats.finalizers_run
              << " weak-clears=" << stats.weak_slots_cleared << '\n';
  }
  expect(accounting_complete, "STW evidence accounts scan/reclaim/finalizer/weak paths separately");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 02C precise STW: roots, cycles, sweep, finalizer exact\n";
  return 0;
}
