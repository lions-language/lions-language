// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::GCPhase;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::ObjectColor;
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
  type.type_hash = 0x70040001U;
  type.name = "book07.ConcurrentNode";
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

} // namespace

int main() {
  HeapConfig config;
  config.reserve_bytes = 64U * 1024U;
  config.heap_limit_bytes = 64U * 1024U;
  config.minimum_trigger_bytes = 64U;
  config.automatic_collections = false;
  Heap heap(config);

  std::uint64_t processed = 99;
  expect(heap.markStep(1, processed) == MemoryStatus::PhaseViolation && processed == 0 &&
             heap.finishConcurrentMark() == MemoryStatus::PhaseViolation,
         "incremental mark operations reject idle phase");

  Node *a = allocateNode(heap, 1);
  Node *b = allocateNode(heap, 2);
  Node *c = allocateNode(heap, 3);
  Node *global = allocateNode(heap, 4);
  Node *global_child = allocateNode(heap, 5);
  Node *frame = allocateNode(heap, 6);
  Node *unreachable = allocateNode(heap, 7);
  expect(a != nullptr && b != nullptr && c != nullptr && global != nullptr &&
             global_child != nullptr && frame != nullptr && unreachable != nullptr &&
             heap.storePointer(a, 0, b) == MemoryStatus::Ok &&
             heap.storePointer(b, 0, c) == MemoryStatus::Ok &&
             heap.storePointer(c, 0, a) == MemoryStatus::Ok &&
             heap.storePointer(global, 0, global_child) == MemoryStatus::Ok,
         "incremental fixture builds a cycle, global chain, frame root, and garbage");

  void *global_slot = global;
  const std::uint8_t global_bitmap[] = {1};
  const abi::RootRange global_range{&global_slot, sizeof(global_slot), global_bitmap, 1};
  std::uint64_t global_token = 0;
  std::uint64_t frame_token = 0;
  {
    Root<Node> direct_root(heap, a);
    Root<std::byte> interior_root(heap, reinterpret_cast<std::byte *>(b) + sizeof(void *));
    expect(direct_root.status() == MemoryStatus::Ok && interior_root.status() == MemoryStatus::Ok &&
               heap.registerGlobalRoots(global_range, global_token) == MemoryStatus::Ok &&
               heap.registerFrameRoots(std::vector<void *>{frame}, frame_token) == MemoryStatus::Ok,
           "direct/interior/global/frame roots register before snapshot");

    expect(heap.beginConcurrentMark() == MemoryStatus::Ok && heap.phase() == GCPhase::Marking &&
               heap.stats().concurrent_cycles == 1 && heap.color(a) == ObjectColor::Grey &&
               heap.color(b) == ObjectColor::Grey && heap.color(global) == ObjectColor::Grey &&
               heap.color(frame) == ObjectColor::Grey &&
               heap.color(unreachable) == ObjectColor::White,
           "begin snapshots every root kind and exposes the marking phase");

    void *late_allocation = reinterpret_cast<void *>(1);
    std::uint64_t late_token = 99;
    expect(heap.beginConcurrentMark() == MemoryStatus::PhaseViolation &&
               heap.collectStopTheWorld() == MemoryStatus::PhaseViolation &&
               heap.allocate(node_type, 1, late_allocation) == MemoryStatus::Ok &&
               late_allocation != nullptr && heap.color(late_allocation) == ObjectColor::Black &&
               heap.stats().assist_steps == 1 &&
               heap.registerRootSlot(&late_allocation, late_token) == MemoryStatus::Ok &&
               late_token != 0 &&
               heap.setFinalizer(unreachable, nullptr, nullptr) == MemoryStatus::PhaseViolation &&
               heap.runFinalizers() == MemoryStatus::PhaseViolation,
           "late strong roots publish safely while other phase guards and mark assist hold");
    heap.unregisterRootSlot(late_token);

    processed = 99;
    expect(heap.markStep(0, processed) == MemoryStatus::InvalidArgument && processed == 0,
           "zero mark budget is rejected without advancing the queue");
    expect(heap.finishConcurrentMark() == MemoryStatus::PhaseViolation &&
               heap.phase() == GCPhase::Marking,
           "mark completion rejects a nonempty grey queue");

    expect(heap.markStep(1, processed) == MemoryStatus::Ok && processed == 1 &&
               heap.phase() == GCPhase::Marking,
           "one-object budget scans exactly one grey object");
    std::uint64_t total_processed = processed;
    do {
      processed = 99;
      expect(heap.markStep(2, processed) == MemoryStatus::Ok && processed <= 2,
             "incremental mark step never exceeds its object budget");
      total_processed += processed;
    } while (processed != 0);
    expect(total_processed == 5 && heap.color(a) == ObjectColor::Black &&
               heap.color(b) == ObjectColor::Black && heap.color(c) == ObjectColor::Black &&
               heap.color(global) == ObjectColor::Black &&
               heap.color(global_child) == ObjectColor::Black &&
               heap.color(frame) == ObjectColor::Black &&
               heap.color(late_allocation) == ObjectColor::Black &&
               heap.color(unreachable) == ObjectColor::White,
           "budgeted mark plus allocation assist scans each reachable object once");

    expect(heap.finishConcurrentMark() == MemoryStatus::Ok && heap.phase() == GCPhase::Idle &&
               heap.objectCount() == 7 && heap.color(a) == ObjectColor::White &&
               heap.stats().collections == 1 && heap.stats().reclaimed_objects == 1,
           "termination sweeps only unreachable objects and retains the black allocation");

    heap.unregisterGlobalRoots(global_token);
    heap.unregisterFrameRoots(frame_token);
    global_slot = nullptr;
  }

  expect(heap.beginConcurrentMark() == MemoryStatus::Ok && heap.phase() == GCPhase::Marking &&
             heap.finishConcurrentMark() == MemoryStatus::Ok && heap.objectCount() == 0 &&
             heap.phase() == GCPhase::Idle,
         "an empty root snapshot can terminate without a mark step and sweeps all survivors");
  const auto stats = heap.stats();
  expect(stats.concurrent_cycles == 2 && stats.collections == 2 && stats.reclaimed_objects == 8 &&
             stats.scanned_objects == 6 && stats.assist_steps == 1 && stats.live_objects == 0 &&
             stats.live_bytes == 0,
         "incremental accounting separates cycles, assist, scans, collections, and reclamation");
  processed = 99;
  expect(heap.markStep(1, processed) == MemoryStatus::PhaseViolation && processed == 0,
         "completed concurrent cycle rejects further mark work");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 04A incremental mark: roots, budgets, phases, sweep exact\n";
  return 0;
}
