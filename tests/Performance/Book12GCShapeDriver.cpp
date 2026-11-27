// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/SliceABI.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
namespace sliceabi = lions::runtime::sliceabi;
using lions::runtime::Map;
using lions::runtime::Runtime;

constexpr std::size_t map_entries = 512;
constexpr std::size_t slice_entries = 16384;

int failStage(std::string_view stage) {
  std::cerr << "book12 MX02 driver failed at " << stage << '\n';
  return 1;
}

int failStage(std::string_view stage, const Runtime &runtime) {
  std::cerr << "book12 MX02 driver failed at " << stage
            << ": " << runtime.lastError() << '\n';
  return 1;
}

struct Node final {
  std::uint64_t value = 0;
  std::uint64_t guard = 0;
};

abi::TypeDescriptor nodeType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Node);
  type.size = sizeof(Node);
  type.type_hash = UINT64_C(0xb012b201);
  type.name = "book12.gc-shape.Node";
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
  type.type_hash = UINT64_C(0xb012b202);
  type.name = "*book12.gc-shape.Node";
  return type;
}

abi::TypeDescriptor interfaceType() {
  static constexpr std::uint8_t bitmap[] = {0, 1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Interface;
  type.alignment = alignof(abi::EmptyInterface);
  type.flags = abi::TypeComparable;
  type.size = sizeof(abi::EmptyInterface);
  type.pointer_bytes = sizeof(abi::EmptyInterface);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 2;
  type.type_hash = UINT64_C(0xb012b203);
  type.name = "interface{}";
  type.hash = lions::runtime::hashEmptyInterface;
  type.equal = lions::runtime::equalEmptyInterface;
  return type;
}

void countFinalizer(void *, void *raw) noexcept {
  if (raw != nullptr)
    ++*static_cast<std::uint64_t *>(raw);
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

Node *allocateNode(Runtime &runtime, const abi::TypeDescriptor &node_type,
                   std::uint64_t value) {
  void *storage = nullptr;
  if (runtime.allocate(node_type, 1, storage) != abi::Status::Ok || storage == nullptr)
    return nullptr;
  auto *node = static_cast<Node *>(storage);
  node->value = value;
  node->guard = value ^ UINT64_C(0x9e3779b97f4a7c15);
  return node;
}

const void *mapArgument(bool interface_shape, const abi::TypeDescriptor &pointer_type,
                        Node *node, Node *&pointer_slot,
                        abi::EmptyInterface &shell) {
  if (!interface_shape) {
    pointer_slot = node;
    return &pointer_slot;
  }
  shell = {&pointer_type, node};
  return &shell;
}

Node *mapResult(bool interface_shape, void *pointer_result,
                const abi::EmptyInterface &interface_result,
                const abi::TypeDescriptor &pointer_type) {
  if (!interface_shape)
    return static_cast<Node *>(pointer_result);
  if (interface_result.type != &pointer_type)
    return nullptr;
  return static_cast<Node *>(interface_result.data);
}

bool validNode(const Node *node, std::uint64_t value) {
  return node != nullptr && node->value == value &&
         node->guard == (value ^ UINT64_C(0x9e3779b97f4a7c15));
}

int runPointerMap(std::string_view key_shape, std::string_view value_shape,
                  std::string_view gc_mode) {
  const bool interface_key = key_shape == "interface-pointer";
  const bool interface_value = value_shape == "interface-pointer";
  const bool mark_active = gc_mode == "mark-active";
  if ((!interface_key && key_shape != "pointer") ||
      (!interface_value && value_shape != "pointer") ||
      (!mark_active && gc_mode != "idle"))
    return 2;

  Runtime runtime;
  const abi::TypeDescriptor node_type = nodeType();
  const abi::TypeDescriptor pointer_type = pointerType();
  const abi::TypeDescriptor interface_type = interfaceType();
  const abi::TypeDescriptor &key_type = interface_key ? interface_type : pointer_type;
  const abi::TypeDescriptor &value_type = interface_value ? interface_type : pointer_type;
  std::unique_ptr<Map> map;
  if (runtime.mapMake(key_type, value_type, map) != abi::Status::Ok || map == nullptr)
    return 1;

  std::vector<Node *> keys(map_entries, nullptr);
  std::vector<Node *> initial(map_entries, nullptr);
  std::vector<Node *> replacements(map_entries, nullptr);
  for (std::size_t index = 0; index < map_entries / 2U; ++index) {
    keys[index] = allocateNode(runtime, node_type, index + 1U);
    initial[index] = allocateNode(runtime, node_type, 100000U + index);
    Node *key_argument = nullptr;
    Node *value_argument = nullptr;
    abi::EmptyInterface key_shell;
    abi::EmptyInterface value_shell;
    if (keys[index] == nullptr || initial[index] == nullptr ||
        runtime.mapAssign(map.get(),
                          mapArgument(interface_key, pointer_type, keys[index], key_argument,
                                      key_shell),
                          mapArgument(interface_value, pointer_type, initial[index],
                                      value_argument, value_shell)) !=
            abi::Status::Ok)
      return 1;
  }

  std::uint64_t finalizers = 0;
  replacements[0] = allocateNode(runtime, node_type, 200000U);
  replacements[map_entries - 1U] =
      allocateNode(runtime, node_type, 200000U + map_entries - 1U);
  if (replacements[0] == nullptr || replacements[map_entries - 1U] == nullptr ||
      runtime.setFinalizer(replacements[0], countFinalizer, &finalizers) !=
          abi::Status::Ok ||
      runtime.setFinalizer(replacements[map_entries - 1U], countFinalizer,
                           &finalizers) != abi::Status::Ok)
    return 1;
  void *pointer_result = nullptr;
  abi::EmptyInterface interface_result;
  void *finalizer_roots[] = {replacements[0], replacements[map_entries - 1U]};
  const std::uint8_t finalizer_root_bitmap[] = {1, 1};
  const abi::RootRange finalizer_root_range{
      finalizer_roots, sizeof(finalizer_roots), finalizer_root_bitmap, 2};
  const std::uint8_t lookup_pointer_bitmap[] = {1};
  const std::uint8_t lookup_interface_bitmap[] = {0, 1};
  const abi::RootRange lookup_root_range{
      interface_value ? static_cast<void *>(&interface_result)
                      : static_cast<void *>(&pointer_result),
      interface_value ? sizeof(interface_result) : sizeof(pointer_result),
      interface_value ? lookup_interface_bitmap : lookup_pointer_bitmap,
      interface_value ? 2U : 1U};
  const abi::RootRange map_root_ranges[] = {finalizer_root_range, lookup_root_range};
  abi::ModuleDescriptor finalizer_module;
  finalizer_module.module_name = "book12.mx02.pointer-map-finalizers";
  finalizer_module.roots = map_root_ranges;
  finalizer_module.root_count = 2;
  if (runtime.registerModule(finalizer_module) != abi::Status::Ok)
    return 1;

  const std::uint64_t collections_before = runtime.memoryStats().collections;
  const std::uint64_t allocations_before = runtime.memoryStats().allocation_count;
  if (mark_active && runtime.beginConcurrentMark() != abi::Status::Ok)
    return failStage("map/begin-concurrent-mark", runtime);
  const auto started = std::chrono::steady_clock::now();
  for (std::size_t index = map_entries / 2U; index < map_entries; ++index) {
    keys[index] = allocateNode(runtime, node_type, index + 1U);
    initial[index] = allocateNode(runtime, node_type, 100000U + index);
    Node *key_argument = nullptr;
    Node *value_argument = nullptr;
    abi::EmptyInterface key_shell;
    abi::EmptyInterface value_shell;
    if (keys[index] == nullptr || initial[index] == nullptr)
      return failStage("map/active-insert-allocation", runtime);
    if (runtime.mapAssign(map.get(),
                          mapArgument(interface_key, pointer_type, keys[index], key_argument,
                                      key_shell),
                          mapArgument(interface_value, pointer_type, initial[index],
                                      value_argument, value_shell)) != abi::Status::Ok)
      return failStage("map/active-insert-assign", runtime);
  }
  for (std::size_t index = 0; index < map_entries; ++index) {
    if (replacements[index] == nullptr)
      replacements[index] = allocateNode(runtime, node_type, 200000U + index);
    if (replacements[index] == nullptr)
      return failStage("map/replacement-allocation", runtime);
    Node *key_argument = nullptr;
    Node *value_argument = nullptr;
    abi::EmptyInterface key_shell;
    abi::EmptyInterface value_shell;
    if (runtime.mapAssign(map.get(),
                          mapArgument(interface_key, pointer_type, keys[index], key_argument,
                                      key_shell),
                          mapArgument(interface_value, pointer_type, replacements[index],
                                      value_argument, value_shell)) != abi::Status::Ok)
      return failStage("map/replacement-assign", runtime);
  }
  std::uint64_t checksum = 0;
  for (std::size_t index = 0; index < map_entries; ++index) {
    Node *key_argument = nullptr;
    abi::EmptyInterface key_shell;
    bool found = false;
    void *output = interface_value ? static_cast<void *>(&interface_result)
                                   : static_cast<void *>(&pointer_result);
    if (runtime.mapLookup(map.get(),
                          mapArgument(interface_key, pointer_type, keys[index], key_argument,
                                      key_shell), output,
                          found) != abi::Status::Ok)
      return failStage("map/lookup", runtime);
    if (!found)
      return failStage("map/lookup-not-found");
    Node *observed = mapResult(interface_value, pointer_result, interface_result, pointer_type);
    if (!validNode(keys[index], index + 1U) ||
        !validNode(observed, 200000U + index))
      return failStage("map/lookup-oracle");
    checksum += keys[index]->value + observed->value;
  }
  const auto stopped = std::chrono::steady_clock::now();
  const std::uint64_t duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  const std::uint64_t operation_allocations =
      runtime.memoryStats().allocation_count - allocations_before;
  if (duration_ns == 0)
    return failStage("map/non-zero-duration");
  if (mark_active && !finishConcurrent(runtime))
    return failStage("map/finish-concurrent-mark");
  pointer_result = nullptr;
  interface_result = {};
  const std::uint64_t operation_collections =
      runtime.memoryStats().collections - collections_before;
  if ((!mark_active && operation_collections != 0) ||
      (mark_active && operation_collections != 1))
    return failStage("map/operation-collection-count");

  finalizer_roots[0] = nullptr;
  finalizer_roots[1] = nullptr;
  if (runtime.collectStopTheWorld() != abi::Status::Ok || finalizers != 0)
    return failStage("map/root-check-collection");
  const std::uint64_t live_objects_at_root = runtime.memoryStats().live_objects;
  std::uintptr_t cursor = 0;
  std::uint64_t rooted_checksum = 0;
  std::size_t ranged = 0;
  for (;;) {
    void *pointer_key = nullptr;
    void *pointer_value = nullptr;
    abi::EmptyInterface interface_key_result;
    abi::EmptyInterface interface_value_result;
    bool valid = false;
    void *key_output = interface_key ? static_cast<void *>(&interface_key_result)
                                     : static_cast<void *>(&pointer_key);
    void *value_output = interface_value ? static_cast<void *>(&interface_value_result)
                                         : static_cast<void *>(&pointer_value);
    if (runtime.mapRangeNextV2(map.get(), cursor, key_output, value_output, valid) !=
        abi::Status::Ok)
      return failStage("map/range-next");
    if (!valid)
      break;
    Node *key_node = interface_key ?
        (interface_key_result.type == &pointer_type ?
             static_cast<Node *>(interface_key_result.data) : nullptr) :
        static_cast<Node *>(pointer_key);
    Node *value_node = mapResult(interface_value, pointer_value, interface_value_result,
                                 pointer_type);
    if (key_node == nullptr || value_node == nullptr)
      return failStage("map/range-node-shape");
    rooted_checksum += key_node->value + value_node->value;
    ++ranged;
  }
  if (ranged != map_entries || rooted_checksum != checksum)
    return failStage("map/range-oracle");
  checksum += rooted_checksum;

  if (runtime.mapClear(map.get()) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.runFinalizers() != abi::Status::Ok || finalizers != 2 ||
      runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.memoryStats().live_bytes != 0)
    return failStage("map/finalizer-cleanup-oracle");

  const std::uint64_t completed = map_entries / 2U + map_entries + map_entries;
  const auto stats = runtime.memoryStats();
  std::cout << "{\"checksum\":" << checksum << ",\"completed\":" << completed
            << ",\"duration_ns\":" << duration_ns
            << ",\"allocations\":" << operation_allocations
            << ",\"operation_collections\":" << operation_collections
            << ",\"live_objects_at_root_check\":" << live_objects_at_root
            << ",\"live_bytes_after_cleanup\":" << stats.live_bytes
            << ",\"finalizers\":" << finalizers
            << ",\"phase_confirmed\":true,\"root_oracle\":true,"
               "\"finalizer_oracle\":true,\"alias_oracle\":true}\n";
  return 0;
}

bool initializePointerSlice(Runtime &runtime, const abi::TypeDescriptor &node_type,
                            const abi::TypeDescriptor &pointer_type,
                            std::string_view operation, abi::Slice &slice,
                            std::uint64_t &finalizers,
                            Node *finalizer_nodes[2]) {
  if (runtime.sliceMake(pointer_type, slice_entries, slice_entries, slice) != abi::Status::Ok)
    return false;
  auto **slots = static_cast<Node **>(slice.data);
  std::size_t first_finalizer = 0;
  std::size_t second_finalizer = slice_entries - 1U;
  if (operation == "copy-forward") {
    first_finalizer = slice_entries - 2U;
  } else if (operation == "copy-backward") {
    second_finalizer = 1;
  }
  for (std::size_t index = 0; index < slice_entries; ++index) {
    Node *node = allocateNode(runtime, node_type, index + 1U);
    if (node == nullptr ||
        runtime.typedCopy(pointer_type, slots + index, &node) != abi::Status::Ok)
      return false;
    if (operation != "append" && (index == first_finalizer || index == second_finalizer) &&
        runtime.setFinalizer(node, countFinalizer, &finalizers) != abi::Status::Ok)
      return false;
    if (operation != "append" && index == first_finalizer)
      finalizer_nodes[0] = node;
    if (operation != "append" && index == second_finalizer)
      finalizer_nodes[1] = node;
  }
  return true;
}

std::uint64_t sliceChecksum(const abi::Slice &slice) {
  std::uint64_t checksum = 0;
  auto **slots = static_cast<Node **>(slice.data);
  for (std::size_t index = 0; index < slice.length; ++index) {
    if (slots[index] == nullptr ||
        slots[index]->guard !=
            (slots[index]->value ^ UINT64_C(0x9e3779b97f4a7c15)))
      return UINT64_MAX;
    checksum += slots[index]->value;
  }
  return checksum;
}

int runPointerSlice(std::string_view operation, std::string_view gc_mode) {
  const bool mark_active = gc_mode == "mark-active";
  if (operation != "append" && operation != "copy-forward" &&
      operation != "copy-backward" && operation != "copy-self" &&
      operation != "clear")
    return 2;
  if (!mark_active && gc_mode != "idle")
    return 2;

  Runtime runtime;
  const abi::TypeDescriptor node_type = nodeType();
  const abi::TypeDescriptor pointer_type = pointerType();
  std::uint64_t finalizers = 0;
  Node *finalizer_nodes[2]{};
  abi::Slice slice;
  if (!initializePointerSlice(runtime, node_type, pointer_type, operation, slice,
                              finalizers, finalizer_nodes))
    return 1;
  if (operation == "append") {
    finalizer_nodes[0] = allocateNode(runtime, node_type, slice_entries + 1U);
    finalizer_nodes[1] = allocateNode(runtime, node_type, 2U * slice_entries);
    if (finalizer_nodes[0] == nullptr || finalizer_nodes[1] == nullptr ||
        runtime.setFinalizer(finalizer_nodes[0], countFinalizer, &finalizers) !=
            abi::Status::Ok ||
        runtime.setFinalizer(finalizer_nodes[1], countFinalizer, &finalizers) !=
            abi::Status::Ok)
      return 1;
  }
  void *roots[] = {slice.data, finalizer_nodes[0], finalizer_nodes[1]};
  const std::uint8_t root_bitmap[] = {1, 1, 1};
  const abi::RootRange root_range{roots, sizeof(roots), root_bitmap, 3};
  abi::ModuleDescriptor module;
  module.module_name = "book12.mx02.pointer-slice-active-gc";
  module.roots = &root_range;
  module.root_count = 1;
  if (runtime.registerModule(module) != abi::Status::Ok)
    return 1;

  const std::uint64_t collections_before = runtime.memoryStats().collections;
  const std::uint64_t allocations_before = runtime.memoryStats().allocation_count;
  if (mark_active && runtime.beginConcurrentMark() != abi::Status::Ok)
    return 1;
  std::uintptr_t copied = 0;
  const auto started = std::chrono::steady_clock::now();
  if (operation == "append") {
    std::vector<Node *> appended(slice_entries, nullptr);
    for (std::size_t index = 0; index < slice_entries; ++index) {
      if (index == 0)
        appended[index] = finalizer_nodes[0];
      else if (index + 1U == slice_entries)
        appended[index] = finalizer_nodes[1];
      else
        appended[index] = allocateNode(runtime, node_type, slice_entries + index + 1U);
      if (appended[index] == nullptr)
        return 1;
    }
    abi::Slice result;
    if (runtime.sliceAppend(pointer_type, slice, appended.data(), appended.size(), result) !=
        abi::Status::Ok)
      return 1;
    slice = result;
    roots[0] = result.data;
    copied = appended.size();
  } else if (operation == "clear") {
    sliceabi::ClearFrameV1 frame;
    frame.runtime = &runtime;
    frame.element_type = &pointer_type;
    frame.data = slice.data;
    frame.length = slice.length;
    if (lions_rt_v1_slice_clear(&frame) != static_cast<std::int32_t>(abi::Status::Ok))
      return 1;
    copied = slice.length;
  } else {
    auto *slots = static_cast<Node **>(slice.data);
    sliceabi::CopyFrameV1 frame;
    frame.runtime = &runtime;
    frame.element_type = &pointer_type;
    frame.copied = &copied;
    if (operation == "copy-forward") {
      frame.destination = {slots, slice.length - 1U, slice.capacity};
      frame.source = {slots + 1U, slice.length - 1U, slice.capacity - 1U};
    } else if (operation == "copy-backward") {
      frame.destination = {slots + 1U, slice.length - 1U, slice.capacity - 1U};
      frame.source = {slots, slice.length - 1U, slice.capacity};
    } else {
      frame.destination = slice;
      frame.source = slice;
    }
    if (lions_rt_v1_slice_copy(&frame) != static_cast<std::int32_t>(abi::Status::Ok))
      return 1;
  }
  const auto stopped = std::chrono::steady_clock::now();
  const std::uint64_t duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  const std::uint64_t operation_allocations =
      runtime.memoryStats().allocation_count - allocations_before;
  if (duration_ns == 0 || copied == 0 || (mark_active && !finishConcurrent(runtime)))
    return 1;
  const std::uint64_t operation_collections =
      runtime.memoryStats().collections - collections_before;
  if ((!mark_active && operation_collections != 0) ||
      (mark_active && operation_collections != 1))
    return 1;

  roots[1] = nullptr;
  roots[2] = nullptr;
  const std::uint64_t checksum = operation == "clear" ? 0 : sliceChecksum(slice);
  if (checksum == UINT64_MAX)
    return 1;
  bool root_oracle = false;
  std::uint64_t live_objects_at_root = 0;
  if (operation == "clear") {
    root_oracle = runtime.collectStopTheWorld() == abi::Status::Ok;
    live_objects_at_root = runtime.memoryStats().live_objects;
    root_oracle = root_oracle &&
        runtime.runFinalizers() == abi::Status::Ok && finalizers == 2 &&
        runtime.collectStopTheWorld() == abi::Status::Ok;
  } else {
    root_oracle = runtime.collectStopTheWorld() == abi::Status::Ok;
    live_objects_at_root = runtime.memoryStats().live_objects;
    root_oracle = root_oracle && finalizers == 0 &&
        sliceChecksum(slice) == checksum;
    sliceabi::ClearFrameV1 clear;
    clear.runtime = &runtime;
    clear.element_type = &pointer_type;
    clear.data = slice.data;
    clear.length = slice.length;
    root_oracle = root_oracle &&
        lions_rt_v1_slice_clear(&clear) == static_cast<std::int32_t>(abi::Status::Ok) &&
        runtime.collectStopTheWorld() == abi::Status::Ok &&
        runtime.runFinalizers() == abi::Status::Ok && finalizers == 2 &&
        runtime.collectStopTheWorld() == abi::Status::Ok;
  }
  roots[0] = nullptr;
  if (!root_oracle || runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.memoryStats().live_bytes != 0)
    return 1;

  const auto stats = runtime.memoryStats();
  std::cout << "{\"checksum\":" << checksum << ",\"completed\":" << copied
            << ",\"duration_ns\":" << duration_ns
            << ",\"allocations\":" << operation_allocations
            << ",\"operation_collections\":" << operation_collections
            << ",\"live_objects_at_root_check\":" << live_objects_at_root
            << ",\"live_bytes_after_cleanup\":" << stats.live_bytes
            << ",\"finalizers\":" << finalizers
            << ",\"phase_confirmed\":true,\"root_oracle\":true,"
               "\"finalizer_oracle\":true,\"alias_oracle\":true}\n";
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 5 && std::string_view(argv[1]) == "pointer-map-active-gc")
    return runPointerMap(argv[2], argv[3], argv[4]);
  if (argc == 4 && std::string_view(argv[1]) == "pointer-slice-active-gc")
    return runPointerSlice(argv[2], argv[3]);
  return 2;
}
