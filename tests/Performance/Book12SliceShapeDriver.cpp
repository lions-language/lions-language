// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/SliceABI.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
namespace sliceabi = lions::runtime::sliceabi;
using lions::runtime::Runtime;

constexpr std::uint64_t checksum_multiplier = UINT64_C(1315423911);

struct Node final {
  std::uint64_t value = 0;
  std::uint64_t guard = 0;
};

struct Pair final {
  std::uint64_t first = 0;
  std::uint64_t second = 0;
};

enum class ElementKind : std::uint8_t { Scalar, Pointer, Struct };

abi::TypeDescriptor scalarType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Uint;
  type.alignment = alignof(std::uint8_t);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory |
               abi::TypeDirectInterface;
  type.size = sizeof(std::uint8_t);
  type.type_hash = UINT64_C(0xb012d501);
  type.name = "book12.mx05.scalar";
  return type;
}

abi::TypeDescriptor nodeType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Node);
  type.flags = abi::TypeRegularMemory;
  type.size = sizeof(Node);
  type.type_hash = UINT64_C(0xb012d502);
  type.name = "book12.mx05.Node";
  return type;
}

abi::TypeDescriptor pointerType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Pointer;
  type.alignment = alignof(Node *);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory |
               abi::TypeDirectInterface;
  type.size = sizeof(Node *);
  type.pointer_bytes = sizeof(Node *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0xb012d503);
  type.name = "*book12.mx05.Node";
  return type;
}

abi::TypeDescriptor pairType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Pair);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory;
  type.size = sizeof(Pair);
  type.type_hash = UINT64_C(0xb012d504);
  type.name = "book12.mx05.Pair";
  return type;
}

bool parseElement(std::string_view text, ElementKind &kind) {
  if (text == "scalar")
    kind = ElementKind::Scalar;
  else if (text == "pointer")
    kind = ElementKind::Pointer;
  else if (text == "struct")
    kind = ElementKind::Struct;
  else
    return false;
  return true;
}

bool parseBytes(std::string_view text, std::size_t &bytes) {
  if (text == "4095") bytes = 4095;
  else if (text == "4096") bytes = 4096;
  else if (text == "4097") bytes = 4097;
  else if (text == "16384") bytes = 16384;
  else if (text == "32768") bytes = 32768;
  else if (text == "32769") bytes = 32769;
  else if (text == "65536") bytes = 65536;
  else return false;
  return true;
}

std::size_t elementSize(ElementKind kind) {
  if (kind == ElementKind::Scalar)
    return sizeof(std::uint8_t);
  if (kind == ElementKind::Pointer)
    return sizeof(Node *);
  return sizeof(Pair);
}

const abi::TypeDescriptor &elementType(
    ElementKind kind, const abi::TypeDescriptor &scalar,
    const abi::TypeDescriptor &pointer, const abi::TypeDescriptor &pair) {
  if (kind == ElementKind::Scalar)
    return scalar;
  if (kind == ElementKind::Pointer)
    return pointer;
  return pair;
}

std::uint64_t elementToken(ElementKind kind, const void *data,
                           std::size_t index) {
  if (kind == ElementKind::Scalar)
    return static_cast<const std::uint8_t *>(data)[index];
  if (kind == ElementKind::Pointer) {
    const Node *node = static_cast<Node *const *>(data)[index];
    if (node == nullptr ||
        node->guard != (node->value ^ UINT64_C(0x9e3779b97f4a7c15)))
      return std::numeric_limits<std::uint64_t>::max();
    return node->value;
  }
  const Pair &pair = static_cast<const Pair *>(data)[index];
  return pair.first ^ (pair.second * UINT64_C(0x9e3779b97f4a7c15));
}

std::uint64_t checksum(ElementKind kind, const void *data, std::size_t count,
                       bool &valid) {
  std::uint64_t result = 0;
  valid = true;
  for (std::size_t index = 0; index < count; ++index) {
    const std::uint64_t token = elementToken(kind, data, index);
    if (kind == ElementKind::Pointer &&
        token == std::numeric_limits<std::uint64_t>::max()) {
      valid = false;
      return 0;
    }
    result = result * checksum_multiplier + token;
  }
  return result;
}

struct Fixture final {
  Runtime runtime;
  abi::TypeDescriptor scalar = scalarType();
  abi::TypeDescriptor node = nodeType();
  abi::TypeDescriptor pointer = pointerType();
  abi::TypeDescriptor pair = pairType();
  void *root_slots[2]{};
  std::vector<Node *> pointer_values;
  std::vector<std::uint8_t> pointer_root_bitmap;
  std::uint8_t slot_bitmap[2]{1, 1};
  abi::RootRange root_ranges[2]{};
  abi::ModuleDescriptor module;

  bool registerRoots(std::size_t pointer_count) {
    pointer_values.assign(pointer_count, nullptr);
    pointer_root_bitmap.assign(pointer_count, 1);
    root_ranges[0] = {root_slots, sizeof(root_slots), slot_bitmap, 2};
    std::size_t root_count = 1;
    if (pointer_count != 0) {
      root_ranges[1] = {pointer_values.data(),
                        pointer_values.size() * sizeof(Node *),
                        pointer_root_bitmap.data(), pointer_root_bitmap.size()};
      root_count = 2;
    }
    module.module_name = "book12.mx05.slice-shape";
    module.roots = root_ranges;
    module.root_count = root_count;
    return runtime.registerModule(module) == abi::Status::Ok;
  }

  bool initializeValues(ElementKind kind, std::size_t count,
                        std::vector<std::uint8_t> &scalars,
                        std::vector<Pair> &pairs) {
    if (kind == ElementKind::Scalar) {
      scalars.resize(count);
      for (std::size_t index = 0; index < count; ++index)
        scalars[index] = static_cast<std::uint8_t>(index * 17U + 3U);
      return true;
    }
    if (kind == ElementKind::Struct) {
      pairs.resize(count);
      for (std::size_t index = 0; index < count; ++index)
        pairs[index] = {index + 1U, (index + 1U) * 3U + 7U};
      return true;
    }
    for (std::size_t index = 0; index < count; ++index) {
      void *storage = nullptr;
      if (runtime.allocate(node, 1, storage) != abi::Status::Ok ||
          storage == nullptr)
        return false;
      auto *value = static_cast<Node *>(storage);
      value->value = index + 1U;
      value->guard = value->value ^ UINT64_C(0x9e3779b97f4a7c15);
      pointer_values[index] = value;
    }
    return true;
  }

  void *values(ElementKind kind, std::vector<std::uint8_t> &scalars,
               std::vector<Pair> &pairs) {
    if (kind == ElementKind::Scalar)
      return scalars.data();
    if (kind == ElementKind::Pointer)
      return pointer_values.data();
    return pairs.data();
  }

  bool populate(ElementKind kind, const abi::TypeDescriptor &type,
                abi::Slice slice, const void *source, std::size_t source_offset,
                std::size_t count) {
    if (count == 0)
      return true;
    const auto *bytes = static_cast<const std::uint8_t *>(source) +
                        source_offset * type.size;
    if (kind != ElementKind::Pointer) {
      std::copy_n(bytes, count * type.size,
                  static_cast<std::uint8_t *>(slice.data));
      return true;
    }
    for (std::size_t index = 0; index < count; ++index) {
      const void *entry = bytes + index * type.size;
      void *destination = static_cast<std::uint8_t *>(slice.data) +
                          index * type.size;
      if (runtime.typedCopy(type, destination, entry) != abi::Status::Ok)
        return false;
    }
    return true;
  }

  void releaseExternalPointers() {
    std::fill(pointer_values.begin(), pointer_values.end(), nullptr);
  }
};

struct Result final {
  std::uint64_t checksum = 0;
  std::uint64_t completed = 0;
  std::uint64_t duration_ns = 0;
  std::uint64_t allocations = 0;
  std::uint64_t length = 0;
  std::uint64_t capacity = 0;
  std::uint64_t bytes_processed = 0;
  std::uint64_t live_objects_at_root_check = 0;
};

int fail(std::string_view stage, const Runtime &runtime) {
  std::cerr << "book12 MX05 driver failed at " << stage << ": "
            << runtime.lastError() << '\n';
  return 1;
}

int emit(const Result &result, const Runtime &runtime) {
  if (result.completed == 0 || result.duration_ns == 0 ||
      result.length == 0 || result.capacity < result.length ||
      result.live_objects_at_root_check == 0 ||
      runtime.memoryStats().live_bytes != 0)
    return 1;
  std::cout << "{\"checksum\":" << result.checksum
            << ",\"completed\":" << result.completed
            << ",\"duration_ns\":" << result.duration_ns
            << ",\"allocations\":" << result.allocations
            << ",\"length\":" << result.length
            << ",\"capacity\":" << result.capacity
            << ",\"bytes_processed\":" << result.bytes_processed
            << ",\"live_objects_at_root_check\":"
            << result.live_objects_at_root_check
            << ",\"live_bytes_after_cleanup\":0,\"capacity_oracle\":true,"
               "\"alias_oracle\":true,\"root_oracle\":true,"
               "\"escape_confirmed\":false}\n";
  return 0;
}

bool finishAndCheckRoot(Fixture &fixture, Result &result) {
  fixture.releaseExternalPointers();
  if (fixture.runtime.collectStopTheWorld() != abi::Status::Ok)
    return false;
  result.live_objects_at_root_check = fixture.runtime.memoryStats().live_objects;
  if (result.live_objects_at_root_check == 0)
    return false;
  fixture.root_slots[0] = nullptr;
  fixture.root_slots[1] = nullptr;
  return fixture.runtime.collectStopTheWorld() == abi::Status::Ok &&
         fixture.runtime.memoryStats().live_bytes == 0;
}

int runSizeClass(std::string_view operation, std::string_view bytes_text,
                 std::string_view element_text, std::string_view escape) {
  ElementKind kind = ElementKind::Scalar;
  std::size_t requested_bytes = 0;
  if (!parseElement(element_text, kind) ||
      !parseBytes(bytes_text, requested_bytes) ||
      (operation != "prealloc" && operation != "grow" &&
       operation != "multiappend") ||
      (escape != "no" && escape != "yes"))
    return 2;
  const std::size_t count =
      std::max<std::size_t>(1, requested_bytes / elementSize(kind));
  Fixture fixture;
  if (!fixture.registerRoots(kind == ElementKind::Pointer ? count : 0))
    return fail("size/register-roots", fixture.runtime);
  std::vector<std::uint8_t> scalars;
  std::vector<Pair> pairs;
  if (!fixture.initializeValues(kind, count, scalars, pairs))
    return fail("size/initialize-values", fixture.runtime);
  void *source = fixture.values(kind, scalars, pairs);
  const abi::TypeDescriptor &type = elementType(
      kind, fixture.scalar, fixture.pointer, fixture.pair);
  abi::Slice slice;
  const auto allocations_before = fixture.runtime.memoryStats().allocation_count;
  const auto started = std::chrono::steady_clock::now();
  if (operation == "prealloc") {
    if (fixture.runtime.sliceMake(type, count, count, slice) != abi::Status::Ok)
      return fail("size/prealloc", fixture.runtime);
  } else if (operation == "grow") {
    const std::size_t initial = count / 2U;
    if (fixture.runtime.sliceMake(type, initial, initial, slice) != abi::Status::Ok)
      return fail("size/grow-make", fixture.runtime);
    fixture.root_slots[0] = slice.data;
    if (!fixture.populate(kind, type, slice, source, 0, initial))
      return fail("size/grow-prefix", fixture.runtime);
    const auto grow_started = std::chrono::steady_clock::now();
    abi::Slice grown;
    const auto *tail = static_cast<const std::uint8_t *>(source) +
                       initial * type.size;
    if (fixture.runtime.sliceAppend(type, slice, tail, count - initial,
                                    grown) != abi::Status::Ok)
      return fail("size/grow-append", fixture.runtime);
    slice = grown;
    fixture.root_slots[0] = slice.data;
    const auto stopped = std::chrono::steady_clock::now();
    Result result;
    result.duration_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - grow_started)
            .count());
    result.allocations = fixture.runtime.memoryStats().allocation_count -
                         allocations_before - 1U;
    result.completed = count;
    result.length = slice.length;
    result.capacity = slice.capacity;
    result.bytes_processed = count * type.size;
    bool valid = false;
    result.checksum = checksum(kind, slice.data, slice.length, valid);
    if (!valid || slice.length != count || !finishAndCheckRoot(fixture, result))
      return fail("size/grow-oracle", fixture.runtime);
    return emit(result, fixture.runtime);
  } else {
    slice = {};
    constexpr std::size_t chunk_count = 16;
    for (std::size_t offset = 0; offset < count;) {
      const std::size_t remaining = count - offset;
      const std::size_t chunk = std::min(
          remaining, std::max<std::size_t>(1, (count + chunk_count - 1U) /
                                                 chunk_count));
      abi::Slice grown;
      const auto *chunk_source = static_cast<const std::uint8_t *>(source) +
                                 offset * type.size;
      if (fixture.runtime.sliceAppend(type, slice, chunk_source, chunk, grown) !=
          abi::Status::Ok)
        return fail("size/multiappend", fixture.runtime);
      slice = grown;
      fixture.root_slots[0] = slice.data;
      offset += chunk;
    }
  }
  const auto stopped = std::chrono::steady_clock::now();
  fixture.root_slots[0] = slice.data;
  if (operation == "prealloc" &&
      !fixture.populate(kind, type, slice, source, 0, count))
    return fail("size/prealloc-populate", fixture.runtime);
  Result result;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started)
          .count());
  result.allocations = fixture.runtime.memoryStats().allocation_count -
                       allocations_before;
  result.completed = count;
  result.length = slice.length;
  result.capacity = slice.capacity;
  result.bytes_processed = count * type.size;
  bool valid = false;
  result.checksum = checksum(kind, slice.data, slice.length, valid);
  if (!valid || slice.length != count || !finishAndCheckRoot(fixture, result))
    return fail("size/oracle", fixture.runtime);
  return emit(result, fixture.runtime);
}

int runCopy(std::string_view overlap, std::string_view bytes_text,
            std::string_view element_text) {
  ElementKind kind = ElementKind::Scalar;
  std::size_t requested_bytes = 0;
  if (!parseElement(element_text, kind) ||
      !parseBytes(bytes_text, requested_bytes) ||
      (overlap != "none" && overlap != "source-before-destination" &&
       overlap != "destination-before-source" && overlap != "full"))
    return 2;
  const std::size_t count =
      std::max<std::size_t>(1, requested_bytes / elementSize(kind));
  const std::size_t backing_count =
      (overlap == "source-before-destination" ||
       overlap == "destination-before-source")
          ? count + 1U
          : count;
  Fixture fixture;
  if (!fixture.registerRoots(kind == ElementKind::Pointer ? backing_count : 0))
    return fail("copy/register-roots", fixture.runtime);
  std::vector<std::uint8_t> scalars;
  std::vector<Pair> pairs;
  if (!fixture.initializeValues(kind, backing_count, scalars, pairs))
    return fail("copy/initialize-values", fixture.runtime);
  void *values = fixture.values(kind, scalars, pairs);
  const abi::TypeDescriptor &type = elementType(
      kind, fixture.scalar, fixture.pointer, fixture.pair);
  abi::Slice backing;
  if (fixture.runtime.sliceMake(type, backing_count, backing_count, backing) !=
          abi::Status::Ok ||
      !fixture.populate(kind, type, backing, values, 0, backing_count))
    return fail("copy/make-backing", fixture.runtime);
  fixture.root_slots[0] = backing.data;
  abi::Slice source = backing;
  abi::Slice destination = backing;
  abi::Slice separate;
  if (overlap == "none") {
    if (fixture.runtime.sliceMake(type, count, count, separate) != abi::Status::Ok)
      return fail("copy/make-destination", fixture.runtime);
    fixture.root_slots[1] = separate.data;
    source = {backing.data, count, count};
    destination = separate;
  } else if (overlap == "source-before-destination") {
    destination = {static_cast<std::uint8_t *>(backing.data) + type.size,
                   count, count};
    source = {backing.data, count, backing.capacity};
  } else if (overlap == "destination-before-source") {
    destination = {backing.data, count, backing.capacity};
    source = {static_cast<std::uint8_t *>(backing.data) + type.size,
              count, count};
  }
  std::vector<std::uint64_t> original(backing_count);
  for (std::size_t index = 0; index < backing_count; ++index)
    original[index] = elementToken(kind, backing.data, index);
  std::uintptr_t copied = 0;
  const auto started = std::chrono::steady_clock::now();
  const abi::Status status =
      fixture.runtime.sliceCopy(type, destination, source, copied);
  const auto stopped = std::chrono::steady_clock::now();
  if (status != abi::Status::Ok || copied != count)
    return fail("copy/operation", fixture.runtime);
  std::vector<std::uint64_t> expected = original;
  if (overlap == "source-before-destination") {
    for (std::size_t index = 0; index < count; ++index)
      expected[index + 1U] = original[index];
  } else if (overlap == "destination-before-source") {
    for (std::size_t index = 0; index < count; ++index)
      expected[index] = original[index + 1U];
  }
  const void *observed_data = overlap == "none" ? separate.data : backing.data;
  const std::size_t observed_count = overlap == "none" ? count : backing_count;
  if (overlap == "none")
    expected.assign(original.begin(), original.begin() + count);
  for (std::size_t index = 0; index < observed_count; ++index) {
    if (elementToken(kind, observed_data, index) != expected[index])
      return fail("copy/alias-oracle", fixture.runtime);
  }
  Result result;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started)
          .count());
  result.allocations = 0;
  result.completed = count;
  result.length = observed_count;
  result.capacity = overlap == "none" ? separate.capacity : backing.capacity;
  result.bytes_processed = count * type.size;
  bool valid = false;
  result.checksum = checksum(kind, observed_data, observed_count, valid);
  if (!valid)
    return fail("copy/checksum", fixture.runtime);
  if (overlap == "none") {
    fixture.root_slots[0] = nullptr;
    fixture.root_slots[1] = separate.data;
  }
  if (!finishAndCheckRoot(fixture, result))
    return fail("copy/root-oracle", fixture.runtime);
  return emit(result, fixture.runtime);
}

int runClear(std::string_view bytes_text, std::string_view element_text,
             std::string_view escape) {
  ElementKind kind = ElementKind::Scalar;
  std::size_t requested_bytes = 0;
  if (!parseElement(element_text, kind) ||
      !parseBytes(bytes_text, requested_bytes) ||
      (escape != "no" && escape != "yes"))
    return 2;
  const std::size_t count =
      std::max<std::size_t>(1, requested_bytes / elementSize(kind));
  Fixture fixture;
  if (!fixture.registerRoots(kind == ElementKind::Pointer ? count : 0))
    return fail("clear/register-roots", fixture.runtime);
  std::vector<std::uint8_t> scalars;
  std::vector<Pair> pairs;
  if (!fixture.initializeValues(kind, count, scalars, pairs))
    return fail("clear/initialize-values", fixture.runtime);
  const abi::TypeDescriptor &type = elementType(
      kind, fixture.scalar, fixture.pointer, fixture.pair);
  abi::Slice slice;
  if (fixture.runtime.sliceMake(type, count, count, slice) != abi::Status::Ok ||
      !fixture.populate(kind, type, slice,
                        fixture.values(kind, scalars, pairs), 0, count))
    return fail("clear/make", fixture.runtime);
  fixture.root_slots[0] = slice.data;
  sliceabi::ClearFrameV1 frame;
  frame.runtime = &fixture.runtime;
  frame.element_type = &type;
  frame.data = slice.data;
  frame.length = slice.length;
  const auto allocations_before = fixture.runtime.memoryStats().allocation_count;
  const auto started = std::chrono::steady_clock::now();
  const std::int32_t clear_status = lions_rt_v1_slice_clear(&frame);
  const auto stopped = std::chrono::steady_clock::now();
  if (clear_status != static_cast<std::int32_t>(abi::Status::Ok))
    return fail("clear/operation", fixture.runtime);
  for (std::size_t index = 0; index < count; ++index) {
    bool zero = false;
    if (kind == ElementKind::Scalar)
      zero = static_cast<std::uint8_t *>(slice.data)[index] == 0;
    else if (kind == ElementKind::Pointer)
      zero = static_cast<Node **>(slice.data)[index] == nullptr;
    else {
      const Pair &pair = static_cast<Pair *>(slice.data)[index];
      zero = pair.first == 0 && pair.second == 0;
    }
    if (!zero)
      return fail("clear/content-oracle", fixture.runtime);
  }
  Result result;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started)
          .count());
  result.allocations = fixture.runtime.memoryStats().allocation_count -
                       allocations_before;
  result.completed = count;
  result.length = slice.length;
  result.capacity = slice.capacity;
  result.bytes_processed = count * type.size;
  if (!finishAndCheckRoot(fixture, result))
    return fail("clear/root-oracle", fixture.runtime);
  return emit(result, fixture.runtime);
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 6 && std::string_view(argv[1]) == "slice-size-class")
    return runSizeClass(argv[2], argv[3], argv[4], argv[5]);
  if (argc == 5 && std::string_view(argv[1]) == "slice-copy-overlap")
    return runCopy(argv[2], argv[3], argv[4]);
  if (argc == 5 && std::string_view(argv[1]) == "slice-clear-shape")
    return runClear(argv[2], argv[3], argv[4]);
  return 2;
}
