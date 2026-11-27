// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/SliceABI.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::Runtime;

abi::TypeDescriptor regularType(abi::TypeKind kind, std::uint64_t size, std::uint8_t alignment,
                                std::uint64_t hash, const char *name,
                                std::uint32_t extra_flags = 0) {
  abi::TypeDescriptor type;
  type.kind = kind;
  type.alignment = alignment;
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | extra_flags;
  type.size = size;
  type.type_hash = hash;
  type.name = name;
  return type;
}

const abi::TypeDescriptor int_type =
    regularType(abi::TypeKind::Int, sizeof(std::int64_t), alignof(std::int64_t), 0xb001, "int",
                abi::TypeDirectInterface);

struct Pair final {
  std::int64_t left = 0;
  std::int64_t right = 0;
};

const abi::TypeDescriptor pair_type = [] {
  static const abi::FieldDescriptor fields[] = {
      {"left", &int_type, offsetof(Pair, left), 0, 0},
      {"right", &int_type, offsetof(Pair, right), 0, 0},
  };
  abi::TypeDescriptor type =
      regularType(abi::TypeKind::Struct, sizeof(Pair), alignof(Pair), 0xb004,
                  "benchmark.Pair");
  type.fields = fields;
  type.field_count = std::size(fields);
  type.hash = lions::runtime::hashAggregate;
  type.equal = lions::runtime::equalAggregate;
  return type;
}();

const abi::TypeDescriptor string_type = [] {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::String;
  type.alignment = alignof(abi::String);
  type.flags = abi::TypeComparable;
  type.size = sizeof(abi::String);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = std::size(bitmap);
  type.type_hash = 0xb005;
  type.name = "string";
  type.hash = lions::runtime::hashString;
  type.equal = lions::runtime::equalString;
  return type;
}();

const abi::TypeDescriptor empty_interface_type = [] {
  static constexpr std::uint8_t bitmap[] = {0, 1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Interface;
  type.alignment = alignof(abi::EmptyInterface);
  type.flags = abi::TypeComparable;
  type.size = sizeof(abi::EmptyInterface);
  type.pointer_bytes = sizeof(abi::EmptyInterface);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = std::size(bitmap);
  type.type_hash = 0xb006;
  type.name = "interface{}";
  type.hash = lions::runtime::hashEmptyInterface;
  type.equal = lions::runtime::equalEmptyInterface;
  return type;
}();

struct Environment final {
  std::int64_t value;
};
const abi::TypeDescriptor environment_type =
    regularType(abi::TypeKind::Struct, sizeof(Environment), alignof(Environment), 0xb002,
                "benchmark.Environment");

abi::Status add(Runtime &, void *environment, const void *arguments, void *result) noexcept {
  *static_cast<std::int64_t *>(result) = static_cast<Environment *>(environment)->value +
                                         *static_cast<const std::int64_t *>(arguments);
  return abi::Status::Ok;
}

struct DeferEnvironment final {
  std::int64_t *sum;
  std::int64_t value;
};
const abi::TypeDescriptor defer_environment_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(DeferEnvironment);
  type.size = sizeof(DeferEnvironment);
  type.pointer_bytes = sizeof(void *);
  static const std::uint8_t bitmap[] = {1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = 0xb003;
  type.name = "benchmark.DeferEnvironment";
  return type;
}();

abi::Status accumulate(Runtime &, void *environment, const void *, void *) noexcept {
  auto *value = static_cast<DeferEnvironment *>(environment);
  *value->sum += value->value;
  return abi::Status::Ok;
}

bool check(abi::Status status) {
  if (status == abi::Status::Ok) {
    return true;
  }
  std::cerr << "runtime status: " << abi::statusName(status) << '\n';
  return false;
}

std::uint64_t stringKernel(Runtime &runtime, std::uint64_t iterations, bool &ok) {
  const abi::String left{reinterpret_cast<const std::uint8_t *>("lion"), 4};
  const abi::String right{reinterpret_cast<const std::uint8_t *>("s"), 1};
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    abi::String joined;
    if (!check(runtime.stringConcat(left, right, joined))) {
      ok = false;
      return 0;
    }
    checksum += joined.length;
  }
  return checksum;
}

std::uint64_t sliceKernel(Runtime &runtime, std::uint64_t iterations, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    abi::Slice slice;
    if (!check(runtime.sliceMake(int_type, 0, 0, slice))) {
      ok = false;
      return 0;
    }
    const std::int64_t values[] = {static_cast<std::int64_t>(index),
                                   static_cast<std::int64_t>(index + 1),
                                   static_cast<std::int64_t>(index + 2)};
    abi::Slice appended;
    if (!check(runtime.sliceAppend(int_type, slice, values, 3, appended))) {
      ok = false;
      return 0;
    }
    const auto *items = static_cast<const std::int64_t *>(appended.data);
    checksum += static_cast<std::uint64_t>(items[0] + items[1] + items[2]) + appended.length;
  }
  return checksum;
}

std::uint64_t mapKernel(Runtime &runtime, std::uint64_t iterations, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    std::unique_ptr<lions::runtime::Map> map;
    if (!check(runtime.mapMake(int_type, int_type, map))) {
      ok = false;
      return 0;
    }
    const std::int64_t key = static_cast<std::int64_t>(index);
    const std::int64_t inserted = key * 3;
    if (!check(runtime.mapAssign(map.get(), &key, &inserted))) {
      ok = false;
      return 0;
    }
    std::int64_t value = 0;
    bool found = false;
    if (!check(runtime.mapLookup(map.get(), &key, &value, found)) || !found) {
      ok = false;
      return 0;
    }
    checksum += static_cast<std::uint64_t>(value) + runtime.mapLength(map.get());
  }
  return checksum;
}

enum class MapMatrixMode : std::uint8_t { Hit, Miss, Churn };

std::uint64_t mapIntegerMatrixKernel(Runtime &runtime, std::uint64_t iterations,
                                     std::int64_t entries, MapMatrixMode mode, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t turn = 0; turn < iterations; ++turn) {
    std::unique_ptr<lions::runtime::Map> map;
    if (!check(runtime.mapMake(int_type, int_type, map))) {
      ok = false;
      return 0;
    }
    for (std::int64_t key = 0; key < entries; ++key) {
      const std::int64_t value = static_cast<std::int64_t>(turn) + key * 3 + 7;
      if (!check(runtime.mapAssign(map.get(), &key, &value))) {
        ok = false;
        return 0;
      }
    }
    if (mode == MapMatrixMode::Churn) {
      for (std::int64_t key = 0; key < entries; ++key) {
        const std::int64_t value = static_cast<std::int64_t>(turn) + key * 5 + 11;
        if (!check(runtime.mapDelete(map.get(), &key)) ||
            !check(runtime.mapAssign(map.get(), &key, &value))) {
          ok = false;
          return 0;
        }
      }
    }
    for (std::int64_t index = 0; index < entries; ++index) {
      const std::int64_t key = mode == MapMatrixMode::Miss ? index + entries : index;
      std::int64_t value = 0;
      bool found = false;
      if (!check(runtime.mapLookup(map.get(), &key, &value, found)) ||
          found != (mode != MapMatrixMode::Miss)) {
        ok = false;
        return 0;
      }
      checksum += found ? static_cast<std::uint64_t>(value) + 1U : 1U;
    }
    checksum += runtime.mapLength(map.get());
  }
  return checksum;
}

std::uint64_t mapPairMatrixKernel(Runtime &runtime, std::uint64_t iterations,
                                  std::int64_t entries, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t turn = 0; turn < iterations; ++turn) {
    std::unique_ptr<lions::runtime::Map> map;
    if (!check(runtime.mapMake(pair_type, int_type, map))) {
      ok = false;
      return 0;
    }
    for (std::int64_t index = 0; index < entries; ++index) {
      const Pair key{index, index * 2 + 1};
      const std::int64_t value = static_cast<std::int64_t>(turn) + index * 7 + 3;
      if (!check(runtime.mapAssign(map.get(), &key, &value))) {
        ok = false;
        return 0;
      }
    }
    for (std::int64_t index = 0; index < entries; ++index) {
      const Pair key{index, index * 2 + 1};
      std::int64_t value = 0;
      bool found = false;
      if (!check(runtime.mapLookup(map.get(), &key, &value, found)) || !found) {
        ok = false;
        return 0;
      }
      checksum += static_cast<std::uint64_t>(value) + 1U;
    }
    checksum += runtime.mapLength(map.get());
  }
  return checksum;
}

std::uint64_t mapInterfaceMatrixKernel(Runtime &runtime, std::uint64_t iterations,
                                       std::int64_t entries, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t turn = 0; turn < iterations; ++turn) {
    std::unique_ptr<lions::runtime::Map> map;
    if (!check(runtime.mapMake(empty_interface_type, int_type, map))) {
      ok = false;
      return 0;
    }
    for (std::int64_t index = 0; index < entries; ++index) {
      const abi::EmptyInterface key{
          &int_type, reinterpret_cast<void *>(static_cast<std::uintptr_t>(index))};
      const std::int64_t value = static_cast<std::int64_t>(turn) + index * 11 + 5;
      if (!check(runtime.mapAssign(map.get(), &key, &value))) {
        ok = false;
        return 0;
      }
    }
    for (std::int64_t index = 0; index < entries; ++index) {
      const abi::EmptyInterface key{
          &int_type, reinterpret_cast<void *>(static_cast<std::uintptr_t>(index))};
      std::int64_t value = 0;
      bool found = false;
      if (!check(runtime.mapLookup(map.get(), &key, &value, found)) || !found) {
        ok = false;
        return 0;
      }
      checksum += static_cast<std::uint64_t>(value) + 1U;
    }
    checksum += runtime.mapLength(map.get());
  }
  return checksum;
}

std::uint64_t mapStringMatrixKernel(Runtime &runtime, std::uint64_t iterations,
                                    std::int64_t entries, bool &ok) {
  std::vector<std::string> storage;
  std::vector<abi::String> keys;
  storage.reserve(static_cast<std::size_t>(entries));
  keys.reserve(static_cast<std::size_t>(entries));
  for (std::int64_t index = 0; index < entries; ++index)
    storage.push_back("matrix-key-" + std::to_string(index));
  for (const std::string &key : storage) {
    keys.push_back({reinterpret_cast<const std::uint8_t *>(key.data()), key.size()});
  }
  std::uint64_t checksum = 0;
  for (std::uint64_t turn = 0; turn < iterations; ++turn) {
    std::unique_ptr<lions::runtime::Map> map;
    if (!check(runtime.mapMake(string_type, int_type, map))) {
      ok = false;
      return 0;
    }
    for (std::int64_t index = 0; index < entries; ++index) {
      const std::int64_t value = static_cast<std::int64_t>(turn) + index * 13 + 9;
      if (!check(runtime.mapAssign(map.get(), &keys[static_cast<std::size_t>(index)], &value))) {
        ok = false;
        return 0;
      }
    }
    for (std::int64_t index = 0; index < entries; ++index) {
      std::int64_t value = 0;
      bool found = false;
      if (!check(runtime.mapLookup(map.get(), &keys[static_cast<std::size_t>(index)], &value,
                                   found)) ||
          !found) {
        ok = false;
        return 0;
      }
      checksum += static_cast<std::uint64_t>(value) + 1U;
    }
    checksum += runtime.mapLength(map.get());
  }
  return checksum;
}

enum class SliceMatrixMode : std::uint8_t { Preallocated, Grow, CopyOverlap, Clear };

std::uint64_t sliceMatrixKernel(Runtime &runtime, std::uint64_t iterations,
                                SliceMatrixMode mode, bool &ok) {
  constexpr std::size_t entries = 64;
  std::uint64_t checksum = 0;
  for (std::uint64_t turn = 0; turn < iterations; ++turn) {
    std::array<std::int64_t, entries + 1U> values{};
    for (std::size_t index = 0; index < entries; ++index)
      values[index] = static_cast<std::int64_t>(turn + index + 1U);
    if (mode == SliceMatrixMode::CopyOverlap) {
      std::uintptr_t copied = 0;
      const abi::Slice destination{values.data() + 1U, entries, entries};
      const abi::Slice source{values.data(), entries, entries + 1U};
      if (!check(runtime.sliceCopy(int_type, destination, source, copied)) || copied != entries) {
        ok = false;
        return 0;
      }
      checksum += static_cast<std::uint64_t>(values[1]) +
                  static_cast<std::uint64_t>(values[entries]) + copied;
      continue;
    }
    if (mode == SliceMatrixMode::Clear) {
      lions::runtime::sliceabi::ClearFrameV1 clear;
      clear.runtime = &runtime;
      clear.element_type = &int_type;
      clear.data = values.data();
      clear.length = entries;
      if (lions_rt_v1_slice_clear(&clear) != static_cast<std::int32_t>(abi::Status::Ok)) {
        ok = false;
        return 0;
      }
      for (std::size_t index = 0; index < entries; ++index)
        checksum += static_cast<std::uint64_t>(values[index]);
      checksum += entries;
      continue;
    }
    abi::Slice slice;
    const std::uintptr_t initial_capacity =
        mode == SliceMatrixMode::Preallocated ? entries : 0U;
    if (!check(runtime.sliceMake(int_type, 0, initial_capacity, slice))) {
      ok = false;
      return 0;
    }
    if (mode == SliceMatrixMode::Preallocated) {
      abi::Slice appended;
      if (!check(runtime.sliceAppend(int_type, slice, values.data(), entries, appended))) {
        ok = false;
        return 0;
      }
      slice = appended;
    } else {
      for (std::size_t index = 0; index < entries; ++index) {
        abi::Slice appended;
        if (!check(runtime.sliceAppend(int_type, slice, values.data() + index, 1, appended))) {
          ok = false;
          return 0;
        }
        slice = appended;
      }
    }
    const auto *items = static_cast<const std::int64_t *>(slice.data);
    checksum += static_cast<std::uint64_t>(items[0] + items[entries - 1U]) + slice.length;
  }
  return checksum;
}

std::uint64_t interfaceKernel(Runtime &runtime, std::uint64_t iterations, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    const std::int64_t value = static_cast<std::int64_t>(index);
    abi::EmptyInterface boxed;
    if (!check(runtime.interfaceBox(int_type, &value, boxed))) {
      ok = false;
      return 0;
    }
    std::int64_t unboxed = 0;
    bool matched = false;
    if (!check(runtime.interfaceUnbox(boxed, int_type, &unboxed, &matched)) || !matched) {
      ok = false;
      return 0;
    }
    checksum += static_cast<std::uint64_t>(unboxed) + 1;
  }
  return checksum;
}

std::uint64_t closureKernel(Runtime &runtime, std::uint64_t iterations, bool &ok) {
  std::uint64_t checksum = 0;
  const std::int64_t argument = 2;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    const Environment environment{static_cast<std::int64_t>(index)};
    abi::Closure closure;
    if (!check(runtime.makeClosure(add, &environment_type, &environment, closure))) {
      ok = false;
      return 0;
    }
    std::int64_t result = 0;
    if (!check(runtime.invokeClosure(closure, &argument, &result))) {
      ok = false;
      return 0;
    }
    checksum += static_cast<std::uint64_t>(result);
  }
  return checksum;
}

std::uint64_t deferKernel(Runtime &runtime, std::uint64_t iterations, bool &ok) {
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) {
    std::unique_ptr<lions::runtime::ExecutionContext> context = runtime.makeExecutionContext();
    std::int64_t sum = 0;
    for (std::int64_t value : {1, 2}) {
      DeferEnvironment environment{&sum, value};
      abi::Closure closure;
      if (!check(runtime.makeClosure(accumulate, &defer_environment_type, &environment, closure)) ||
          !check(runtime.registerDefer(*context, closure))) {
        ok = false;
        return 0;
      }
    }
    if (!check(runtime.runDefers(*context))) {
      ok = false;
      return 0;
    }
    checksum += static_cast<std::uint64_t>(sum);
  }
  return checksum;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::cerr << "usage: lions-book06-benchmark KERNEL ITERATIONS\n";
    return 2;
  }
  char *end = nullptr;
  const std::uint64_t iterations = std::strtoull(argv[2], &end, 10);
  if (end == argv[2] || *end != '\0' || iterations == 0) {
    std::cerr << "invalid iteration count\n";
    return 2;
  }
  Runtime runtime;
  bool ok = true;
  const std::string_view kernel(argv[1]);
  std::uint64_t checksum = 0;
  if (kernel == "string")
    checksum = stringKernel(runtime, iterations, ok);
  else if (kernel == "slice")
    checksum = sliceKernel(runtime, iterations, ok);
  else if (kernel == "map")
    checksum = mapKernel(runtime, iterations, ok);
  else if (kernel == "map-int-1")
    checksum = mapIntegerMatrixKernel(runtime, iterations, 1, MapMatrixMode::Hit, ok);
  else if (kernel == "map-int-8")
    checksum = mapIntegerMatrixKernel(runtime, iterations, 8, MapMatrixMode::Hit, ok);
  else if (kernel == "map-int-64")
    checksum = mapIntegerMatrixKernel(runtime, iterations, 64, MapMatrixMode::Hit, ok);
  else if (kernel == "map-int-1024")
    checksum = mapIntegerMatrixKernel(runtime, iterations, 1024, MapMatrixMode::Hit, ok);
  else if (kernel == "map-miss-64")
    checksum = mapIntegerMatrixKernel(runtime, iterations, 64, MapMatrixMode::Miss, ok);
  else if (kernel == "map-churn-64")
    checksum = mapIntegerMatrixKernel(runtime, iterations, 64, MapMatrixMode::Churn, ok);
  else if (kernel == "map-pair-64")
    checksum = mapPairMatrixKernel(runtime, iterations, 64, ok);
  else if (kernel == "map-interface-int-64")
    checksum = mapInterfaceMatrixKernel(runtime, iterations, 64, ok);
  else if (kernel == "map-string-64")
    checksum = mapStringMatrixKernel(runtime, iterations, 64, ok);
  else if (kernel == "slice-prealloc-64")
    checksum = sliceMatrixKernel(runtime, iterations, SliceMatrixMode::Preallocated, ok);
  else if (kernel == "slice-grow-64")
    checksum = sliceMatrixKernel(runtime, iterations, SliceMatrixMode::Grow, ok);
  else if (kernel == "slice-copy-overlap-64")
    checksum = sliceMatrixKernel(runtime, iterations, SliceMatrixMode::CopyOverlap, ok);
  else if (kernel == "slice-clear-64")
    checksum = sliceMatrixKernel(runtime, iterations, SliceMatrixMode::Clear, ok);
  else if (kernel == "interface")
    checksum = interfaceKernel(runtime, iterations, ok);
  else if (kernel == "closure")
    checksum = closureKernel(runtime, iterations, ok);
  else if (kernel == "defer")
    checksum = deferKernel(runtime, iterations, ok);
  else {
    std::cerr << "unknown kernel\n";
    return 2;
  }
  if (!ok) {
    return 1;
  }
  std::cout << "checksum=" << checksum
            << " allocations=" << runtime.allocationStats().allocation_count << '\n';
  return 0;
}
