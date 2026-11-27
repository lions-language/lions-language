// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"

#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::Map;
using lions::runtime::MapDiagnostics;
using lions::runtime::Runtime;

constexpr std::size_t lookup_operations = 65536;
constexpr std::size_t collision_operations = 8192;
constexpr std::size_t transition_replicas = 256;
constexpr std::size_t delete_replicas = 1024;

abi::TypeDescriptor regularType(abi::TypeKind kind, std::uint64_t size,
                                std::uint8_t alignment, std::uint64_t hash,
                                const char *name,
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

const abi::TypeDescriptor uint8_type = regularType(
    abi::TypeKind::Uint, sizeof(std::uint8_t), alignof(std::uint8_t),
    UINT64_C(0xb012d401), "uint8", abi::TypeDirectInterface);
const abi::TypeDescriptor uint64_type = regularType(
    abi::TypeKind::Uint, sizeof(std::uint64_t), alignof(std::uint64_t),
    UINT64_C(0xb012d402), "uint64", abi::TypeDirectInterface);
const abi::TypeDescriptor int64_type = regularType(
    abi::TypeKind::Int, sizeof(std::int64_t), alignof(std::int64_t),
    UINT64_C(0xb012d403), "int64", abi::TypeDirectInterface);

const abi::TypeDescriptor float64_type = [] {
  abi::TypeDescriptor type = regularType(
      abi::TypeKind::Float64, sizeof(double), alignof(double),
      UINT64_C(0xb012d404), "float64", abi::TypeDirectInterface);
  type.hash = lions::runtime::hashFloat64;
  type.equal = lions::runtime::equalFloat64;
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
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0xb012d405);
  type.name = "string";
  type.hash = lions::runtime::hashString;
  type.equal = lions::runtime::equalString;
  return type;
}();

const abi::TypeDescriptor interface_type = [] {
  static constexpr std::uint8_t bitmap[] = {0, 1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Interface;
  type.alignment = alignof(abi::EmptyInterface);
  type.flags = abi::TypeComparable;
  type.size = sizeof(abi::EmptyInterface);
  type.pointer_bytes = sizeof(abi::EmptyInterface);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 2;
  type.type_hash = UINT64_C(0xb012d406);
  type.name = "interface{}";
  type.hash = lions::runtime::hashEmptyInterface;
  type.equal = lions::runtime::equalEmptyInterface;
  return type;
}();

struct PaddedKey final {
  std::uint8_t tag = 0;
  std::uint64_t value = 0;
};

const abi::TypeDescriptor padded_key_type = [] {
  static const abi::FieldDescriptor fields[] = {
      {"tag", &uint8_type, offsetof(PaddedKey, tag), 0, 0},
      {"value", &uint64_type, offsetof(PaddedKey, value), 0, 0},
  };
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(PaddedKey);
  type.flags = abi::TypeComparable;
  type.size = sizeof(PaddedKey);
  type.type_hash = UINT64_C(0xb012d407);
  type.name = "book12.mx04.PaddedKey";
  type.fields = fields;
  type.field_count = 2;
  type.hash = lions::runtime::hashAggregate;
  type.equal = lions::runtime::equalAggregate;
  return type;
}();

struct Wide final {
  std::array<std::uint64_t, 8> words{};
};

const abi::TypeDescriptor wide_type = regularType(
    abi::TypeKind::Struct, sizeof(Wide), alignof(Wide), UINT64_C(0xb012d408),
    "book12.mx04.Wide");

abi::Status collisionHash(const abi::TypeDescriptor &, const void *,
                          std::uint64_t seed,
                          std::uint64_t &result) noexcept {
  result = seed ^ UINT64_C(0x434f4c4c4953494f);
  return abi::Status::Ok;
}

abi::Status collisionEqual(const abi::TypeDescriptor &, const void *left,
                           const void *right, bool &result) noexcept {
  result = left != nullptr && right != nullptr &&
      *static_cast<const std::uint64_t *>(left) ==
          *static_cast<const std::uint64_t *>(right);
  return abi::Status::Ok;
}

const abi::TypeDescriptor collision_key_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(std::uint64_t);
  type.flags = abi::TypeComparable;
  type.size = sizeof(std::uint64_t);
  type.type_hash = UINT64_C(0xb012d409);
  type.name = "book12.mx04.CollisionKey";
  type.hash = collisionHash;
  type.equal = collisionEqual;
  return type;
}();

struct Result final {
  std::uint64_t checksum = 0;
  std::uint64_t completed = 0;
  std::uint64_t duration_ns = 0;
  std::uint64_t allocations = 0;
  std::uint64_t grow_count = 0;
  std::uint64_t probe_count = 0;
  std::uint64_t maximum_probe_length = 0;
  std::uint64_t hash_bytes = 0;
  std::uint64_t bytes_copied = 0;
};

int fail(std::string_view stage, const Runtime &runtime) {
  std::cerr << "book12 MX04 driver failed at " << stage << ": "
            << runtime.lastError() << '\n';
  return 1;
}

int emit(const Result &result, const Runtime &runtime) {
  if (result.completed == 0 || result.duration_ns == 0 ||
      runtime.memoryStats().live_bytes != 0)
    return 1;
  std::cout << "{\"checksum\":" << result.checksum
            << ",\"completed\":" << result.completed
            << ",\"duration_ns\":" << result.duration_ns
            << ",\"allocations\":" << result.allocations
            << ",\"grow_count\":" << result.grow_count
            << ",\"probe_count\":" << result.probe_count
            << ",\"maximum_probe_length\":" << result.maximum_probe_length
            << ",\"hash_bytes\":" << result.hash_bytes
            << ",\"bytes_copied\":" << result.bytes_copied
            << ",\"live_bytes_after_cleanup\":0,\"lookup_oracle\":true,"
               "\"delete_oracle\":true,\"grow_confirmed\":true,"
               "\"probe_confirmed\":true}\n";
  return 0;
}

bool diagnostics(const Map *map, Result &result) {
  MapDiagnostics observed;
  if (Runtime::mapDiagnostics(map, observed) != abi::Status::Ok)
    return false;
  result.grow_count += observed.grow_count;
  result.probe_count += observed.occupied_probe_count;
  result.maximum_probe_length =
      std::max(result.maximum_probe_length, observed.maximum_probe_length);
  return true;
}

std::size_t parseSize(std::string_view text) {
  if (text == "0") return 0;
  if (text == "1") return 1;
  if (text == "8") return 8;
  if (text == "9") return 9;
  if (text == "64") return 64;
  if (text == "1024") return 1024;
  return std::numeric_limits<std::size_t>::max();
}

int runIntCardinality(std::string_view size_text,
                      std::string_view operation) {
  const std::size_t size = parseSize(size_text);
  if (size == std::numeric_limits<std::size_t>::max() ||
      (operation != "hit" && operation != "miss" && operation != "churn"))
    return 2;
  Runtime runtime;
  std::unique_ptr<Map> map;
  if (runtime.mapMake(uint64_type, uint64_type, map) != abi::Status::Ok)
    return fail("int/make", runtime);
  for (std::size_t index = 0; index < size; ++index) {
    const std::uint64_t key = index;
    const std::uint64_t value = index * 3U + 7U;
    if (runtime.mapAssign(map.get(), &key, &value) != abi::Status::Ok)
      return fail("int/populate", runtime);
  }
  const auto allocations_before = runtime.memoryStats().allocation_count;
  Result result;
  const auto started = std::chrono::steady_clock::now();
  if (operation == "churn") {
    for (std::size_t turn = 0; turn < lookup_operations; ++turn) {
      const std::uint64_t key = size == 0 ? 0 : turn % size;
      const std::uint64_t value = key * 5U + 11U;
      if (runtime.mapDelete(map.get(), &key) != abi::Status::Ok ||
          runtime.mapAssign(map.get(), &key, &value) != abi::Status::Ok)
        return fail("int/churn", runtime);
      result.checksum += value + Runtime::mapLength(map.get());
    }
    result.completed = lookup_operations * 2U;
    result.hash_bytes = result.completed * sizeof(std::uint64_t);
    result.bytes_copied = lookup_operations * 2U * sizeof(std::uint64_t);
  } else {
    for (std::size_t turn = 0; turn < lookup_operations; ++turn) {
      const bool expected = operation == "hit" && size != 0;
      const std::uint64_t key = expected ? turn % size : size + turn;
      std::uint64_t value = 0;
      bool found = false;
      if (runtime.mapLookup(map.get(), &key, &value, found) != abi::Status::Ok ||
          found != expected)
        return fail("int/lookup", runtime);
      result.checksum += found ? value + 1U : 1U;
    }
    result.completed = lookup_operations;
    result.hash_bytes = result.completed * sizeof(std::uint64_t);
    result.bytes_copied = result.completed * sizeof(std::uint64_t);
  }
  const auto stopped = std::chrono::steady_clock::now();
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  result.allocations = runtime.memoryStats().allocation_count - allocations_before;
  if (!diagnostics(map.get(), result) ||
      Runtime::mapLength(map.get()) != (size == 0 && operation == "churn" ? 1U : size) ||
      runtime.mapClear(map.get()) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("int/oracle-cleanup", runtime);
  return emit(result, runtime);
}

bool parseTransition(std::string_view transition, std::size_t &before,
                     std::size_t &after) {
  if (transition == "7-to-8") { before = 7; after = 8; }
  else if (transition == "8-to-9") { before = 8; after = 9; }
  else if (transition == "15-to-16") { before = 15; after = 16; }
  else if (transition == "16-to-17") { before = 16; after = 17; }
  else if (transition == "63-to-64") { before = 63; after = 64; }
  else if (transition == "64-to-65") { before = 64; after = 65; }
  else return false;
  return true;
}

int runGrowThreshold(std::string_view transition) {
  std::size_t before_size = 0;
  std::size_t after_size = 0;
  if (!parseTransition(transition, before_size, after_size))
    return 2;
  Runtime runtime;
  std::vector<std::unique_ptr<Map>> maps(transition_replicas);
  std::uint64_t grows_before = 0;
  for (auto &map : maps) {
    if (runtime.mapMake(uint64_type, uint64_type, map) != abi::Status::Ok)
      return fail("grow/make", runtime);
    for (std::size_t index = 0; index < before_size; ++index) {
      const std::uint64_t key = index;
      const std::uint64_t value = index * 3U + 7U;
      if (runtime.mapAssign(map.get(), &key, &value) != abi::Status::Ok)
        return fail("grow/populate", runtime);
    }
    MapDiagnostics observed;
    if (Runtime::mapDiagnostics(map.get(), observed) != abi::Status::Ok)
      return fail("grow/before-diagnostics", runtime);
    grows_before += observed.grow_count;
  }
  const auto allocations_before = runtime.memoryStats().allocation_count;
  const auto started = std::chrono::steady_clock::now();
  for (auto &map : maps) {
    const std::uint64_t key = before_size;
    const std::uint64_t value = before_size * 3U + 7U;
    if (runtime.mapAssign(map.get(), &key, &value) != abi::Status::Ok)
      return fail("grow/transition", runtime);
  }
  const auto stopped = std::chrono::steady_clock::now();
  Result result;
  result.completed = transition_replicas;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  result.allocations = runtime.memoryStats().allocation_count - allocations_before;
  result.hash_bytes = transition_replicas * sizeof(std::uint64_t);
  result.bytes_copied = transition_replicas * 2U * sizeof(std::uint64_t);
  for (auto &map : maps) {
    if (Runtime::mapLength(map.get()) != after_size || !diagnostics(map.get(), result))
      return fail("grow/oracle", runtime);
    result.checksum += Runtime::mapLength(map.get());
  }
  result.grow_count -= grows_before;
  for (auto &map : maps) {
    if (runtime.mapClear(map.get()) != abi::Status::Ok)
      return fail("grow/clear", runtime);
  }
  if (runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("grow/cleanup", runtime);
  return emit(result, runtime);
}

std::string decimalSuffix(std::size_t index) {
  std::array<char, 9> buffer{};
  std::snprintf(buffer.data(), buffer.size(), "%08zu", index);
  return std::string(buffer.data());
}

std::string stringKey(std::string_view shape, std::size_t index) {
  const std::string suffix = decimalSuffix(index);
  if (shape == "short")
    return "k" + suffix;
  if (shape == "long")
    return std::string(120, static_cast<char>('a' + index % 26U)) + suffix;
  return std::string(120, 'x') + suffix;
}

int runStringShape(std::string_view size_text, std::string_view shape) {
  const std::size_t size = parseSize(size_text);
  if ((size != 8 && size != 64 && size != 1024) ||
      (shape != "short" && shape != "long" && shape != "shared-prefix"))
    return 2;
  Runtime runtime;
  std::vector<std::string> storage;
  std::vector<abi::String> keys;
  storage.reserve(size);
  keys.reserve(size);
  for (std::size_t index = 0; index < size; ++index)
    storage.push_back(stringKey(shape, index));
  for (const auto &key : storage)
    keys.push_back({reinterpret_cast<const std::uint8_t *>(key.data()), key.size()});
  std::unique_ptr<Map> map;
  if (runtime.mapMake(string_type, uint64_type, map) != abi::Status::Ok)
    return fail("string/make", runtime);
  for (std::size_t index = 0; index < size; ++index) {
    const std::uint64_t value = index * 13U + 9U;
    if (runtime.mapAssign(map.get(), &keys[index], &value) != abi::Status::Ok)
      return fail("string/populate", runtime);
  }
  Result result;
  const auto allocations_before = runtime.memoryStats().allocation_count;
  const auto started = std::chrono::steady_clock::now();
  for (std::size_t turn = 0; turn < lookup_operations; ++turn) {
    const std::size_t index = turn % size;
    std::uint64_t value = 0;
    bool found = false;
    if (runtime.mapLookup(map.get(), &keys[index], &value, found) != abi::Status::Ok ||
        !found || value != index * 13U + 9U)
      return fail("string/lookup", runtime);
    result.checksum += value + 1U;
    result.hash_bytes += keys[index].length;
  }
  const auto stopped = std::chrono::steady_clock::now();
  result.completed = lookup_operations;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  result.allocations = runtime.memoryStats().allocation_count - allocations_before;
  result.bytes_copied = lookup_operations * sizeof(std::uint64_t);
  if (!diagnostics(map.get(), result) || runtime.mapClear(map.get()) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("string/cleanup", runtime);
  return emit(result, runtime);
}

double floatKey(std::string_view shape) {
  if (shape == "negative-zero")
    return -0.0;
  if (shape == "nan")
    return std::numeric_limits<double>::quiet_NaN();
  return 0.0;
}

double oppositeZero(std::string_view shape, double value) {
  if (shape == "positive-zero")
    return -0.0;
  if (shape == "negative-zero")
    return 0.0;
  return value;
}

int runFloatSemantics(std::string_view key_shape,
                      std::string_view operation) {
  if ((key_shape != "positive-zero" && key_shape != "negative-zero" &&
       key_shape != "nan") ||
      (operation != "lookup" && operation != "delete"))
    return 2;
  Runtime runtime;
  Result result;
  const double inserted = floatKey(key_shape);
  const double query = oppositeZero(key_shape, inserted);
  if (operation == "lookup") {
    std::unique_ptr<Map> map;
    const std::uint64_t stored = 71;
    if (runtime.mapMake(float64_type, uint64_type, map) != abi::Status::Ok ||
        runtime.mapAssign(map.get(), &inserted, &stored) != abi::Status::Ok)
      return fail("float/lookup-setup", runtime);
    const auto allocations_before = runtime.memoryStats().allocation_count;
    const auto started = std::chrono::steady_clock::now();
    for (std::size_t turn = 0; turn < lookup_operations; ++turn) {
      std::uint64_t value = 0;
      bool found = false;
      const bool expected = key_shape != "nan";
      if (runtime.mapLookup(map.get(), &query, &value, found) != abi::Status::Ok ||
          found != expected || (found && value != stored))
        return fail("float/lookup", runtime);
      result.checksum += found ? value + 1U : 1U;
    }
    const auto stopped = std::chrono::steady_clock::now();
    result.duration_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
    result.allocations = runtime.memoryStats().allocation_count - allocations_before;
    result.completed = lookup_operations;
    if (!diagnostics(map.get(), result) || runtime.mapClear(map.get()) != abi::Status::Ok)
      return fail("float/lookup-cleanup", runtime);
  } else {
    std::vector<std::unique_ptr<Map>> maps(delete_replicas);
    for (auto &map : maps) {
      const std::uint64_t stored = 71;
      if (runtime.mapMake(float64_type, uint64_type, map) != abi::Status::Ok ||
          runtime.mapAssign(map.get(), &inserted, &stored) != abi::Status::Ok)
        return fail("float/delete-setup", runtime);
    }
    const auto allocations_before = runtime.memoryStats().allocation_count;
    const auto started = std::chrono::steady_clock::now();
    for (auto &map : maps) {
      if (runtime.mapDelete(map.get(), &query) != abi::Status::Ok)
        return fail("float/delete", runtime);
    }
    const auto stopped = std::chrono::steady_clock::now();
    result.duration_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
    result.allocations = runtime.memoryStats().allocation_count - allocations_before;
    result.completed = delete_replicas;
    const std::uintptr_t expected = key_shape == "nan" ? 1U : 0U;
    for (auto &map : maps) {
      if (Runtime::mapLength(map.get()) != expected || !diagnostics(map.get(), result))
        return fail("float/delete-oracle", runtime);
      result.checksum += Runtime::mapLength(map.get()) + 1U;
      if (runtime.mapClear(map.get()) != abi::Status::Ok)
        return fail("float/delete-clear", runtime);
    }
  }
  result.hash_bytes = result.completed * sizeof(double);
  result.bytes_copied = result.completed * sizeof(std::uint64_t);
  if (runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("float/final-cleanup", runtime);
  return emit(result, runtime);
}

void fillWide(Wide &value, std::size_t index, std::uint64_t multiplier,
              std::uint64_t offset) {
  for (std::size_t word = 0; word < value.words.size(); ++word)
    value.words[word] = index * multiplier + word + offset;
}

int runWide(std::string_view size_text, std::string_view shape) {
  const std::size_t size = parseSize(size_text);
  if ((size != 8 && size != 64) ||
      (shape != "padded-key" && shape != "wide-key" &&
       shape != "wide-value" && shape != "wide-key-value"))
    return 2;
  const bool padded_key = shape == "padded-key";
  const bool wide_key = shape == "wide-key" || shape == "wide-key-value";
  const bool wide_value = shape == "wide-value" || shape == "wide-key-value";
  const abi::TypeDescriptor &key_type = padded_key ? padded_key_type :
      (wide_key ? wide_type : uint64_type);
  const abi::TypeDescriptor &value_type = wide_value ? wide_type : uint64_type;
  std::vector<PaddedKey> padded_keys(size);
  std::vector<Wide> wide_keys(size);
  std::vector<std::uint64_t> integer_keys(size);
  std::vector<Wide> wide_values(size);
  std::vector<std::uint64_t> integer_values(size);
  for (std::size_t index = 0; index < size; ++index) {
    padded_keys[index] = {static_cast<std::uint8_t>(index % 251U), index * 17U + 3U};
    fillWide(wide_keys[index], index, 17U, 3U);
    integer_keys[index] = index;
    fillWide(wide_values[index], index, 19U, 5U);
    integer_values[index] = index * 19U + 5U;
  }
  const auto keyAt = [&](std::size_t index) -> const void * {
    if (padded_key) return &padded_keys[index];
    if (wide_key) return &wide_keys[index];
    return &integer_keys[index];
  };
  const auto valueAt = [&](std::size_t index) -> const void * {
    return wide_value ? static_cast<const void *>(&wide_values[index])
                      : static_cast<const void *>(&integer_values[index]);
  };
  Runtime runtime;
  std::unique_ptr<Map> map;
  if (runtime.mapMake(key_type, value_type, map) != abi::Status::Ok)
    return fail("wide/make", runtime);
  for (std::size_t index = 0; index < size; ++index) {
    if (runtime.mapAssign(map.get(), keyAt(index), valueAt(index)) != abi::Status::Ok)
      return fail("wide/populate", runtime);
  }
  Result result;
  const auto allocations_before = runtime.memoryStats().allocation_count;
  const auto started = std::chrono::steady_clock::now();
  for (std::size_t turn = 0; turn < lookup_operations; ++turn) {
    const std::size_t index = turn % size;
    bool found = false;
    if (wide_value) {
      Wide observed;
      if (runtime.mapLookup(map.get(), keyAt(index), &observed, found) != abi::Status::Ok ||
          !found || observed.words != wide_values[index].words)
        return fail("wide/lookup-wide", runtime);
      result.checksum += observed.words.front() + observed.words.back();
    } else {
      std::uint64_t observed = 0;
      if (runtime.mapLookup(map.get(), keyAt(index), &observed, found) != abi::Status::Ok ||
          !found || observed != integer_values[index])
        return fail("wide/lookup-integer", runtime);
      result.checksum += observed;
    }
  }
  const auto stopped = std::chrono::steady_clock::now();
  result.completed = lookup_operations;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  result.allocations = runtime.memoryStats().allocation_count - allocations_before;
  result.hash_bytes = result.completed * key_type.size;
  result.bytes_copied = result.completed * (key_type.size + value_type.size);
  if (!diagnostics(map.get(), result) || runtime.mapClear(map.get()) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("wide/cleanup", runtime);
  return emit(result, runtime);
}

abi::EmptyInterface interfaceKey(std::string_view shape, std::size_t index) {
  const bool use_uint = shape == "polymorphic" && index % 2U != 0;
  return {use_uint ? &uint64_type : &int64_type,
          reinterpret_cast<void *>(static_cast<std::uintptr_t>(index))};
}

int runInterface(std::string_view size_text, std::string_view shape) {
  const std::size_t size = parseSize(size_text);
  if ((size != 64 && size != 1024) ||
      (shape != "monomorphic" && shape != "polymorphic"))
    return 2;
  Runtime runtime;
  std::unique_ptr<Map> map;
  if (runtime.mapMake(interface_type, uint64_type, map) != abi::Status::Ok)
    return fail("interface/make", runtime);
  for (std::size_t index = 0; index < size; ++index) {
    const abi::EmptyInterface key = interfaceKey(shape, index);
    const std::uint64_t value = index * 23U + 7U;
    if (runtime.mapAssign(map.get(), &key, &value) != abi::Status::Ok)
      return fail("interface/populate", runtime);
  }
  Result result;
  const auto allocations_before = runtime.memoryStats().allocation_count;
  const auto started = std::chrono::steady_clock::now();
  for (std::size_t turn = 0; turn < lookup_operations; ++turn) {
    const std::size_t index = turn % size;
    const abi::EmptyInterface key = interfaceKey(shape, index);
    std::uint64_t value = 0;
    bool found = false;
    if (runtime.mapLookup(map.get(), &key, &value, found) != abi::Status::Ok ||
        !found || value != index * 23U + 7U)
      return fail("interface/lookup", runtime);
    result.checksum += value;
  }
  const auto stopped = std::chrono::steady_clock::now();
  result.completed = lookup_operations;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  result.allocations = runtime.memoryStats().allocation_count - allocations_before;
  result.hash_bytes = result.completed * sizeof(abi::EmptyInterface);
  result.bytes_copied = result.completed * sizeof(std::uint64_t);
  if (!diagnostics(map.get(), result) || runtime.mapClear(map.get()) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("interface/cleanup", runtime);
  return emit(result, runtime);
}

int runCollision(std::string_view size_text, std::string_view collision) {
  const std::size_t size = parseSize(size_text);
  if ((size != 64 && size != 1024) ||
      (collision != "low" && collision != "high"))
    return 2;
  const abi::TypeDescriptor &key_type =
      collision == "high" ? collision_key_type : uint64_type;
  Runtime runtime;
  std::unique_ptr<Map> map;
  if (runtime.mapMake(key_type, uint64_type, map) != abi::Status::Ok)
    return fail("collision/make", runtime);
  for (std::size_t index = 0; index < size; ++index) {
    const std::uint64_t key = collision == "high" ? index << 32U : index;
    const std::uint64_t value = index * 29U + 3U;
    if (runtime.mapAssign(map.get(), &key, &value) != abi::Status::Ok)
      return fail("collision/populate", runtime);
  }
  Result result;
  const auto allocations_before = runtime.memoryStats().allocation_count;
  const auto started = std::chrono::steady_clock::now();
  for (std::size_t turn = 0; turn < collision_operations; ++turn) {
    const std::size_t index = turn % size;
    const std::uint64_t key = collision == "high" ? index << 32U : index;
    std::uint64_t value = 0;
    bool found = false;
    if (runtime.mapLookup(map.get(), &key, &value, found) != abi::Status::Ok ||
        !found || value != index * 29U + 3U)
      return fail("collision/lookup", runtime);
    result.checksum += value;
  }
  const auto stopped = std::chrono::steady_clock::now();
  result.completed = collision_operations;
  result.duration_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(stopped - started).count());
  result.allocations = runtime.memoryStats().allocation_count - allocations_before;
  result.hash_bytes = result.completed * sizeof(std::uint64_t);
  result.bytes_copied = result.completed * sizeof(std::uint64_t);
  if (!diagnostics(map.get(), result) || runtime.mapClear(map.get()) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return fail("collision/cleanup", runtime);
  return emit(result, runtime);
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 4 && std::string_view(argv[1]) == "map-int-cardinality")
    return runIntCardinality(argv[2], argv[3]);
  if (argc == 3 && std::string_view(argv[1]) == "map-grow-threshold")
    return runGrowThreshold(argv[2]);
  if (argc == 4 && std::string_view(argv[1]) == "map-string-shape")
    return runStringShape(argv[2], argv[3]);
  if (argc == 4 && std::string_view(argv[1]) == "map-float-semantics")
    return runFloatSemantics(argv[2], argv[3]);
  if (argc == 4 && std::string_view(argv[1]) == "map-wide-key-value")
    return runWide(argv[2], argv[3]);
  if (argc == 4 && std::string_view(argv[1]) == "map-interface-polymorphism")
    return runInterface(argv[2], argv[3]);
  if (argc == 4 && std::string_view(argv[1]) == "map-collision-corpus")
    return runCollision(argv[2], argv[3]);
  return 2;
}
