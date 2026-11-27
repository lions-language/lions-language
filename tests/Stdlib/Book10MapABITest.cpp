// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/MapABI.h"
#include "lions/Runtime/OperationABI.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string_view>

extern "C" std::int32_t lions_rt_v0_map_lookup(void *frame) noexcept
    __asm__("lions.rt.v0.map_lookup");
extern "C" std::int32_t lions_rt_v0_map_insert(void *frame) noexcept
    __asm__("lions.rt.v0.map_insert");

namespace {

namespace abi = lions::runtime::abi;
namespace mapabi = lions::runtime::mapabi;

int failures = 0;
int rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expectRejected(std::int32_t status, std::string_view message) {
  const bool rejected_status =
      status == static_cast<std::int32_t>(abi::Status::InvalidOperationFrame) ||
      status == static_cast<std::int32_t>(abi::Status::InvalidDescriptor);
  expect(rejected_status, message);
  if (rejected_status)
    ++rejected;
}

abi::TypeDescriptor intType(std::uint64_t hash) {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Int;
  type.alignment = alignof(std::int64_t);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(std::int64_t);
  type.type_hash = hash;
  type.name = "int";
  return type;
}

abi::TypeDescriptor byteType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Uint;
  type.alignment = alignof(std::uint8_t);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(std::uint8_t);
  type.type_hash = 0x10a007;
  type.name = "byte";
  return type;
}

abi::TypeDescriptor stringType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::String;
  type.alignment = alignof(abi::String);
  type.flags = abi::TypeComparable;
  type.size = sizeof(abi::String);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = std::size(bitmap);
  type.type_hash = 0x10a008;
  type.name = "string";
  type.hash = lions::runtime::hashString;
  type.equal = lions::runtime::equalString;
  return type;
}

struct PointerValue final {
  void *pointer = nullptr;
  std::int64_t tag = 0;
};

abi::TypeDescriptor pointerValueType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(PointerValue);
  type.size = sizeof(PointerValue);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = std::size(bitmap);
  type.type_hash = 0x10a003;
  type.name = "PointerValue";
  return type;
}

abi::TypeDescriptor directPointerType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Pointer;
  type.alignment = alignof(void *);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(void *);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = std::size(bitmap);
  type.type_hash = 0x10a006;
  type.name = "*int";
  return type;
}

abi::TypeDescriptor emptyInterfaceType() {
  static constexpr std::uint8_t bitmap[] = {0, 1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Interface;
  type.alignment = alignof(abi::EmptyInterface);
  type.flags = abi::TypeComparable;
  type.size = sizeof(abi::EmptyInterface);
  type.pointer_bytes = sizeof(abi::EmptyInterface);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = std::size(bitmap);
  type.type_hash = 0x10a004;
  type.name = "interface{}";
  type.hash = lions::runtime::hashEmptyInterface;
  type.equal = lions::runtime::equalEmptyInterface;
  return type;
}

bool finishConcurrent(lions::runtime::Runtime &runtime) {
  for (std::uint64_t step = 0; step < 4096; ++step) {
    std::uint64_t processed = 0;
    if (runtime.markConcurrent(8, processed) != abi::Status::Ok)
      return false;
    if (processed == 0)
      return runtime.finishConcurrentMark() == abi::Status::Ok;
  }
  return false;
}

void countFinalizer(void *, void *context) noexcept {
  if (context != nullptr)
    ++*static_cast<std::uint64_t *>(context);
}

void testStringKeyLifetime(const abi::TypeDescriptor &int_type) {
  const abi::TypeDescriptor string_type = stringType();
  const abi::TypeDescriptor byte_type = byteType();

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> map;
    expect(runtime.mapMake(string_type, int_type, map) == abi::Status::Ok && map != nullptr,
           "string-key lifetime fixture creates a map");
    void *storage = nullptr;
    std::uint64_t finalizer_calls = 0;
    expect(runtime.allocate(byte_type, 5, storage) == abi::Status::Ok && storage != nullptr &&
               runtime.setFinalizer(storage, countFinalizer, &finalizer_calls) == abi::Status::Ok,
           "string-key lifetime fixture allocates managed backing bytes");
    std::memcpy(storage, "alpha", 5);
    const abi::String managed_key{static_cast<const std::uint8_t *>(storage), 5};
    const abi::String equal_native_key{reinterpret_cast<const std::uint8_t *>("alpha"), 5};
    const std::int64_t value = 701;
    std::int64_t observed = 0;
    bool found = false;
    expect(lions_rt_v5_map_assign_faststr(map.get(), &managed_key, &value, sizeof(value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               runtime.collectStopTheWorld() == abi::Status::Ok && finalizer_calls == 0 &&
               runtime.allocationStats().live_bytes == 5 &&
               lions_rt_v5_map_lookup_faststr(map.get(), &equal_native_key, &observed, &found,
                                              sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == value && std::memcmp(storage, "alpha", 5) == 0,
           "faststr content lookup retains managed key backing across STW collection");
    expect(runtime.mapDelete(map.get(), &equal_native_key) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.runFinalizers() == abi::Status::Ok && finalizer_calls == 1 &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "string-key delete releases its stable root and managed backing exactly once");
  }

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> map;
    void *storage = nullptr;
    expect(runtime.mapMake(string_type, int_type, map) == abi::Status::Ok && map != nullptr &&
               runtime.allocate(byte_type, 5, storage) == abi::Status::Ok && storage != nullptr,
           "active-mark string fixture creates map and backing storage");
    std::memcpy(storage, "gamma", 5);
    const abi::String managed_key{static_cast<const std::uint8_t *>(storage), 5};
    const std::int64_t value = 709;
    std::int64_t observed = 0;
    bool found = false;
    expect(runtime.beginConcurrentMark() == abi::Status::Ok &&
               lions_rt_v5_map_assign_faststr(map.get(), &managed_key, &value, sizeof(value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               finishConcurrent(runtime) && runtime.allocationStats().live_bytes == 5 &&
               lions_rt_v5_map_lookup_faststr(map.get(), &managed_key, &observed, &found,
                                              sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == value && std::memcmp(storage, "gamma", 5) == 0,
           "faststr root publication retains managed backing during active marking");
    expect(runtime.mapClear(map.get()) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "string map clear releases active-mark backing storage");
  }

  {
    lions::runtime::Runtime runtime;
    alignas(mapabi::stackStorageAlignmentV1) std::array<std::byte, mapabi::stackStorageBytesV1>
        storage{};
    lions::runtime::Map *map = nullptr;
    expect(lions_rt_v2_map_make_stack(&runtime, &string_type, &int_type, storage.data(), &map) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               map != nullptr,
           "trusted faststr fixture creates a compiler-shaped stack map");
    const abi::String key{reinterpret_cast<const std::uint8_t *>("delta"), 5};
    const std::int64_t value = 719;
    std::int64_t observed = 0;
    bool found = false;
    expect(lions_rt_v6_map_assign_faststr_trusted(map, &key, &value, sizeof(value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               lions_rt_v6_map_lookup_faststr_trusted(map, &key, &observed, &found,
                                                      sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == value,
           "trusted faststr v6 preserves compiler-proved stack-map semantics");
    expect(runtime.memoryStats().root_slots == 0,
           "native literal string keys do not publish impossible managed roots");
    lions_rt_v1_map_destroy_stack(map);
  }

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> string_map;
    std::unique_ptr<lions::runtime::Map> int_map;
    expect(runtime.mapMake(string_type, int_type, string_map) == abi::Status::Ok &&
               runtime.mapMake(int_type, int_type, int_map) == abi::Status::Ok,
           "faststr invalid-input fixtures create descriptor-distinct maps");
    const abi::String key{reinterpret_cast<const std::uint8_t *>("beta"), 4};
    const std::int64_t value = 727;
    bool found = false;
    expectRejected(lions_rt_v5_map_lookup_faststr(int_map.get(), &key, nullptr, &found, 0),
                   "faststr rejects a non-string map descriptor");
    expectRejected(
        lions_rt_v5_map_assign_faststr(string_map.get(), &key, &value, sizeof(value) + 1U),
        "faststr rejects a value-size mismatch");
    expectRejected(lions_rt_v5_map_lookup_faststr(string_map.get(), &key, nullptr, nullptr, 0),
                   "faststr lookup rejects a missing found result");
  }
}

void testInterfacePointerKeyLifetime(const abi::TypeDescriptor &int_type) {
  const abi::TypeDescriptor interface_type = emptyInterfaceType();
  const abi::TypeDescriptor pointer_type = directPointerType();

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> map;
    expect(runtime.mapMake(interface_type, int_type, map) == abi::Status::Ok && map != nullptr,
           "direct pointer interface fixture creates a map");
    void *target = nullptr;
    std::uint64_t finalizer_calls = 0;
    expect(runtime.allocate(int_type, 1, target) == abi::Status::Ok && target != nullptr &&
               runtime.setFinalizer(target, countFinalizer, &finalizer_calls) == abi::Status::Ok,
           "direct pointer interface fixture allocates a finalized target");
    *static_cast<std::int64_t *>(target) = 401;
    const abi::EmptyInterface pointer_key{&pointer_type, target};
    const std::int64_t pointer_value = 409;
    const std::uint64_t before_assign = runtime.allocationStats().allocation_count;
    std::int64_t observed = 0;
    bool found = false;
    expect(lions_rt_v4_map_assign_interface(map.get(), &pointer_key, &pointer_value,
                                            sizeof(pointer_key), sizeof(pointer_value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               runtime.allocationStats().allocation_count == before_assign + 1U &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes ==
                   sizeof(abi::EmptyInterface) + sizeof(void *) &&
               finalizer_calls == 0 &&
               lions_rt_v4_map_lookup_interface(map.get(), &pointer_key, &observed, &found,
                                                sizeof(pointer_key), sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == pointer_value && *static_cast<std::int64_t *>(target) == 401,
           "first dynamic pointer interface key uses rooted storage and survives STW");
    expect(runtime.mapDelete(map.get(), &pointer_key) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok && finalizer_calls == 0 &&
               runtime.runFinalizers() == abi::Status::Ok && finalizer_calls == 1 &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "deleting a dynamic pointer interface key releases its shell and target finalizer");
  }

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> map;
    expect(runtime.mapMake(interface_type, int_type, map) == abi::Status::Ok && map != nullptr,
           "compact-to-legacy pointer fixture creates a map");
    const std::int64_t scalar_bits = 17;
    const abi::EmptyInterface scalar_key{
        &int_type, reinterpret_cast<void *>(static_cast<std::uintptr_t>(scalar_bits))};
    const std::int64_t scalar_value = 173;
    expect(lions_rt_v4_map_assign_interface(map.get(), &scalar_key, &scalar_value,
                                            sizeof(scalar_key), sizeof(scalar_value)) ==
               static_cast<std::int32_t>(abi::Status::Ok),
           "compact-to-legacy pointer fixture starts with a compact direct-int key");
    void *target = nullptr;
    expect(runtime.allocate(int_type, 1, target) == abi::Status::Ok && target != nullptr,
           "compact-to-legacy pointer fixture allocates its target");
    *static_cast<std::int64_t *>(target) = 421;
    const abi::EmptyInterface pointer_key{&pointer_type, target};
    const std::int64_t pointer_value = 431;
    std::int64_t observed = 0;
    bool found = false;
    expect(lions_rt_v4_map_assign_interface(map.get(), &pointer_key, &pointer_value,
                                            sizeof(pointer_key), sizeof(pointer_value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes ==
                   sizeof(abi::EmptyInterface) + sizeof(void *) &&
               lions_rt_v4_map_lookup_interface(map.get(), &pointer_key, &observed, &found,
                                                sizeof(pointer_key), sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == pointer_value && *static_cast<std::int64_t *>(target) == 421,
           "compact direct-int to legacy promotion roots the incoming pointer key");
    observed = 0;
    found = false;
    expect(lions_rt_v4_map_lookup_interface(map.get(), &scalar_key, &observed, &found,
                                            sizeof(scalar_key), sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == scalar_value &&
               runtime.mapClear(map.get()) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "promotion preserves compact keys and clear releases the pointer fallback");
  }

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> map;
    expect(runtime.mapMake(interface_type, int_type, map) == abi::Status::Ok && map != nullptr,
           "existing legacy pointer fixture creates a map");
    abi::TypeDescriptor indirect_int_type = int_type;
    indirect_int_type.flags &= ~abi::TypeDirectInterface;
    indirect_int_type.type_hash = 0x10a007;
    indirect_int_type.name = "boxedIntForPointerMap";
    void *boxed = nullptr;
    expect(runtime.allocate(indirect_int_type, 1, boxed) == abi::Status::Ok && boxed != nullptr,
           "existing legacy pointer fixture allocates an indirect key");
    *static_cast<std::int64_t *>(boxed) = 29;
    const abi::EmptyInterface indirect_key{&indirect_int_type, boxed};
    const std::int64_t indirect_value = 293;
    expect(lions_rt_v4_map_assign_interface(map.get(), &indirect_key, &indirect_value,
                                            sizeof(indirect_key), sizeof(indirect_value)) ==
               static_cast<std::int32_t>(abi::Status::Ok),
           "an indirect interface key establishes the legacy representation");
    void *target = nullptr;
    expect(runtime.allocate(int_type, 1, target) == abi::Status::Ok && target != nullptr,
           "existing legacy pointer fixture allocates a direct pointer target");
    *static_cast<std::int64_t *>(target) = 443;
    const abi::EmptyInterface pointer_key{&pointer_type, target};
    const std::int64_t pointer_value = 449;
    std::int64_t observed = 0;
    bool found = false;
    expect(lions_rt_v4_map_assign_interface(map.get(), &pointer_key, &pointer_value,
                                            sizeof(pointer_key), sizeof(pointer_value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes ==
                   2U * sizeof(abi::EmptyInterface) + 2U * sizeof(void *) &&
               lions_rt_v4_map_lookup_interface(map.get(), &pointer_key, &observed, &found,
                                                sizeof(pointer_key), sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == pointer_value && *static_cast<std::int64_t *>(target) == 443,
           "an existing legacy table roots a subsequently inserted direct pointer key");
    expect(runtime.mapDelete(map.get(), &pointer_key) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes ==
                   sizeof(abi::EmptyInterface) + sizeof(void *) &&
               runtime.mapClear(map.get()) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "legacy delete and clear release direct and indirect interface roots exactly");
  }

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> map;
    expect(runtime.mapMake(interface_type, int_type, map) == abi::Status::Ok && map != nullptr,
           "typed-nil pointer interface fixture creates a map");
    const abi::EmptyInterface nil_key{};
    const abi::EmptyInterface typed_nil_key{&pointer_type, nullptr};
    const std::int64_t nil_value = 457;
    const std::int64_t typed_nil_value = 461;
    std::int64_t observed = 0;
    bool found = false;
    expect(lions_rt_v4_map_assign_interface(map.get(), &nil_key, &nil_value, sizeof(nil_key),
                                            sizeof(nil_value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               lions_rt_v4_map_assign_interface(map.get(), &typed_nil_key, &typed_nil_value,
                                                sizeof(typed_nil_key), sizeof(typed_nil_value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               runtime.mapLength(map.get()) == 2 &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == sizeof(abi::EmptyInterface) &&
               lions_rt_v4_map_lookup_interface(map.get(), &typed_nil_key, &observed, &found,
                                                sizeof(typed_nil_key), sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == typed_nil_value,
           "nil interface and typed-nil pointer remain distinct rooted map keys");
    expect(runtime.mapClear(map.get()) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "clear releases typed-nil pointer key storage");
  }

  {
    lions::runtime::Runtime runtime;
    std::unique_ptr<lions::runtime::Map> map;
    expect(runtime.mapMake(interface_type, int_type, map) == abi::Status::Ok && map != nullptr,
           "active-mark pointer interface fixture creates a map");
    void *target = nullptr;
    expect(runtime.allocate(int_type, 1, target) == abi::Status::Ok && target != nullptr,
           "active-mark pointer interface fixture allocates its initially unrooted target");
    *static_cast<std::int64_t *>(target) = 463;
    const abi::EmptyInterface pointer_key{&pointer_type, target};
    const std::int64_t pointer_value = 467;
    std::int64_t observed = 0;
    bool found = false;
    expect(runtime.beginConcurrentMark() == abi::Status::Ok &&
               lions_rt_v4_map_assign_interface(map.get(), &pointer_key, &pointer_value,
                                                sizeof(pointer_key), sizeof(pointer_value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               finishConcurrent(runtime) &&
               runtime.allocationStats().live_bytes ==
                   sizeof(abi::EmptyInterface) + sizeof(void *) &&
               lions_rt_v4_map_lookup_interface(map.get(), &pointer_key, &observed, &found,
                                                sizeof(pointer_key), sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == pointer_value && *static_cast<std::int64_t *>(target) == 463,
           "active-mark typed publication retains a newly inserted dynamic pointer key");
    expect(runtime.mapClear(map.get()) == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "active-mark pointer key storage is released after clear");
  }

  {
    lions::runtime::Runtime runtime;
    lions::runtime::Map *map = nullptr;
    mapabi::MakeFrameV2 make;
    make.runtime = &runtime;
    make.key_type = &interface_type;
    make.value_type = &int_type;
    make.result = &map;
    expect(lions_rt_v2_map_make(&make) == static_cast<std::int32_t>(abi::Status::Ok) &&
               map != nullptr,
           "managed interface-pointer map fixture creates a heap-owned handle");
    void *map_root = map;
    const std::uint8_t root_bitmap[] = {1};
    const abi::RootRange roots[] = {{&map_root, sizeof(map_root), root_bitmap, 1}};
    abi::ModuleDescriptor module;
    module.module_name = "book10.map-interface-pointer-managed";
    module.roots = roots;
    module.root_count = 1;
    expect(runtime.registerModule(module) == abi::Status::Ok,
           "managed interface-pointer map publishes its map handle root");
    void *target = nullptr;
    expect(runtime.allocate(int_type, 1, target) == abi::Status::Ok && target != nullptr,
           "managed interface-pointer map allocates its key target");
    *static_cast<std::int64_t *>(target) = 479;
    const abi::EmptyInterface pointer_key{&pointer_type, target};
    const std::int64_t pointer_value = 487;
    std::int64_t observed = 0;
    bool found = false;
    expect(lions_rt_v4_map_assign_interface(map, &pointer_key, &pointer_value, sizeof(pointer_key),
                                            sizeof(pointer_value)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               lions_rt_v4_map_lookup_interface(map, &pointer_key, &observed, &found,
                                                sizeof(pointer_key), sizeof(observed)) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               found && observed == pointer_value && *static_cast<std::int64_t *>(target) == 479,
           "rooted managed map handle retains a production-shaped dynamic pointer key");
    map_root = nullptr;
    expect(runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.runFinalizers() == abi::Status::Ok &&
               runtime.collectStopTheWorld() == abi::Status::Ok &&
               runtime.allocationStats().live_bytes == 0,
           "managed map finalization unregisters dynamic pointer key roots exactly once");
  }
}

void testStackMapProvider(const abi::TypeDescriptor &key_type,
                          const abi::TypeDescriptor &target_type) {
  lions::runtime::Runtime runtime;
  const abi::TypeDescriptor pointer_value_type = pointerValueType();
  alignas(mapabi::stackStorageAlignmentV1) std::array<std::byte, mapabi::stackStorageBytesV1>
      storage{};
  lions::runtime::Map *map = nullptr;
  expect(lions_rt_v2_map_make_stack(&runtime, &key_type, &pointer_value_type, storage.data(),
                                    &map) == static_cast<std::int32_t>(abi::Status::Ok) &&
             map == reinterpret_cast<lions::runtime::Map *>(storage.data()) &&
             runtime.allocationStats().allocation_count == 0,
         "stack map provider constructs a non-managed one-word handle in caller storage");

  void *target = nullptr;
  std::uint64_t finalizer_calls = 0;
  expect(runtime.allocate(target_type, 1, target) == abi::Status::Ok && target != nullptr &&
             runtime.setFinalizer(target, countFinalizer, &finalizer_calls) == abi::Status::Ok,
         "stack map lifetime fixture allocates a finalized target");
  *static_cast<std::int64_t *>(target) = 601;
  const std::int64_t key = 59;
  const PointerValue value{target, 607};
  expect(runtime.mapAssign(map, &key, &value) == abi::Status::Ok &&
             runtime.collectStopTheWorld() == abi::Status::Ok && finalizer_calls == 0,
         "stack map entries retain pointer-bearing values across collection");
  PointerValue observed;
  bool found = false;
  expect(runtime.mapLookup(map, &key, &observed, found) == abi::Status::Ok && found &&
             observed.pointer == target && observed.tag == 607 &&
             *static_cast<std::int64_t *>(observed.pointer) == 601,
         "stack map remains usable after collection without a managed handle root");

  lions_rt_v1_map_destroy_stack(map);
  map = nullptr;
  expect(runtime.collectStopTheWorld() == abi::Status::Ok &&
             runtime.runFinalizers() == abi::Status::Ok && finalizer_calls == 1 &&
             runtime.collectStopTheWorld() == abi::Status::Ok &&
             runtime.allocationStats().live_bytes == 0,
         "stack map destruction unregisters entry roots and releases transitive targets");
  lions_rt_v1_map_destroy_stack(nullptr);

  expectRejected(lions_rt_v1_map_make_stack(&runtime, nullptr, &target_type, storage.data(), &map),
                 "stack map provider rejects a missing key descriptor");
  expectRejected(lions_rt_v1_map_make_stack(&runtime, &key_type, nullptr, storage.data(), &map),
                 "stack map provider rejects a missing value descriptor");
  expectRejected(lions_rt_v1_map_make_stack(&runtime, &key_type, &target_type, nullptr, &map),
                 "stack map provider rejects missing caller storage");
  expectRejected(
      lions_rt_v1_map_make_stack(&runtime, &key_type, &target_type, storage.data(), nullptr),
      "stack map provider rejects a missing result slot");
  expectRejected(
      lions_rt_v2_map_make_stack(&runtime, &key_type, &target_type, storage.data(), nullptr),
      "trusted stack map provider rejects a missing result slot");
  abi::TypeDescriptor invalid = key_type;
  invalid.kind = abi::TypeKind::Invalid;
  invalid.size = 0;
  expectRejected(lions_rt_v1_map_make_stack(&runtime, &invalid, &target_type, storage.data(), &map),
                 "stack map provider rejects an invalid descriptor");
}

void testTrustedFast64(const abi::TypeDescriptor &key_type, const abi::TypeDescriptor &value_type) {
  lions::runtime::Runtime runtime;
  alignas(mapabi::stackStorageAlignmentV1) std::array<std::byte, mapabi::stackStorageBytesV1>
      storage{};
  lions::runtime::Map *map = nullptr;
  expect(lions_rt_v2_map_make_stack(&runtime, &key_type, &value_type, storage.data(), &map) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             map != nullptr,
         "trusted fast64 fixture creates a compiler-shaped stack map");
  for (std::uint64_t key = 0; key < 8; ++key) {
    const std::int64_t value = static_cast<std::int64_t>(key * 3U + 11U);
    expect(lions_rt_v7_map_assign_fast64_trusted_pointer_free(
               map, key, static_cast<std::uint64_t>(value)) ==
               static_cast<std::int32_t>(abi::Status::Ok),
           "trusted pointer-free fast64 assign accepts the complete first group");
  }
  std::uint64_t observed = 0;
  bool found = false;
  expect(lions_rt_v7_map_lookup_fast64_word_trusted(map, 7, &observed, &found) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == 32 &&
             lions_rt_v6_map_delete_fast64_trusted(map, 7) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v7_map_lookup_fast64_word(map, 7, &observed, &found) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             !found && observed == 0,
         "word lookup and trusted delete preserve small-table and zero-value miss semantics");
  expect(lions_rt_v7_map_assign_fast64_trusted_pointer_free(map, 3, UINT64_MAX) == 0 &&
             lions_rt_v7_map_lookup_fast64_word(map, 3, &observed, &found) == 0 &&
             found && observed == UINT64_MAX,
         "word update preserves every bit of a scalar value");
  for (std::uint64_t key = 8; key < 256; ++key) {
    expect(lions_rt_v7_map_assign_fast64_trusted_pointer_free(map, key, key * 3U + 11U) == 0,
           "no-range word insert survives multiple table growths");
  }
  for (std::uint64_t key = 8; key < 256; ++key) {
    expect(lions_rt_v7_map_lookup_fast64_word_trusted(map, key, &observed, &found) == 0 &&
               found && observed == key * 3U + 11U,
           "word lookup finds every value after table growth");
  }
  expect(lions_rt_v7_map_assign_fast64_trusted_pointer_free(map, 7, 79) == 0 &&
             lions_rt_v7_map_lookup_fast64_word(map, 7, &observed, &found) == 0 &&
             found && observed == 79,
         "word assign reuses a deleted key after growth");
  lions_rt_v1_map_destroy_stack(map);

  observed = UINT64_MAX;
  found = true;
  expect(lions_rt_v7_map_lookup_fast64_word(nullptr, 1, &observed, &found) == 0 &&
             observed == 0 && !found,
         "nil word lookup returns the zero value and false");
  expectRejected(lions_rt_v7_map_lookup_fast64_word(nullptr, 1, nullptr, &found),
                 "word lookup rejects a missing value slot");
  expectRejected(lions_rt_v7_map_lookup_fast64_word(nullptr, 1, &observed, nullptr),
                 "word lookup rejects a missing found slot");
  const abi::TypeDescriptor byte_type = byteType();
  expect(lions_rt_v2_map_make_stack(&runtime, &key_type, &byte_type, storage.data(), &map) == 0,
         "word mismatch fixture creates a byte-valued map");
  expectRejected(lions_rt_v7_map_lookup_fast64_word(map, 1, &observed, &found),
                 "word lookup rejects a non-word value descriptor");
  lions_rt_v1_map_destroy_stack(map);
}

void testTrustedFast64Pointer(const abi::TypeDescriptor &key_type,
                              const abi::TypeDescriptor &target_type) {
  lions::runtime::Runtime runtime;
  abi::TypeDescriptor pointer_type = directPointerType();
  alignas(mapabi::stackStorageAlignmentV1) std::array<std::byte, mapabi::stackStorageBytesV1>
      storage{};
  lions::runtime::Map *map = nullptr;
  expect(lions_rt_v2_map_make_stack(&runtime, &key_type, &pointer_type, storage.data(), &map) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             map != nullptr,
         "trusted fast64 pointer fixture creates a continuous rooted table");

  std::int64_t native = 701;
  void *native_pointer = &native;
  void *observed = nullptr;
  bool found = false;
  expect(lions_rt_v6_map_assign_fast64_trusted(map, 3, &native_pointer,
                                               sizeof(native_pointer)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v6_map_lookup_fast64_trusted(map, 3, &observed, &found,
                                                   sizeof(observed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == native_pointer && runtime.memoryStats().root_slots == 0,
         "trusted fast64 pointer path avoids impossible roots for native addresses");

  std::int64_t second_native = 703;
  void *second_native_pointer = &second_native;
  expect(lions_rt_v7_map_assign_fast64_trusted_native_pointer(
             map, 5, second_native_pointer) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v6_map_lookup_fast64_trusted(map, 5, &observed, &found,
                                                   sizeof(observed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == second_native_pointer &&
             runtime.memoryStats().root_slots == 0,
         "trusted native-pointer v7 stores compiler-proven stack values without root lookup");

  void *managed = nullptr;
  std::uint64_t finalizer_calls = 0;
  expect(runtime.allocate(target_type, 1, managed) == abi::Status::Ok && managed != nullptr &&
             runtime.setFinalizer(managed, countFinalizer, &finalizer_calls) == abi::Status::Ok,
         "trusted fast64 pointer fixture allocates a finalized managed target");
  *static_cast<std::int64_t *>(managed) = 709;
  alignas(mapabi::stackStorageAlignmentV1) std::array<std::byte, mapabi::stackStorageBytesV1>
      failure_storage{};
  lions::runtime::Map *failure_map = nullptr;
  expect(lions_rt_v2_map_make_stack(&runtime, &key_type, &pointer_type, failure_storage.data(),
                                    &failure_map) == 0 &&
             lions_rt_v6_map_assign_fast64_trusted(failure_map, 3, &native_pointer,
                                                  sizeof(native_pointer)) == 0,
         "range rollback fixture retains full sequence bookkeeping");
  const auto saved_alignment = pointer_type.alignment;
  pointer_type.alignment = 3;
  expectRejected(lions_rt_v6_map_assign_fast64_trusted(map, 3, &managed, sizeof(managed)),
                 "trusted managed update propagates typed-copy failure");
  expectRejected(lions_rt_v6_map_assign_fast64_trusted(failure_map, 6, &managed, sizeof(managed)),
                 "trusted managed insertion propagates typed-copy failure");
  pointer_type.alignment = saved_alignment;
  expect(runtime.memoryStats().root_slots == 0 &&
             lions_rt_v6_map_lookup_fast64_trusted(map, 3, &observed, &found,
                                                 sizeof(observed)) == 0 &&
             found && observed == native_pointer,
         "failed managed update rolls back its new root and preserves the old native value");
  expect(lions_rt_v6_map_assign_fast64_trusted(failure_map, 6, &native_pointer,
                                             sizeof(native_pointer)) == 0,
         "a failed insertion does not consume a range sequence");
  std::uintptr_t cursor = 0;
  std::uint64_t ranged_key = 0;
  void *ranged_value = nullptr;
  bool valid = false;
  expect(runtime.mapRangeNextV2(failure_map, cursor, &ranged_key, &ranged_value, valid) ==
                 abi::Status::Ok && valid && ranged_key == 3 &&
             runtime.mapRangeNextV2(failure_map, cursor, &ranged_key, &ranged_value, valid) ==
                 abi::Status::Ok && valid && ranged_key == 6 && ranged_value == native_pointer,
         "range still observes a successful insertion after typed-copy failure");
  lions_rt_v1_map_destroy_stack(failure_map);
  expect(lions_rt_v6_map_assign_fast64_trusted(map, 3, &managed, sizeof(managed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             runtime.memoryStats().root_slots == 1 &&
             runtime.collectStopTheWorld() == abi::Status::Ok && finalizer_calls == 0 &&
             lions_rt_v6_map_lookup_fast64_trusted(map, 3, &observed, &found,
                                                   sizeof(observed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == managed && *static_cast<std::int64_t *>(observed) == 709,
         "trusted fast64 pointer path publishes managed values as precise roots");

  for (std::uint64_t key = 8; key < 64; ++key) {
    expect(lions_rt_v7_map_assign_fast64_trusted_native_pointer(map, key, native_pointer) == 0,
           "trusted native-pointer insert survives table growth");
  }
  expect(runtime.memoryStats().root_slots == 1 &&
             runtime.collectStopTheWorld() == abi::Status::Ok && finalizer_calls == 0,
         "table growth relocates only managed roots and retains the managed value");
  std::uint64_t observed_bits = 0;
  expect(lions_rt_v7_map_lookup_fast64_word(map, 3, &observed_bits, &found) == 0 &&
             found && observed_bits == reinterpret_cast<std::uintptr_t>(managed),
         "word lookup preserves pointer bits after rooted table growth");
  expect(lions_rt_v7_map_assign_fast64_trusted_native_pointer(map, 3, native_pointer) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             runtime.memoryStats().root_slots == 0 &&
             runtime.collectStopTheWorld() == abi::Status::Ok &&
             runtime.runFinalizers() == abi::Status::Ok && finalizer_calls == 1,
         "trusted fast64 pointer update releases roots when the value becomes native");
  lions_rt_v1_map_destroy_stack(map);
}

} // namespace

int main() {
  expect(sizeof(mapabi::MakeFrameV1) == 40 && alignof(mapabi::MakeFrameV1) == 8 &&
             offsetof(mapabi::MakeFrameV1, abi_version) == 0 &&
             offsetof(mapabi::MakeFrameV1, frame_size) == 4 &&
             offsetof(mapabi::MakeFrameV1, runtime) == 8 &&
             offsetof(mapabi::MakeFrameV1, key_type) == 16 &&
             offsetof(mapabi::MakeFrameV1, value_type) == 24 &&
             offsetof(mapabi::MakeFrameV1, result) == 32,
         "map-make provider v1 layout is frozen");
  expect(sizeof(mapabi::MakeFrameV2) == 40 && alignof(mapabi::MakeFrameV2) == 8 &&
             offsetof(mapabi::MakeFrameV2, abi_version) == 0 &&
             offsetof(mapabi::MakeFrameV2, frame_size) == 4 &&
             offsetof(mapabi::MakeFrameV2, runtime) == 8 &&
             offsetof(mapabi::MakeFrameV2, key_type) == 16 &&
             offsetof(mapabi::MakeFrameV2, value_type) == 24 &&
             offsetof(mapabi::MakeFrameV2, result) == 32,
         "managed map-make provider v2 preserves the frozen frame layout");
  expect(sizeof(mapabi::MakeFrameV3) == 48 && alignof(mapabi::MakeFrameV3) == 8 &&
             offsetof(mapabi::MakeFrameV3, abi_version) == 0 &&
             offsetof(mapabi::MakeFrameV3, frame_size) == 4 &&
             offsetof(mapabi::MakeFrameV3, runtime) == 8 &&
             offsetof(mapabi::MakeFrameV3, key_type) == 16 &&
             offsetof(mapabi::MakeFrameV3, value_type) == 24 &&
             offsetof(mapabi::MakeFrameV3, result) == 32 &&
             offsetof(mapabi::MakeFrameV3, hint) == 40,
         "hinted managed map-make provider v3 has a frozen additive frame layout");
  expect(sizeof(mapabi::LengthFrameV1) == 32 && offsetof(mapabi::LengthFrameV1, runtime) == 8 &&
             offsetof(mapabi::LengthFrameV1, map) == 16 &&
             offsetof(mapabi::LengthFrameV1, result) == 24 && sizeof(mapabi::DeleteFrameV1) == 32 &&
             offsetof(mapabi::DeleteFrameV1, runtime) == 8 &&
             offsetof(mapabi::DeleteFrameV1, map) == 16 &&
             offsetof(mapabi::DeleteFrameV1, key) == 24 && sizeof(mapabi::ClearFrameV1) == 24 &&
             offsetof(mapabi::ClearFrameV1, runtime) == 8 &&
             offsetof(mapabi::ClearFrameV1, map) == 16,
         "map length/delete/clear provider v1 layouts are frozen");
  expect(sizeof(mapabi::RangeNextFrameV1) == 56 &&
             offsetof(mapabi::RangeNextFrameV1, abi_version) == 0 &&
             offsetof(mapabi::RangeNextFrameV1, frame_size) == 4 &&
             offsetof(mapabi::RangeNextFrameV1, runtime) == 8 &&
             offsetof(mapabi::RangeNextFrameV1, map) == 16 &&
             offsetof(mapabi::RangeNextFrameV1, cursor) == 24 &&
             offsetof(mapabi::RangeNextFrameV1, key) == 32 &&
             offsetof(mapabi::RangeNextFrameV1, value) == 40 &&
             offsetof(mapabi::RangeNextFrameV1, valid) == 48,
         "map-range-next provider v1 layout is frozen");
  expect(sizeof(mapabi::RangeNextFrameV2) == 56 &&
             offsetof(mapabi::RangeNextFrameV2, abi_version) == 0 &&
             offsetof(mapabi::RangeNextFrameV2, frame_size) == 4 &&
             offsetof(mapabi::RangeNextFrameV2, runtime) == 8 &&
             offsetof(mapabi::RangeNextFrameV2, map) == 16 &&
             offsetof(mapabi::RangeNextFrameV2, cursor) == 24 &&
             offsetof(mapabi::RangeNextFrameV2, key) == 32 &&
             offsetof(mapabi::RangeNextFrameV2, value) == 40 &&
             offsetof(mapabi::RangeNextFrameV2, valid) == 48,
         "mutation-safe map-range-next provider v2 layout is frozen");
  expect(&lions_rt_v1_map_make != nullptr && &lions_rt_v2_map_make != nullptr &&
             &lions_rt_v3_map_make != nullptr && &lions_rt_v1_map_make_stack != nullptr &&
             &lions_rt_v2_map_make_stack != nullptr && &lions_rt_v3_map_make_stack != nullptr &&
             &lions_rt_v4_map_make_stack != nullptr &&
             &lions_rt_v1_map_destroy_stack != nullptr && &lions_rt_v1_map_length != nullptr &&
             &lions_rt_v2_map_length != nullptr && &lions_rt_v1_map_delete != nullptr &&
             &lions_rt_v1_map_clear != nullptr && &lions_rt_v1_map_range_next != nullptr &&
             &lions_rt_v2_map_range_next != nullptr && &lions_rt_v3_map_lookup != nullptr &&
             &lions_rt_v3_map_assign != nullptr && &lions_rt_v3_map_range_next != nullptr &&
             &lions_rt_v4_map_lookup_regular != nullptr &&
             &lions_rt_v4_map_assign_regular != nullptr &&
             &lions_rt_v4_map_lookup_interface != nullptr &&
             &lions_rt_v4_map_assign_interface != nullptr &&
             &lions_rt_v5_map_lookup_fast64 != nullptr &&
             &lions_rt_v5_map_assign_fast64 != nullptr &&
             &lions_rt_v5_map_lookup_faststr != nullptr &&
             &lions_rt_v5_map_assign_faststr != nullptr &&
             &lions_rt_v6_map_lookup_faststr_trusted != nullptr &&
             &lions_rt_v6_map_assign_faststr_trusted != nullptr &&
             &lions_rt_v6_map_lookup_fast64_trusted != nullptr &&
             &lions_rt_v6_map_assign_fast64_trusted != nullptr &&
             &lions_rt_v7_map_assign_fast64_trusted_native_pointer != nullptr &&
             &lions_rt_v7_map_assign_fast64_trusted_pointer_free != nullptr &&
             &lions_rt_v7_map_lookup_fast64_word != nullptr &&
             &lions_rt_v7_map_lookup_fast64_word_trusted != nullptr &&
             &lions_rt_v6_map_delete_fast64_trusted != nullptr,
         "Runtime exports all versioned map provider symbols");

  lions::runtime::Runtime runtime;
  const abi::TypeDescriptor key_type = intType(0x10a001);
  const abi::TypeDescriptor value_type = intType(0x10a002);
  testStackMapProvider(key_type, value_type);
  testTrustedFast64(key_type, value_type);
  testTrustedFast64Pointer(key_type, value_type);
  testStringKeyLifetime(value_type);
  {
    lions::runtime::Runtime hinted_runtime;
    lions::runtime::Map *hinted_map = nullptr;
    mapabi::MakeFrameV3 hinted_make;
    hinted_make.runtime = &hinted_runtime;
    hinted_make.key_type = &key_type;
    hinted_make.value_type = &value_type;
    hinted_make.result = &hinted_map;
    hinted_make.hint = 64;
    expect(lions_rt_v3_map_make(&hinted_make) == static_cast<std::int32_t>(abi::Status::Ok) &&
               hinted_map != nullptr,
           "hinted managed map-make v3 accepts a capacity reservation");
    for (std::int64_t candidate = 0; candidate < 64; ++candidate) {
      const std::int64_t candidate_value = candidate * 11;
      expect(hinted_runtime.mapAssign(hinted_map, &candidate, &candidate_value) == abi::Status::Ok,
             "hinted managed map accepts every promised insertion");
    }
    expect(lions::runtime::Runtime::mapLength(hinted_map) == 64,
           "hinted managed map preserves length semantics");

    alignas(mapabi::stackStorageAlignmentV1) std::array<std::byte, mapabi::stackStorageBytesV1>
        hinted_storage{};
    lions::runtime::Map *hinted_stack_map = nullptr;
    expect(lions_rt_v3_map_make_stack(&hinted_runtime, &key_type, &value_type, 64,
                                      hinted_storage.data(), &hinted_stack_map) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               hinted_stack_map != nullptr,
           "hinted stack map v3 preserves the compiler placement contract");
    lions_rt_v1_map_destroy_stack(hinted_stack_map);

    alignas(mapabi::stackStorageAlignmentV1)
        std::array<std::byte, mapabi::hintedStackStorageBytesV2> sized_storage{};
    lions::runtime::Map *sized_stack_map = nullptr;
    expect(lions_rt_v4_map_make_stack(
               &hinted_runtime, &key_type, &value_type, 64, sized_storage.data(),
               sized_storage.size(), &sized_stack_map) ==
                   static_cast<std::int32_t>(abi::Status::Ok) &&
               sized_stack_map != nullptr,
           "hinted stack map v4 accepts bounded caller backing");
    for (std::int64_t candidate = 0; candidate < 64; ++candidate) {
      const std::int64_t candidate_value = candidate * 13;
      expect(lions::runtime::Runtime::mapAssignFast64Trusted(
                 sized_stack_map, static_cast<std::uint64_t>(candidate), &candidate_value,
                 sizeof(candidate_value)) == abi::Status::Ok,
             "hinted stack map v4 accepts every promised insertion");
    }
    expect(lions::runtime::Runtime::mapLength(sized_stack_map) == 64,
           "hinted stack map v4 preserves length semantics");
    lions_rt_v1_map_destroy_stack(sized_stack_map);
  }
  lions::runtime::Map *map = nullptr;
  mapabi::MakeFrameV1 make;
  make.runtime = &runtime;
  make.key_type = &key_type;
  make.value_type = &value_type;
  make.result = &map;
  expect(lions_rt_v1_map_make(&make) == static_cast<std::int32_t>(abi::Status::Ok) &&
             map != nullptr,
         "canonical map-make frame creates Runtime-owned map storage");

  const std::int64_t key = 7;
  const std::int64_t value = 41;
  auto insert =
      abi::makeOperationFrame<abi::MapInsertFrame>(abi::RuntimeOperation::MapInsert, &runtime);
  insert.map = map;
  insert.key = &key;
  insert.value = &value;
  const std::uint64_t pointer_free_allocations = runtime.allocationStats().allocation_count;
  expect(lions_rt_v0_map_insert(&insert) == static_cast<std::int32_t>(abi::Status::Ok) &&
             runtime.allocationStats().allocation_count == pointer_free_allocations,
         "pointer-free small map key/value stay inline without managed allocations");

  std::int64_t observed = 0;
  bool found = false;
  auto lookup =
      abi::makeOperationFrame<abi::MapLookupFrame>(abi::RuntimeOperation::MapLookup, &runtime);
  lookup.map = map;
  lookup.key = &key;
  lookup.value = &observed;
  lookup.found = &found;
  expect(lions_rt_v0_map_lookup(&lookup) == static_cast<std::int32_t>(abi::Status::Ok) && found &&
             observed == value,
         "map lookup/insert consume the same descriptor-backed map identity");
  const std::int64_t direct_v3_key = key;
  const std::int64_t direct_v3_value = 47;
  expect(lions_rt_v3_map_assign(&runtime, map, &direct_v3_key, &direct_v3_value) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v3_map_lookup(&runtime, map, &direct_v3_key, &observed, &found) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == direct_v3_value,
         "map v3 direct lookup/assign preserve generic descriptor semantics");
  const std::int64_t direct_v4_value = 53;
  expect(lions_rt_v4_map_assign_regular(map, &direct_v3_key, &direct_v4_value,
                                        sizeof(direct_v3_key), sizeof(direct_v4_value)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v4_map_lookup_regular(map, &direct_v3_key, &observed, &found,
                                            sizeof(direct_v3_key), sizeof(observed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == direct_v4_value,
         "map v4 regular lookup/assign preserve validated descriptor semantics");
  const std::int64_t direct_v5_value = 59;
  observed = 0;
  found = false;
  expect(lions_rt_v5_map_assign_fast64(map, static_cast<std::uint64_t>(direct_v3_key),
                                       &direct_v5_value, sizeof(direct_v5_value)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v5_map_lookup_fast64(map, static_cast<std::uint64_t>(direct_v3_key),
                                           &observed, &found, sizeof(observed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == direct_v5_value,
         "map v5 fast64 lookup/assign preserve eight-byte regular-key semantics");
  expectRejected(lions_rt_v5_map_lookup_fast64(map, static_cast<std::uint64_t>(direct_v3_key),
                                               &observed, &found, sizeof(observed) + 1U),
                 "map v5 fast64 rejects a value-size/descriptor mismatch");
  expect(lions_rt_v2_map_length(map) == 1U && lions_rt_v2_map_length(nullptr) == 0U,
         "map-length v2 directly returns the map size and preserves nil length semantics");

  std::uintptr_t length = 0;
  mapabi::LengthFrameV1 length_frame;
  length_frame.runtime = &runtime;
  length_frame.map = map;
  length_frame.result = &length;
  expect(lions_rt_v1_map_length(&length_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             length == 1,
         "map-length v1 observes the descriptor-backed map size");
  const std::int64_t missing_key = 9;
  mapabi::DeleteFrameV1 delete_frame;
  delete_frame.runtime = &runtime;
  delete_frame.map = map;
  delete_frame.key = &missing_key;
  expect(lions_rt_v1_map_delete(&delete_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v1_map_length(&length_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             length == 1,
         "map-delete v1 treats a missing key as a no-op");
  delete_frame.key = &key;
  expect(lions_rt_v1_map_delete(&delete_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v1_map_length(&length_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             length == 0,
         "map-delete v1 removes an existing key");
  expect(lions_rt_v0_map_insert(&insert) == static_cast<std::int32_t>(abi::Status::Ok),
         "map remains reusable after delete");
  mapabi::ClearFrameV1 clear_frame;
  clear_frame.runtime = &runtime;
  clear_frame.map = map;
  expect(lions_rt_v1_map_clear(&clear_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v1_map_length(&length_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             length == 0,
         "map-clear v1 removes every entry");

  for (std::int64_t candidate = 0; candidate < 40; ++candidate) {
    const std::int64_t candidate_value = candidate * 3 + 1;
    expect(runtime.mapAssign(map, &candidate, &candidate_value) == abi::Status::Ok,
           "map accepts entries that force growth before range");
  }
  std::uintptr_t cursor = 0;
  std::int64_t range_key = -1;
  std::int64_t range_value = -1;
  bool valid = false;
  mapabi::RangeNextFrameV1 range_frame;
  range_frame.runtime = &runtime;
  range_frame.map = map;
  range_frame.cursor = &cursor;
  range_frame.key = &range_key;
  range_frame.value = &range_value;
  range_frame.valid = &valid;
  std::array<bool, 40> seen{};
  std::int64_t key_sum = 0;
  std::int64_t value_sum = 0;
  std::uintptr_t visited = 0;
  for (;;) {
    expect(lions_rt_v1_map_range_next(&range_frame) == static_cast<std::int32_t>(abi::Status::Ok),
           "map range next accepts a canonical cursor frame");
    if (!valid)
      break;
    expect(range_key >= 0 && range_key < 40 && !seen[static_cast<std::size_t>(range_key)] &&
               range_value == range_key * 3 + 1,
           "map range returns every stable key once with its exact value");
    if (range_key >= 0 && range_key < 40)
      seen[static_cast<std::size_t>(range_key)] = true;
    key_sum += range_key;
    value_sum += range_value;
    ++visited;
  }
  expect(visited == 40 && key_sum == 780 && value_sum == 2380 && cursor > visited,
         "map range covers a map that grew before iteration using a rotated slot cursor");

  lions::runtime::Map *mutation_map = nullptr;
  make.result = &mutation_map;
  expect(lions_rt_v1_map_make(&make) == static_cast<std::int32_t>(abi::Status::Ok) &&
             mutation_map != nullptr,
         "mutation-range fixture creates an independent map");
  for (std::int64_t candidate = 0; candidate < 6; ++candidate) {
    const std::int64_t candidate_value = candidate * 10;
    expect(runtime.mapAssign(mutation_map, &candidate, &candidate_value) == abi::Status::Ok,
           "mutation-range fixture accepts initial entries");
  }
  std::uintptr_t mutation_cursor = 0;
  range_key = -1;
  range_value = -1;
  valid = false;
  mapabi::RangeNextFrameV2 mutation_range;
  mutation_range.runtime = &runtime;
  mutation_range.map = mutation_map;
  mutation_range.cursor = &mutation_cursor;
  mutation_range.key = &range_key;
  mutation_range.value = &range_value;
  mutation_range.valid = &valid;
  expect(lions_rt_v2_map_range_next(&mutation_range) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             valid && range_key == 0 && range_value == 0 && mutation_cursor == 2,
         "v2 cursor begins from a stable logical entry sequence");
  const std::int64_t deleted_before_visit = 1;
  const std::int64_t updated_key = 2;
  const std::int64_t updated_value = 222;
  const std::int64_t deleted_after_growth = 10;
  expect(runtime.mapDelete(mutation_map, &deleted_before_visit) == abi::Status::Ok &&
             runtime.mapAssign(mutation_map, &updated_key, &updated_value) == abi::Status::Ok,
         "delete-before-visit and value update are accepted between v2 steps");
  for (std::int64_t candidate = 6; candidate < 40; ++candidate) {
    const std::int64_t candidate_value = candidate * 10;
    expect(runtime.mapAssign(mutation_map, &candidate, &candidate_value) == abi::Status::Ok,
           "v2 mutation fixture inserts entries that force repeated rehash");
  }
  expect(runtime.mapDelete(mutation_map, &deleted_after_growth) == abi::Status::Ok,
         "v2 mutation fixture deletes an entry after growth but before visit");
  std::array<bool, 40> mutation_seen{};
  mutation_seen[0] = true;
  std::uintptr_t mutation_visited = 1;
  for (;;) {
    expect(lions_rt_v2_map_range_next(&mutation_range) ==
               static_cast<std::int32_t>(abi::Status::Ok),
           "v2 range remains valid across insert/delete/growth/rehash");
    if (!valid)
      break;
    expect(range_key >= 0 && range_key < 40 && !mutation_seen[range_key] && range_key != 1 &&
               range_key != 10 && range_value == (range_key == 2 ? updated_value : range_key * 10),
           "v2 range skips deleted entries, observes updates, and never repeats after rehash");
    if (range_key >= 0 && range_key < 40)
      mutation_seen[range_key] = true;
    ++mutation_visited;
  }
  expect(mutation_visited == 38 && !mutation_seen[1] && !mutation_seen[10] && mutation_seen[2] &&
             mutation_seen[39],
         "v2 mutation range visits the exact surviving logical-entry set");

  lions::runtime::Map *clear_range_map = nullptr;
  make.result = &clear_range_map;
  expect(lions_rt_v1_map_make(&make) == static_cast<std::int32_t>(abi::Status::Ok),
         "clear/reinsert range fixture creates a map");
  for (std::int64_t candidate = 1; candidate <= 2; ++candidate) {
    const std::int64_t candidate_value = candidate * 10;
    expect(runtime.mapAssign(clear_range_map, &candidate, &candidate_value) == abi::Status::Ok,
           "clear/reinsert range fixture accepts initial entries");
  }
  std::uintptr_t clear_cursor = 0;
  mutation_range.map = clear_range_map;
  mutation_range.cursor = &clear_cursor;
  expect(lions_rt_v2_map_range_next(&mutation_range) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             valid && range_key == 1 && runtime.mapClear(clear_range_map) == abi::Status::Ok,
         "v2 cursor may survive clear after returning an earlier entry");
  const std::int64_t reinserted_key = 3;
  const std::int64_t reinserted_value = 30;
  expect(runtime.mapAssign(clear_range_map, &reinserted_key, &reinserted_value) ==
                 abi::Status::Ok &&
             lions_rt_v2_map_range_next(&mutation_range) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             valid && range_key == 3 && range_value == 30,
         "v2 cursor may observe an entry inserted after clear without repeating old entries");

  lions::runtime::Runtime pointer_runtime;
  const abi::TypeDescriptor pointer_value_type = pointerValueType();
  lions::runtime::Map *pointer_map = nullptr;
  make.runtime = &pointer_runtime;
  make.value_type = &pointer_value_type;
  make.result = &pointer_map;
  expect(lions_rt_v1_map_make(&make) == static_cast<std::int32_t>(abi::Status::Ok) &&
             pointer_map != nullptr,
         "pointer-bearing map fixture creates descriptor-backed storage");
  void *target = nullptr;
  expect(pointer_runtime.allocate(value_type, 1, target) == abi::Status::Ok && target != nullptr,
         "pointer-bearing map fixture allocates a managed target");
  *static_cast<std::int64_t *>(target) = 73;
  const std::int64_t pointer_key = 7;
  const PointerValue pointer_value{target, 9};
  expect(pointer_runtime.mapAssign(pointer_map, &pointer_key, &pointer_value) == abi::Status::Ok,
         "map assignment publishes pointer-bearing key/value storage as owned roots");
  const std::uint64_t rooted_live_bytes = pointer_runtime.allocationStats().live_bytes;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == rooted_live_bytes,
         "map-owned entry roots retain key, value, and transitive pointer target across STW");
  PointerValue observed_pointer;
  found = false;
  expect(pointer_runtime.mapLookup(pointer_map, &pointer_key, &observed_pointer, found) ==
                 abi::Status::Ok &&
             found && observed_pointer.pointer == target && observed_pointer.tag == 9 &&
             *static_cast<std::int64_t *>(observed_pointer.pointer) == 73,
         "pointer-bearing map lookup remains valid after forced collection");

  void *updated_target = nullptr;
  expect(pointer_runtime.allocate(value_type, 1, updated_target) == abi::Status::Ok &&
             updated_target != nullptr,
         "pointer-bearing update fixture allocates a replacement target");
  *static_cast<std::int64_t *>(updated_target) = 107;
  const PointerValue updated_pointer_value{updated_target, 17};
  observed_pointer = {};
  found = false;
  expect(pointer_runtime.beginConcurrentMark() == abi::Status::Ok &&
             pointer_runtime.mapAssign(pointer_map, &pointer_key, &updated_pointer_value) ==
                 abi::Status::Ok &&
             finishConcurrent(pointer_runtime) &&
             pointer_runtime.mapLookup(pointer_map, &pointer_key, &observed_pointer, found) ==
                 abi::Status::Ok &&
             found && observed_pointer.pointer == updated_target && observed_pointer.tag == 17 &&
             *static_cast<std::int64_t *>(observed_pointer.pointer) == 107,
         "pointer-bearing map updates retain their managed target across active marking");
  expect(pointer_runtime.mapDelete(pointer_map, &pointer_key) == abi::Status::Ok &&
             pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "map delete unregisters entry roots so key, value, and target become collectible");

  void *clear_target = nullptr;
  expect(pointer_runtime.allocate(value_type, 1, clear_target) == abi::Status::Ok &&
             clear_target != nullptr,
         "map-clear lifetime fixture allocates a second managed target");
  *static_cast<std::int64_t *>(clear_target) = 91;
  const std::int64_t clear_pointer_key = 11;
  const PointerValue clear_pointer_value{clear_target, 13};
  expect(pointer_runtime.mapAssign(pointer_map, &clear_pointer_key, &clear_pointer_value) ==
                 abi::Status::Ok &&
             pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes != 0,
         "map-owned roots retain a second pointer-bearing entry before clear");
  expect(pointer_runtime.mapClear(pointer_map) == abi::Status::Ok &&
             pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "map clear unregisters every entry root so transitive targets become collectible");

  lions::runtime::Runtime interface_runtime;
  const abi::TypeDescriptor interface_type = emptyInterfaceType();
  std::unique_ptr<lions::runtime::Map> interface_map;
  expect(interface_runtime.mapMake(interface_type, value_type, interface_map) == abi::Status::Ok &&
             interface_map != nullptr,
         "empty-interface key fixture creates a native-owned map");
  const std::int64_t direct_key_bits = 19;
  const abi::EmptyInterface direct_key{
      &key_type, reinterpret_cast<void *>(static_cast<std::uintptr_t>(direct_key_bits))};
  const std::int64_t direct_value = 211;
  const std::uint64_t direct_allocations = interface_runtime.allocationStats().allocation_count;
  observed = 0;
  found = false;
  expect(lions_rt_v4_map_assign_interface(interface_map.get(), &direct_key, &direct_value,
                                          sizeof(direct_key), sizeof(direct_value)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             interface_runtime.allocationStats().allocation_count == direct_allocations &&
             interface_runtime.collectStopTheWorld() == abi::Status::Ok &&
             lions_rt_v4_map_lookup_interface(interface_map.get(), &direct_key, &observed, &found,
                                              sizeof(direct_key), sizeof(observed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == direct_value,
         "map v4 direct empty-interface keys stay compact and remain hashable after collection");

  abi::TypeDescriptor indirect_int_type = key_type;
  indirect_int_type.flags &= ~abi::TypeDirectInterface;
  indirect_int_type.type_hash = 0x10a005;
  indirect_int_type.name = "boxedInt";
  void *boxed_key_storage = nullptr;
  expect(interface_runtime.allocate(indirect_int_type, 1, boxed_key_storage) == abi::Status::Ok &&
             boxed_key_storage != nullptr,
         "indirect empty-interface key fixture allocates managed payload storage");
  *static_cast<std::int64_t *>(boxed_key_storage) = 23;
  const abi::EmptyInterface indirect_key{&indirect_int_type, boxed_key_storage};
  const std::int64_t indirect_value = 307;
  observed = 0;
  found = false;
  expect(lions_rt_v4_map_assign_interface(interface_map.get(), &indirect_key, &indirect_value,
                                          sizeof(indirect_key), sizeof(indirect_value)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             interface_runtime.collectStopTheWorld() == abi::Status::Ok &&
             lions_rt_v4_map_lookup_interface(interface_map.get(), &indirect_key, &observed, &found,
                                              sizeof(indirect_key), sizeof(observed)) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             found && observed == indirect_value &&
             *static_cast<std::int64_t *>(boxed_key_storage) == 23,
         "map v4 promotes indirect interface keys to root-aware descriptor-backed storage");
  expect(interface_runtime.mapClear(interface_map.get()) == abi::Status::Ok &&
             interface_runtime.collectStopTheWorld() == abi::Status::Ok &&
             interface_runtime.allocationStats().live_bytes == 0,
         "clearing mixed direct/indirect interface keys releases the managed fallback");

  testInterfacePointerKeyLifetime(value_type);

  lions::runtime::Runtime managed_runtime;
  lions::runtime::Map *managed_map = nullptr;
  mapabi::MakeFrameV2 managed_make;
  managed_make.runtime = &managed_runtime;
  managed_make.key_type = &key_type;
  managed_make.value_type = &value_type;
  managed_make.result = &managed_map;
  expect(lions_rt_v2_map_make(&managed_make) == static_cast<std::int32_t>(abi::Status::Ok) &&
             managed_map != nullptr &&
             managed_runtime.allocationStats().live_bytes == sizeof(void *),
         "managed map-make v2 places the one-word handle in Runtime Heap storage");
  void *managed_root = managed_map;
  const std::uint8_t managed_bitmap[] = {1};
  const abi::RootRange managed_roots[] = {{&managed_root, sizeof(managed_root), managed_bitmap, 1}};
  abi::ModuleDescriptor managed_module;
  managed_module.module_name = "book10.map-managed-v2";
  managed_module.roots = managed_roots;
  managed_module.root_count = 1;
  expect(managed_runtime.registerModule(managed_module) == abi::Status::Ok,
         "managed map fixture publishes its compiler-equivalent global root");
  for (std::int64_t candidate = 0; candidate < 16; ++candidate) {
    const std::int64_t candidate_value = candidate * 7;
    expect(managed_runtime.mapAssign(managed_map, &candidate, &candidate_value) == abi::Status::Ok,
           "managed map accepts rooted entries before lifetime collection");
  }
  const std::uint64_t managed_live = managed_runtime.allocationStats().live_bytes;
  expect(managed_runtime.collectStopTheWorld() == abi::Status::Ok &&
             managed_runtime.allocationStats().live_bytes == managed_live,
         "a rooted managed map handle retains its entry storage across STW");
  managed_root = nullptr;
  expect(managed_runtime.collectStopTheWorld() == abi::Status::Ok &&
             managed_runtime.runFinalizers() == abi::Status::Ok &&
             managed_runtime.collectStopTheWorld() == abi::Status::Ok &&
             managed_runtime.allocationStats().live_bytes == 0,
         "clearing the last managed map root finalizes the handle and releases every entry root");

  std::uintptr_t early_cursor = 0;
  range_frame.cursor = &early_cursor;
  valid = false;
  expect(lions_rt_v1_map_range_next(&range_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             valid && early_cursor > 0 && early_cursor < cursor,
         "caller may stop an allocation-free map cursor after the first entry");

  length_frame.map = nullptr;
  delete_frame.map = nullptr;
  delete_frame.key = nullptr;
  clear_frame.map = nullptr;
  std::uintptr_t nil_cursor = 0;
  valid = true;
  range_frame.map = nullptr;
  range_frame.cursor = &nil_cursor;
  expect(lions_rt_v1_map_length(&length_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             length == 0 &&
             lions_rt_v1_map_delete(&delete_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v1_map_clear(&clear_frame) == static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v1_map_range_next(&range_frame) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             !valid && nil_cursor == 0,
         "nil map length/delete/clear/range preserve Go no-op semantics");

  expectRejected(lions_rt_v1_map_make(nullptr), "null map-make frame is rejected");
  auto mutation = make;
  mutation.abi_version = 2;
  expectRejected(lions_rt_v1_map_make(&mutation), "unknown map-make version is rejected");
  mutation = make;
  --mutation.frame_size;
  expectRejected(lions_rt_v1_map_make(&mutation), "wrong map-make frame size is rejected");
  mutation = make;
  mutation.key_type = nullptr;
  expectRejected(lions_rt_v1_map_make(&mutation), "missing map key descriptor is rejected");
  mutation = make;
  mutation.value_type = nullptr;
  expectRejected(lions_rt_v1_map_make(&mutation), "missing map value descriptor is rejected");
  mutation = make;
  mutation.result = nullptr;
  expectRejected(lions_rt_v1_map_make(&mutation), "missing map result slot is rejected");
  abi::TypeDescriptor invalid = key_type;
  invalid.kind = abi::TypeKind::Invalid;
  invalid.size = 0;
  mutation = make;
  mutation.key_type = &invalid;
  lions::runtime::Map *invalid_result = nullptr;
  mutation.result = &invalid_result;
  expectRejected(lions_rt_v1_map_make(&mutation), "invalid key descriptor is rejected");

  expectRejected(lions_rt_v2_map_make(nullptr), "null managed map-make frame is rejected");
  auto managed_mutation = managed_make;
  managed_mutation.abi_version = 1;
  expectRejected(lions_rt_v2_map_make(&managed_mutation),
                 "managed map-make rejects the native-owner version");
  managed_mutation = managed_make;
  --managed_mutation.frame_size;
  expectRejected(lions_rt_v2_map_make(&managed_mutation),
                 "managed map-make rejects the wrong frame size");
  managed_mutation = managed_make;
  managed_mutation.key_type = nullptr;
  expectRejected(lions_rt_v2_map_make(&managed_mutation),
                 "managed map-make rejects a missing key descriptor");
  managed_mutation = managed_make;
  managed_mutation.value_type = nullptr;
  expectRejected(lions_rt_v2_map_make(&managed_mutation),
                 "managed map-make rejects a missing value descriptor");
  managed_mutation = managed_make;
  managed_mutation.result = nullptr;
  expectRejected(lions_rt_v2_map_make(&managed_mutation),
                 "managed map-make rejects a missing result slot");

  expectRejected(lions_rt_v3_map_make(nullptr), "null hinted map-make frame is rejected");
  mapabi::MakeFrameV3 hinted_mutation;
  hinted_mutation.runtime = &runtime;
  hinted_mutation.key_type = &key_type;
  hinted_mutation.value_type = &value_type;
  hinted_mutation.result = &invalid_result;
  hinted_mutation.abi_version = 2;
  expectRejected(lions_rt_v3_map_make(&hinted_mutation),
                 "hinted map-make rejects an older ABI version");
  hinted_mutation.abi_version = mapabi::abiVersionV3;
  --hinted_mutation.frame_size;
  expectRejected(lions_rt_v3_map_make(&hinted_mutation),
                 "hinted map-make rejects the wrong frame size");

  expectRejected(lions_rt_v1_map_length(nullptr), "null map-length frame is rejected");
  auto length_mutation = length_frame;
  length_mutation.abi_version = 2;
  expectRejected(lions_rt_v1_map_length(&length_mutation),
                 "unknown map-length version is rejected");
  length_mutation = length_frame;
  --length_mutation.frame_size;
  expectRejected(lions_rt_v1_map_length(&length_mutation),
                 "wrong map-length frame size is rejected");
  length_mutation = length_frame;
  length_mutation.result = nullptr;
  expectRejected(lions_rt_v1_map_length(&length_mutation), "missing map-length result is rejected");

  expectRejected(lions_rt_v1_map_delete(nullptr), "null map-delete frame is rejected");
  auto delete_mutation = delete_frame;
  delete_mutation.abi_version = 2;
  expectRejected(lions_rt_v1_map_delete(&delete_mutation),
                 "unknown map-delete version is rejected");
  delete_mutation = delete_frame;
  --delete_mutation.frame_size;
  expectRejected(lions_rt_v1_map_delete(&delete_mutation),
                 "wrong map-delete frame size is rejected");

  expectRejected(lions_rt_v1_map_clear(nullptr), "null map-clear frame is rejected");
  auto clear_mutation = clear_frame;
  clear_mutation.abi_version = 2;
  expectRejected(lions_rt_v1_map_clear(&clear_mutation), "unknown map-clear version is rejected");
  clear_mutation = clear_frame;
  --clear_mutation.frame_size;
  expectRejected(lions_rt_v1_map_clear(&clear_mutation), "wrong map-clear frame size is rejected");

  expectRejected(lions_rt_v1_map_range_next(nullptr), "null map-range frame is rejected");
  auto range_mutation = range_frame;
  range_mutation.abi_version = 2;
  expectRejected(lions_rt_v1_map_range_next(&range_mutation),
                 "unknown map-range version is rejected");
  range_mutation = range_frame;
  --range_mutation.frame_size;
  expectRejected(lions_rt_v1_map_range_next(&range_mutation),
                 "wrong map-range frame size is rejected");
  range_mutation = range_frame;
  range_mutation.cursor = nullptr;
  expectRejected(lions_rt_v1_map_range_next(&range_mutation),
                 "missing map-range cursor is rejected");
  range_mutation = range_frame;
  range_mutation.valid = nullptr;
  expectRejected(lions_rt_v1_map_range_next(&range_mutation),
                 "missing map-range valid result is rejected");

  expectRejected(lions_rt_v2_map_range_next(nullptr), "null map-range-v2 frame is rejected");
  auto range_v2_mutation = mutation_range;
  range_v2_mutation.abi_version = 1;
  expectRejected(lions_rt_v2_map_range_next(&range_v2_mutation),
                 "map-range-v2 rejects the stable-range version");
  range_v2_mutation = mutation_range;
  --range_v2_mutation.frame_size;
  expectRejected(lions_rt_v2_map_range_next(&range_v2_mutation),
                 "map-range-v2 rejects the wrong frame size");
  range_v2_mutation = mutation_range;
  range_v2_mutation.cursor = nullptr;
  expectRejected(lions_rt_v2_map_range_next(&range_v2_mutation),
                 "map-range-v2 rejects a missing opaque cursor");
  range_v2_mutation = mutation_range;
  range_v2_mutation.valid = nullptr;
  expectRejected(lions_rt_v2_map_range_next(&range_v2_mutation),
                 "map-range-v2 rejects a missing valid result");

  range_frame.map = map;
  std::uintptr_t invalid_cursor = cursor + 1U;
  range_frame.cursor = &invalid_cursor;
  range_frame.key = &range_key;
  expect(lions_rt_v1_map_range_next(&range_frame) ==
             static_cast<std::int32_t>(abi::Status::InvalidArgument),
         "map-range rejects a cursor outside the stable slot table");

  if (failures != 0)
    return 1;
  std::cout
      << "PASS Book 10 map providers ABI v1/v2/v3: managed/stack/hinted make, "
         "40/48/32/24/56-byte frames, "
         "v3 direct, v4 regular/interface, v5 fast64/faststr and v6 trusted fast64/faststr paths, "
         "stable and mutation-safe range, pointer/string roots/STW/active-mark/delete/clear/"
         "finalizer lifetime, interface pointer key promotion/managed-handle lifetime, "
      << rejected << " invalid mutations\n";
  return 0;
}
