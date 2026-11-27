// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/MapABI.h"

#include "lions/Runtime/Core.h"
#include "lions/Runtime/OperationABI.h"

extern "C" std::int32_t lions_rt_v1_map_make(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::MakeFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV1 ||
      frame->frame_size != sizeof(mapabi::MakeFrameV1) || frame->key_type == nullptr ||
      frame->value_type == nullptr || frame->result == nullptr) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(
      runtime.mapMakeOwned(*frame->key_type, *frame->value_type, *frame->result));
}

extern "C" std::int32_t lions_rt_v2_map_make(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::MakeFrameV2 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV2 ||
      frame->frame_size != sizeof(mapabi::MakeFrameV2) || frame->key_type == nullptr ||
      frame->value_type == nullptr || frame->result == nullptr) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(
      runtime.mapMakeManaged(*frame->key_type, *frame->value_type, *frame->result));
}

extern "C" std::int32_t lions_rt_v3_map_make(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::MakeFrameV3 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV3 ||
      frame->frame_size != sizeof(mapabi::MakeFrameV3) || frame->key_type == nullptr ||
      frame->value_type == nullptr || frame->result == nullptr) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(runtime.mapMakeManagedHint(*frame->key_type, *frame->value_type,
                                                              frame->hint, *frame->result));
}

extern "C" std::int32_t
lions_rt_v1_map_make_stack(lions::runtime::Runtime *runtime,
                           const lions::runtime::abi::TypeDescriptor *key_type,
                           const lions::runtime::abi::TypeDescriptor *value_type, void *storage,
                           lions::runtime::Map **result) noexcept {
  using namespace lions::runtime;
  if (key_type == nullptr || value_type == nullptr || storage == nullptr || result == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  Runtime &owner = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(owner.mapMakeStack(*key_type, *value_type, storage, *result));
}

extern "C" std::int32_t
lions_rt_v2_map_make_stack(lions::runtime::Runtime *runtime,
                           const lions::runtime::abi::TypeDescriptor *key_type,
                           const lions::runtime::abi::TypeDescriptor *value_type, void *storage,
                           lions::runtime::Map **result) noexcept {
  using namespace lions::runtime;
  if (key_type == nullptr || value_type == nullptr || storage == nullptr || result == nullptr ||
      reinterpret_cast<std::uintptr_t>(storage) % mapabi::stackStorageAlignmentV1 != 0) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &owner = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(
      owner.mapMakeStackTrusted(*key_type, *value_type, storage, *result));
}

extern "C" std::int32_t lions_rt_v3_map_make_stack(
    lions::runtime::Runtime *runtime, const lions::runtime::abi::TypeDescriptor *key_type,
    const lions::runtime::abi::TypeDescriptor *value_type, std::uintptr_t hint, void *storage,
    lions::runtime::Map **result) noexcept {
  using namespace lions::runtime;
  if (key_type == nullptr || value_type == nullptr || storage == nullptr || result == nullptr ||
      reinterpret_cast<std::uintptr_t>(storage) % mapabi::stackStorageAlignmentV1 != 0) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &owner = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(
      owner.mapMakeStackTrustedHint(*key_type, *value_type, hint, storage, *result));
}

extern "C" std::int32_t lions_rt_v4_map_make_stack(
    lions::runtime::Runtime *runtime, const lions::runtime::abi::TypeDescriptor *key_type,
    const lions::runtime::abi::TypeDescriptor *value_type, std::uintptr_t hint, void *storage,
    std::uintptr_t storage_bytes, lions::runtime::Map **result) noexcept {
  using namespace lions::runtime;
  if (key_type == nullptr || value_type == nullptr || storage == nullptr || result == nullptr ||
      storage_bytes < mapabi::stackStorageBytesV1 ||
      reinterpret_cast<std::uintptr_t>(storage) % mapabi::stackStorageAlignmentV1 != 0)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  Runtime &owner = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(owner.mapMakeStackTrustedHintSized(
      *key_type, *value_type, hint, storage, storage_bytes, *result));
}

extern "C" void lions_rt_v1_map_destroy_stack(lions::runtime::Map *map) noexcept {
  lions::runtime::Runtime::mapDestroyStack(map);
}

extern "C" std::int32_t lions_rt_v1_map_length(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::LengthFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV1 ||
      frame->frame_size != sizeof(mapabi::LengthFrameV1) || frame->result == nullptr) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  *frame->result = runtime.mapLength(frame->map);
  return static_cast<std::int32_t>(abi::Status::Ok);
}

extern "C" std::uintptr_t lions_rt_v2_map_length(const lions::runtime::Map *map) noexcept {
  return lions::runtime::Runtime::mapLength(map);
}

extern "C" std::int32_t lions_rt_v1_map_delete(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::DeleteFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV1 ||
      frame->frame_size != sizeof(mapabi::DeleteFrameV1)) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(runtime.mapDelete(frame->map, frame->key));
}

extern "C" std::int32_t lions_rt_v1_map_clear(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::ClearFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV1 ||
      frame->frame_size != sizeof(mapabi::ClearFrameV1)) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(runtime.mapClear(frame->map));
}

extern "C" std::int32_t lions_rt_v1_map_range_next(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::RangeNextFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV1 ||
      frame->frame_size != sizeof(mapabi::RangeNextFrameV1) || frame->cursor == nullptr ||
      frame->valid == nullptr) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(
      runtime.mapRangeNext(frame->map, *frame->cursor, frame->key, frame->value, *frame->valid));
}

extern "C" std::int32_t lions_rt_v2_map_range_next(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<mapabi::RangeNextFrameV2 *>(raw);
  if (frame == nullptr || frame->abi_version != mapabi::abiVersionV2 ||
      frame->frame_size != sizeof(mapabi::RangeNextFrameV2) || frame->cursor == nullptr ||
      frame->valid == nullptr) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(
      runtime.mapRangeNextV2(frame->map, *frame->cursor, frame->key, frame->value, *frame->valid));
}

extern "C" std::int32_t lions_rt_v3_map_lookup(lions::runtime::Runtime *runtime,
                                               lions::runtime::Map *map, const void *key,
                                               void *value, bool *found) noexcept {
  using namespace lions::runtime;
  if (found == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  Runtime &owner = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(owner.mapLookup(map, key, value, *found));
}

extern "C" std::int32_t lions_rt_v3_map_assign(lions::runtime::Runtime *runtime,
                                               lions::runtime::Map *map, const void *key,
                                               const void *value) noexcept {
  using namespace lions::runtime;
  Runtime &owner = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(owner.mapAssign(map, key, value));
}

extern "C" std::int32_t lions_rt_v3_map_range_next(lions::runtime::Runtime *runtime,
                                                   lions::runtime::Map *map, std::uintptr_t *cursor,
                                                   void *key, void *value, bool *valid) noexcept {
  using namespace lions::runtime;
  if (cursor == nullptr || valid == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  Runtime &owner = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(owner.mapRangeNextV2(map, *cursor, key, value, *valid));
}

extern "C" std::int32_t lions_rt_v4_map_lookup_regular(lions::runtime::Map *map, const void *key,
                                                       void *value, bool *found,
                                                       std::uintptr_t key_size,
                                                       std::uintptr_t value_size) noexcept {
  using namespace lions::runtime;
  if (found == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  return static_cast<std::int32_t>(
      Runtime::mapLookupRegular(map, key, value, *found, key_size, value_size));
}

extern "C" std::int32_t lions_rt_v4_map_assign_regular(lions::runtime::Map *map, const void *key,
                                                       const void *value, std::uintptr_t key_size,
                                                       std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(
      Runtime::mapAssignRegular(map, key, value, key_size, value_size));
}

extern "C" std::int32_t lions_rt_v4_map_lookup_interface(lions::runtime::Map *map, const void *key,
                                                         void *value, bool *found,
                                                         std::uintptr_t key_size,
                                                         std::uintptr_t value_size) noexcept {
  using namespace lions::runtime;
  if (found == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  return static_cast<std::int32_t>(
      Runtime::mapLookupInterface(map, key, value, *found, key_size, value_size));
}

extern "C" std::int32_t lions_rt_v4_map_assign_interface(lions::runtime::Map *map, const void *key,
                                                         const void *value, std::uintptr_t key_size,
                                                         std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(
      Runtime::mapAssignInterface(map, key, value, key_size, value_size));
}

extern "C" std::int32_t lions_rt_v5_map_lookup_fast64(lions::runtime::Map *map, std::uint64_t key,
                                                      void *value, bool *found,
                                                      std::uintptr_t value_size) noexcept {
  using namespace lions::runtime;
  if (found == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  return static_cast<std::int32_t>(Runtime::mapLookupFast64(map, key, value, *found, value_size));
}

extern "C" std::int32_t lions_rt_v5_map_assign_fast64(lions::runtime::Map *map, std::uint64_t key,
                                                      const void *value,
                                                      std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(Runtime::mapAssignFast64(map, key, value, value_size));
}

extern "C" std::int32_t lions_rt_v6_map_lookup_fast64_trusted(lions::runtime::Map *map,
                                                              std::uint64_t key, void *value,
                                                              bool *found,
                                                              std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(
      Runtime::mapLookupFast64Trusted(map, key, value, *found, value_size));
}

extern "C" std::int32_t lions_rt_v6_map_assign_fast64_trusted(lions::runtime::Map *map,
                                                              std::uint64_t key, const void *value,
                                                              std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(Runtime::mapAssignFast64Trusted(map, key, value, value_size));
}

extern "C" std::int32_t lions_rt_v7_map_assign_fast64_trusted_native_pointer(
    lions::runtime::Map *map, std::uint64_t key, void *value) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(
      Runtime::mapAssignFast64TrustedNativePointer(map, key, value));
}

extern "C" std::int32_t lions_rt_v7_map_assign_fast64_trusted_pointer_free(
    lions::runtime::Map *map, std::uint64_t key, std::uint64_t value) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(Runtime::mapAssignFast64TrustedPointerFree(map, key, value));
}

extern "C" std::int32_t lions_rt_v7_map_lookup_fast64_word(lions::runtime::Map *map,
                                                            std::uint64_t key,
                                                            std::uint64_t *value,
                                                            bool *found) noexcept {
  using lions::runtime::Runtime;
  if (value == nullptr || found == nullptr)
    return static_cast<std::int32_t>(lions::runtime::abi::Status::InvalidOperationFrame);
  return static_cast<std::int32_t>(Runtime::mapLookupFast64Word(map, key, *value, *found));
}

extern "C" std::int32_t lions_rt_v7_map_lookup_fast64_word_trusted(
    lions::runtime::Map *map, std::uint64_t key, std::uint64_t *value, bool *found) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(Runtime::mapLookupFast64WordTrusted(map, key, *value, *found));
}

extern "C" std::int32_t lions_rt_v6_map_delete_fast64_trusted(lions::runtime::Map *map,
                                                              std::uint64_t key) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(Runtime::mapDeleteFast64Trusted(map, key));
}

extern "C" std::int32_t lions_rt_v5_map_lookup_faststr(lions::runtime::Map *map,
                                                       const lions::runtime::abi::String *key,
                                                       void *value, bool *found,
                                                       std::uintptr_t value_size) noexcept {
  using namespace lions::runtime;
  if (found == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  return static_cast<std::int32_t>(
      Runtime::mapLookupFastString(map, key, value, *found, value_size));
}

extern "C" std::int32_t lions_rt_v5_map_assign_faststr(lions::runtime::Map *map,
                                                       const lions::runtime::abi::String *key,
                                                       const void *value,
                                                       std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(Runtime::mapAssignFastString(map, key, value, value_size));
}

extern "C" std::int32_t
lions_rt_v6_map_lookup_faststr_trusted(lions::runtime::Map *map,
                                       const lions::runtime::abi::String *key, void *value,
                                       bool *found, std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(
      Runtime::mapLookupFastStringTrusted(map, key, value, *found, value_size));
}

extern "C" std::int32_t
lions_rt_v6_map_assign_faststr_trusted(lions::runtime::Map *map,
                                       const lions::runtime::abi::String *key, const void *value,
                                       std::uintptr_t value_size) noexcept {
  using lions::runtime::Runtime;
  return static_cast<std::int32_t>(
      Runtime::mapAssignFastStringTrusted(map, key, value, value_size));
}
