// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_MAP_ABI_H
#define LIONS_RUNTIME_MAP_ABI_H

#include "lions/Runtime/ObjectABI.h"

#include <cstddef>
#include <cstdint>

namespace lions::runtime {

class Map;
class Runtime;

namespace mapabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr std::uint32_t abiVersionV2 = 2;
inline constexpr std::uint32_t abiVersionV3 = 3;
inline constexpr const char *makeProviderSymbolV1 = "lions.rt.v1.map_make";
inline constexpr const char *makeProviderSymbolV2 = "lions.rt.v2.map_make";
inline constexpr const char *makeProviderSymbolV3 = "lions.rt.v3.map_make";
inline constexpr const char *makeStackProviderSymbolV1 = "lions.rt.v1.map_make_stack";
inline constexpr const char *makeStackProviderSymbolV2 = "lions.rt.v2.map_make_stack";
inline constexpr const char *makeStackProviderSymbolV3 = "lions.rt.v3.map_make_stack";
inline constexpr const char *makeStackProviderSymbolV4 = "lions.rt.v4.map_make_stack";
inline constexpr const char *destroyStackProviderSymbolV1 = "lions.rt.v1.map_destroy_stack";
// Opaque caller-owned storage for the non-escaping map handle, its Impl, and
// the descriptor-sized first regular group. The provider owns the layout.
inline constexpr std::size_t stackStorageBytesV1 = 1024U;
inline constexpr std::size_t hintedStackStorageBytesV2 = 8192U;
inline constexpr std::size_t stackStorageAlignmentV1 = 16U;
inline constexpr const char *lengthProviderSymbolV1 = "lions.rt.v1.map_length";
inline constexpr const char *lengthProviderSymbolV2 = "lions.rt.v2.map_length";
inline constexpr const char *deleteProviderSymbolV1 = "lions.rt.v1.map_delete";
inline constexpr const char *clearProviderSymbolV1 = "lions.rt.v1.map_clear";
inline constexpr const char *rangeNextProviderSymbolV1 = "lions.rt.v1.map_range_next";
inline constexpr const char *rangeNextProviderSymbolV2 = "lions.rt.v2.map_range_next";
inline constexpr const char *lookupProviderSymbolV3 = "lions.rt.v3.map_lookup";
inline constexpr const char *assignProviderSymbolV3 = "lions.rt.v3.map_assign";
inline constexpr const char *rangeNextProviderSymbolV3 = "lions.rt.v3.map_range_next";
inline constexpr const char *lookupRegularProviderSymbolV4 = "lions.rt.v4.map_lookup_regular";
inline constexpr const char *assignRegularProviderSymbolV4 = "lions.rt.v4.map_assign_regular";
inline constexpr const char *lookupInterfaceProviderSymbolV4 = "lions.rt.v4.map_lookup_interface";
inline constexpr const char *assignInterfaceProviderSymbolV4 = "lions.rt.v4.map_assign_interface";
inline constexpr const char *lookupFast64ProviderSymbolV5 = "lions.rt.v5.map_lookup_fast64";
inline constexpr const char *assignFast64ProviderSymbolV5 = "lions.rt.v5.map_assign_fast64";
inline constexpr const char *lookupFastStringProviderSymbolV5 = "lions.rt.v5.map_lookup_faststr";
inline constexpr const char *assignFastStringProviderSymbolV5 = "lions.rt.v5.map_assign_faststr";
inline constexpr const char *lookupFastStringTrustedProviderSymbolV6 =
    "lions.rt.v6.map_lookup_faststr_trusted";
inline constexpr const char *assignFastStringTrustedProviderSymbolV6 =
    "lions.rt.v6.map_assign_faststr_trusted";
inline constexpr const char *lookupFast64TrustedProviderSymbolV6 =
    "lions.rt.v6.map_lookup_fast64_trusted";
inline constexpr const char *assignFast64TrustedProviderSymbolV6 =
    "lions.rt.v6.map_assign_fast64_trusted";
inline constexpr const char *assignFast64TrustedNativePointerProviderSymbolV7 =
    "lions.rt.v7.map_assign_fast64_trusted_native_pointer_no_range";
inline constexpr const char *assignFast64TrustedPointerFreeProviderSymbolV7 =
    "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range";
inline constexpr const char *lookupFast64WordProviderSymbolV7 =
    "lions.rt.v7.map_lookup_fast64x64";
inline constexpr const char *lookupFast64WordTrustedProviderSymbolV7 =
    "lions.rt.v7.map_lookup_fast64x64_trusted";
inline constexpr const char *deleteFast64TrustedProviderSymbolV6 =
    "lions.rt.v6.map_delete_fast64_trusted";

struct MakeFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(MakeFrameV1);
  Runtime *runtime = nullptr;
  const abi::TypeDescriptor *key_type = nullptr;
  const abi::TypeDescriptor *value_type = nullptr;
  Map **result = nullptr;
};

static_assert(sizeof(MakeFrameV1) == 40);
static_assert(alignof(MakeFrameV1) == 8);

// V2 preserves the V1 wire layout while changing ownership: the returned
// one-word map handle is allocated in Runtime Heap storage and finalized
// exactly once. V1 remains the native/manual-lifetime consumer contract.
struct MakeFrameV2 final {
  std::uint32_t abi_version = abiVersionV2;
  std::uint32_t frame_size = sizeof(MakeFrameV2);
  Runtime *runtime = nullptr;
  const abi::TypeDescriptor *key_type = nullptr;
  const abi::TypeDescriptor *value_type = nullptr;
  Map **result = nullptr;
};

static_assert(sizeof(MakeFrameV2) == 40);
static_assert(alignof(MakeFrameV2) == 8);

// V3 adds the source make(map[K]V, hint) capacity hint without changing either
// frozen V1/V2 frame. Negative source integers are normalized to zero by the
// compiler producer, matching Go's makemap contract.
struct MakeFrameV3 final {
  std::uint32_t abi_version = abiVersionV3;
  std::uint32_t frame_size = sizeof(MakeFrameV3);
  Runtime *runtime = nullptr;
  const abi::TypeDescriptor *key_type = nullptr;
  const abi::TypeDescriptor *value_type = nullptr;
  Map **result = nullptr;
  std::uintptr_t hint = 0;
};

static_assert(sizeof(MakeFrameV3) == 48);
static_assert(alignof(MakeFrameV3) == 8);

struct LengthFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(LengthFrameV1);
  Runtime *runtime = nullptr;
  Map *map = nullptr;
  std::uintptr_t *result = nullptr;
};

static_assert(sizeof(LengthFrameV1) == 32);
static_assert(alignof(LengthFrameV1) == 8);

struct DeleteFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(DeleteFrameV1);
  Runtime *runtime = nullptr;
  Map *map = nullptr;
  const void *key = nullptr;
};

static_assert(sizeof(DeleteFrameV1) == 32);
static_assert(alignof(DeleteFrameV1) == 8);

struct ClearFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(ClearFrameV1);
  Runtime *runtime = nullptr;
  Map *map = nullptr;
};

static_assert(sizeof(ClearFrameV1) == 24);
static_assert(alignof(ClearFrameV1) == 8);

struct RangeNextFrameV1 final {
  std::uint32_t abi_version = abiVersionV1;
  std::uint32_t frame_size = sizeof(RangeNextFrameV1);
  Runtime *runtime = nullptr;
  Map *map = nullptr;
  std::uintptr_t *cursor = nullptr;
  void *key = nullptr;
  void *value = nullptr;
  bool *valid = nullptr;
};

static_assert(sizeof(RangeNextFrameV1) == 56);
static_assert(alignof(RangeNextFrameV1) == 8);

struct RangeNextFrameV2 final {
  std::uint32_t abi_version = abiVersionV2;
  std::uint32_t frame_size = sizeof(RangeNextFrameV2);
  Runtime *runtime = nullptr;
  Map *map = nullptr;
  std::uintptr_t *cursor = nullptr;
  void *key = nullptr;
  void *value = nullptr;
  bool *valid = nullptr;
};

static_assert(sizeof(RangeNextFrameV2) == 56);
static_assert(alignof(RangeNextFrameV2) == 8);

} // namespace mapabi
} // namespace lions::runtime

extern "C" std::int32_t lions_rt_v1_map_make(void *frame) noexcept __asm__("lions.rt.v1.map_make");
extern "C" std::int32_t lions_rt_v2_map_make(void *frame) noexcept __asm__("lions.rt.v2.map_make");
extern "C" std::int32_t lions_rt_v3_map_make(void *frame) noexcept __asm__("lions.rt.v3.map_make");
extern "C" std::int32_t lions_rt_v1_map_make_stack(
    lions::runtime::Runtime *runtime, const lions::runtime::abi::TypeDescriptor *key_type,
    const lions::runtime::abi::TypeDescriptor *value_type, void *storage,
    lions::runtime::Map **result) noexcept __asm__("lions.rt.v1.map_make_stack");
extern "C" std::int32_t lions_rt_v2_map_make_stack(
    lions::runtime::Runtime *runtime, const lions::runtime::abi::TypeDescriptor *key_type,
    const lions::runtime::abi::TypeDescriptor *value_type, void *storage,
    lions::runtime::Map **result) noexcept __asm__("lions.rt.v2.map_make_stack");
extern "C" std::int32_t lions_rt_v3_map_make_stack(
    lions::runtime::Runtime *runtime, const lions::runtime::abi::TypeDescriptor *key_type,
    const lions::runtime::abi::TypeDescriptor *value_type, std::uintptr_t hint, void *storage,
    lions::runtime::Map **result) noexcept __asm__("lions.rt.v3.map_make_stack");
extern "C" std::int32_t lions_rt_v4_map_make_stack(
    lions::runtime::Runtime *runtime, const lions::runtime::abi::TypeDescriptor *key_type,
    const lions::runtime::abi::TypeDescriptor *value_type, std::uintptr_t hint, void *storage,
    std::uintptr_t storage_bytes,
    lions::runtime::Map **result) noexcept __asm__("lions.rt.v4.map_make_stack");
extern "C" void lions_rt_v1_map_destroy_stack(lions::runtime::Map *map) noexcept
    __asm__("lions.rt.v1.map_destroy_stack");
extern "C" std::int32_t lions_rt_v1_map_length(void *frame) noexcept
    __asm__("lions.rt.v1.map_length");
extern "C" std::uintptr_t lions_rt_v2_map_length(const lions::runtime::Map *map) noexcept
    __asm__("lions.rt.v2.map_length");
extern "C" std::int32_t lions_rt_v1_map_delete(void *frame) noexcept
    __asm__("lions.rt.v1.map_delete");
extern "C" std::int32_t lions_rt_v1_map_clear(void *frame) noexcept
    __asm__("lions.rt.v1.map_clear");
extern "C" std::int32_t lions_rt_v1_map_range_next(void *frame) noexcept
    __asm__("lions.rt.v1.map_range_next");
extern "C" std::int32_t lions_rt_v2_map_range_next(void *frame) noexcept
    __asm__("lions.rt.v2.map_range_next");
extern "C" std::int32_t lions_rt_v3_map_lookup(lions::runtime::Runtime *runtime,
                                               lions::runtime::Map *map, const void *key,
                                               void *value, bool *found) noexcept
    __asm__("lions.rt.v3.map_lookup");
extern "C" std::int32_t lions_rt_v3_map_assign(lions::runtime::Runtime *runtime,
                                               lions::runtime::Map *map, const void *key,
                                               const void *value) noexcept
    __asm__("lions.rt.v3.map_assign");
extern "C" std::int32_t lions_rt_v3_map_range_next(lions::runtime::Runtime *runtime,
                                                   lions::runtime::Map *map, std::uintptr_t *cursor,
                                                   void *key, void *value, bool *valid) noexcept
    __asm__("lions.rt.v3.map_range_next");
extern "C" std::int32_t
lions_rt_v4_map_lookup_regular(lions::runtime::Map *map, const void *key, void *value, bool *found,
                               std::uintptr_t key_size, std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v4.map_lookup_regular");
extern "C" std::int32_t lions_rt_v4_map_assign_regular(lions::runtime::Map *map, const void *key,
                                                       const void *value, std::uintptr_t key_size,
                                                       std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v4.map_assign_regular");
extern "C" std::int32_t lions_rt_v4_map_lookup_interface(lions::runtime::Map *map, const void *key,
                                                         void *value, bool *found,
                                                         std::uintptr_t key_size,
                                                         std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v4.map_lookup_interface");
extern "C" std::int32_t lions_rt_v4_map_assign_interface(lions::runtime::Map *map, const void *key,
                                                         const void *value, std::uintptr_t key_size,
                                                         std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v4.map_assign_interface");
extern "C" std::int32_t lions_rt_v5_map_lookup_fast64(lions::runtime::Map *map, std::uint64_t key,
                                                      void *value, bool *found,
                                                      std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v5.map_lookup_fast64");
extern "C" std::int32_t lions_rt_v5_map_assign_fast64(lions::runtime::Map *map, std::uint64_t key,
                                                      const void *value,
                                                      std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v5.map_assign_fast64");
extern "C" std::int32_t
lions_rt_v5_map_lookup_faststr(lions::runtime::Map *map, const lions::runtime::abi::String *key,
                               void *value, bool *found, std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v5.map_lookup_faststr");
extern "C" std::int32_t
lions_rt_v5_map_assign_faststr(lions::runtime::Map *map, const lions::runtime::abi::String *key,
                               const void *value, std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v5.map_assign_faststr");
extern "C" std::int32_t lions_rt_v6_map_lookup_faststr_trusted(
    lions::runtime::Map *map, const lions::runtime::abi::String *key, void *value, bool *found,
    std::uintptr_t value_size) noexcept __asm__("lions.rt.v6.map_lookup_faststr_trusted");
extern "C" std::int32_t lions_rt_v6_map_assign_faststr_trusted(
    lions::runtime::Map *map, const lions::runtime::abi::String *key, const void *value,
    std::uintptr_t value_size) noexcept __asm__("lions.rt.v6.map_assign_faststr_trusted");
extern "C" std::int32_t
lions_rt_v6_map_lookup_fast64_trusted(lions::runtime::Map *map, std::uint64_t key, void *value,
                                      bool *found, std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v6.map_lookup_fast64_trusted");
extern "C" std::int32_t lions_rt_v6_map_assign_fast64_trusted(lions::runtime::Map *map,
                                                              std::uint64_t key, const void *value,
                                                              std::uintptr_t value_size) noexcept
    __asm__("lions.rt.v6.map_assign_fast64_trusted");
extern "C" std::int32_t lions_rt_v7_map_assign_fast64_trusted_native_pointer(
    lions::runtime::Map *map, std::uint64_t key, void *value) noexcept
    __asm__("lions.rt.v7.map_assign_fast64_trusted_native_pointer_no_range");
extern "C" std::int32_t lions_rt_v7_map_assign_fast64_trusted_pointer_free(
    lions::runtime::Map *map, std::uint64_t key, std::uint64_t value) noexcept
    __asm__("lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range");
extern "C" std::int32_t lions_rt_v7_map_lookup_fast64_word(
    lions::runtime::Map *map, std::uint64_t key, std::uint64_t *value,
    bool *found) noexcept __asm__("lions.rt.v7.map_lookup_fast64x64");
extern "C" std::int32_t lions_rt_v7_map_lookup_fast64_word_trusted(
    lions::runtime::Map *map, std::uint64_t key, std::uint64_t *value,
    bool *found) noexcept __asm__("lions.rt.v7.map_lookup_fast64x64_trusted");
extern "C" std::int32_t lions_rt_v6_map_delete_fast64_trusted(lions::runtime::Map *map,
                                                              std::uint64_t key) noexcept
    __asm__("lions.rt.v6.map_delete_fast64_trusted");

#endif
