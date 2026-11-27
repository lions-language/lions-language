// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/MapABI.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <limits>
#include <new>
#include <utility>
#include <vector>

namespace lions::runtime {
namespace {

static_assert(sizeof(Map) == sizeof(void *));
static_assert(alignof(Map) <= alignof(void *));

const abi::TypeDescriptor &managedMapType() noexcept {
  static const abi::TypeDescriptor type = [] {
    abi::TypeDescriptor descriptor;
    descriptor.kind = abi::TypeKind::Struct;
    descriptor.alignment = static_cast<std::uint8_t>(alignof(Map));
    descriptor.flags = abi::TypeNamed;
    descriptor.size = sizeof(Map);
    descriptor.type_hash = UINT64_C(0x6c696f6e6d617032);
    descriptor.name = "mapHandleV2";
    descriptor.package_path = "runtime";
    return descriptor;
  }();
  return type;
}

void finalizeManagedMap(void *object, void *) noexcept {
  if (object != nullptr)
    static_cast<Map *>(object)->~Map();
}

enum class SlotState : std::uint8_t {
  Empty,
  Occupied,
  Tombstone,
};

using RegularControl = std::uint8_t;
inline constexpr RegularControl regular_control_empty = 0U;
inline constexpr RegularControl regular_control_tombstone = 1U;

[[nodiscard]] bool regularControlOccupied(RegularControl control) noexcept {
  return (control & 0x80U) != 0;
}

[[nodiscard]] RegularControl regularControlForHash(std::uint64_t hash) noexcept {
  // The probe position consumes low hash bits; retain seven independent high
  // bits in the control byte, leaving 0/1 for empty and tombstone states.
  return static_cast<RegularControl>(0x80U | (hash >> 57U));
}

struct MapEntry final {
  static constexpr std::size_t kInlineBytes = 32;

  std::uint64_t hash = 0;
  std::uintptr_t range_sequence = 0;
  void *key = nullptr;
  void *value = nullptr;
  std::uint64_t key_root = 0;
  std::uint64_t value_root = 0;
  MapEntry *free_next = nullptr;
  bool key_inline = false;
  bool value_inline = false;
  alignas(std::max_align_t) std::array<std::byte, kInlineBytes> inline_key{};
  alignas(std::max_align_t) std::array<std::byte, kInlineBytes> inline_value{};
};

bool canInlineMapValue(const abi::TypeDescriptor &type) noexcept {
  // External inline storage is deliberately restricted to pointer-free
  // descriptors. Pointer-bearing values stay in managed objects so their
  // descriptor shape, update barrier and lifetime remain owned by the heap.
  return type.pointer_bytes == 0 && type.size <= MapEntry::kInlineBytes &&
         type.alignment <= alignof(std::max_align_t);
}

bool canStoreRegularMapValue(const abi::TypeDescriptor &type) noexcept {
  const bool direct_pointer =
      type.size == sizeof(void *) && type.pointer_bytes == sizeof(void *) &&
      type.pointer_bitmap != nullptr && type.pointer_bitmap_bytes != 0 &&
      type.pointer_bitmap[0] != 0;
  return (type.pointer_bytes == 0 || direct_pointer) &&
         type.alignment <= alignof(std::max_align_t);
}

bool isDirectEmptyInterface(const abi::TypeDescriptor &type, const void *value) noexcept {
  if (type.kind != abi::TypeKind::Interface || type.size != sizeof(abi::EmptyInterface) ||
      value == nullptr ||
      (type.hash != hashEmptyInterface && type.hash != lions_rt_v0_hash_interface) ||
      (type.equal != equalEmptyInterface && type.equal != lions_rt_v0_equal_interface)) {
    return false;
  }
  const auto &shell = *static_cast<const abi::EmptyInterface *>(value);
  return shell.type == nullptr || (shell.type->flags & abi::TypeDirectInterface) != 0;
}

bool directEmptyInterfaceIsPointerFree(const abi::TypeDescriptor &type,
                                       const void *value) noexcept {
  if (!isDirectEmptyInterface(type, value))
    return false;
  // The interface shell always has a pointer-shaped data word, but direct
  // scalars store bits there. Only the dynamic descriptor can decide whether
  // native inline entry storage would hide a real managed pointer from GC.
  const auto &shell = *static_cast<const abi::EmptyInterface *>(value);
  return shell.type == nullptr || shell.type->pointer_bytes == 0;
}

bool isDefaultStringMapType(const abi::TypeDescriptor &type) noexcept {
  const bool default_hash = type.hash == hashString || type.hash == lions_rt_v0_hash_string;
  const bool default_equal = type.equal == equalString || type.equal == lions_rt_v0_equal_string;
  return type.kind == abi::TypeKind::String && type.size == sizeof(abi::String) &&
         type.alignment <= alignof(std::max_align_t) && type.pointer_bytes == sizeof(void *) &&
         default_hash && default_equal;
}

bool canInlineMapKey(const abi::TypeDescriptor &type, const void *key) noexcept {
  return canInlineMapValue(type) || isDefaultStringMapType(type) ||
         (type.size <= MapEntry::kInlineBytes && type.alignment <= alignof(std::max_align_t) &&
          directEmptyInterfaceIsPointerFree(type, key));
}

enum class MapKeyStrategy : std::uint8_t {
  Generic,
  RegularBytes,
  FieldwiseAggregate,
  DirectEmptyInterface,
  String,
  Float64,
};

std::uint64_t mixMapHash(std::uint64_t value) noexcept;
std::uint64_t hashRegularMapKey(const void *key, std::size_t size, std::uint64_t seed) noexcept;
bool equalRegularMapKey(const void *left, const void *right, std::size_t size) noexcept;

bool isFieldwiseRegularAggregate(const abi::TypeDescriptor &type, std::size_t depth = 0U) noexcept {
  if (type.kind != abi::TypeKind::Struct || type.pointer_bytes != 0 || type.field_count == 0 ||
      type.fields == nullptr || depth > 64U)
    return false;
  for (std::uint32_t index = 0; index < type.field_count; ++index) {
    const abi::FieldDescriptor &field = type.fields[index];
    const bool regular_scalar =
        field.type != nullptr &&
        (field.type->kind == abi::TypeKind::Bool || field.type->kind == abi::TypeKind::Int ||
         field.type->kind == abi::TypeKind::Uint) &&
        (field.type->flags & abi::TypeRegularMemory) != 0;
    const bool regular_aggregate =
        field.type != nullptr && isFieldwiseRegularAggregate(*field.type, depth + 1U);
    if (field.type == nullptr || field.offset > type.size ||
        field.type->size > type.size - field.offset || (!regular_scalar && !regular_aggregate))
      return false;
  }
  return true;
}

bool isPaddingFreeRegularAggregate(const abi::TypeDescriptor &type,
                                   std::size_t depth = 0U) noexcept {
  if (type.kind != abi::TypeKind::Struct || type.pointer_bytes != 0 || type.field_count == 0 ||
      type.fields == nullptr || depth > 64U)
    return false;
  std::uint64_t covered = 0;
  for (std::uint32_t index = 0; index < type.field_count; ++index) {
    const abi::FieldDescriptor &field = type.fields[index];
    const bool regular_scalar =
        field.type != nullptr &&
        (field.type->kind == abi::TypeKind::Bool || field.type->kind == abi::TypeKind::Int ||
         field.type->kind == abi::TypeKind::Uint) &&
        (field.type->flags & abi::TypeRegularMemory) != 0;
    const bool regular_aggregate =
        field.type != nullptr && isPaddingFreeRegularAggregate(*field.type, depth + 1U);
    if (field.type == nullptr || field.offset != covered || field.type->pointer_bytes != 0 ||
        (!regular_scalar && !regular_aggregate) || field.type->size > type.size - field.offset) {
      return false;
    }
    covered += field.type->size;
  }
  return covered == type.size;
}

MapKeyStrategy selectKeyStrategy(const abi::TypeDescriptor &type) noexcept {
  const bool regular_scalar =
      (type.kind == abi::TypeKind::Bool || type.kind == abi::TypeKind::Int ||
       type.kind == abi::TypeKind::Uint) &&
      (type.flags & abi::TypeRegularMemory) != 0;
  const bool regular_aggregate = isPaddingFreeRegularAggregate(type);
  const bool default_hash = type.hash == nullptr || type.hash == hashBytes ||
                            (regular_aggregate && (type.hash == hashAggregate ||
                                                   type.hash == lions_rt_v0_hash_aggregate));
  const bool default_equal = type.equal == nullptr || type.equal == equalBytes ||
                             (regular_aggregate && (type.equal == equalAggregate ||
                                                    type.equal == lions_rt_v0_equal_aggregate));
  if (type.pointer_bytes == 0 && default_hash && default_equal &&
      ((type.flags & abi::TypeRegularMemory) != 0 || regular_scalar || regular_aggregate)) {
    return MapKeyStrategy::RegularBytes;
  }
  if (isFieldwiseRegularAggregate(type) &&
      (type.hash == hashAggregate || type.hash == lions_rt_v0_hash_aggregate) &&
      (type.equal == equalAggregate || type.equal == lions_rt_v0_equal_aggregate))
    return MapKeyStrategy::FieldwiseAggregate;
  if (type.kind == abi::TypeKind::Interface && type.size == sizeof(abi::EmptyInterface) &&
      (type.hash == hashEmptyInterface || type.hash == lions_rt_v0_hash_interface) &&
      (type.equal == equalEmptyInterface || type.equal == lions_rt_v0_equal_interface)) {
    return MapKeyStrategy::DirectEmptyInterface;
  }
  if (isDefaultStringMapType(type))
    return MapKeyStrategy::String;
  if (type.kind == abi::TypeKind::Float64 && type.size == sizeof(double) &&
      type.hash == hashFloat64 && type.equal == equalFloat64)
    return MapKeyStrategy::Float64;
  return MapKeyStrategy::Generic;
}

std::uint64_t hashFieldwiseAggregateMapKey(const abi::TypeDescriptor &type, const void *key,
                                           std::uint64_t seed) noexcept {
  const auto *bytes = static_cast<const std::byte *>(key);
  std::uint64_t hash = mixMapHash(seed ^ type.type_hash);
  for (std::uint32_t index = 0; index < type.field_count; ++index) {
    const abi::FieldDescriptor &field = type.fields[index];
    const std::uint64_t field_hash =
        field.type->kind == abi::TypeKind::Struct
            ? hashFieldwiseAggregateMapKey(*field.type, bytes + field.offset,
                                           hash ^ (static_cast<std::uint64_t>(index) + 1U))
            : hashRegularMapKey(bytes + field.offset, static_cast<std::size_t>(field.type->size),
                                hash ^ (static_cast<std::uint64_t>(index) + 1U));
    hash = mixMapHash(hash ^ field_hash);
  }
  return hash;
}

bool equalFieldwiseAggregateMapKey(const abi::TypeDescriptor &type, const void *left,
                                   const void *right) noexcept {
  const auto *left_bytes = static_cast<const std::byte *>(left);
  const auto *right_bytes = static_cast<const std::byte *>(right);
  for (std::uint32_t index = 0; index < type.field_count; ++index) {
    const abi::FieldDescriptor &field = type.fields[index];
    const bool matches =
        field.type->kind == abi::TypeKind::Struct
            ? equalFieldwiseAggregateMapKey(*field.type, left_bytes + field.offset,
                                            right_bytes + field.offset)
            : equalRegularMapKey(left_bytes + field.offset, right_bytes + field.offset,
                                 static_cast<std::size_t>(field.type->size));
    if (!matches)
      return false;
  }
  return true;
}

std::uint64_t mixMapHash(std::uint64_t value) noexcept {
  // An odd multiplicative permutation preserves all 64 input bits while
  // distributing adjacent integer keys across power-of-two tables. One final
  // fold also feeds high descriptor/seed bits into the probe mask.
  value ^= value >> 33U;
  value *= UINT64_C(0x9e3779b97f4a7c15);
  return value ^ (value >> 29U);
}

std::uint64_t mixStringHash(std::uint64_t value) noexcept {
  value ^= value >> 30U;
  value *= UINT64_C(0xbf58476d1ce4e5b9);
  value ^= value >> 27U;
  value *= UINT64_C(0x94d049bb133111eb);
  return value ^ (value >> 31U);
}

template <typename Word> Word loadMapWord(const void *bytes) noexcept {
  Word word;
  std::memcpy(&word, bytes, sizeof(word));
  return word;
}

template <unsigned Bits> constexpr std::uint64_t rotateMapWord(std::uint64_t word) noexcept {
  constexpr unsigned width = std::numeric_limits<std::uint64_t>::digits;
  static_assert(Bits > 0 && Bits < width);
  return (word << Bits) | (word >> (width - Bits));
}

std::uint64_t hashMapBytes(const void *data, std::size_t size, std::uint64_t seed) noexcept {
  const auto *bytes = static_cast<const std::byte *>(data);
  std::uint64_t hash = seed ^ (static_cast<std::uint64_t>(size) * UINT64_C(0x9e3779b97f4a7c15));
  if (size >= 32U) {
    // Independent accumulators keep bulk hashing from serializing each word
    // on the previous multiply. The final mix combines the ordered lanes.
    std::uint64_t a = hash;
    std::uint64_t b = hash ^ UINT64_C(0x517cc1b727220a95);
    std::uint64_t c = hash ^ UINT64_C(0x6eed0e9da4d94a4f);
    std::uint64_t d = hash ^ UINT64_C(0x94d049bb133111eb);
    do {
      a = mixMapHash(a ^ loadMapWord<std::uint64_t>(bytes));
      b = mixMapHash(b ^ loadMapWord<std::uint64_t>(bytes + 8U));
      c = mixMapHash(c ^ loadMapWord<std::uint64_t>(bytes + 16U));
      d = mixMapHash(d ^ loadMapWord<std::uint64_t>(bytes + 24U));
      bytes += 32U;
      size -= 32U;
    } while (size >= 32U);
    hash = a ^ rotateMapWord<17>(b) ^ rotateMapWord<33>(c) ^ rotateMapWord<49>(d);
  }
  while (size >= 8U) {
    hash = mixMapHash(hash ^ loadMapWord<std::uint64_t>(bytes));
    bytes += 8U;
    size -= 8U;
  }
  if (size >= 4U) {
    hash ^= (static_cast<std::uint64_t>(loadMapWord<std::uint32_t>(bytes)) << 32U) |
            loadMapWord<std::uint32_t>(bytes + size - 4U);
  } else if (size != 0) {
    hash ^= (static_cast<std::uint64_t>(std::to_integer<unsigned>(bytes[0])) << 16U) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned>(bytes[size / 2U])) << 8U) |
            std::to_integer<unsigned>(bytes[size - 1U]);
  }
  return mixStringHash(hash);
}

abi::Status hashStringMapKey(const void *key, std::uint64_t seed, std::uint64_t &result) noexcept {
  if (key == nullptr)
    return abi::Status::InvalidArgument;
  const abi::String &string = *static_cast<const abi::String *>(key);
  if (string.length != 0 && string.data == nullptr)
    return abi::Status::InvalidArgument;
  result = hashMapBytes(string.data, string.length, seed);
  return abi::Status::Ok;
}

bool equalStringBytes(const abi::String &left, const abi::String &right) noexcept {
  if (left.length != right.length)
    return false;
  if (left.length == 0 || left.data == right.data)
    return true;
  return std::memcmp(left.data, right.data, left.length) == 0;
}

abi::Status equalStringMapKey(const void *left, const void *right, bool &result) noexcept {
  result = false;
  if (left == nullptr || right == nullptr)
    return abi::Status::InvalidArgument;
  const abi::String &left_string = *static_cast<const abi::String *>(left);
  const abi::String &right_string = *static_cast<const abi::String *>(right);
  if ((left_string.length != 0 && left_string.data == nullptr) ||
      (right_string.length != 0 && right_string.data == nullptr)) {
    return abi::Status::InvalidArgument;
  }
  result = equalStringBytes(left_string, right_string);
  return abi::Status::Ok;
}

std::uint64_t hashRegularMapKey(const void *key, std::size_t size, std::uint64_t seed) noexcept {
  const auto *bytes = static_cast<const std::byte *>(key);
  if (size == sizeof(std::uint64_t))
    return mixMapHash(seed ^ loadMapWord<std::uint64_t>(bytes) ^ (UINT64_C(8) << 56U));
  if (size <= sizeof(std::uint64_t)) {
    std::uint64_t word = 0;
    if (size == sizeof(std::uint32_t))
      word = loadMapWord<std::uint32_t>(bytes);
    else if (size == sizeof(std::uint16_t))
      word = loadMapWord<std::uint16_t>(bytes);
    else if (size == sizeof(std::uint8_t))
      word = loadMapWord<std::uint8_t>(bytes);
    else if (size != 0)
      std::memcpy(&word, bytes, size);
    return mixMapHash(seed ^ word ^ (static_cast<std::uint64_t>(size) << 56U));
  }
  if (size == 2U * sizeof(std::uint64_t)) {
    std::uint64_t first = 0;
    std::uint64_t second = 0;
    std::memcpy(&first, bytes, sizeof(first));
    std::memcpy(&second, bytes + sizeof(first), sizeof(second));
    const std::uint64_t rotated = (second << 31U) | (second >> 33U);
    return mixMapHash(seed ^ first ^ rotated ^ UINT64_C(0x10f0e0d0c0b0a090));
  }
  return hashMapBytes(bytes, size, seed);
}

template <typename Word> bool equalUnalignedMapWord(const void *left, const void *right) noexcept {
  Word left_word{};
  Word right_word{};
  std::memcpy(&left_word, left, sizeof(Word));
  std::memcpy(&right_word, right, sizeof(Word));
  return left_word == right_word;
}

bool equalRegularMapKey(const void *left, const void *right, std::size_t size) noexcept {
  switch (size) {
  case 0U:
    return true;
  case 1U:
    return equalUnalignedMapWord<std::uint8_t>(left, right);
  case 2U:
    return equalUnalignedMapWord<std::uint16_t>(left, right);
  case 4U:
    return equalUnalignedMapWord<std::uint32_t>(left, right);
  case 8U:
    return equalUnalignedMapWord<std::uint64_t>(left, right);
  case 16U: {
    const auto *left_bytes = static_cast<const std::byte *>(left);
    const auto *right_bytes = static_cast<const std::byte *>(right);
    return equalUnalignedMapWord<std::uint64_t>(left_bytes, right_bytes) &&
           equalUnalignedMapWord<std::uint64_t>(left_bytes + 8U, right_bytes + 8U);
  }
  case 32U: {
    const auto *left_bytes = static_cast<const std::byte *>(left);
    const auto *right_bytes = static_cast<const std::byte *>(right);
    for (std::size_t offset = 0; offset < 32U; offset += 8U) {
      if (!equalUnalignedMapWord<std::uint64_t>(left_bytes + offset, right_bytes + offset))
        return false;
    }
    return true;
  }
  default:
    return std::memcmp(left, right, size) == 0;
  }
}

bool canFastDirectInterface(const abi::TypeDescriptor &type) noexcept {
  if ((type.flags & (abi::TypeComparable | abi::TypeDirectInterface)) !=
          (abi::TypeComparable | abi::TypeDirectInterface) ||
      type.size > sizeof(std::uintptr_t)) {
    return false;
  }
  switch (type.kind) {
  case abi::TypeKind::Bool:
  case abi::TypeKind::Int:
  case abi::TypeKind::Uint:
  case abi::TypeKind::Pointer:
  case abi::TypeKind::UnsafePointer:
    return true;
  case abi::TypeKind::Invalid:
  case abi::TypeKind::Float64:
  case abi::TypeKind::Array:
  case abi::TypeKind::Function:
  case abi::TypeKind::Interface:
  case abi::TypeKind::Map:
  case abi::TypeKind::Slice:
  case abi::TypeKind::String:
  case abi::TypeKind::Struct:
    return false;
  }
  return false;
}

bool canCompactDirectInterfaceKey(const abi::TypeDescriptor &interface_type,
                                  const void *key) noexcept {
  if (!isDirectEmptyInterface(interface_type, key))
    return false;
  const auto &shell = *static_cast<const abi::EmptyInterface *>(key);
  if (shell.type == nullptr)
    return true;
  // Pointer values also have a direct interface representation, but external
  // compact storage is not a managed root. Keep those, floats, and every
  // indirect dynamic value on the stable root-aware representation.
  return shell.type->pointer_bytes == 0 && canFastDirectInterface(*shell.type) &&
         (shell.type->kind == abi::TypeKind::Bool || shell.type->kind == abi::TypeKind::Int ||
          shell.type->kind == abi::TypeKind::Uint);
}

abi::Status copyMapValue(Runtime &runtime, const abi::TypeDescriptor &type, void *destination,
                         const void *source) noexcept {
  if (type.size == 0)
    return abi::Status::Ok;
  if (type.pointer_bytes == 0) {
    std::memcpy(destination, source, static_cast<std::size_t>(type.size));
    return abi::Status::Ok;
  }
  return runtime.typedCopy(type, destination, source);
}

abi::Status copyMapKey(Runtime &runtime, const abi::TypeDescriptor &type, void *destination,
                       const void *source) noexcept {
  if (isDirectEmptyInterface(type, source)) {
    const auto &shell = *static_cast<const abi::EmptyInterface *>(source);
    if (shell.type != nullptr && shell.type->pointer_bytes != 0)
      return runtime.typedCopy(type, destination, source);
    std::memcpy(destination, source, static_cast<std::size_t>(type.size));
    return abi::Status::Ok;
  }
  return copyMapValue(runtime, type, destination, source);
}

struct MapSlot final {
  SlotState state = SlotState::Empty;
  MapEntry *entry = nullptr;
};

struct RegularStorage final {
  struct Layout final {
    std::size_t control_offset = 0;
    std::size_t hash_offset = 0;
    std::size_t sequence_offset = 0;
    std::size_t key_root_offset = 0;
    std::size_t value_root_offset = 0;
    std::size_t key_offset = 0;
    std::size_t value_offset = 0;
    std::size_t bytes = 0;
  };

  RegularStorage() = default;
  RegularStorage(const RegularStorage &) = delete;
  RegularStorage &operator=(const RegularStorage &) = delete;
  RegularStorage(RegularStorage &&) noexcept = default;
  RegularStorage &operator=(RegularStorage &&) noexcept = default;

  static abi::Status describe(std::size_t requested_capacity, std::size_t key_size,
                              std::size_t value_size, bool needs_key_roots,
                              bool needs_value_roots,
                              Layout &layout) noexcept {
    layout = {};
    std::size_t cursor = 0;
    const auto append = [&cursor](std::size_t bytes, std::size_t alignment,
                                  std::size_t &offset) noexcept {
      const std::size_t remainder = cursor % alignment;
      const std::size_t padding = remainder == 0 ? 0 : alignment - remainder;
      if (cursor > std::numeric_limits<std::size_t>::max() - padding)
        return false;
      cursor += padding;
      offset = cursor;
      if (cursor > std::numeric_limits<std::size_t>::max() - bytes)
        return false;
      cursor += bytes;
      return true;
    };
    const auto multiply = [requested_capacity](std::size_t width, std::size_t &bytes) noexcept {
      if (width != 0 && requested_capacity > std::numeric_limits<std::size_t>::max() / width) {
        return false;
      }
      bytes = requested_capacity * width;
      return true;
    };
    std::size_t control_bytes = 0;
    std::size_t hash_bytes = 0;
    std::size_t sequence_bytes = 0;
    std::size_t key_root_bytes = 0;
    std::size_t value_root_bytes = 0;
    std::size_t key_bytes = 0;
    std::size_t value_bytes = 0;
    if (!multiply(sizeof(RegularControl), control_bytes) ||
        !multiply(sizeof(std::uint64_t), hash_bytes) ||
        !multiply(sizeof(std::uintptr_t), sequence_bytes) || !multiply(key_size, key_bytes) ||
        !multiply(value_size, value_bytes) ||
        (needs_key_roots && !multiply(sizeof(MapEntry *), key_root_bytes)) ||
        (needs_value_roots && !multiply(sizeof(std::uint64_t), value_root_bytes)) ||
        !append(control_bytes, alignof(RegularControl), layout.control_offset) ||
        !append(hash_bytes, alignof(std::uint64_t), layout.hash_offset) ||
        !append(sequence_bytes, alignof(std::uintptr_t), layout.sequence_offset) ||
        (needs_key_roots && !append(key_root_bytes, alignof(MapEntry *), layout.key_root_offset)) ||
        (needs_value_roots &&
         !append(value_root_bytes, alignof(std::uint64_t), layout.value_root_offset)) ||
        !append(key_bytes, alignof(std::max_align_t), layout.key_offset) ||
        !append(value_bytes, 1U, layout.value_offset)) {
      return abi::Status::Overflow;
    }
    layout.bytes = cursor;
    return abi::Status::Ok;
  }

  abi::Status initialize(std::size_t requested_capacity, std::size_t key_size,
                         std::size_t value_size, bool needs_key_roots,
                         bool needs_value_roots,
                         void *borrowed_storage = nullptr,
                         std::size_t borrowed_bytes = 0,
                         std::size_t *initialized_bytes = nullptr) noexcept {
    Layout layout;
    const abi::Status described =
        describe(requested_capacity, key_size, value_size, needs_key_roots,
                 needs_value_roots, layout);
    if (described != abi::Status::Ok)
      return described;
    try {
      std::unique_ptr<std::byte[]> replacement;
      std::byte *storage = static_cast<std::byte *>(borrowed_storage);
      if (storage == nullptr || borrowed_bytes < layout.bytes) {
        // Only controls and root tokens are read for empty slots.
        replacement.reset(new std::byte[layout.bytes]);
        storage = replacement.get();
      }
      auto *replacement_controls =
          reinterpret_cast<RegularControl *>(storage + layout.control_offset);
      auto *replacement_hashes = reinterpret_cast<std::uint64_t *>(storage + layout.hash_offset);
      auto *replacement_sequences =
          reinterpret_cast<std::uintptr_t *>(storage + layout.sequence_offset);
      auto **replacement_key_roots =
          needs_key_roots ? reinterpret_cast<MapEntry **>(storage + layout.key_root_offset)
                          : nullptr;
      auto *replacement_value_roots =
          needs_value_roots
              ? reinterpret_cast<std::uint64_t *>(storage + layout.value_root_offset)
              : nullptr;
      std::fill_n(replacement_controls, requested_capacity, regular_control_empty);
      if (replacement_key_roots != nullptr)
        std::fill_n(replacement_key_roots, requested_capacity, nullptr);
      if (replacement_value_roots != nullptr)
        std::fill_n(replacement_value_roots, requested_capacity, UINT64_C(0));
      bytes = std::move(replacement);
      controls = replacement_controls;
      hashes = replacement_hashes;
      sequences = replacement_sequences;
      key_roots = replacement_key_roots;
      value_roots = replacement_value_roots;
      keys = storage + layout.key_offset;
      values = storage + layout.value_offset;
      capacity = requested_capacity;
      if (initialized_bytes != nullptr)
        *initialized_bytes = layout.bytes;
      return abi::Status::Ok;
    } catch (const std::bad_alloc &) {
      return abi::Status::AllocationFailure;
    }
  }

  std::unique_ptr<std::byte[]> bytes;
  RegularControl *controls = nullptr;
  std::uint64_t *hashes = nullptr;
  std::uintptr_t *sequences = nullptr;
  MapEntry **key_roots = nullptr;
  std::uint64_t *value_roots = nullptr;
  std::byte *keys = nullptr;
  std::byte *values = nullptr;
  std::size_t capacity = 0;
};

struct RegularRangePositions final {
  RegularRangePositions() = default;
  RegularRangePositions(const RegularRangePositions &) = delete;
  RegularRangePositions &operator=(const RegularRangePositions &) = delete;

  void useBorrowedStorage(void *storage, std::size_t bytes) noexcept {
    if (storage == nullptr)
      return;
    data_ = static_cast<std::size_t *>(storage);
    capacity_ = bytes / sizeof(std::size_t);
  }

  void reserve(std::size_t requested_capacity) {
    if (requested_capacity <= capacity_)
      return;
    auto replacement = std::unique_ptr<std::size_t[]>(new std::size_t[requested_capacity]);
    std::copy_n(data_, size_, replacement.get());
    owned_ = std::move(replacement);
    data_ = owned_.get();
    capacity_ = requested_capacity;
  }

  void push_back(std::size_t value) {
    if (size_ == capacity_)
      reserve(capacity_ == 0 ? 8U : capacity_ * 2U);
    data_[size_++] = value;
  }

  void pop_back() noexcept { --size_; }

  [[nodiscard]] std::size_t size() const noexcept { return size_; }
  [[nodiscard]] std::size_t *begin() noexcept { return data_; }
  [[nodiscard]] std::size_t *end() noexcept { return data_ + size_; }
  [[nodiscard]] const std::size_t *begin() const noexcept { return data_; }
  [[nodiscard]] const std::size_t *end() const noexcept { return data_ + size_; }
  [[nodiscard]] std::size_t &operator[](std::size_t index) noexcept { return data_[index]; }
  [[nodiscard]] const std::size_t &operator[](std::size_t index) const noexcept {
    return data_[index];
  }
  void clear() noexcept { size_ = 0; }

private:
  std::unique_ptr<std::size_t[]> owned_;
  std::size_t *data_ = nullptr;
  std::size_t size_ = 0;
  std::size_t capacity_ = 0;
};

class ReadAccess final {
public:
  explicit ReadAccess(Map::Impl &map) noexcept;
  ~ReadAccess();
  [[nodiscard]] bool acquired() const noexcept { return acquired_; }

private:
  Map::Impl &map_;
  bool acquired_ = false;
};

class WriteAccess final {
public:
  explicit WriteAccess(Map::Impl &map) noexcept;
  ~WriteAccess();
  [[nodiscard]] bool acquired() const noexcept { return acquired_; }

private:
  Map::Impl &map_;
  bool acquired_ = false;
};

std::atomic<std::uint64_t> next_map_seed{0x9e3779b97f4a7c15ULL};

std::size_t mapInitialCapacity(std::uintptr_t hint) noexcept {
  // Preserve the allocation-free eight-entry small-map boundary used by Go.
  // Larger hints reserve enough open-addressing space to stay below the
  // runtime's 3/4 growth threshold for every promised insertion.
  std::size_t capacity = 8U;
  if (hint <= capacity)
    return capacity;
  while (hint >= capacity - capacity / 4U) {
    if (capacity > std::numeric_limits<std::size_t>::max() / 2U)
      return 0;
    capacity *= 2U;
  }
  return capacity;
}

} // namespace

class Map::Impl final {
public:
  struct EntryBlock final {
    std::unique_ptr<MapEntry[]> entries;
    std::size_t used = 0;
  };

  static constexpr std::size_t entries_per_block = 16U;

  Impl(Runtime &runtime, const abi::TypeDescriptor &key, const abi::TypeDescriptor &value,
       void *initial_storage = nullptr, std::size_t initial_storage_bytes = 0,
       bool placement_owned = false, std::uintptr_t capacity_hint = 0)
      : owner(&runtime), key_type(&key), value_type(&value),
        seed(next_map_seed.fetch_add(0x9e3779b97f4a7c15ULL, std::memory_order_relaxed)),
        key_strategy(selectKeyStrategy(key)),
        regular_table(
            (key_strategy == MapKeyStrategy::RegularBytes ||
             key_strategy == MapKeyStrategy::DirectEmptyInterface ||
             key_strategy == MapKeyStrategy::String || key_strategy == MapKeyStrategy::Float64 ||
             key_strategy == MapKeyStrategy::FieldwiseAggregate || key.pointer_bytes == 0) &&
            // A direct-interface key can promote to the legacy table when it
            // first sees an indirect dynamic value.  That promotion currently
            // owns only pointer-free inline values, so keep pointer-bearing
            // values on the legacy rooted representation from creation.
            (key_strategy != MapKeyStrategy::DirectEmptyInterface || canInlineMapValue(value)) &&
            canStoreRegularMapValue(value)),
        compact_interface_table(key_strategy == MapKeyStrategy::DirectEmptyInterface &&
                                regular_table),
        placement_owned(placement_owned) {
    const std::size_t initial_capacity = mapInitialCapacity(capacity_hint);
    if (initial_capacity == 0)
      throw std::bad_alloc();
    if (regular_table) {
      std::size_t initial_bytes = 0;
      if (regular_storage.initialize(initial_capacity, static_cast<std::size_t>(key_type->size),
                                     static_cast<std::size_t>(value_type->size),
                                     key_strategy == MapKeyStrategy::String,
                                     value_type->pointer_bytes != 0, initial_storage,
                                     initial_storage_bytes, &initial_bytes) != abi::Status::Ok) {
        throw std::bad_alloc();
      }
      if (initial_storage != nullptr && initial_storage_bytes >= initial_bytes) {
        const std::size_t range_offset = (initial_bytes + alignof(std::size_t) - 1U) /
                                         alignof(std::size_t) * alignof(std::size_t);
        if (range_offset <= initial_storage_bytes) {
          regular_range_positions.useBorrowedStorage(static_cast<std::byte *>(initial_storage) +
                                                         range_offset,
                                                     initial_storage_bytes - range_offset);
        }
      }
      // The first group deliberately mirrors Go's eight-entry small-map
      // boundary. Later open-addressed tables retain the conservative load
      // factor used by the general compact representation.
      regular_range_positions.reserve(
          initial_capacity == 8U ? 8U : initial_capacity - initial_capacity / 4U);
    } else {
      slots.resize(initial_capacity);
    }
  }

  abi::Status hashKey(Runtime &runtime, const void *key, std::uint64_t &result) const noexcept {
    if (key_strategy == MapKeyStrategy::RegularBytes) {
      result = hashRegularMapKey(key, static_cast<std::size_t>(key_type->size), seed);
      return abi::Status::Ok;
    }
    if (key_strategy == MapKeyStrategy::FieldwiseAggregate) {
      result = hashFieldwiseAggregateMapKey(*key_type, key, seed);
      return abi::Status::Ok;
    }
    if (key_strategy == MapKeyStrategy::DirectEmptyInterface) {
      const auto &shell = *static_cast<const abi::EmptyInterface *>(key);
      if (shell.type == nullptr) {
        result = mixMapHash(seed ^ UINT64_C(0x6e696c6966616365));
        return abi::Status::Ok;
      }
      if (canFastDirectInterface(*shell.type)) {
        result =
            mixMapHash(seed ^ shell.type->type_hash ^
                       static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(shell.data)));
        return abi::Status::Ok;
      }
    }
    if (key_strategy == MapKeyStrategy::String)
      return hashStringMapKey(key, seed, result);
    if (key_strategy == MapKeyStrategy::Float64)
      return hashFloat64(*key_type, key, seed, result);
    return runtime.hash(*key_type, key, seed, result);
  }

  abi::Status equalKey(Runtime &runtime, const void *left, const void *right,
                       bool &result) const noexcept {
    if (key_strategy == MapKeyStrategy::RegularBytes) {
      result = key_type->size == 0 ||
               std::memcmp(left, right, static_cast<std::size_t>(key_type->size)) == 0;
      return abi::Status::Ok;
    }
    if (key_strategy == MapKeyStrategy::FieldwiseAggregate) {
      result = equalFieldwiseAggregateMapKey(*key_type, left, right);
      return abi::Status::Ok;
    }
    if (key_strategy == MapKeyStrategy::DirectEmptyInterface) {
      const auto &left_shell = *static_cast<const abi::EmptyInterface *>(left);
      const auto &right_shell = *static_cast<const abi::EmptyInterface *>(right);
      if (left_shell.type == right_shell.type &&
          (left_shell.type == nullptr || canFastDirectInterface(*left_shell.type))) {
        result = left_shell.type == nullptr || left_shell.data == right_shell.data;
        return abi::Status::Ok;
      }
    }
    if (key_strategy == MapKeyStrategy::String)
      return equalStringMapKey(left, right, result);
    if (key_strategy == MapKeyStrategy::Float64)
      return equalFloat64(*key_type, left, right, result);
    return runtime.equal(*key_type, left, right, result);
  }

  abi::Status locate(Runtime &runtime, const void *key, std::uint64_t hash, std::size_t &index,
                     bool &found) noexcept {
    const std::size_t mask = slots.size() - 1U;
    std::size_t position = static_cast<std::size_t>(hash) & mask;
    std::size_t first_tombstone = slots.size();
    for (std::size_t visited = 0; visited < slots.size(); ++visited) {
      MapSlot &slot = slots[position];
      if (slot.state == SlotState::Empty) {
        index = first_tombstone == slots.size() ? position : first_tombstone;
        found = false;
        return abi::Status::Ok;
      }
      if (slot.state == SlotState::Tombstone) {
        if (first_tombstone == slots.size()) {
          first_tombstone = position;
        }
      } else if (slot.entry != nullptr && slot.entry->hash == hash) {
        bool matches = false;
        const abi::Status status = equalKey(runtime, slot.entry->key, key, matches);
        if (status != abi::Status::Ok) {
          return status;
        }
        if (matches) {
          index = position;
          found = true;
          return abi::Status::Ok;
        }
      }
      position = (position + 1U) & mask;
    }
    index = first_tombstone;
    found = false;
    return first_tombstone == slots.size() ? abi::Status::Overflow : abi::Status::Ok;
  }

  void locateFastString(const abi::String &key, std::uint64_t hash, std::size_t &index,
                        bool &found) noexcept {
    const std::size_t mask = slots.size() - 1U;
    std::size_t position = static_cast<std::size_t>(hash) & mask;
    std::size_t first_tombstone = slots.size();
    for (std::size_t visited = 0; visited < slots.size(); ++visited) {
      MapSlot &slot = slots[position];
      if (slot.state == SlotState::Empty) {
        index = first_tombstone == slots.size() ? position : first_tombstone;
        found = false;
        return;
      }
      if (slot.state == SlotState::Tombstone) {
        if (first_tombstone == slots.size())
          first_tombstone = position;
      } else if (slot.entry != nullptr && slot.entry->hash == hash) {
        const auto &stored = *static_cast<const abi::String *>(slot.entry->key);
        if (equalStringBytes(stored, key)) {
          index = position;
          found = true;
          return;
        }
      }
      position = (position + 1U) & mask;
    }
    index = first_tombstone;
    found = false;
  }

  abi::Status grow() noexcept {
    if (slots.size() > std::numeric_limits<std::size_t>::max() / 2U) {
      return abi::Status::Overflow;
    }
    try {
      std::vector<MapSlot> replacement(slots.size() * 2U);
      const std::size_t mask = replacement.size() - 1U;
      for (MapSlot &slot : slots) {
        if (slot.state != SlotState::Occupied) {
          continue;
        }
        std::size_t position = static_cast<std::size_t>(slot.entry->hash) & mask;
        while (replacement[position].state == SlotState::Occupied) {
          position = (position + 1U) & mask;
        }
        replacement[position] = std::move(slot);
      }
      slots = std::move(replacement);
      tombstones = 0;
      ++grow_count;
      return abi::Status::Ok;
    } catch (const std::bad_alloc &) {
      return abi::Status::AllocationFailure;
    }
  }

  [[nodiscard]] std::size_t regularCapacity() const noexcept { return regular_storage.capacity; }

  [[nodiscard]] void *regularKey(std::size_t index) noexcept {
    return key_type->size == 0 ? nullptr
                               : static_cast<void *>(regular_storage.keys + index * key_type->size);
  }
  [[nodiscard]] const void *regularKey(std::size_t index) const noexcept {
    return key_type->size == 0
               ? nullptr
               : static_cast<const void *>(regular_storage.keys + index * key_type->size);
  }
  [[nodiscard]] void *regularValue(std::size_t index) noexcept {
    return value_type->size == 0
               ? nullptr
               : static_cast<void *>(regular_storage.values + index * value_type->size);
  }
  [[nodiscard]] const void *regularValue(std::size_t index) const noexcept {
    return value_type->size == 0
               ? nullptr
               : static_cast<const void *>(regular_storage.values + index * value_type->size);
  }

  abi::Status locateRegular(Runtime &runtime, const void *key, std::uint64_t hash,
                            std::size_t &index, bool &found) const noexcept {
    const std::size_t capacity = regularCapacity();
    const std::size_t mask = capacity - 1U;
    std::size_t position = static_cast<std::size_t>(hash) & mask;
    std::size_t first_tombstone = capacity;
    const RegularControl fingerprint = regularControlForHash(hash);
    for (std::size_t visited = 0; visited < capacity; ++visited) {
      const RegularControl control = regular_storage.controls[position];
      if (control == regular_control_empty) {
        index = first_tombstone == capacity ? position : first_tombstone;
        found = false;
        return abi::Status::Ok;
      }
      if (control == regular_control_tombstone) {
        if (first_tombstone == capacity)
          first_tombstone = position;
      } else if (control == fingerprint) {
        bool matches = key_type->size == 0;
        if (!matches && key_strategy != MapKeyStrategy::RegularBytes) {
          const abi::Status status = equalKey(runtime, regularKey(position), key, matches);
          if (status != abi::Status::Ok)
            return status;
        } else if (!matches) {
          matches = equalRegularMapKey(regularKey(position), key,
                                       static_cast<std::size_t>(key_type->size));
        }
        if (matches) {
          index = position;
          found = true;
          return abi::Status::Ok;
        }
      }
      position = (position + 1U) & mask;
    }
    index = first_tombstone;
    found = false;
    return abi::Status::Ok;
  }

  void locateRegularFastString(const abi::String &key, std::uint64_t hash, std::size_t &index,
                               bool &found) const noexcept {
    const std::size_t capacity = regularCapacity();
    const RegularControl fingerprint = regularControlForHash(hash);
    if (capacity == 8U) {
      // One-group string maps can test the compact control array directly.
      // Equality implies an identical hash/probe origin, so examining every
      // matching H2 byte is valid even when an unrelated empty byte appears
      // earlier in that key's cyclic probe order.
      for (std::size_t position = 0; position < 8U; ++position) {
        if (regular_storage.controls[position] != fingerprint)
          continue;
        abi::String stored;
        std::memcpy(&stored, regularKey(position), sizeof(stored));
        if (equalStringBytes(stored, key)) {
          index = position;
          found = true;
          return;
        }
      }
      index = capacity;
      found = false;
      return;
    }
    const std::size_t mask = capacity - 1U;
    std::size_t position = static_cast<std::size_t>(hash) & mask;
    std::size_t first_tombstone = capacity;
    for (std::size_t visited = 0; visited < capacity; ++visited) {
      const RegularControl control = regular_storage.controls[position];
      if (control == regular_control_empty) {
        index = first_tombstone == capacity ? position : first_tombstone;
        found = false;
        return;
      }
      if (control == regular_control_tombstone) {
        if (first_tombstone == capacity)
          first_tombstone = position;
      } else if (control == fingerprint) {
        abi::String stored;
        std::memcpy(&stored, regularKey(position), sizeof(stored));
        if (equalStringBytes(stored, key)) {
          index = position;
          found = true;
          return;
        }
      }
      position = (position + 1U) & mask;
    }
    index = first_tombstone;
    found = false;
  }

  bool locateRegularStringIdentity(const abi::String &key, std::size_t &index) const noexcept {
    if (regularCapacity() != 8U)
      return false;
    // For the common one-group map, insertion-order positions are dense up to
    // the number of distinct keys and normally shorter than an eight-control
    // scan. A churned history can be longer, in which case the bounded control
    // scan is the safer fixed-cost fallback.
    if (regular_range_positions.size() <= 8U) {
      for (const std::size_t position : regular_range_positions) {
        if (position >= 8U || !regularControlOccupied(regular_storage.controls[position]))
          continue;
        abi::String stored;
        std::memcpy(&stored, regularKey(position), sizeof(stored));
        if (stored.data == key.data && stored.length == key.length) {
          index = position;
          return true;
        }
      }
      return false;
    }
    for (std::size_t position = 0; position < 8U; ++position) {
      if (!regularControlOccupied(regular_storage.controls[position]))
        continue;
      abi::String stored;
      std::memcpy(&stored, regularKey(position), sizeof(stored));
      if (stored.data == key.data && stored.length == key.length) {
        index = position;
        return true;
      }
    }
    return false;
  }

  void locateRegularFast64(std::uint64_t key, std::uint64_t hash, std::size_t &index,
                           bool &found) const noexcept {
    const std::size_t capacity = regularCapacity();
    const std::size_t mask = capacity - 1U;
    std::size_t position = static_cast<std::size_t>(hash) & mask;
    std::size_t first_tombstone = capacity;
    const RegularControl fingerprint = regularControlForHash(hash);
    for (std::size_t visited = 0; visited < capacity; ++visited) {
      const RegularControl control = regular_storage.controls[position];
      if (control == regular_control_empty) {
        index = first_tombstone == capacity ? position : first_tombstone;
        found = false;
        return;
      }
      if (control == regular_control_tombstone) {
        if (first_tombstone == capacity)
          first_tombstone = position;
      } else if (control == fingerprint &&
                 equalUnalignedMapWord<std::uint64_t>(regularKey(position), &key)) {
        index = position;
        found = true;
        return;
      }
      position = (position + 1U) & mask;
    }
    index = first_tombstone;
    found = false;
  }

  abi::Status locateRegularForAssign(Runtime &runtime, const void *key, std::uint64_t hash,
                                     std::size_t &index, bool &found) noexcept {
    const bool first_group = regularCapacity() == 8U;
    if (first_group) {
      abi::Status status = locateRegular(runtime, key, hash, index, found);
      if (status != abi::Status::Ok || found || index != regularCapacity())
        return status;
      status = growRegular();
      if (status != abi::Status::Ok)
        return status;
      return locateRegular(runtime, key, hash, index, found);
    }
    if ((size + tombstones + 1U) * 4U >= regularCapacity() * 3U) {
      const abi::Status probe = locateRegular(runtime, key, hash, index, found);
      if (probe != abi::Status::Ok || found ||
          (index < regularCapacity() && regular_storage.controls[index] == regular_control_tombstone))
        return probe;
      const abi::Status status = growRegular();
      if (status != abi::Status::Ok)
        return status;
    }
    return locateRegular(runtime, key, hash, index, found);
  }

  abi::Status locateRegularFast64ForAssign(std::uint64_t key, std::uint64_t hash,
                                           std::size_t &index, bool &found) noexcept {
    const bool first_group = regularCapacity() == 8U;
    if (first_group) {
      locateRegularFast64(key, hash, index, found);
      if (found || index != regularCapacity())
        return abi::Status::Ok;
      const abi::Status status = growRegular();
      if (status != abi::Status::Ok)
        return status;
      locateRegularFast64(key, hash, index, found);
      return abi::Status::Ok;
    }
    if ((size + tombstones + 1U) * 4U >= regularCapacity() * 3U) {
      locateRegularFast64(key, hash, index, found);
      if (found ||
          (index < regularCapacity() && regular_storage.controls[index] == regular_control_tombstone))
        return abi::Status::Ok;
      const abi::Status status = growRegular();
      if (status != abi::Status::Ok)
        return status;
    }
    locateRegularFast64(key, hash, index, found);
    return abi::Status::Ok;
  }

  abi::Status growRegular() noexcept {
    const std::size_t old_capacity = regularCapacity();
    // Pointer-free tables are cheap to over-allocate and expensive to rebuild:
    // every rebuild relocates metadata, keys, values, and range positions.
    // Direct-pointer values also have to republish every root, so retain the
    // conservative factor of two for those tables.
    const std::size_t growth_factor =
        regular_storage.value_roots == nullptr ? 4U : 2U;
    if (old_capacity > std::numeric_limits<std::size_t>::max() / growth_factor) {
      return abi::Status::Overflow;
    }
    const std::size_t capacity = old_capacity * growth_factor;
    if (key_type->size > std::numeric_limits<std::size_t>::max() / capacity ||
        value_type->size > std::numeric_limits<std::size_t>::max() / capacity) {
      return abi::Status::Overflow;
    }
    try {
      RegularStorage replacement;
      const abi::Status allocated = replacement.initialize(
          capacity, static_cast<std::size_t>(key_type->size),
          static_cast<std::size_t>(value_type->size), key_strategy == MapKeyStrategy::String,
          regular_storage.value_roots != nullptr);
      if (allocated != abi::Status::Ok)
        return allocated;
      regular_range_positions.reserve(capacity - capacity / 4U);
      const std::size_t mask = capacity - 1U;
      for (std::size_t old = 0; old < old_capacity; ++old) {
        if (!regularControlOccupied(regular_storage.controls[old]))
          continue;
        const std::uint64_t hash = regular_storage.hashes[old];
        std::size_t position = static_cast<std::size_t>(hash) & mask;
        while (regularControlOccupied(replacement.controls[position]))
          position = (position + 1U) & mask;
        replacement.controls[position] = regularControlForHash(hash);
        replacement.hashes[position] = hash;
        const std::uintptr_t sequence = regular_storage.sequences[old];
        ::new (static_cast<void *>(replacement.sequences + position)) std::uintptr_t(sequence);
        if (key_type->size != 0) {
          std::memcpy(replacement.keys + position * key_type->size, regularKey(old),
                      static_cast<std::size_t>(key_type->size));
        }
        if (replacement.key_roots != nullptr)
          replacement.key_roots[position] = regular_storage.key_roots[old];
        if (value_type->size != 0) {
          std::memcpy(replacement.values + position * value_type->size, regularValue(old),
                      static_cast<std::size_t>(value_type->size));
        }
        if (replacement.value_roots != nullptr && regular_storage.value_roots[old] != 0) {
          const abi::Status rooted = owner->registerOwnedRoot(
              reinterpret_cast<void **>(replacement.values + position * value_type->size),
              replacement.value_roots[position]);
          if (rooted != abi::Status::Ok) {
            for (std::size_t cleanup = 0; cleanup < capacity; ++cleanup) {
              if (replacement.value_roots[cleanup] != 0)
                owner->unregisterOwnedRoot(replacement.value_roots[cleanup]);
            }
            return rooted;
          }
        }
        if (replacement.value_roots == nullptr && sequence != 0 &&
            sequence <= regular_range_positions.size())
          regular_range_positions[sequence - 1U] = position;
      }
      // Publish range positions only after all replacement roots succeeded.
      if (replacement.value_roots != nullptr && regular_range_positions.size() != 0) {
        for (std::size_t position = 0; position < capacity; ++position) {
          if (!regularControlOccupied(replacement.controls[position]))
            continue;
          const std::uintptr_t sequence = replacement.sequences[position];
          if (sequence != 0 && sequence <= regular_range_positions.size())
            regular_range_positions[sequence - 1U] = position;
        }
      }
      if (regular_storage.value_roots != nullptr) {
        for (std::size_t old = 0; old < old_capacity; ++old) {
          if (regular_storage.value_roots[old] != 0)
            owner->unregisterOwnedRoot(regular_storage.value_roots[old]);
        }
      }
      regular_storage = std::move(replacement);
      tombstones = 0;
      ++grow_count;
      return abi::Status::Ok;
    } catch (const std::bad_alloc &) {
      return abi::Status::AllocationFailure;
    }
  }

  abi::Status promoteCompactInterfaceToLegacy() noexcept {
    if (!regular_table || !compact_interface_table)
      return abi::Status::Ok;
    const std::size_t capacity = regularCapacity();
    try {
      std::vector<MapSlot> replacement(capacity);
      std::vector<EntryBlock> blocks;
      const std::size_t block_count =
          (static_cast<std::size_t>(size) + entries_per_block - 1U) / entries_per_block;
      blocks.reserve(block_count);
      for (std::size_t index = 0; index < block_count; ++index) {
        EntryBlock block;
        block.entries = std::make_unique<MapEntry[]>(entries_per_block);
        blocks.push_back(std::move(block));
      }
      std::vector<MapEntry *> ranges(regular_range_positions.size(), nullptr);
      const std::size_t mask = capacity - 1U;
      std::size_t next_entry = 0;
      for (std::size_t old = 0; old < capacity; ++old) {
        if (!regularControlOccupied(regular_storage.controls[old]))
          continue;
        EntryBlock &block = blocks[next_entry / entries_per_block];
        MapEntry *entry = &block.entries[next_entry % entries_per_block];
        ++block.used;
        ++next_entry;
        entry->hash = regular_storage.hashes[old];
        entry->range_sequence = regular_storage.sequences[old];
        entry->key_inline = true;
        entry->value_inline = true;
        entry->key = entry->inline_key.data();
        entry->value = entry->inline_value.data();
        if (key_type->size != 0) {
          std::memcpy(entry->key, regularKey(old), static_cast<std::size_t>(key_type->size));
        }
        if (value_type->size != 0) {
          std::memcpy(entry->value, regularValue(old), static_cast<std::size_t>(value_type->size));
        }
        std::size_t position = static_cast<std::size_t>(entry->hash) & mask;
        while (replacement[position].state == SlotState::Occupied)
          position = (position + 1U) & mask;
        replacement[position].state = SlotState::Occupied;
        replacement[position].entry = entry;
        if (entry->range_sequence != 0 && entry->range_sequence <= ranges.size())
          ranges[entry->range_sequence - 1U] = entry;
      }
      slots = std::move(replacement);
      entry_blocks = std::move(blocks);
      range_entries = std::move(ranges);
      free_entries = nullptr;
      tombstones = 0;
      regular_storage = {};
      regular_range_positions.clear();
      regular_table = false;
      compact_interface_table = false;
      return abi::Status::Ok;
    } catch (const std::bad_alloc &) {
      return abi::Status::AllocationFailure;
    }
  }

  MapEntry *acquireEntry() noexcept {
    if (free_entries != nullptr) {
      MapEntry *entry = free_entries;
      free_entries = entry->free_next;
      *entry = {};
      return entry;
    }
    if (entry_blocks.empty() || entry_blocks.back().used == entries_per_block) {
      try {
        EntryBlock block;
        block.entries = std::make_unique<MapEntry[]>(entries_per_block);
        range_entries.reserve(range_entries.size() + entries_per_block);
        entry_blocks.push_back(std::move(block));
      } catch (const std::bad_alloc &) {
        return nullptr;
      }
    }
    EntryBlock &block = entry_blocks.back();
    return &block.entries[block.used++];
  }

  void recycleEntry(MapEntry *entry) noexcept {
    if (entry == nullptr)
      return;
    *entry = {};
    entry->free_next = free_entries;
    free_entries = entry;
  }

  Runtime *owner = nullptr;
  const abi::TypeDescriptor *key_type = nullptr;
  const abi::TypeDescriptor *value_type = nullptr;
  std::uint64_t seed = 0;
  MapKeyStrategy key_strategy = MapKeyStrategy::Generic;
  bool regular_table = false;
  bool compact_interface_table = false;
  bool placement_owned = false;
  RegularStorage regular_storage;
  RegularRangePositions regular_range_positions;
  std::vector<MapSlot> slots;
  std::vector<EntryBlock> entry_blocks;
  MapEntry *free_entries = nullptr;
  std::uintptr_t size = 0;
  std::uintptr_t tombstones = 0;
  std::uintptr_t next_range_sequence = 1;
  std::uint64_t grow_count = 0;
  // Entry objects are individually stable even when the open-addressed slot
  // table grows. Preserve one pointer per insertion sequence so v2 range can
  // advance from its numeric cursor without rescanning every hash slot.
  std::vector<MapEntry *> range_entries;
  static constexpr std::uint32_t writer_bit = UINT32_C(1) << 31U;
  std::atomic<std::uint32_t> access_state{0};
};

class MapIterator::Impl final {
public:
  struct KeySnapshot final {
    void *storage = nullptr;
    std::uint64_t root = 0;
  };

  explicit Impl(Map &source)
      : map(&source), owner(source.impl_->owner), key_type(source.impl_->key_type) {}

  ~Impl() {
    if (owner == nullptr)
      return;
    for (const KeySnapshot &key : keys) {
      if (key.root != 0)
        owner->unregisterOwnedRoot(key.root);
    }
  }

  Map *map = nullptr;
  Runtime *owner = nullptr;
  const abi::TypeDescriptor *key_type = nullptr;
  std::vector<KeySnapshot> keys;
  std::size_t next = 0;
};

namespace {

ReadAccess::ReadAccess(Map::Impl &map) noexcept : map_(map) {
  if (map_.placement_owned) {
    // The compiler admits this representation only when every alias remains
    // local to direct map operations in one function. No other execution
    // context can race this handle, so the dynamic misuse protocol is dead.
    acquired_ = true;
    return;
  }
  std::uint32_t observed = map_.access_state.load(std::memory_order_relaxed);
  while ((observed & Map::Impl::writer_bit) == 0 && observed < Map::Impl::writer_bit - 1U) {
    if (map_.access_state.compare_exchange_weak(observed, observed + 1U, std::memory_order_acquire,
                                                std::memory_order_relaxed)) {
      acquired_ = true;
      return;
    }
  }
}

ReadAccess::~ReadAccess() {
  if (acquired_ && !map_.placement_owned) {
    map_.access_state.fetch_sub(1, std::memory_order_release);
  }
}

WriteAccess::WriteAccess(Map::Impl &map) noexcept : map_(map) {
  if (map_.placement_owned) {
    acquired_ = true;
    return;
  }
  std::uint32_t expected = 0;
  if (!map_.access_state.compare_exchange_strong(expected, Map::Impl::writer_bit,
                                                 std::memory_order_acquire))
    return;
  acquired_ = true;
}

WriteAccess::~WriteAccess() {
  if (acquired_ && !map_.placement_owned) {
    map_.access_state.store(0, std::memory_order_release);
  }
}

} // namespace

Map::Map(std::unique_ptr<Impl> impl) noexcept : impl_(impl.release()) {}
Map::Map(Impl *impl) noexcept : impl_(impl) {}
Map::~Map() {
  if (impl_ == nullptr)
    return;
  if (impl_->owner != nullptr) {
    if (impl_->regular_storage.key_roots != nullptr) {
      for (std::size_t index = 0; index < impl_->regularCapacity(); ++index) {
        MapEntry *root = impl_->regular_storage.key_roots[index];
        if (root != nullptr && root->key_root != 0)
          impl_->owner->unregisterOwnedRoot(root->key_root);
      }
    }
    if (impl_->regular_storage.value_roots != nullptr) {
      for (std::size_t index = 0; index < impl_->regularCapacity(); ++index) {
        if (impl_->regular_storage.value_roots[index] != 0)
          impl_->owner->unregisterOwnedRoot(impl_->regular_storage.value_roots[index]);
      }
    }
    for (MapSlot &slot : impl_->slots) {
      if (slot.entry == nullptr)
        continue;
      if (slot.entry->key_root != 0)
        impl_->owner->unregisterOwnedRoot(slot.entry->key_root);
      if (slot.entry->value_root != 0)
        impl_->owner->unregisterOwnedRoot(slot.entry->value_root);
    }
  }
  Impl *implementation = impl_;
  impl_ = nullptr;
  if (implementation->placement_owned)
    implementation->~Impl();
  else
    delete implementation;
}
MapIterator::MapIterator(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
MapIterator::~MapIterator() = default;

abi::Status Runtime::mapMake(const abi::TypeDescriptor &key, const abi::TypeDescriptor &value,
                             std::unique_ptr<Map> &result) noexcept {
  result.reset();
  if (validateType(key) != abi::Status::Ok || validateType(value) != abi::Status::Ok) {
    return abi::Status::InvalidDescriptor;
  }
  if ((key.flags & abi::TypeComparable) == 0) {
    return abi::Status::Unhashable;
  }
  try {
    std::unique_ptr<Map::Impl> implementation = std::make_unique<Map::Impl>(*this, key, value);
    result = std::unique_ptr<Map>(new Map(std::move(implementation)));
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapMakeManaged(const abi::TypeDescriptor &key,
                                    const abi::TypeDescriptor &value, Map *&result) noexcept {
  return mapMakeManagedHint(key, value, 0, result);
}

abi::Status Runtime::mapMakeManagedHint(const abi::TypeDescriptor &key,
                                        const abi::TypeDescriptor &value, std::uintptr_t hint,
                                        Map *&result) noexcept {
  result = nullptr;
  if (validateType(key) != abi::Status::Ok || validateType(value) != abi::Status::Ok)
    return abi::Status::InvalidDescriptor;
  if ((key.flags & abi::TypeComparable) == 0)
    return abi::Status::Unhashable;
  std::unique_ptr<Map::Impl> implementation;
  try {
    implementation = std::make_unique<Map::Impl>(*this, key, value, nullptr, 0, false, hint);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  struct Initializer final {
    std::unique_ptr<Map::Impl> *implementation = nullptr;
    Map *map = nullptr;
  } initializer{&implementation};
  const auto initialize = [](void *storage, void *raw_context) noexcept {
    if (storage == nullptr || raw_context == nullptr)
      return false;
    auto &context = *static_cast<Initializer *>(raw_context);
    if (context.implementation == nullptr || *context.implementation == nullptr)
      return false;
    context.map = ::new (storage) Map(std::move(*context.implementation));
    return true;
  };
  void *storage = nullptr;
  const abi::Status allocated = allocateInitialized(managedMapType(), 1, initialize, &initializer,
                                                    finalizeManagedMap, nullptr, storage);
  if (allocated != abi::Status::Ok)
    return allocated;
  result = initializer.map;
  return result == nullptr ? abi::Status::AllocationFailure : abi::Status::Ok;
}

abi::Status Runtime::mapMakeStack(const abi::TypeDescriptor &key, const abi::TypeDescriptor &value,
                                  void *storage, Map *&result) noexcept {
  result = nullptr;
  if (storage == nullptr ||
      reinterpret_cast<std::uintptr_t>(storage) % mapabi::stackStorageAlignmentV1 != 0)
    return abi::Status::InvalidArgument;
  if (validateType(key) != abi::Status::Ok || validateType(value) != abi::Status::Ok)
    return abi::Status::InvalidDescriptor;
  if ((key.flags & abi::TypeComparable) == 0)
    return abi::Status::Unhashable;
  return mapMakeStackTrusted(key, value, storage, result);
}

abi::Status Runtime::mapMakeStackTrusted(const abi::TypeDescriptor &key,
                                         const abi::TypeDescriptor &value, void *storage,
                                         Map *&result) noexcept {
  return mapMakeStackTrustedHint(key, value, 0, storage, result);
}

abi::Status Runtime::mapMakeStackTrustedHint(const abi::TypeDescriptor &key,
                                             const abi::TypeDescriptor &value, std::uintptr_t hint,
                                             void *storage, Map *&result) noexcept {
  return mapMakeStackTrustedHintSized(key, value, hint, storage,
                                     mapabi::stackStorageBytesV1, result);
}

abi::Status Runtime::mapMakeStackTrustedHintSized(const abi::TypeDescriptor &key,
                                                  const abi::TypeDescriptor &value,
                                                  std::uintptr_t hint, void *storage,
                                                  std::uintptr_t storage_bytes,
                                                  Map *&result) noexcept {
  result = nullptr;
  constexpr std::size_t impl_offset =
      (sizeof(Map) + alignof(Map::Impl) - 1U) / alignof(Map::Impl) * alignof(Map::Impl);
  constexpr std::size_t initial_storage_offset =
      (impl_offset + sizeof(Map::Impl) + alignof(void *) - 1U) / alignof(void *) * alignof(void *);
  static_assert(alignof(Map) <= mapabi::stackStorageAlignmentV1);
  static_assert(alignof(Map::Impl) <= mapabi::stackStorageAlignmentV1);
  static_assert(initial_storage_offset < mapabi::stackStorageBytesV1);
  if (storage == nullptr || storage_bytes < mapabi::stackStorageBytesV1)
    return abi::Status::InvalidArgument;
  try {
    auto *bytes = static_cast<std::byte *>(storage);
    auto *implementation = ::new (static_cast<void *>(bytes + impl_offset))
        Map::Impl(*this, key, value, bytes + initial_storage_offset,
                  static_cast<std::size_t>(storage_bytes) - initial_storage_offset, true, hint);
    result = ::new (storage) Map(implementation);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  return abi::Status::Ok;
}

void Runtime::mapDestroyStack(Map *map) noexcept {
  if (map != nullptr)
    map->~Map();
}

abi::Status Runtime::mapLookup(Map *map, const void *key, void *value, bool &found) noexcept {
  found = false;
  if (map == nullptr) {
    return abi::Status::Ok;
  }
  if ((key == nullptr && map->impl_->key_type->size != 0) ||
      (value == nullptr && map->impl_->value_type->size != 0)) {
    return abi::Status::InvalidArgument;
  }
  ReadAccess access(*map->impl_);
  if (!access.acquired()) {
    return abi::Status::ConcurrentMapUse;
  }
  if (map->impl_->regular_table && map->impl_->size == 0) {
    if (map->impl_->key_strategy != MapKeyStrategy::RegularBytes) {
      std::uint64_t ignored_hash = 0;
      const abi::Status status = map->impl_->hashKey(*this, key, ignored_hash);
      if (status != abi::Status::Ok)
        return status;
    }
    if (map->impl_->value_type->size != 0)
      std::memset(value, 0, static_cast<std::size_t>(map->impl_->value_type->size));
    return abi::Status::Ok;
  }
  std::uint64_t hash_value = 0;
  abi::Status status = map->impl_->hashKey(*this, key, hash_value);
  if (status != abi::Status::Ok) {
    return status;
  }
  std::size_t index = 0;
  if (map->impl_->regular_table) {
    status = map->impl_->locateRegular(*this, key, hash_value, index, found);
    if (status != abi::Status::Ok)
      return status;
    if (found && map->impl_->value_type->size != 0) {
      std::memcpy(value, map->impl_->regularValue(index),
                  static_cast<std::size_t>(map->impl_->value_type->size));
    } else if (!found && map->impl_->value_type->size != 0) {
      std::memset(value, 0, static_cast<std::size_t>(map->impl_->value_type->size));
    }
    return abi::Status::Ok;
  }
  status = map->impl_->locate(*this, key, hash_value, index, found);
  if (status != abi::Status::Ok) {
    return status;
  }
  if (found) {
    const abi::Status copied =
        copyMapValue(*this, *map->impl_->value_type, value, map->impl_->slots[index].entry->value);
    if (copied != abi::Status::Ok) {
      return copied;
    }
  } else if (map->impl_->value_type->size != 0) {
    std::memset(value, 0, static_cast<std::size_t>(map->impl_->value_type->size));
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssign(Map *map, const void *key, const void *value) noexcept {
  if (map == nullptr) {
    return abi::Status::NilMapAssignment;
  }
  if ((key == nullptr && map->impl_->key_type->size != 0) ||
      (value == nullptr && map->impl_->value_type->size != 0)) {
    return abi::Status::InvalidArgument;
  }
  WriteAccess access(*map->impl_);
  if (!access.acquired()) {
    return abi::Status::ConcurrentMapUse;
  }
  std::uint64_t hash_value = 0;
  abi::Status status = map->impl_->hashKey(*this, key, hash_value);
  if (status != abi::Status::Ok) {
    return status;
  }
  if (map->impl_->regular_table && map->impl_->compact_interface_table &&
      !canCompactDirectInterfaceKey(*map->impl_->key_type, key)) {
    status = map->impl_->promoteCompactInterfaceToLegacy();
    if (status != abi::Status::Ok)
      return status;
  }
  if (map->impl_->regular_table) {
    std::size_t index = 0;
    bool found = false;
    status = map->impl_->locateRegularForAssign(*this, key, hash_value, index, found);
    if (status != abi::Status::Ok)
      return status;
    if (!found) {
      if (index == map->impl_->regularCapacity())
        return abi::Status::Overflow;
      if (map->impl_->next_range_sequence == std::numeric_limits<std::uintptr_t>::max())
        return abi::Status::Overflow;
      MapEntry *string_root = nullptr;
      if (map->impl_->key_strategy == MapKeyStrategy::String) {
        const auto &string_key = *static_cast<const abi::String *>(key);
        if (containsManagedArenaAddress(string_key.data)) {
          string_root = map->impl_->acquireEntry();
          if (string_root == nullptr)
            return abi::Status::AllocationFailure;
          string_root->key_inline = true;
          string_root->key = string_root->inline_key.data();
          status =
              registerOwnedRoot(reinterpret_cast<void **>(string_root->key), string_root->key_root);
          if (status != abi::Status::Ok) {
            map->impl_->recycleEntry(string_root);
            return status;
          }
          status = copyMapKey(*this, *map->impl_->key_type, string_root->key, key);
          if (status != abi::Status::Ok) {
            unregisterOwnedRoot(string_root->key_root);
            map->impl_->recycleEntry(string_root);
            return status;
          }
        }
      }
      try {
        map->impl_->regular_range_positions.push_back(index);
      } catch (const std::bad_alloc &) {
        if (string_root != nullptr) {
          unregisterOwnedRoot(string_root->key_root);
          map->impl_->recycleEntry(string_root);
        }
        return abi::Status::AllocationFailure;
      }
      if (map->impl_->key_type->size != 0) {
        std::memcpy(map->impl_->regularKey(index), key,
                    static_cast<std::size_t>(map->impl_->key_type->size));
      }
      if (map->impl_->regular_storage.key_roots != nullptr)
        map->impl_->regular_storage.key_roots[index] = string_root;
      const auto rollback_regular_insert = [&]() noexcept {
        if (map->impl_->regular_storage.value_roots != nullptr &&
            map->impl_->regular_storage.value_roots[index] != 0) {
          unregisterOwnedRoot(map->impl_->regular_storage.value_roots[index]);
          map->impl_->regular_storage.value_roots[index] = 0;
        }
        if (string_root != nullptr) {
          unregisterOwnedRoot(string_root->key_root);
          map->impl_->recycleEntry(string_root);
          map->impl_->regular_storage.key_roots[index] = nullptr;
        }
        map->impl_->regular_range_positions.pop_back();
      };
      if (map->impl_->value_type->size != 0) {
        if (map->impl_->regular_storage.value_roots != nullptr) {
          std::memset(map->impl_->regularValue(index), 0,
                      static_cast<std::size_t>(map->impl_->value_type->size));
          status = registerOwnedRoot(
              reinterpret_cast<void **>(map->impl_->regularValue(index)),
              map->impl_->regular_storage.value_roots[index]);
          if (status != abi::Status::Ok) {
            rollback_regular_insert();
            return status;
          }
          status = copyMapValue(*this, *map->impl_->value_type,
                                map->impl_->regularValue(index), value);
          if (status != abi::Status::Ok) {
            rollback_regular_insert();
            return status;
          }
        } else {
          std::memcpy(map->impl_->regularValue(index), value,
                      static_cast<std::size_t>(map->impl_->value_type->size));
        }
      }
      ::new (static_cast<void *>(map->impl_->regular_storage.sequences + index))
          std::uintptr_t(map->impl_->next_range_sequence);
      if (map->impl_->regular_storage.controls[index] == regular_control_tombstone)
        --map->impl_->tombstones;
      map->impl_->regular_storage.controls[index] = regularControlForHash(hash_value);
      map->impl_->regular_storage.hashes[index] = hash_value;
      ++map->impl_->size;
      ++map->impl_->next_range_sequence;
    } else if (map->impl_->value_type->size != 0) {
      if (map->impl_->regular_storage.value_roots != nullptr) {
        status = copyMapValue(*this, *map->impl_->value_type,
                              map->impl_->regularValue(index), value);
        if (status != abi::Status::Ok)
          return status;
      } else {
        std::memcpy(map->impl_->regularValue(index), value,
                    static_cast<std::size_t>(map->impl_->value_type->size));
      }
    }
    return abi::Status::Ok;
  }
  if ((map->impl_->size + map->impl_->tombstones + 1U) * 4U >= map->impl_->slots.size() * 3U) {
    status = map->impl_->grow();
    if (status != abi::Status::Ok) {
      return status;
    }
  }
  std::size_t index = 0;
  bool found = false;
  status = map->impl_->locate(*this, key, hash_value, index, found);
  if (status != abi::Status::Ok) {
    return status;
  }
  MapSlot &slot = map->impl_->slots[index];
  if (!found) {
    if (map->impl_->next_range_sequence == std::numeric_limits<std::uintptr_t>::max()) {
      return abi::Status::Overflow;
    }
    MapEntry *entry = map->impl_->acquireEntry();
    if (entry == nullptr)
      return abi::Status::AllocationFailure;
    entry->key_inline = canInlineMapKey(*map->impl_->key_type, key);
    entry->value_inline = canInlineMapValue(*map->impl_->value_type);
    if (entry->key_inline) {
      entry->key = entry->inline_key.data();
      if (map->impl_->key_strategy == MapKeyStrategy::String) {
        const auto &string_key = *static_cast<const abi::String *>(key);
        if (containsManagedArenaAddress(string_key.data)) {
          status = registerOwnedRoot(reinterpret_cast<void **>(entry->key), entry->key_root);
          if (status != abi::Status::Ok) {
            map->impl_->recycleEntry(entry);
            return status;
          }
        }
      }
    } else {
      status = allocate(*map->impl_->key_type, 1, entry->key);
      if (status != abi::Status::Ok) {
        map->impl_->recycleEntry(entry);
        return status;
      }
      status = registerOwnedRoot(&entry->key, entry->key_root);
      if (status != abi::Status::Ok) {
        map->impl_->recycleEntry(entry);
        return status;
      }
    }
    if (entry->value_inline) {
      entry->value = entry->inline_value.data();
    } else {
      status = allocate(*map->impl_->value_type, 1, entry->value);
      if (status != abi::Status::Ok) {
        if (entry->key_root != 0)
          unregisterOwnedRoot(entry->key_root);
        map->impl_->recycleEntry(entry);
        return status;
      }
      status = registerOwnedRoot(&entry->value, entry->value_root);
      if (status != abi::Status::Ok) {
        if (entry->key_root != 0)
          unregisterOwnedRoot(entry->key_root);
        map->impl_->recycleEntry(entry);
        return status;
      }
    }
    const auto release_roots = [&]() noexcept {
      if (entry->key_root != 0)
        unregisterOwnedRoot(entry->key_root);
      if (entry->value_root != 0)
        unregisterOwnedRoot(entry->value_root);
    };
    status = copyMapKey(*this, *map->impl_->key_type, entry->key, key);
    if (status != abi::Status::Ok) {
      release_roots();
      map->impl_->recycleEntry(entry);
      return status;
    }
    status = copyMapValue(*this, *map->impl_->value_type, entry->value, value);
    if (status != abi::Status::Ok) {
      release_roots();
      map->impl_->recycleEntry(entry);
      return status;
    }
    entry->hash = hash_value;
    entry->range_sequence = map->impl_->next_range_sequence;
    try {
      map->impl_->range_entries.push_back(entry);
    } catch (const std::bad_alloc &) {
      release_roots();
      map->impl_->recycleEntry(entry);
      return abi::Status::AllocationFailure;
    }
    if (slot.state == SlotState::Tombstone) {
      --map->impl_->tombstones;
    }
    slot.entry = entry;
    slot.state = SlotState::Occupied;
    ++map->impl_->size;
    ++map->impl_->next_range_sequence;
  }
  return found ? copyMapValue(*this, *map->impl_->value_type, slot.entry->value, value)
               : abi::Status::Ok;
}

abi::Status Runtime::mapLookupRegular(Map *map, const void *key, void *value, bool &found,
                                      std::uintptr_t key_size, std::uintptr_t value_size) noexcept {
  found = false;
  if (map == nullptr)
    return abi::Status::Ok;
  Map::Impl &implementation = *map->impl_;
  if (!implementation.regular_table ||
      implementation.key_strategy != MapKeyStrategy::RegularBytes ||
      implementation.key_type->size != key_size || implementation.value_type->size != value_size) {
    return implementation.owner->mapLookup(map, key, value, found);
  }
  if ((key == nullptr && key_size != 0) || (value == nullptr && value_size != 0))
    return abi::Status::InvalidArgument;
  ReadAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  if (implementation.size == 0) {
    if (value_size != 0)
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    return abi::Status::Ok;
  }
  const std::uint64_t hash_value =
      hashRegularMapKey(key, static_cast<std::size_t>(key_size), implementation.seed);
  std::size_t index = 0;
  const abi::Status status =
      implementation.locateRegular(*implementation.owner, key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (value_size != 0) {
    if (found) {
      std::memcpy(value, implementation.regularValue(index), static_cast<std::size_t>(value_size));
    } else {
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    }
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignRegular(Map *map, const void *key, const void *value,
                                      std::uintptr_t key_size, std::uintptr_t value_size) noexcept {
  if (map == nullptr)
    return abi::Status::NilMapAssignment;
  Map::Impl &implementation = *map->impl_;
  if (!implementation.regular_table ||
      implementation.key_strategy != MapKeyStrategy::RegularBytes ||
      implementation.key_type->size != key_size || implementation.value_type->size != value_size) {
    return implementation.owner->mapAssign(map, key, value);
  }
  if (implementation.regular_storage.value_roots != nullptr)
    return implementation.owner->mapAssign(map, key, value);
  if ((key == nullptr && key_size != 0) || (value == nullptr && value_size != 0))
    return abi::Status::InvalidArgument;
  WriteAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  const std::uint64_t hash_value =
      hashRegularMapKey(key, static_cast<std::size_t>(key_size), implementation.seed);
  std::size_t index = 0;
  bool found = false;
  abi::Status status =
      implementation.locateRegularForAssign(*implementation.owner, key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (found) {
    if (value_size != 0) {
      std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
    }
    return abi::Status::Ok;
  }
  if (index == implementation.regularCapacity() ||
      implementation.next_range_sequence == std::numeric_limits<std::uintptr_t>::max()) {
    return abi::Status::Overflow;
  }
  try {
    implementation.regular_range_positions.push_back(index);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  if (key_size != 0) {
    std::memcpy(implementation.regularKey(index), key, static_cast<std::size_t>(key_size));
  }
  if (value_size != 0) {
    std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
  }
  ::new (static_cast<void *>(implementation.regular_storage.sequences + index))
      std::uintptr_t(implementation.next_range_sequence);
  if (implementation.regular_storage.controls[index] == regular_control_tombstone)
    --implementation.tombstones;
  implementation.regular_storage.controls[index] = regularControlForHash(hash_value);
  implementation.regular_storage.hashes[index] = hash_value;
  ++implementation.size;
  ++implementation.next_range_sequence;
  return abi::Status::Ok;
}

abi::Status Runtime::mapLookupFast64(Map *map, std::uint64_t key, void *value, bool &found,
                                     std::uintptr_t value_size) noexcept {
  found = false;
  if (map == nullptr)
    return abi::Status::Ok;
  Map::Impl &implementation = *map->impl_;
  if (!implementation.regular_table ||
      implementation.key_strategy != MapKeyStrategy::RegularBytes ||
      implementation.key_type->size != sizeof(key) ||
      implementation.value_type->size != value_size) {
    return abi::Status::InvalidDescriptor;
  }
  if (value == nullptr && value_size != 0)
    return abi::Status::InvalidArgument;
  ReadAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  if (implementation.size == 0) {
    if (value_size != 0)
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    return abi::Status::Ok;
  }
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  implementation.locateRegularFast64(key, hash_value, index, found);
  if (value_size != 0) {
    if (found) {
      std::memcpy(value, implementation.regularValue(index), static_cast<std::size_t>(value_size));
    } else {
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    }
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignFast64(Map *map, std::uint64_t key, const void *value,
                                     std::uintptr_t value_size) noexcept {
  if (map == nullptr)
    return abi::Status::NilMapAssignment;
  Map::Impl &implementation = *map->impl_;
  if (!implementation.regular_table ||
      implementation.key_strategy != MapKeyStrategy::RegularBytes ||
      implementation.key_type->size != sizeof(key) ||
      implementation.value_type->size != value_size) {
    return abi::Status::InvalidDescriptor;
  }
  if (implementation.regular_storage.value_roots != nullptr)
    return implementation.owner->mapAssign(map, &key, value);
  if (value == nullptr && value_size != 0)
    return abi::Status::InvalidArgument;
  WriteAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  bool found = false;
  abi::Status status = implementation.locateRegularFast64ForAssign(key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (found) {
    if (value_size != 0) {
      std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
    }
    return abi::Status::Ok;
  }
  if (index == implementation.regularCapacity() ||
      implementation.next_range_sequence == std::numeric_limits<std::uintptr_t>::max()) {
    return abi::Status::Overflow;
  }
  try {
    implementation.regular_range_positions.push_back(index);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  std::memcpy(implementation.regularKey(index), &key, sizeof(key));
  if (value_size != 0) {
    std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
  }
  ::new (static_cast<void *>(implementation.regular_storage.sequences + index))
      std::uintptr_t(implementation.next_range_sequence);
  if (implementation.regular_storage.controls[index] == regular_control_tombstone)
    --implementation.tombstones;
  implementation.regular_storage.controls[index] = regularControlForHash(hash_value);
  implementation.regular_storage.hashes[index] = hash_value;
  ++implementation.size;
  ++implementation.next_range_sequence;
  return abi::Status::Ok;
}

abi::Status Runtime::mapLookupFast64Trusted(Map *map, std::uint64_t key, void *value, bool &found,
                                            std::uintptr_t value_size) noexcept {
  found = false;
  Map::Impl &implementation = *map->impl_;
  if (implementation.size == 0) {
    if (value_size != 0)
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    return abi::Status::Ok;
  }
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  implementation.locateRegularFast64(key, hash_value, index, found);
  if (value_size != 0) {
    if (found) {
      std::memcpy(value, implementation.regularValue(index), static_cast<std::size_t>(value_size));
    } else {
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    }
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapLookupFast64Word(Map *map, std::uint64_t key, std::uint64_t &value,
                                         bool &found) noexcept {
  found = false;
  value = 0;
  if (map == nullptr)
    return abi::Status::Ok;
  Map::Impl &implementation = *map->impl_;
  if (!implementation.regular_table ||
      implementation.key_strategy != MapKeyStrategy::RegularBytes ||
      implementation.key_type->size != sizeof(key) ||
      implementation.value_type->size != sizeof(value))
    return abi::Status::InvalidDescriptor;
  ReadAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  if (implementation.size == 0)
    return abi::Status::Ok;
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  implementation.locateRegularFast64(key, hash_value, index, found);
  if (found)
    std::memcpy(&value, implementation.regularValue(index), sizeof(value));
  return abi::Status::Ok;
}

abi::Status Runtime::mapLookupFast64WordTrusted(Map *map, std::uint64_t key,
                                                std::uint64_t &value, bool &found) noexcept {
  found = false;
  value = 0;
  Map::Impl &implementation = *map->impl_;
  if (implementation.size == 0)
    return abi::Status::Ok;
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  implementation.locateRegularFast64(key, hash_value, index, found);
  if (found)
    std::memcpy(&value, implementation.regularValue(index), sizeof(value));
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignFast64Trusted(Map *map, std::uint64_t key, const void *value,
                                            std::uintptr_t value_size) noexcept {
  Map::Impl &implementation = *map->impl_;
  const auto store_value = [&](std::size_t index) noexcept {
    if (value_size == 0)
      return abi::Status::Ok;
    if (implementation.regular_storage.value_roots == nullptr) {
      std::memcpy(implementation.regularValue(index), value,
                  static_cast<std::size_t>(value_size));
      return abi::Status::Ok;
    }
    void *target = nullptr;
    std::memcpy(&target, value, sizeof(target));
    std::uint64_t &root = implementation.regular_storage.value_roots[index];
    const bool managed = implementation.owner->containsManagedArenaAddress(target);
    const bool needs_new_root = managed && root == 0;
    if (needs_new_root) {
      const abi::Status rooted = implementation.owner->registerOwnedRoot(
          reinterpret_cast<void **>(implementation.regularValue(index)), root);
      if (rooted != abi::Status::Ok)
        return rooted;
    }
    abi::Status status = abi::Status::Ok;
    if (root != 0) {
      status = copyMapValue(*implementation.owner, *implementation.value_type,
                            implementation.regularValue(index), value);
      if (status != abi::Status::Ok && needs_new_root) {
        implementation.owner->unregisterOwnedRoot(root);
        root = 0;
      }
      if (status == abi::Status::Ok && !managed) {
        implementation.owner->unregisterOwnedRoot(root);
        root = 0;
      }
    } else {
      std::memcpy(implementation.regularValue(index), value,
                  static_cast<std::size_t>(value_size));
    }
    return status;
  };
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  bool found = false;
  abi::Status status = implementation.locateRegularFast64ForAssign(key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (found) {
    return store_value(index);
  }
  if (index == implementation.regularCapacity() ||
      implementation.next_range_sequence == std::numeric_limits<std::uintptr_t>::max()) {
    return abi::Status::Overflow;
  }
  try {
    implementation.regular_range_positions.push_back(index);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  std::memcpy(implementation.regularKey(index), &key, sizeof(key));
  if (implementation.regular_storage.value_roots != nullptr && value_size != 0)
    std::memset(implementation.regularValue(index), 0, static_cast<std::size_t>(value_size));
  status = store_value(index);
  if (status != abi::Status::Ok) {
    if (implementation.regular_storage.value_roots != nullptr &&
        implementation.regular_storage.value_roots[index] != 0) {
      implementation.owner->unregisterOwnedRoot(
          implementation.regular_storage.value_roots[index]);
      implementation.regular_storage.value_roots[index] = 0;
    }
    implementation.regular_range_positions.pop_back();
    return status;
  }
  ::new (static_cast<void *>(implementation.regular_storage.sequences + index))
      std::uintptr_t(implementation.next_range_sequence);
  if (implementation.regular_storage.controls[index] == regular_control_tombstone)
    --implementation.tombstones;
  implementation.regular_storage.controls[index] = regularControlForHash(hash_value);
  implementation.regular_storage.hashes[index] = hash_value;
  ++implementation.size;
  ++implementation.next_range_sequence;
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignFast64TrustedNativePointer(Map *map, std::uint64_t key,
                                                         void *value) noexcept {
  Map::Impl &implementation = *map->impl_;
  if (implementation.regular_storage.value_roots == nullptr)
    return abi::Status::InvalidDescriptor;
  const auto store_value = [&](std::size_t index) noexcept {
    std::uint64_t &root = implementation.regular_storage.value_roots[index];
    if (root != 0) {
      implementation.owner->unregisterOwnedRoot(root);
      root = 0;
    }
    std::memcpy(implementation.regularValue(index), &value, sizeof(value));
  };
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  bool found = false;
  abi::Status status = implementation.locateRegularFast64ForAssign(key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (found) {
    store_value(index);
    return abi::Status::Ok;
  }
  if (index == implementation.regularCapacity())
    return abi::Status::Overflow;
  std::memcpy(implementation.regularKey(index), &key, sizeof(key));
  store_value(index);
  ::new (static_cast<void *>(implementation.regular_storage.sequences + index))
      std::uintptr_t(0);
  if (implementation.regular_storage.controls[index] == regular_control_tombstone)
    --implementation.tombstones;
  implementation.regular_storage.controls[index] = regularControlForHash(hash_value);
  implementation.regular_storage.hashes[index] = hash_value;
  ++implementation.size;
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignFast64TrustedPointerFree(Map *map, std::uint64_t key,
                                                       std::uint64_t value) noexcept {
  Map::Impl &implementation = *map->impl_;
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  bool found = false;
  abi::Status status = implementation.locateRegularFast64ForAssign(key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (found) {
    std::memcpy(implementation.regularValue(index), &value, sizeof(value));
    return abi::Status::Ok;
  }
  if (index == implementation.regularCapacity())
    return abi::Status::Overflow;
  std::memcpy(implementation.regularKey(index), &key, sizeof(key));
  std::memcpy(implementation.regularValue(index), &value, sizeof(value));
  ::new (static_cast<void *>(implementation.regular_storage.sequences + index))
      std::uintptr_t(0);
  if (implementation.regular_storage.controls[index] == regular_control_tombstone)
    --implementation.tombstones;
  implementation.regular_storage.controls[index] = regularControlForHash(hash_value);
  implementation.regular_storage.hashes[index] = hash_value;
  ++implementation.size;
  return abi::Status::Ok;
}

abi::Status Runtime::mapDeleteFast64Trusted(Map *map, std::uint64_t key) noexcept {
  Map::Impl &implementation = *map->impl_;
  if (implementation.size == 0)
    return abi::Status::Ok;
  const std::uint64_t hash_value = mixMapHash(implementation.seed ^ key ^ (UINT64_C(8) << 56U));
  std::size_t index = 0;
  bool found = false;
  implementation.locateRegularFast64(key, hash_value, index, found);
  if (!found)
    return abi::Status::Ok;
  const std::uintptr_t sequence = implementation.regular_storage.sequences[index];
  if (sequence != 0 && sequence <= implementation.regular_range_positions.size()) {
    implementation.regular_range_positions[sequence - 1U] = std::numeric_limits<std::size_t>::max();
  }
  implementation.regular_storage.controls[index] = regular_control_tombstone;
  --implementation.size;
  ++implementation.tombstones;
  return abi::Status::Ok;
}

abi::Status Runtime::mapLookupFastString(Map *map, const abi::String *key, void *value, bool &found,
                                         std::uintptr_t value_size) noexcept {
  found = false;
  if (map == nullptr)
    return abi::Status::Ok;
  Map::Impl &implementation = *map->impl_;
  if (implementation.key_strategy != MapKeyStrategy::String ||
      implementation.value_type->size != value_size ||
      !canInlineMapValue(*implementation.value_type)) {
    return abi::Status::InvalidDescriptor;
  }
  if (key == nullptr || (value == nullptr && value_size != 0))
    return abi::Status::InvalidArgument;
  ReadAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  if (implementation.size == 0) {
    if (value_size != 0)
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    return abi::Status::Ok;
  }
  std::size_t index = 0;
  if (implementation.regular_table && implementation.locateRegularStringIdentity(*key, index)) {
    found = true;
    if (value_size != 0) {
      std::memcpy(value, implementation.regularValue(index), static_cast<std::size_t>(value_size));
    }
    return abi::Status::Ok;
  }
  std::uint64_t hash_value = 0;
  const abi::Status hashed = hashStringMapKey(key, implementation.seed, hash_value);
  if (hashed != abi::Status::Ok)
    return hashed;
  if (implementation.regular_table)
    implementation.locateRegularFastString(*key, hash_value, index, found);
  else
    implementation.locateFastString(*key, hash_value, index, found);
  if (value_size != 0) {
    if (found) {
      const void *stored = implementation.regular_table ? implementation.regularValue(index)
                                                        : implementation.slots[index].entry->value;
      std::memcpy(value, stored, static_cast<std::size_t>(value_size));
    } else {
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    }
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignFastString(Map *map, const abi::String *key, const void *value,
                                         std::uintptr_t value_size) noexcept {
  if (map == nullptr)
    return abi::Status::NilMapAssignment;
  Map::Impl &implementation = *map->impl_;
  if (implementation.key_strategy != MapKeyStrategy::String ||
      implementation.value_type->size != value_size ||
      !canInlineMapValue(*implementation.value_type)) {
    return abi::Status::InvalidDescriptor;
  }
  if (key == nullptr || (value == nullptr && value_size != 0))
    return abi::Status::InvalidArgument;
  {
    WriteAccess access(implementation);
    if (!access.acquired())
      return abi::Status::ConcurrentMapUse;
    std::size_t index = 0;
    if (implementation.regular_table && implementation.locateRegularStringIdentity(*key, index)) {
      if (value_size != 0) {
        std::memcpy(implementation.regularValue(index), value,
                    static_cast<std::size_t>(value_size));
      }
      return abi::Status::Ok;
    }
    std::uint64_t hash_value = 0;
    const abi::Status hashed = hashStringMapKey(key, implementation.seed, hash_value);
    if (hashed != abi::Status::Ok)
      return hashed;
    bool found = false;
    if (implementation.regular_table)
      implementation.locateRegularFastString(*key, hash_value, index, found);
    else
      implementation.locateFastString(*key, hash_value, index, found);
    if (found) {
      if (value_size != 0) {
        void *stored = implementation.regular_table ? implementation.regularValue(index)
                                                    : implementation.slots[index].entry->value;
        std::memcpy(stored, value, static_cast<std::size_t>(value_size));
      }
      return abi::Status::Ok;
    }
  }
  // Inserts and growth remain centralized in the generic descriptor path;
  // the overwhelmingly common update path above avoids repeating that work.
  return implementation.owner->mapAssign(map, key, value);
}

abi::Status Runtime::mapLookupFastStringTrusted(Map *map, const abi::String *key, void *value,
                                                bool &found, std::uintptr_t value_size) noexcept {
  found = false;
  Map::Impl &implementation = *map->impl_;
  if (implementation.size == 0) {
    if (value_size != 0)
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    return abi::Status::Ok;
  }
  std::size_t index = 0;
  if (implementation.locateRegularStringIdentity(*key, index)) {
    found = true;
  } else {
    std::uint64_t hash_value = 0;
    const abi::Status hashed = hashStringMapKey(key, implementation.seed, hash_value);
    if (hashed != abi::Status::Ok)
      return hashed;
    implementation.locateRegularFastString(*key, hash_value, index, found);
  }
  if (value_size != 0) {
    if (found) {
      std::memcpy(value, implementation.regularValue(index), static_cast<std::size_t>(value_size));
    } else {
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    }
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignFastStringTrusted(Map *map, const abi::String *key, const void *value,
                                                std::uintptr_t value_size) noexcept {
  Map::Impl &implementation = *map->impl_;
  std::size_t index = 0;
  if (implementation.locateRegularStringIdentity(*key, index)) {
    if (value_size != 0) {
      std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
    }
    return abi::Status::Ok;
  }
  std::uint64_t hash_value = 0;
  const abi::Status hashed = hashStringMapKey(key, implementation.seed, hash_value);
  if (hashed != abi::Status::Ok)
    return hashed;
  bool found = false;
  implementation.locateRegularFastString(*key, hash_value, index, found);
  if (found) {
    if (value_size != 0) {
      std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
    }
    return abi::Status::Ok;
  }
  return implementation.owner->mapAssign(map, key, value);
}

abi::Status Runtime::mapLookupInterface(Map *map, const void *key, void *value, bool &found,
                                        std::uintptr_t key_size,
                                        std::uintptr_t value_size) noexcept {
  found = false;
  if (map == nullptr)
    return abi::Status::Ok;
  Map::Impl &implementation = *map->impl_;
  if (!implementation.regular_table || !implementation.compact_interface_table ||
      implementation.key_strategy != MapKeyStrategy::DirectEmptyInterface ||
      implementation.key_type->size != key_size || implementation.value_type->size != value_size ||
      !canCompactDirectInterfaceKey(*implementation.key_type, key)) {
    return implementation.owner->mapLookup(map, key, value, found);
  }
  if (value == nullptr && value_size != 0)
    return abi::Status::InvalidArgument;
  ReadAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  if (implementation.size == 0) {
    if (value_size != 0)
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    return abi::Status::Ok;
  }
  std::uint64_t hash_value = 0;
  const abi::Status hashed = implementation.hashKey(*implementation.owner, key, hash_value);
  if (hashed != abi::Status::Ok)
    return hashed;
  std::size_t index = 0;
  const abi::Status status =
      implementation.locateRegular(*implementation.owner, key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (value_size != 0) {
    if (found) {
      std::memcpy(value, implementation.regularValue(index), static_cast<std::size_t>(value_size));
    } else {
      std::memset(value, 0, static_cast<std::size_t>(value_size));
    }
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapAssignInterface(Map *map, const void *key, const void *value,
                                        std::uintptr_t key_size,
                                        std::uintptr_t value_size) noexcept {
  if (map == nullptr)
    return abi::Status::NilMapAssignment;
  Map::Impl &implementation = *map->impl_;
  if (!implementation.regular_table || !implementation.compact_interface_table ||
      implementation.key_strategy != MapKeyStrategy::DirectEmptyInterface ||
      implementation.key_type->size != key_size || implementation.value_type->size != value_size ||
      !canCompactDirectInterfaceKey(*implementation.key_type, key)) {
    return implementation.owner->mapAssign(map, key, value);
  }
  if (value == nullptr && value_size != 0)
    return abi::Status::InvalidArgument;
  WriteAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  std::uint64_t hash_value = 0;
  abi::Status status = implementation.hashKey(*implementation.owner, key, hash_value);
  if (status != abi::Status::Ok)
    return status;
  std::size_t index = 0;
  bool found = false;
  status =
      implementation.locateRegularForAssign(*implementation.owner, key, hash_value, index, found);
  if (status != abi::Status::Ok)
    return status;
  if (found) {
    if (value_size != 0) {
      std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
    }
    return abi::Status::Ok;
  }
  if (index == implementation.regularCapacity() ||
      implementation.next_range_sequence == std::numeric_limits<std::uintptr_t>::max()) {
    return abi::Status::Overflow;
  }
  try {
    implementation.regular_range_positions.push_back(index);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  if (key_size != 0)
    std::memcpy(implementation.regularKey(index), key, static_cast<std::size_t>(key_size));
  if (value_size != 0)
    std::memcpy(implementation.regularValue(index), value, static_cast<std::size_t>(value_size));
  ::new (static_cast<void *>(implementation.regular_storage.sequences + index))
      std::uintptr_t(implementation.next_range_sequence);
  if (implementation.regular_storage.controls[index] == regular_control_tombstone)
    --implementation.tombstones;
  implementation.regular_storage.controls[index] = regularControlForHash(hash_value);
  implementation.regular_storage.hashes[index] = hash_value;
  ++implementation.size;
  ++implementation.next_range_sequence;
  return abi::Status::Ok;
}

abi::Status Runtime::mapDelete(Map *map, const void *key) noexcept {
  if (map == nullptr) {
    return abi::Status::Ok;
  }
  if (key == nullptr && map->impl_->key_type->size != 0) {
    return abi::Status::InvalidArgument;
  }
  WriteAccess access(*map->impl_);
  if (!access.acquired()) {
    return abi::Status::ConcurrentMapUse;
  }
  if (map->impl_->regular_table && map->impl_->size == 0) {
    if (map->impl_->key_strategy == MapKeyStrategy::RegularBytes)
      return abi::Status::Ok;
    std::uint64_t ignored_hash = 0;
    return map->impl_->hashKey(*this, key, ignored_hash);
  }
  std::uint64_t hash_value = 0;
  abi::Status status = map->impl_->hashKey(*this, key, hash_value);
  if (status != abi::Status::Ok) {
    return status;
  }
  std::size_t index = 0;
  bool found = false;
  if (map->impl_->regular_table) {
    status = map->impl_->locateRegular(*this, key, hash_value, index, found);
    if (status != abi::Status::Ok)
      return status;
    if (!found)
      return abi::Status::Ok;
    const std::uintptr_t sequence = map->impl_->regular_storage.sequences[index];
    if (sequence != 0 && sequence <= map->impl_->regular_range_positions.size()) {
      map->impl_->regular_range_positions[sequence - 1U] = std::numeric_limits<std::size_t>::max();
    }
    if (map->impl_->regular_storage.key_roots != nullptr) {
      MapEntry *root = map->impl_->regular_storage.key_roots[index];
      if (root != nullptr) {
        if (root->key_root != 0)
          unregisterOwnedRoot(root->key_root);
        map->impl_->recycleEntry(root);
        map->impl_->regular_storage.key_roots[index] = nullptr;
      }
    }
    if (map->impl_->regular_storage.value_roots != nullptr &&
        map->impl_->regular_storage.value_roots[index] != 0) {
      unregisterOwnedRoot(map->impl_->regular_storage.value_roots[index]);
      map->impl_->regular_storage.value_roots[index] = 0;
    }
    map->impl_->regular_storage.controls[index] = regular_control_tombstone;
    --map->impl_->size;
    ++map->impl_->tombstones;
    return abi::Status::Ok;
  }
  status = map->impl_->locate(*this, key, hash_value, index, found);
  if (status != abi::Status::Ok || !found) {
    return status;
  }
  MapSlot &slot = map->impl_->slots[index];
  if (slot.entry->key_root != 0)
    unregisterOwnedRoot(slot.entry->key_root);
  if (slot.entry->value_root != 0)
    unregisterOwnedRoot(slot.entry->value_root);
  const std::uintptr_t sequence = slot.entry->range_sequence;
  if (sequence != 0 && sequence <= map->impl_->range_entries.size() &&
      map->impl_->range_entries[sequence - 1U] == slot.entry) {
    map->impl_->range_entries[sequence - 1U] = nullptr;
  }
  map->impl_->recycleEntry(slot.entry);
  slot.entry = nullptr;
  slot.state = SlotState::Tombstone;
  --map->impl_->size;
  ++map->impl_->tombstones;
  return abi::Status::Ok;
}

abi::Status Runtime::mapClear(Map *map) noexcept {
  if (map == nullptr) {
    return abi::Status::Ok;
  }
  WriteAccess access(*map->impl_);
  if (!access.acquired()) {
    return abi::Status::ConcurrentMapUse;
  }
  if (map->impl_->size == 0)
    return abi::Status::Ok;
  if (map->impl_->regular_table) {
    if (map->impl_->regular_storage.key_roots != nullptr) {
      for (std::size_t index = 0; index < map->impl_->regularCapacity(); ++index) {
        MapEntry *root = map->impl_->regular_storage.key_roots[index];
        if (root == nullptr)
          continue;
        if (root->key_root != 0)
          unregisterOwnedRoot(root->key_root);
        map->impl_->recycleEntry(root);
        map->impl_->regular_storage.key_roots[index] = nullptr;
      }
    }
    if (map->impl_->regular_storage.value_roots != nullptr) {
      for (std::size_t index = 0; index < map->impl_->regularCapacity(); ++index) {
        if (map->impl_->regular_storage.value_roots[index] != 0) {
          unregisterOwnedRoot(map->impl_->regular_storage.value_roots[index]);
          map->impl_->regular_storage.value_roots[index] = 0;
        }
      }
    }
    std::fill(map->impl_->regular_storage.controls,
              map->impl_->regular_storage.controls + map->impl_->regularCapacity(),
              regular_control_empty);
    std::fill(map->impl_->regular_range_positions.begin(),
              map->impl_->regular_range_positions.end(), std::numeric_limits<std::size_t>::max());
    map->impl_->size = 0;
    map->impl_->tombstones = 0;
    return abi::Status::Ok;
  }
  for (MapSlot &slot : map->impl_->slots) {
    if (slot.entry != nullptr) {
      if (slot.entry->key_root != 0)
        unregisterOwnedRoot(slot.entry->key_root);
      if (slot.entry->value_root != 0)
        unregisterOwnedRoot(slot.entry->value_root);
      map->impl_->recycleEntry(slot.entry);
    }
    slot = {};
  }
  std::fill(map->impl_->range_entries.begin(), map->impl_->range_entries.end(), nullptr);
  map->impl_->size = 0;
  map->impl_->tombstones = 0;
  return abi::Status::Ok;
}

std::uintptr_t Runtime::mapLength(const Map *map) noexcept {
  return map == nullptr ? 0 : map->impl_->size;
}

abi::Status Runtime::mapDiagnostics(const Map *map, MapDiagnostics &result) noexcept {
  result = {};
  if (map == nullptr)
    return abi::Status::Ok;
  Map::Impl &implementation = *map->impl_;
  ReadAccess access(implementation);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;
  result.grow_count = implementation.grow_count;
  const std::size_t capacity =
      implementation.regular_table ? implementation.regularCapacity() : implementation.slots.size();
  result.capacity = capacity;
  if (capacity == 0)
    return abi::Status::Ok;
  const std::size_t mask = capacity - 1U;
  for (std::size_t position = 0; position < capacity; ++position) {
    std::uint64_t hash = 0;
    if (implementation.regular_table) {
      if (!regularControlOccupied(implementation.regular_storage.controls[position]))
        continue;
      hash = implementation.regular_storage.hashes[position];
    } else {
      const MapSlot &slot = implementation.slots[position];
      if (slot.state != SlotState::Occupied || slot.entry == nullptr)
        continue;
      hash = slot.entry->hash;
    }
    const std::size_t origin = static_cast<std::size_t>(hash) & mask;
    const std::uint64_t probes =
        static_cast<std::uint64_t>((position + capacity - origin) & mask) + 1U;
    result.occupied_probe_count += probes;
    result.maximum_probe_length = std::max(result.maximum_probe_length, probes);
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapRangeNext(Map *map, std::uintptr_t &cursor, void *key, void *value,
                                  bool &valid) noexcept {
  valid = false;
  if (map == nullptr) {
    return abi::Status::Ok;
  }
  if ((key == nullptr && map->impl_->key_type->size != 0) ||
      (value == nullptr && map->impl_->value_type->size != 0)) {
    return abi::Status::InvalidArgument;
  }
  ReadAccess access(*map->impl_);
  if (!access.acquired()) {
    return abi::Status::ConcurrentMapUse;
  }
  if (map->impl_->regular_table && map->impl_->size == 0) {
    if (cursor > 8U)
      return abi::Status::InvalidArgument;
    return abi::Status::Ok;
  }
  if (map->impl_->regular_table) {
    const std::size_t slot_count = map->impl_->regularCapacity();
    if (cursor > slot_count || slot_count == 0 || (slot_count & (slot_count - 1U)) != 0)
      return abi::Status::InvalidArgument;
    const std::size_t rotation = static_cast<std::size_t>(map->impl_->seed) & (slot_count - 1U);
    while (cursor < slot_count) {
      const std::size_t position =
          (rotation + static_cast<std::size_t>(cursor++)) & (slot_count - 1U);
      if (!regularControlOccupied(map->impl_->regular_storage.controls[position]))
        continue;
      if (map->impl_->key_type->size != 0) {
        const abi::Status copied =
            copyMapValue(*this, *map->impl_->key_type, key, map->impl_->regularKey(position));
        if (copied != abi::Status::Ok)
          return copied;
      }
      if (map->impl_->value_type->size != 0) {
        std::memcpy(value, map->impl_->regularValue(position),
                    static_cast<std::size_t>(map->impl_->value_type->size));
      }
      valid = true;
      return abi::Status::Ok;
    }
    return abi::Status::Ok;
  }
  const std::size_t slot_count = map->impl_->slots.size();
  if (cursor > slot_count || slot_count == 0 || (slot_count & (slot_count - 1U)) != 0) {
    return abi::Status::InvalidArgument;
  }
  const std::size_t rotation = static_cast<std::size_t>(map->impl_->seed) & (slot_count - 1U);
  while (cursor < slot_count) {
    const std::size_t position =
        (rotation + static_cast<std::size_t>(cursor++)) & (slot_count - 1U);
    const MapSlot &slot = map->impl_->slots[position];
    if (slot.state != SlotState::Occupied || slot.entry == nullptr) {
      continue;
    }
    abi::Status status = copyMapValue(*this, *map->impl_->key_type, key, slot.entry->key);
    if (status != abi::Status::Ok) {
      return status;
    }
    status = copyMapValue(*this, *map->impl_->value_type, value, slot.entry->value);
    if (status != abi::Status::Ok) {
      return status;
    }
    valid = true;
    return abi::Status::Ok;
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapRangeNextV2(Map *map, std::uintptr_t &cursor, void *key, void *value,
                                    bool &valid) noexcept {
  valid = false;
  if (map == nullptr)
    return abi::Status::Ok;
  if ((key == nullptr && map->impl_->key_type->size != 0) ||
      (value == nullptr && map->impl_->value_type->size != 0)) {
    return abi::Status::InvalidArgument;
  }
  ReadAccess access(*map->impl_);
  if (!access.acquired())
    return abi::Status::ConcurrentMapUse;

  if (map->impl_->regular_table) {
    std::size_t range_index = cursor == 0 ? 0 : static_cast<std::size_t>(cursor - 1U);
    while (range_index < map->impl_->regular_range_positions.size() &&
           map->impl_->regular_range_positions[range_index] ==
               std::numeric_limits<std::size_t>::max()) {
      ++range_index;
    }
    if (range_index == map->impl_->regular_range_positions.size())
      return abi::Status::Ok;
    const std::size_t position = map->impl_->regular_range_positions[range_index];
    if (position >= map->impl_->regularCapacity() ||
        !regularControlOccupied(map->impl_->regular_storage.controls[position])) {
      return abi::Status::InvalidArgument;
    }
    if (map->impl_->key_type->size != 0) {
      const abi::Status copied =
          copyMapValue(*this, *map->impl_->key_type, key, map->impl_->regularKey(position));
      if (copied != abi::Status::Ok)
        return copied;
    }
    if (map->impl_->value_type->size != 0) {
      std::memcpy(value, map->impl_->regularValue(position),
                  static_cast<std::size_t>(map->impl_->value_type->size));
    }
    cursor = map->impl_->regular_storage.sequences[position] + 1U;
    valid = true;
    return abi::Status::Ok;
  }

  std::size_t range_index = cursor == 0 ? 0 : static_cast<std::size_t>(cursor - 1U);
  while (range_index < map->impl_->range_entries.size() &&
         map->impl_->range_entries[range_index] == nullptr) {
    ++range_index;
  }
  const MapEntry *next = range_index < map->impl_->range_entries.size()
                             ? map->impl_->range_entries[range_index]
                             : nullptr;
  if (next == nullptr)
    return abi::Status::Ok;

  abi::Status status = copyMapValue(*this, *map->impl_->key_type, key, next->key);
  if (status != abi::Status::Ok)
    return status;
  status = copyMapValue(*this, *map->impl_->value_type, value, next->value);
  if (status != abi::Status::Ok)
    return status;
  cursor = next->range_sequence + 1U;
  valid = true;
  return abi::Status::Ok;
}

abi::Status Runtime::mapIter(Map *map, std::unique_ptr<MapIterator> &iterator) noexcept {
  iterator.reset();
  if (map == nullptr) {
    return abi::Status::Ok;
  }
  ReadAccess access(*map->impl_);
  if (!access.acquired()) {
    return abi::Status::ConcurrentMapUse;
  }
  try {
    auto implementation = std::make_unique<MapIterator::Impl>(*map);
    implementation->keys.reserve(static_cast<std::size_t>(map->impl_->size));
    if (map->impl_->regular_table) {
      for (std::size_t index = 0; index < map->impl_->regularCapacity(); ++index) {
        if (!regularControlOccupied(map->impl_->regular_storage.controls[index]))
          continue;
        void *snapshot = nullptr;
        abi::Status status = allocate(*map->impl_->key_type, 1, snapshot);
        if (status != abi::Status::Ok)
          return status;
        implementation->keys.push_back({snapshot, 0});
        MapIterator::Impl::KeySnapshot &key = implementation->keys.back();
        status = registerOwnedRoot(&key.storage, key.root);
        if (status != abi::Status::Ok)
          return status;
        if (map->impl_->key_type->size != 0) {
          status = copyMapValue(*this, *map->impl_->key_type, key.storage,
                                map->impl_->regularKey(index));
          if (status != abi::Status::Ok)
            return status;
        }
      }
    }
    for (const MapSlot &slot : map->impl_->slots) {
      if (slot.state == SlotState::Occupied && slot.entry != nullptr) {
        void *snapshot = nullptr;
        abi::Status status = allocate(*map->impl_->key_type, 1, snapshot);
        if (status != abi::Status::Ok)
          return status;
        implementation->keys.push_back({snapshot, 0});
        MapIterator::Impl::KeySnapshot &key = implementation->keys.back();
        status = registerOwnedRoot(&key.storage, key.root);
        if (status != abi::Status::Ok)
          return status;
        status = copyMapValue(*this, *map->impl_->key_type, key.storage, slot.entry->key);
        if (status != abi::Status::Ok)
          return status;
      }
    }
    if (!implementation->keys.empty()) {
      const std::size_t rotation =
          static_cast<std::size_t>(map->impl_->seed % implementation->keys.size());
      std::rotate(implementation->keys.begin(), implementation->keys.begin() + rotation,
                  implementation->keys.end());
    }
    iterator = std::unique_ptr<MapIterator>(new MapIterator(std::move(implementation)));
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  return abi::Status::Ok;
}

abi::Status Runtime::mapIterNext(MapIterator &iterator, void *key, void *value,
                                 bool &valid) noexcept {
  valid = false;
  Map &map = *iterator.impl_->map;
  while (iterator.impl_->next < iterator.impl_->keys.size()) {
    void *candidate = iterator.impl_->keys[iterator.impl_->next++].storage;
    bool found = false;
    const abi::Status status = mapLookup(&map, candidate, value, found);
    if (status != abi::Status::Ok) {
      return status;
    }
    if (!found) {
      continue;
    }
    if (key == nullptr && map.impl_->key_type->size != 0) {
      return abi::Status::InvalidArgument;
    }
    if (map.impl_->key_type->size != 0) {
      const abi::Status copied = copyMapValue(*this, *map.impl_->key_type, key, candidate);
      if (copied != abi::Status::Ok) {
        return copied;
      }
    }
    valid = true;
    return abi::Status::Ok;
  }
  return abi::Status::Ok;
}

} // namespace lions::runtime
