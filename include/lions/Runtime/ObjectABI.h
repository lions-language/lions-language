// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_OBJECT_ABI_H
#define LIONS_RUNTIME_OBJECT_ABI_H

#include <cstddef>
#include <cstdint>

namespace lions::runtime {

class Runtime;

namespace abi {

inline constexpr std::uint32_t object_abi_version = 0;
inline constexpr std::uint32_t helper_abi_version = 0;
inline constexpr std::uint64_t module_magic = 0x4c494f4e534d3036ULL;

enum class Status : std::int32_t {
  Ok = 0,
  InvalidArgument = 1,
  VersionMismatch = 2,
  InvalidDescriptor = 3,
  AllocationFailure = 4,
  Overflow = 5,
  Bounds = 6,
  NilMapAssignment = 7,
  Unhashable = 8,
  ConcurrentMapUse = 9,
  TypeAssertion = 10,
  MissingMethod = 11,
  Panic = 12,
  Recovered = 13,
  InvalidOperationFrame = 14,
};

[[nodiscard]] const char *statusName(Status status) noexcept;

enum class TypeKind : std::uint8_t {
  Invalid,
  Bool,
  Int,
  Uint,
  Float64,
  Array,
  Function,
  Interface,
  Map,
  Pointer,
  Slice,
  String,
  Struct,
  UnsafePointer,
};

enum TypeFlag : std::uint32_t {
  TypeComparable = 1U << 0U,
  TypeDirectInterface = 1U << 1U,
  TypeRegularMemory = 1U << 2U,
  TypeNamed = 1U << 3U,
};

struct TypeDescriptor;

using HashFunction = Status (*)(const TypeDescriptor &, const void *, std::uint64_t,
                                std::uint64_t &) noexcept;
using EqualFunction = Status (*)(const TypeDescriptor &, const void *, const void *,
                                 bool &) noexcept;
using MethodFunction = Status (*)(Runtime &, void *, const void *, void *) noexcept;
using ClosureFunction = Status (*)(Runtime &, void *, const void *, void *) noexcept;

struct MethodDescriptor final {
  std::uint64_t identity = 0;
  const char *name = nullptr;
  const char *package_path = nullptr;
  MethodFunction function = nullptr;
};

struct FieldDescriptor final {
  const char *name = nullptr;
  const TypeDescriptor *type = nullptr;
  std::uint64_t offset = 0;
  std::uint32_t flags = 0;
  std::uint32_t reserved = 0;
};

struct TypeDescriptor final {
  std::uint32_t abi_version = object_abi_version;
  TypeKind kind = TypeKind::Invalid;
  std::uint8_t alignment = 0;
  std::uint16_t reserved0 = 0;
  std::uint32_t flags = 0;
  std::uint64_t size = 0;
  std::uint64_t pointer_bytes = 0;
  const std::uint8_t *pointer_bitmap = nullptr;
  std::uint64_t pointer_bitmap_bytes = 0;
  std::uint64_t type_hash = 0;
  const char *name = nullptr;
  const char *package_path = nullptr;
  HashFunction hash = nullptr;
  EqualFunction equal = nullptr;
  const MethodDescriptor *methods = nullptr;
  std::uint32_t method_count = 0;
  std::uint32_t field_count = 0;
  const FieldDescriptor *fields = nullptr;
  const TypeDescriptor *generic_origin = nullptr;
};

struct String final {
  const std::uint8_t *data = nullptr;
  std::uintptr_t length = 0;
};

struct Slice final {
  void *data = nullptr;
  std::uintptr_t length = 0;
  std::uintptr_t capacity = 0;
};

struct EmptyInterface final {
  const TypeDescriptor *type = nullptr;
  void *data = nullptr;
};

struct Itab final {
  std::uint32_t abi_version = object_abi_version;
  std::uint32_t method_count = 0;
  const TypeDescriptor *interface_type = nullptr;
  const TypeDescriptor *concrete_type = nullptr;
  const MethodFunction *methods = nullptr;
};

struct Interface final {
  const Itab *itab = nullptr;
  void *data = nullptr;
};

struct Closure final {
  ClosureFunction code = nullptr;
  void *environment = nullptr;
};

using InitFunction = Status (*)(Runtime &) noexcept;

struct RootRange final {
  void *begin = nullptr;
  std::uintptr_t bytes = 0;
  const std::uint8_t *pointer_bitmap = nullptr;
  std::uintptr_t pointer_bitmap_bytes = 0;
};

struct ModuleDescriptor final {
  std::uint64_t magic = module_magic;
  std::uint32_t object_version = object_abi_version;
  std::uint32_t helper_version = helper_abi_version;
  const char *module_name = nullptr;
  const TypeDescriptor *const *types = nullptr;
  std::uintptr_t type_count = 0;
  const RootRange *roots = nullptr;
  std::uintptr_t root_count = 0;
  const InitFunction *init_functions = nullptr;
  std::uintptr_t init_count = 0;
  Closure user_main;
};

static_assert(sizeof(String) == 2 * sizeof(void *));
static_assert(sizeof(Slice) == 3 * sizeof(void *));
static_assert(sizeof(EmptyInterface) == 2 * sizeof(void *));
static_assert(sizeof(Interface) == 2 * sizeof(void *));
static_assert(sizeof(Closure) == 2 * sizeof(void *));

} // namespace abi
} // namespace lions::runtime

#endif
