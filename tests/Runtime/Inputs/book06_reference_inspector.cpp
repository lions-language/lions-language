// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace reference {

inline constexpr std::uint32_t object_abi_version = 0;
inline constexpr std::uint32_t helper_abi_version = 0;
inline constexpr std::uint64_t module_magic = 0x4c494f4e534d3036ULL;

enum class Status : std::int32_t {
  Ok = 0,
  InvalidArgument,
  VersionMismatch,
  InvalidDescriptor,
  AllocationFailure,
  Overflow,
  Bounds,
  NilMapAssignment,
  Unhashable,
  ConcurrentMapUse,
  TypeAssertion,
  MissingMethod,
  Panic,
  Recovered,
  InvalidOperationFrame,
};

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

enum class RuntimeOperation : std::uint32_t {
  Allocate = 0,
  TypedCopy,
  MapLookup,
  MapInsert,
  MapIter,
  InterfaceBox,
  InterfaceAssert,
  MakeClosure,
  IndirectCall,
  RegisterDefer,
  RunDefers,
  BeginPanic,
  Recover,
  Spawn,
  ChannelSend,
  ChannelReceive,
  ChannelClose,
  Select,
  SafepointPoll,
  ForeignCall,
  RangeNext,
};

enum class InterfaceAssertionMode : std::uint32_t {
  Panicking = 0,
  CommaOk = 1,
};

class Runtime;
struct TypeDescriptor;

using HashFunction = Status (*)(const TypeDescriptor &, const void *, std::uint64_t,
                                std::uint64_t &) noexcept;
using EqualFunction = Status (*)(const TypeDescriptor &, const void *, const void *,
                                 bool &) noexcept;
using MethodFunction = Status (*)(Runtime &, void *, const void *, void *) noexcept;
using ClosureFunction = Status (*)(Runtime &, void *, const void *, void *) noexcept;

struct MethodDescriptor final {
  std::uint64_t identity;
  const char *name;
  const char *package_path;
  MethodFunction function;
};

struct FieldDescriptor final {
  const char *name;
  const TypeDescriptor *type;
  std::uint64_t offset;
  std::uint32_t flags;
  std::uint32_t reserved;
};

struct TypeDescriptor final {
  std::uint32_t abi_version;
  TypeKind kind;
  std::uint8_t alignment;
  std::uint16_t reserved0;
  std::uint32_t flags;
  std::uint64_t size;
  std::uint64_t pointer_bytes;
  const std::uint8_t *pointer_bitmap;
  std::uint64_t pointer_bitmap_bytes;
  std::uint64_t type_hash;
  const char *name;
  const char *package_path;
  HashFunction hash;
  EqualFunction equal;
  const MethodDescriptor *methods;
  std::uint32_t method_count;
  std::uint32_t field_count;
  const FieldDescriptor *fields;
  const TypeDescriptor *generic_origin;
};

struct String final {
  const std::uint8_t *data;
  std::uintptr_t length;
};

struct Slice final {
  void *data;
  std::uintptr_t length;
  std::uintptr_t capacity;
};

struct EmptyInterface final {
  const TypeDescriptor *type;
  void *data;
};

struct Itab final {
  std::uint32_t abi_version;
  std::uint32_t method_count;
  const TypeDescriptor *interface_type;
  const TypeDescriptor *concrete_type;
  const MethodFunction *methods;
};

struct Interface final {
  const Itab *itab;
  void *data;
};

struct Closure final {
  ClosureFunction code;
  void *environment;
};

using InitFunction = Status (*)(Runtime &) noexcept;

struct RootRange final {
  void *begin;
  std::uintptr_t bytes;
  const std::uint8_t *pointer_bitmap;
  std::uintptr_t pointer_bitmap_bytes;
};

struct ModuleDescriptor final {
  std::uint64_t magic;
  std::uint32_t object_version;
  std::uint32_t helper_version;
  const char *module_name;
  const TypeDescriptor *const *types;
  std::uintptr_t type_count;
  const RootRange *roots;
  std::uintptr_t root_count;
  const InitFunction *init_functions;
  std::uintptr_t init_count;
  Closure user_main;
};

struct OperationFrameHeader final {
  std::uint32_t helper_version;
  std::uint32_t frame_size;
  RuntimeOperation operation;
  std::uint32_t reserved;
  Runtime *runtime;
};

struct AllocateFrame final {
  OperationFrameHeader header;
  const TypeDescriptor *type;
  std::uintptr_t count;
  void **result;
};

struct TypedCopyFrame final {
  OperationFrameHeader header;
  const TypeDescriptor *type;
  void *destination;
  const void *source;
};

struct MapLookupFrame final {
  OperationFrameHeader header;
  void *map;
  const void *key;
  void *value;
  bool *found;
};

struct MapInsertFrame final {
  OperationFrameHeader header;
  void *map;
  const void *key;
  const void *value;
};

struct MapIterFrame final {
  OperationFrameHeader header;
  void *map;
  void **iterator;
  void *key;
  void *value;
  bool *valid;
};

struct InterfaceBoxFrame final {
  OperationFrameHeader header;
  const TypeDescriptor *type;
  const void *source;
  EmptyInterface *result;
};

struct InterfaceAssertFrame final {
  OperationFrameHeader header;
  const EmptyInterface *source;
  const TypeDescriptor *target;
  void *result;
  bool *ok;
  InterfaceAssertionMode mode;
};

struct MakeClosureFrame final {
  OperationFrameHeader header;
  ClosureFunction code;
  const TypeDescriptor *environment_type;
  const void *environment;
  Closure *result;
};

struct IndirectCallFrame final {
  OperationFrameHeader header;
  const Closure *closure;
  const void *arguments;
  void *result;
};

struct RegisterDeferFrame final {
  OperationFrameHeader header;
  void *context;
  Closure closure;
};

struct RunDefersFrame final {
  OperationFrameHeader header;
  void *context;
};

struct BeginPanicFrame final {
  OperationFrameHeader header;
  void *context;
  EmptyInterface payload;
};

struct RecoverFrame final {
  OperationFrameHeader header;
  const void *invocation;
  EmptyInterface *payload;
  std::uint64_t invocation_version;
};

struct OpaqueFrame final {
  OperationFrameHeader header;
  void *payload;
};

} // namespace reference

namespace {

using AbiEntry = std::pair<std::string, std::uint64_t>;
using AbiField = std::pair<std::string_view, std::uint64_t>;

void addLayout(std::vector<AbiEntry> &entries, std::string_view name, std::uint64_t size,
               std::uint64_t alignment, std::initializer_list<AbiField> fields) {
  const std::string prefix = "layout." + std::string(name) + ".";
  entries.emplace_back(prefix + "size", size);
  entries.emplace_back(prefix + "alignment", alignment);
  for (const AbiField &field : fields) {
    entries.emplace_back(prefix + std::string(field.first), field.second);
  }
}

std::vector<AbiEntry> referenceAbiEntries() {
  namespace ref = reference;
  std::vector<AbiEntry> entries;
  const auto constant = [&entries](std::string name, std::uint64_t value) {
    entries.emplace_back("constant." + std::move(name), value);
  };
  constant("object_version", ref::object_abi_version);
  constant("helper_version", ref::helper_abi_version);
  constant("module_magic", ref::module_magic);
  constant("pointer_size", sizeof(void *));
#define ABI_CONSTANT(Enum, Name)                                                                   \
  constant(#Enum "." #Name, static_cast<std::uint64_t>(ref::Enum::Name))
  ABI_CONSTANT(Status, Ok);
  ABI_CONSTANT(Status, InvalidArgument);
  ABI_CONSTANT(Status, VersionMismatch);
  ABI_CONSTANT(Status, InvalidDescriptor);
  ABI_CONSTANT(Status, AllocationFailure);
  ABI_CONSTANT(Status, Overflow);
  ABI_CONSTANT(Status, Bounds);
  ABI_CONSTANT(Status, NilMapAssignment);
  ABI_CONSTANT(Status, Unhashable);
  ABI_CONSTANT(Status, ConcurrentMapUse);
  ABI_CONSTANT(Status, TypeAssertion);
  ABI_CONSTANT(Status, MissingMethod);
  ABI_CONSTANT(Status, Panic);
  ABI_CONSTANT(Status, Recovered);
  ABI_CONSTANT(Status, InvalidOperationFrame);
  ABI_CONSTANT(TypeKind, Invalid);
  ABI_CONSTANT(TypeKind, Bool);
  ABI_CONSTANT(TypeKind, Int);
  ABI_CONSTANT(TypeKind, Uint);
  ABI_CONSTANT(TypeKind, Float64);
  ABI_CONSTANT(TypeKind, Array);
  ABI_CONSTANT(TypeKind, Function);
  ABI_CONSTANT(TypeKind, Interface);
  ABI_CONSTANT(TypeKind, Map);
  ABI_CONSTANT(TypeKind, Pointer);
  ABI_CONSTANT(TypeKind, Slice);
  ABI_CONSTANT(TypeKind, String);
  ABI_CONSTANT(TypeKind, Struct);
  ABI_CONSTANT(TypeKind, UnsafePointer);
  ABI_CONSTANT(RuntimeOperation, Allocate);
  ABI_CONSTANT(RuntimeOperation, TypedCopy);
  ABI_CONSTANT(RuntimeOperation, MapLookup);
  ABI_CONSTANT(RuntimeOperation, MapInsert);
  ABI_CONSTANT(RuntimeOperation, MapIter);
  ABI_CONSTANT(RuntimeOperation, InterfaceBox);
  ABI_CONSTANT(RuntimeOperation, InterfaceAssert);
  ABI_CONSTANT(RuntimeOperation, MakeClosure);
  ABI_CONSTANT(RuntimeOperation, IndirectCall);
  ABI_CONSTANT(RuntimeOperation, RegisterDefer);
  ABI_CONSTANT(RuntimeOperation, RunDefers);
  ABI_CONSTANT(RuntimeOperation, BeginPanic);
  ABI_CONSTANT(RuntimeOperation, Recover);
  ABI_CONSTANT(RuntimeOperation, Spawn);
  ABI_CONSTANT(RuntimeOperation, ChannelSend);
  ABI_CONSTANT(RuntimeOperation, ChannelReceive);
  ABI_CONSTANT(RuntimeOperation, ChannelClose);
  ABI_CONSTANT(RuntimeOperation, Select);
  ABI_CONSTANT(RuntimeOperation, SafepointPoll);
  ABI_CONSTANT(RuntimeOperation, ForeignCall);
  ABI_CONSTANT(RuntimeOperation, RangeNext);
  ABI_CONSTANT(InterfaceAssertionMode, Panicking);
  ABI_CONSTANT(InterfaceAssertionMode, CommaOk);
#undef ABI_CONSTANT
  constant("TypeFlag.TypeComparable", ref::TypeComparable);
  constant("TypeFlag.TypeDirectInterface", ref::TypeDirectInterface);
  constant("TypeFlag.TypeRegularMemory", ref::TypeRegularMemory);
  constant("TypeFlag.TypeNamed", ref::TypeNamed);

#define ABI_FIELD(Type, Field) AbiField{#Field, offsetof(ref::Type, Field)}
#define ABI_LAYOUT(Type, ...)                                                                      \
  addLayout(entries, #Type, sizeof(ref::Type), alignof(ref::Type), {__VA_ARGS__})
  ABI_LAYOUT(String, ABI_FIELD(String, data), ABI_FIELD(String, length));
  ABI_LAYOUT(Slice, ABI_FIELD(Slice, data), ABI_FIELD(Slice, length), ABI_FIELD(Slice, capacity));
  ABI_LAYOUT(EmptyInterface, ABI_FIELD(EmptyInterface, type), ABI_FIELD(EmptyInterface, data));
  ABI_LAYOUT(Itab, ABI_FIELD(Itab, abi_version), ABI_FIELD(Itab, method_count),
             ABI_FIELD(Itab, interface_type), ABI_FIELD(Itab, concrete_type),
             ABI_FIELD(Itab, methods));
  ABI_LAYOUT(Interface, ABI_FIELD(Interface, itab), ABI_FIELD(Interface, data));
  ABI_LAYOUT(Closure, ABI_FIELD(Closure, code), ABI_FIELD(Closure, environment));
  ABI_LAYOUT(MethodDescriptor, ABI_FIELD(MethodDescriptor, identity),
             ABI_FIELD(MethodDescriptor, name), ABI_FIELD(MethodDescriptor, package_path),
             ABI_FIELD(MethodDescriptor, function));
  ABI_LAYOUT(FieldDescriptor, ABI_FIELD(FieldDescriptor, name), ABI_FIELD(FieldDescriptor, type),
             ABI_FIELD(FieldDescriptor, offset), ABI_FIELD(FieldDescriptor, flags),
             ABI_FIELD(FieldDescriptor, reserved));
  ABI_LAYOUT(TypeDescriptor, ABI_FIELD(TypeDescriptor, abi_version),
             ABI_FIELD(TypeDescriptor, kind), ABI_FIELD(TypeDescriptor, alignment),
             ABI_FIELD(TypeDescriptor, reserved0), ABI_FIELD(TypeDescriptor, flags),
             ABI_FIELD(TypeDescriptor, size), ABI_FIELD(TypeDescriptor, pointer_bytes),
             ABI_FIELD(TypeDescriptor, pointer_bitmap),
             ABI_FIELD(TypeDescriptor, pointer_bitmap_bytes), ABI_FIELD(TypeDescriptor, type_hash),
             ABI_FIELD(TypeDescriptor, name), ABI_FIELD(TypeDescriptor, package_path),
             ABI_FIELD(TypeDescriptor, hash), ABI_FIELD(TypeDescriptor, equal),
             ABI_FIELD(TypeDescriptor, methods), ABI_FIELD(TypeDescriptor, method_count),
             ABI_FIELD(TypeDescriptor, field_count), ABI_FIELD(TypeDescriptor, fields),
             ABI_FIELD(TypeDescriptor, generic_origin));
  ABI_LAYOUT(RootRange, ABI_FIELD(RootRange, begin), ABI_FIELD(RootRange, bytes),
             ABI_FIELD(RootRange, pointer_bitmap), ABI_FIELD(RootRange, pointer_bitmap_bytes));
  ABI_LAYOUT(ModuleDescriptor, ABI_FIELD(ModuleDescriptor, magic),
             ABI_FIELD(ModuleDescriptor, object_version),
             ABI_FIELD(ModuleDescriptor, helper_version), ABI_FIELD(ModuleDescriptor, module_name),
             ABI_FIELD(ModuleDescriptor, types), ABI_FIELD(ModuleDescriptor, type_count),
             ABI_FIELD(ModuleDescriptor, roots), ABI_FIELD(ModuleDescriptor, root_count),
             ABI_FIELD(ModuleDescriptor, init_functions), ABI_FIELD(ModuleDescriptor, init_count),
             ABI_FIELD(ModuleDescriptor, user_main));
  ABI_LAYOUT(OperationFrameHeader, ABI_FIELD(OperationFrameHeader, helper_version),
             ABI_FIELD(OperationFrameHeader, frame_size),
             ABI_FIELD(OperationFrameHeader, operation), ABI_FIELD(OperationFrameHeader, reserved),
             ABI_FIELD(OperationFrameHeader, runtime));
  ABI_LAYOUT(AllocateFrame, ABI_FIELD(AllocateFrame, header), ABI_FIELD(AllocateFrame, type),
             ABI_FIELD(AllocateFrame, count), ABI_FIELD(AllocateFrame, result));
  ABI_LAYOUT(TypedCopyFrame, ABI_FIELD(TypedCopyFrame, header), ABI_FIELD(TypedCopyFrame, type),
             ABI_FIELD(TypedCopyFrame, destination), ABI_FIELD(TypedCopyFrame, source));
  ABI_LAYOUT(MapLookupFrame, ABI_FIELD(MapLookupFrame, header), ABI_FIELD(MapLookupFrame, map),
             ABI_FIELD(MapLookupFrame, key), ABI_FIELD(MapLookupFrame, value),
             ABI_FIELD(MapLookupFrame, found));
  ABI_LAYOUT(MapInsertFrame, ABI_FIELD(MapInsertFrame, header), ABI_FIELD(MapInsertFrame, map),
             ABI_FIELD(MapInsertFrame, key), ABI_FIELD(MapInsertFrame, value));
  ABI_LAYOUT(MapIterFrame, ABI_FIELD(MapIterFrame, header), ABI_FIELD(MapIterFrame, map),
             ABI_FIELD(MapIterFrame, iterator), ABI_FIELD(MapIterFrame, key),
             ABI_FIELD(MapIterFrame, value), ABI_FIELD(MapIterFrame, valid));
  ABI_LAYOUT(InterfaceBoxFrame, ABI_FIELD(InterfaceBoxFrame, header),
             ABI_FIELD(InterfaceBoxFrame, type), ABI_FIELD(InterfaceBoxFrame, source),
             ABI_FIELD(InterfaceBoxFrame, result));
  ABI_LAYOUT(InterfaceAssertFrame, ABI_FIELD(InterfaceAssertFrame, header),
             ABI_FIELD(InterfaceAssertFrame, source), ABI_FIELD(InterfaceAssertFrame, target),
             ABI_FIELD(InterfaceAssertFrame, result), ABI_FIELD(InterfaceAssertFrame, ok),
             ABI_FIELD(InterfaceAssertFrame, mode));
  ABI_LAYOUT(MakeClosureFrame, ABI_FIELD(MakeClosureFrame, header),
             ABI_FIELD(MakeClosureFrame, code), ABI_FIELD(MakeClosureFrame, environment_type),
             ABI_FIELD(MakeClosureFrame, environment), ABI_FIELD(MakeClosureFrame, result));
  ABI_LAYOUT(IndirectCallFrame, ABI_FIELD(IndirectCallFrame, header),
             ABI_FIELD(IndirectCallFrame, closure), ABI_FIELD(IndirectCallFrame, arguments),
             ABI_FIELD(IndirectCallFrame, result));
  ABI_LAYOUT(RegisterDeferFrame, ABI_FIELD(RegisterDeferFrame, header),
             ABI_FIELD(RegisterDeferFrame, context), ABI_FIELD(RegisterDeferFrame, closure));
  ABI_LAYOUT(RunDefersFrame, ABI_FIELD(RunDefersFrame, header), ABI_FIELD(RunDefersFrame, context));
  ABI_LAYOUT(BeginPanicFrame, ABI_FIELD(BeginPanicFrame, header),
             ABI_FIELD(BeginPanicFrame, context), ABI_FIELD(BeginPanicFrame, payload));
  ABI_LAYOUT(RecoverFrame, ABI_FIELD(RecoverFrame, header), ABI_FIELD(RecoverFrame, invocation),
             ABI_FIELD(RecoverFrame, payload), ABI_FIELD(RecoverFrame, invocation_version));
  ABI_LAYOUT(OpaqueFrame, ABI_FIELD(OpaqueFrame, header), ABI_FIELD(OpaqueFrame, payload));
#undef ABI_LAYOUT
#undef ABI_FIELD
  return entries;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::cerr << "usage: book06-reference-inspector OUTPUT\n";
    return 2;
  }
  std::ofstream output(argv[1]);
  if (!output) {
    std::cerr << "cannot open reference ABI output\n";
    return 1;
  }
  const std::vector<AbiEntry> entries = referenceAbiEntries();
  output << "{\n";
  for (std::size_t index = 0; index < entries.size(); ++index) {
    output << "  \"" << entries[index].first << "\": " << entries[index].second
           << (index + 1U == entries.size() ? "\n" : ",\n");
  }
  output << "}\n";
  return output ? 0 : 1;
}
