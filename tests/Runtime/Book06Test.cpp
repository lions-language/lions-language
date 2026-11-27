// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/OperationABI.h"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::DeferInvocation;
using lions::runtime::ExecutionContext;
using lions::runtime::Map;
using lions::runtime::MapIterator;
using lions::runtime::Runtime;

int failures = 0;
int invalid_frame_rejections = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expectStatus(abi::Status actual, abi::Status expected, std::string_view message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << ": expected " << abi::statusName(expected) << ", got "
              << abi::statusName(actual) << '\n';
    ++failures;
  }
}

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

bool writeRuntimeAbiReport(const std::string &path) {
  std::vector<AbiEntry> entries;
  const auto constant = [&entries](std::string name, std::uint64_t value) {
    entries.emplace_back("constant." + std::move(name), value);
  };
  constant("object_version", abi::object_abi_version);
  constant("helper_version", abi::helper_abi_version);
  constant("module_magic", abi::module_magic);
  constant("pointer_size", sizeof(void *));
#define ABI_CONSTANT(Enum, Name)                                                                   \
  constant(#Enum "." #Name, static_cast<std::uint64_t>(abi::Enum::Name))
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
  constant("TypeFlag.TypeComparable", abi::TypeComparable);
  constant("TypeFlag.TypeDirectInterface", abi::TypeDirectInterface);
  constant("TypeFlag.TypeRegularMemory", abi::TypeRegularMemory);
  constant("TypeFlag.TypeNamed", abi::TypeNamed);

#define ABI_FIELD(Type, Field) AbiField{#Field, offsetof(abi::Type, Field)}
#define ABI_LAYOUT(Type, ...)                                                                      \
  addLayout(entries, #Type, sizeof(abi::Type), alignof(abi::Type), {__VA_ARGS__})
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

  std::ofstream output(path);
  if (!output) {
    return false;
  }
  output << "{\n";
  for (std::size_t index = 0; index < entries.size(); ++index) {
    output << "  \"" << entries[index].first << "\": " << entries[index].second
           << (index + 1U == entries.size() ? "\n" : ",\n");
  }
  output << "}\n";
  return static_cast<bool>(output);
}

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
    regularType(abi::TypeKind::Int, sizeof(std::int64_t), alignof(std::int64_t), 0x1001, "int",
                abi::TypeDirectInterface);
const abi::TypeDescriptor byte_type =
    regularType(abi::TypeKind::Uint, sizeof(std::uint8_t), alignof(std::uint8_t), 0x1002, "byte",
                abi::TypeDirectInterface);
const abi::TypeDescriptor rune_type =
    regularType(abi::TypeKind::Int, sizeof(std::uint32_t), alignof(std::uint32_t), 0x1003, "rune",
                abi::TypeDirectInterface);
const abi::TypeDescriptor float_type = [] {
  abi::TypeDescriptor type = regularType(abi::TypeKind::Float64, sizeof(double), alignof(double),
                                         0x1004, "float64", abi::TypeDirectInterface);
  type.hash = lions::runtime::hashFloat64;
  type.equal = lions::runtime::equalFloat64;
  return type;
}();
const abi::TypeDescriptor string_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::String;
  type.alignment = alignof(abi::String);
  type.flags = abi::TypeComparable;
  type.size = sizeof(abi::String);
  type.pointer_bytes = sizeof(void *);
  static const std::uint8_t bitmap[] = {1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = 0x1005;
  type.name = "string";
  type.hash = lions::runtime::hashString;
  type.equal = lions::runtime::equalString;
  return type;
}();

struct Pair final {
  std::int64_t left = 0;
  std::int64_t right = 0;
};

const abi::TypeDescriptor pair_type =
    regularType(abi::TypeKind::Struct, sizeof(Pair), alignof(Pair), 0x2001, "book06.Pair");

abi::TypeDescriptor sliceType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Slice;
  type.alignment = alignof(abi::Slice);
  type.size = sizeof(abi::Slice);
  type.pointer_bytes = sizeof(void *);
  static const std::uint8_t bitmap[] = {1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = 0x2002;
  type.name = "[]int";
  return type;
}

abi::Status addMethod(Runtime &, void *receiver, const void *arguments, void *result) noexcept {
  if (receiver == nullptr || arguments == nullptr || result == nullptr) {
    return abi::Status::InvalidArgument;
  }
  const auto value = *static_cast<const std::int64_t *>(receiver);
  const auto argument = *static_cast<const std::int64_t *>(arguments);
  *static_cast<std::int64_t *>(result) = value + argument;
  return abi::Status::Ok;
}

const abi::MethodDescriptor counter_methods[] = {
    {0xadd1, "Add", "book06", addMethod},
};
const abi::MethodDescriptor add_interface_methods[] = {
    {0xadd1, "Add", "book06", nullptr},
};

abi::TypeDescriptor counterType() {
  abi::TypeDescriptor type = int_type;
  type.type_hash = 0x3001;
  type.name = "Counter";
  type.package_path = "book06";
  type.methods = counter_methods;
  type.method_count = 1;
  return type;
}

abi::TypeDescriptor addInterfaceType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Interface;
  type.alignment = alignof(abi::Interface);
  type.size = sizeof(abi::Interface);
  type.pointer_bytes = sizeof(abi::Interface);
  static const std::uint8_t bitmap[] = {1, 1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 2;
  type.type_hash = 0x3002;
  type.name = "Adder";
  type.package_path = "book06";
  type.methods = add_interface_methods;
  type.method_count = 1;
  return type;
}

struct AdderEnvironment final {
  std::int64_t captured = 0;
};

const abi::TypeDescriptor adder_environment_type =
    regularType(abi::TypeKind::Struct, sizeof(AdderEnvironment), alignof(AdderEnvironment), 0x4001,
                "book06.adderEnv");

abi::Status closureAdd(Runtime &, void *environment, const void *arguments, void *result) noexcept {
  if (environment == nullptr || arguments == nullptr || result == nullptr) {
    return abi::Status::InvalidArgument;
  }
  *static_cast<std::int64_t *>(result) = static_cast<AdderEnvironment *>(environment)->captured +
                                         *static_cast<const std::int64_t *>(arguments);
  return abi::Status::Ok;
}

struct DeferEnvironment final {
  std::vector<int> *trace = nullptr;
  int value = 0;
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
  type.type_hash = 0x4002;
  type.name = "book06.deferEnv";
  return type;
}();

abi::Status recordDefer(Runtime &, void *environment, const void *, void *) noexcept {
  auto *defer = static_cast<DeferEnvironment *>(environment);
  if (defer == nullptr || defer->trace == nullptr) {
    return abi::Status::InvalidArgument;
  }
  try {
    defer->trace->push_back(defer->value);
  } catch (...) {
    return abi::Status::AllocationFailure;
  }
  return abi::Status::Ok;
}

struct RecoverEnvironment final {
  bool *recovered = nullptr;
  std::int64_t *payload = nullptr;
};

const abi::TypeDescriptor recover_environment_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(RecoverEnvironment);
  type.size = sizeof(RecoverEnvironment);
  type.pointer_bytes = sizeof(RecoverEnvironment);
  static const std::uint8_t bitmap[] = {1, 1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 2;
  type.type_hash = 0x4003;
  type.name = "book06.recoverEnv";
  return type;
}();

abi::Status recoverDefer(Runtime &runtime, void *environment, const void *arguments,
                         void *) noexcept {
  auto *recover_environment = static_cast<RecoverEnvironment *>(environment);
  const auto *invocation = static_cast<const DeferInvocation *>(arguments);
  if (recover_environment == nullptr || invocation == nullptr) {
    return abi::Status::InvalidArgument;
  }
  abi::EmptyInterface payload;
  auto frame = abi::makeOperationFrame<abi::RecoverFrame>(abi::RuntimeOperation::Recover, &runtime);
  frame.invocation = invocation;
  frame.payload = &payload;
  const abi::Status status = abi::invokeOperation(abi::RuntimeOperation::Recover, &frame);
  if (status == abi::Status::Recovered) {
    bool ok = false;
    std::int64_t value = 0;
    const abi::Status asserted = runtime.interfaceUnbox(payload, int_type, &value, &ok);
    if (asserted != abi::Status::Ok || !ok) {
      return asserted;
    }
    *recover_environment->recovered = true;
    *recover_environment->payload = value;
  }
  return status;
}

int module_init_count = 0;
int module_main_count = 0;
int successful_init_before_failure_count = 0;
int failing_init_count = 0;

abi::Status moduleInit(Runtime &) noexcept {
  ++module_init_count;
  return abi::Status::Ok;
}

abi::Status moduleMain(Runtime &, void *, const void *, void *) noexcept {
  ++module_main_count;
  return abi::Status::Ok;
}

abi::Status successfulInitBeforeFailure(Runtime &) noexcept {
  ++successful_init_before_failure_count;
  return abi::Status::Ok;
}

abi::Status failingInit(Runtime &) noexcept {
  ++failing_init_count;
  return abi::Status::InvalidArgument;
}

Runtime *reentrant_runtime = nullptr;
Map *reentrant_map = nullptr;
abi::Status reentrant_status = abi::Status::Ok;

abi::Status reentrantHash(const abi::TypeDescriptor &type, const void *value, std::uint64_t seed,
                          std::uint64_t &result) noexcept {
  if (reentrant_runtime != nullptr && reentrant_map != nullptr) {
    std::int64_t ignored = 0;
    bool found = false;
    reentrant_status = reentrant_runtime->mapLookup(reentrant_map, value, &ignored, found);
  }
  return lions::runtime::hashBytes(type, value, seed, result);
}

void chapter00() {
  expect(abi::object_abi_version == 0 && abi::helper_abi_version == 0,
         "object and helper contract start at v0");
  expect(sizeof(abi::String) == 2 * sizeof(void *) && sizeof(abi::Slice) == 3 * sizeof(void *),
         "dynamic value shells have fixed pointer-word layouts");
  expect(static_cast<std::uint32_t>(abi::RuntimeOperation::Allocate) == 0 &&
             static_cast<std::uint32_t>(abi::RuntimeOperation::RangeNext) == 20,
         "runtime operation ordinals match Book 5 declarations");
  auto invalid = abi::makeOperationFrame<abi::OpaqueFrame>(abi::RuntimeOperation::Spawn);
  expectStatus(abi::invokeOperation(abi::RuntimeOperation::Spawn, &invalid),
               abi::Status::InvalidOperationFrame,
               "Book 8 operation remains an explicit rejected boundary");
}

void chapter01() {
  Runtime runtime;
  module_init_count = 0;
  module_main_count = 0;
  const abi::TypeDescriptor *types[] = {&int_type};
  std::int64_t root = 0;
  const std::uint8_t root_bitmap[] = {0};
  const abi::RootRange roots[] = {{&root, sizeof(root), root_bitmap, 1}};
  const abi::InitFunction inits[] = {moduleInit};
  const abi::ModuleDescriptor module{abi::module_magic,
                                     abi::object_abi_version,
                                     abi::helper_abi_version,
                                     "book06.main",
                                     types,
                                     1,
                                     roots,
                                     1,
                                     inits,
                                     1,
                                     {moduleMain, nullptr}};
  expectStatus(runtime.registerModule(module), abi::Status::Ok, "module descriptor registers");
  expect(runtime.moduleCount() == 1 && runtime.globalRootCount() == 1,
         "module and root ranges enter bootstrap tables");
  expectStatus(runtime.runUserMain(), abi::Status::Ok, "bootstrap invokes init and main");
  expect(module_init_count == 1 && module_main_count == 1,
         "init precedes exactly one user main invocation");
  abi::ModuleDescriptor wrong = module;
  wrong.module_name = "wrong-version";
  wrong.helper_version = 1;
  Runtime rejecting_runtime;
  expectStatus(rejecting_runtime.registerModule(wrong), abi::Status::VersionMismatch,
               "unknown module ABI version fails closed");

  std::int64_t invalid_root_storage[2] = {};
  const std::uint8_t short_bitmap[] = {0};
  const abi::RootRange short_root[] = {
      {invalid_root_storage, sizeof(invalid_root_storage), short_bitmap, 1}};
  abi::ModuleDescriptor invalid_root = module;
  invalid_root.module_name = "invalid-root";
  invalid_root.roots = short_root;
  invalid_root.user_main = {};
  Runtime invalid_root_runtime;
  expectStatus(invalid_root_runtime.registerModule(invalid_root), abi::Status::InvalidDescriptor,
               "truncated global-root bitmap is rejected before registration");
  expect(invalid_root_runtime.moduleCount() == 0 && invalid_root_runtime.globalRootCount() == 0,
         "invalid root metadata leaves module state unchanged");
  const std::uint8_t non_binary_bitmap[] = {2};
  const abi::RootRange non_binary_root[] = {{&root, sizeof(root), non_binary_bitmap, 1}};
  invalid_root.module_name = "non-binary-root";
  invalid_root.roots = non_binary_root;
  expectStatus(invalid_root_runtime.registerModule(invalid_root), abi::Status::InvalidDescriptor,
               "global-root bitmap rejects values other than zero and one");
  const abi::InitFunction null_inits[] = {nullptr};
  abi::ModuleDescriptor null_init = module;
  null_init.module_name = "null-init";
  null_init.init_functions = null_inits;
  null_init.user_main = {};
  expectStatus(invalid_root_runtime.registerModule(null_init), abi::Status::InvalidDescriptor,
               "null init function is rejected during module registration");

  successful_init_before_failure_count = 0;
  failing_init_count = 0;
  const abi::InitFunction failing_inits[] = {successfulInitBeforeFailure, failingInit};
  abi::ModuleDescriptor failing_module = module;
  failing_module.module_name = "failing-init";
  failing_module.init_functions = failing_inits;
  failing_module.init_count = 2;
  failing_module.user_main = {};
  Runtime failing_runtime;
  expectStatus(failing_runtime.registerModule(failing_module), abi::Status::Ok,
               "module with fallible init sequence registers");
  expectStatus(failing_runtime.bootstrap(), abi::Status::InvalidArgument,
               "failing init stops bootstrap");
  expectStatus(failing_runtime.bootstrap(), abi::Status::InvalidArgument,
               "failed bootstrap returns its cached terminal status");
  expect(successful_init_before_failure_count == 1 && failing_init_count == 1,
         "bootstrap retry does not replay successful or failing init side effects");
  abi::ModuleDescriptor late_module = module;
  late_module.module_name = "late-after-failure";
  late_module.user_main = {};
  expectStatus(failing_runtime.registerModule(late_module), abi::Status::InvalidArgument,
               "module registration closes when bootstrap starts");
}

void chapter02() {
  Runtime runtime;
  const std::uint8_t bitmap[] = {1, 0};
  abi::TypeDescriptor pointer_pair = pair_type;
  pointer_pair.flags = abi::TypeComparable | abi::TypeRegularMemory;
  pointer_pair.pointer_bytes = sizeof(Pair);
  pointer_pair.pointer_bitmap = bitmap;
  pointer_pair.pointer_bitmap_bytes = 2;
  pointer_pair.type_hash = 0x2003;
  pointer_pair.name = "book06.PointerPair";
  expectStatus(runtime.validateType(pointer_pair), abi::Status::Ok,
               "descriptor carries complete GC shape before GC exists");
  abi::TypeDescriptor incomplete = pointer_pair;
  incomplete.pointer_bitmap_bytes = 1;
  expectStatus(runtime.validateType(incomplete), abi::Status::InvalidDescriptor,
               "truncated pointer bitmap is rejected");
  const std::uint8_t invalid_bitmap[] = {1, 2};
  abi::TypeDescriptor non_binary = pointer_pair;
  non_binary.pointer_bitmap = invalid_bitmap;
  expectStatus(runtime.validateType(non_binary), abi::Status::InvalidDescriptor,
               "descriptor bitmap rejects values other than zero and one");
  expectStatus(runtime.registerType(pointer_pair), abi::Status::Ok,
               "valid descriptor enters the registry");
  abi::TypeDescriptor conflicting = pointer_pair;
  conflicting.size += 8;
  expectStatus(runtime.registerType(conflicting), abi::Status::InvalidDescriptor,
               "same identity with different layout is rejected");
}

void chapter03() {
  Runtime runtime;
  Pair values[3] = {{1, 2}, {3, 4}, {5, 6}};
  expectStatus(runtime.zero(pair_type, &values[0]), abi::Status::Ok,
               "typed zero clears aggregate bytes");
  expect(values[0].left == 0 && values[0].right == 0, "zero value is observable");
  expectStatus(runtime.typedCopy(pair_type, &values[1], &values[2]), abi::Status::Ok,
               "typed copy copies aggregates");
  expect(values[1].left == 5 && values[1].right == 6, "typed copy preserves value");
  std::int64_t overlap[] = {1, 2, 3};
  expectStatus(runtime.typedCopy(int_type, &overlap[1], &overlap[0]), abi::Status::Ok,
               "typed copy defines overlap through memmove semantics");
  bool equal = false;
  expectStatus(runtime.equal(pair_type, &values[1], &values[2], equal), abi::Status::Ok,
               "aggregate equality helper executes");
  expect(equal, "equal aggregate values compare true");
  void *allocated = nullptr;
  expectStatus(runtime.allocate(pair_type, 2, allocated), abi::Status::Ok,
               "managed allocation uses the unified API");
  expect(allocated != nullptr && runtime.allocationStats().allocation_count == 1,
         "allocator records the managed object");
}

void chapter04() {
  Runtime runtime;
  abi::String left;
  abi::String right;
  abi::String joined;
  expectStatus(runtime.stringFromBytes("Lion", 4, left), abi::Status::Ok,
               "string copies source bytes into managed storage");
  expectStatus(runtime.stringFromBytes("s\xE4\xB8\xAD", 4, right), abi::Status::Ok,
               "string accepts UTF-8 bytes without changing byte semantics");
  expectStatus(runtime.stringConcat(left, right, joined), abi::Status::Ok,
               "string concatenation allocates a stable result");
  int comparison = 0;
  expectStatus(runtime.stringCompare(left, joined, comparison), abi::Status::Ok,
               "string comparison validates both value shells");
  expect(joined.length == 8 && comparison < 0,
         "string length and lexicographic comparison use bytes");
  abi::String sliced;
  expectStatus(runtime.stringSlice(joined, 4, 8, sliced), abi::Status::Ok,
               "string slicing uses half-open byte bounds");
  expect(sliced.length == 4 && sliced.data[0] == 's', "string slice aliases source storage");
  abi::Slice bytes;
  abi::Slice runes;
  expectStatus(runtime.stringToBytes(joined, byte_type, bytes), abi::Status::Ok,
               "string to byte slice copies bytes");
  expectStatus(runtime.stringToRunes(joined, rune_type, runes), abi::Status::Ok,
               "string to rune slice decodes UTF-8");
  expect(bytes.length == 8 && runes.length == 6, "byte and rune conversion lengths differ");
  abi::String roundtrip;
  expectStatus(runtime.runesToString(runes, roundtrip), abi::Status::Ok,
               "rune slice converts back to UTF-8");
  expectStatus(runtime.stringCompare(joined, roundtrip, comparison), abi::Status::Ok,
               "round-trip strings compare");
  expect(comparison == 0, "rune conversion round-trips");
  expectStatus(runtime.stringSlice(joined, 9, 9, sliced), abi::Status::Bounds,
               "out-of-range string slice fails explicitly");
  const abi::String invalid{nullptr, 1};
  comparison = 42;
  expectStatus(runtime.stringCompare(invalid, joined, comparison), abi::Status::InvalidArgument,
               "comparison rejects a non-empty null string shell");
  expect(comparison == 0, "failed string comparison initializes its output");
  expectStatus(runtime.stringToBytes(invalid, byte_type, bytes), abi::Status::InvalidArgument,
               "string-to-bytes rejects a non-empty null shell");
  expect(bytes.data == nullptr && bytes.length == 0 && bytes.capacity == 0,
         "failed string-to-bytes leaves a zero slice");
  expectStatus(runtime.stringToRunes(invalid, rune_type, runes), abi::Status::InvalidArgument,
               "string-to-runes rejects a non-empty null shell");
  expectStatus(runtime.stringSlice(invalid, 0, 1, sliced), abi::Status::InvalidArgument,
               "string slicing rejects a non-empty null shell before bounds logic");
  bool invalid_equal = true;
  expectStatus(runtime.equal(string_type, &invalid, &joined, invalid_equal),
               abi::Status::InvalidArgument, "string equality rejects a non-empty null shell");
  expect(!invalid_equal, "failed string equality initializes its output");
}

void chapter05() {
  Runtime runtime;
  abi::Slice slice;
  expectStatus(runtime.sliceMake(int_type, 2, 2, slice), abi::Status::Ok,
               "make slice establishes data/len/cap");
  auto *initial = static_cast<std::int64_t *>(slice.data);
  initial[0] = 10;
  initial[1] = 20;
  const std::int64_t appended[] = {30, 40, 50};
  abi::Slice grown;
  expectStatus(runtime.sliceAppend(int_type, slice, appended, 3, grown), abi::Status::Ok,
               "append grows backing storage");
  expect(grown.length == 5 && grown.capacity >= 5 &&
             static_cast<std::int64_t *>(grown.data)[4] == 50,
         "append preserves old and new elements");
  abi::Slice sub;
  expectStatus(runtime.sliceReslice(grown, 1, 4, 5, sizeof(std::int64_t), sub), abi::Status::Ok,
               "three-index reslice computes new shell");
  expect(sub.length == 3 && sub.capacity == 4 && static_cast<std::int64_t *>(sub.data)[0] == 20,
         "reslice advances data and bounds capacity");
  std::uintptr_t copied = 0;
  expectStatus(runtime.sliceCopy(int_type, sub, grown, copied), abi::Status::Ok,
               "slice copy accepts overlapping backing storage");
  expect(copied == 3, "slice copy returns min destination/source length");
  expectStatus(runtime.sliceMake(int_type, 3, 2, slice), abi::Status::Bounds,
               "make rejects len greater than cap");
  expectStatus(runtime.sliceReslice(grown, 0, grown.capacity + 1, grown.capacity + 1,
                                    sizeof(std::int64_t), sub),
               abi::Status::Bounds, "reslice rejects capacity overflow");
}

void chapter06() {
  Runtime runtime;
  const double positive_zero = 0.0;
  const double negative_zero = -0.0;
  bool equal = false;
  expectStatus(runtime.equal(float_type, &positive_zero, &negative_zero, equal), abi::Status::Ok,
               "float equality helper executes");
  expect(equal, "positive and negative zero compare equal");
  std::uint64_t left_hash = 0;
  std::uint64_t right_hash = 0;
  expectStatus(runtime.hash(float_type, &positive_zero, 7, left_hash), abi::Status::Ok,
               "float hash handles positive zero");
  expectStatus(runtime.hash(float_type, &negative_zero, 7, right_hash), abi::Status::Ok,
               "float hash handles negative zero");
  expect(left_hash == right_hash, "equal float zeros have equal hashes");
  const double nan = std::numeric_limits<double>::quiet_NaN();
  expectStatus(runtime.equal(float_type, &nan, &nan, equal), abi::Status::Ok,
               "NaN equality helper executes");
  expect(!equal, "NaN does not equal itself");
  const abi::TypeDescriptor unhashable = sliceType();
  abi::Slice nil;
  expectStatus(runtime.hash(unhashable, &nil, 0, left_hash), abi::Status::Unhashable,
               "slice is rejected as a map key");
}

void chapter07() {
  Runtime runtime;
  std::unique_ptr<Map> map;
  expectStatus(runtime.mapMake(pair_type, int_type, map), abi::Status::Ok,
               "map accepts struct key descriptor");
  for (std::int64_t index = 0; index < 100; ++index) {
    const Pair key{index, index * 2};
    const std::int64_t value = index * 3;
    expectStatus(runtime.mapAssign(map.get(), &key, &value), abi::Status::Ok,
                 "map assignment survives growth");
  }
  expect(runtime.mapLength(map.get()) == 100, "map length tracks inserted entries");
  lions::runtime::MapDiagnostics diagnostics;
  expectStatus(Runtime::mapDiagnostics(map.get(), diagnostics), abi::Status::Ok,
               "map diagnostics scan executes on demand");
  const bool diagnostics_exact = diagnostics.capacity == 256 &&
      diagnostics.grow_count == 5 && diagnostics.occupied_probe_count >= 100 &&
      diagnostics.maximum_probe_length >= 1;
  if (!diagnostics_exact) {
    std::cerr << "map diagnostics capacity=" << diagnostics.capacity
              << " grows=" << diagnostics.grow_count
              << " probes=" << diagnostics.occupied_probe_count
              << " max-probe=" << diagnostics.maximum_probe_length << '\n';
  }
  expect(diagnostics_exact,
         "map diagnostics report capacity, growth, and occupied probe shape");
  const Pair key{41, 82};
  std::int64_t value = 0;
  bool found = false;
  expectStatus(runtime.mapLookup(map.get(), &key, &value, found), abi::Status::Ok,
               "map lookup executes hash and equality");
  expect(found && value == 123, "map lookup returns stored value");
  expectStatus(runtime.mapDelete(map.get(), &key), abi::Status::Ok,
               "map delete leaves a valid tombstone path");
  expectStatus(runtime.mapLookup(map.get(), &key, &value, found), abi::Status::Ok,
               "deleted map key can be looked up");
  expect(!found && value == 0, "missing map lookup returns zero value");
  expectStatus(runtime.mapClear(map.get()), abi::Status::Ok, "map clear removes entries");
  expect(runtime.mapLength(map.get()) == 0, "cleared map has zero length");
  expectStatus(runtime.mapAssign(nullptr, &key, &value), abi::Status::NilMapAssignment,
               "assignment to nil map follows the error path");

  struct FloatKey final {
    double value = 0;
  };
  const abi::FieldDescriptor float_fields[] = {
      {"value", &float_type, offsetof(FloatKey, value), 0, 0},
  };
  abi::TypeDescriptor float_key_type;
  float_key_type.kind = abi::TypeKind::Struct;
  float_key_type.alignment = alignof(FloatKey);
  float_key_type.flags = abi::TypeComparable | abi::TypeRegularMemory;
  float_key_type.size = sizeof(FloatKey);
  float_key_type.type_hash = 0x7001;
  float_key_type.name = "book06.FloatKey";
  float_key_type.fields = float_fields;
  float_key_type.field_count = std::size(float_fields);
  float_key_type.hash = lions::runtime::hashAggregate;
  float_key_type.equal = lions::runtime::equalAggregate;
  std::unique_ptr<Map> float_map;
  expectStatus(runtime.mapMake(float_key_type, int_type, float_map), abi::Status::Ok,
               "map accepts an aggregate float key descriptor");
  const FloatKey positive_zero{0.0};
  const FloatKey negative_zero{-0.0};
  const std::int64_t zero_value = 71;
  expectStatus(runtime.mapAssign(float_map.get(), &positive_zero, &zero_value), abi::Status::Ok,
               "aggregate positive-zero key inserts");
  value = 0;
  found = false;
  expectStatus(runtime.mapLookup(float_map.get(), &negative_zero, &value, found), abi::Status::Ok,
               "aggregate negative-zero key lookup executes");
  expect(found && value == zero_value,
         "aggregate map keys preserve float positive/negative-zero equality");
  const FloatKey nan_key{std::numeric_limits<double>::quiet_NaN()};
  const std::int64_t nan_value = 73;
  expectStatus(runtime.mapAssign(float_map.get(), &nan_key, &nan_value), abi::Status::Ok,
               "aggregate NaN key inserts");
  value = 0;
  found = true;
  expectStatus(runtime.mapLookup(float_map.get(), &nan_key, &value, found), abi::Status::Ok,
               "aggregate NaN key lookup executes");
  expect(!found && value == 0, "aggregate map keys preserve NaN non-reflexive equality");
}

void chapter08() {
  Runtime runtime;
  std::unique_ptr<Map> map;
  expectStatus(runtime.mapMake(int_type, int_type, map), abi::Status::Ok,
               "iterator fixture map builds");
  for (std::int64_t index = 0; index < 8; ++index) {
    expectStatus(runtime.mapAssign(map.get(), &index, &index), abi::Status::Ok,
                 "iterator fixture inserts");
  }
  std::unique_ptr<MapIterator> iterator;
  expectStatus(runtime.mapIter(map.get(), iterator), abi::Status::Ok,
               "map iterator snapshots eligible keys");
  const std::int64_t deleted = 3;
  expectStatus(runtime.mapDelete(map.get(), &deleted), abi::Status::Ok,
               "delete during iteration is allowed");
  std::uintptr_t seen = 0;
  for (;;) {
    std::int64_t key = 0;
    std::int64_t value = 0;
    bool valid = false;
    expectStatus(runtime.mapIterNext(*iterator, &key, &value, valid), abi::Status::Ok,
                 "iterator step tolerates deleted snapshot keys");
    if (!valid) {
      break;
    }
    expect(key != deleted, "iterator omits an entry deleted before it is reached");
    ++seen;
  }
  expect(seen == 7, "iterator visits each remaining start-time entry once");

  abi::TypeDescriptor reentrant_type = int_type;
  reentrant_type.type_hash = 0x8001;
  reentrant_type.name = "book06.ReentrantKey";
  reentrant_type.hash = reentrantHash;
  std::unique_ptr<Map> guarded;
  expectStatus(runtime.mapMake(reentrant_type, int_type, guarded), abi::Status::Ok,
               "misuse-detection map builds");
  reentrant_runtime = &runtime;
  reentrant_map = guarded.get();
  reentrant_status = abi::Status::Ok;
  const std::int64_t key = 1;
  const std::int64_t value = 2;
  expectStatus(runtime.mapAssign(guarded.get(), &key, &value), abi::Status::Ok,
               "outer write completes after reentrant probe");
  expectStatus(reentrant_status, abi::Status::ConcurrentMapUse,
               "read during active map write is rejected");
  reentrant_runtime = nullptr;
  reentrant_map = nullptr;
}

void chapter09() {
  Runtime runtime;
  abi::EmptyInterface nil;
  void *typed_nil_value = nullptr;
  abi::TypeDescriptor pointer_type =
      regularType(abi::TypeKind::Pointer, sizeof(void *), alignof(void *), 0x9001, "*int",
                  abi::TypeDirectInterface);
  pointer_type.pointer_bytes = sizeof(void *);
  static const std::uint8_t bitmap[] = {1};
  pointer_type.pointer_bitmap = bitmap;
  pointer_type.pointer_bitmap_bytes = 1;
  abi::EmptyInterface typed_nil;
  expectStatus(runtime.interfaceBox(pointer_type, &typed_nil_value, typed_nil), abi::Status::Ok,
               "typed nil pointer boxes with a dynamic type");
  bool equal = false;
  expectStatus(runtime.interfaceEqual(nil, typed_nil, equal), abi::Status::Ok,
               "nil and typed nil interface equality executes");
  expect(!equal && typed_nil.type != nullptr && typed_nil.data == nullptr,
         "typed nil interface is not a nil interface");
  const std::int64_t value = 77;
  abi::EmptyInterface boxed;
  expectStatus(runtime.interfaceBox(int_type, &value, boxed), abi::Status::Ok,
               "direct scalar boxes into interface data word");
  std::int64_t unboxed = 0;
  bool ok = false;
  expectStatus(runtime.interfaceUnbox(boxed, int_type, &unboxed, &ok), abi::Status::Ok,
               "matching type assertion succeeds");
  expect(ok && unboxed == value, "assertion restores direct scalar bits");
  unboxed = 99;
  ok = true;
  expectStatus(runtime.interfaceUnbox(nil, int_type, &unboxed, &ok), abi::Status::Ok,
               "nil comma-ok assertion follows its normal edge");
  expect(!ok && unboxed == 0, "nil comma-ok assertion writes the target zero value");
  Pair failed_result{1, 2};
  ok = true;
  expectStatus(runtime.interfaceUnbox(boxed, pair_type, &failed_result, &ok), abi::Status::Ok,
               "mismatched comma-ok assertion follows its normal edge");
  expect(!ok && failed_result.left == 0 && failed_result.right == 0,
         "mismatched comma-ok assertion writes the target zero value");
  failed_result = {1, 2};
  expectStatus(runtime.interfaceUnbox(boxed, pair_type, &failed_result, nullptr),
               abi::Status::TypeAssertion,
               "single-result failed assertion returns the panic status");
  expect(failed_result.left == 0 && failed_result.right == 0,
         "panicking assertion also initializes its result storage");

  auto assertion = abi::makeOperationFrame<abi::InterfaceAssertFrame>(
      abi::RuntimeOperation::InterfaceAssert, &runtime);
  assertion.source = &boxed;
  assertion.target = &pair_type;
  assertion.result = &failed_result;
  assertion.ok = &ok;
  assertion.mode = abi::InterfaceAssertionMode::CommaOk;
  failed_result = {3, 4};
  ok = true;
  expectStatus(abi::invokeOperation(abi::RuntimeOperation::InterfaceAssert, &assertion),
               abi::Status::Ok, "comma-ok assertion mode crosses the operation-frame ABI");
  expect(!ok && failed_result.left == 0 && failed_result.right == 0,
         "operation-frame comma-ok assertion writes zero and false");
  assertion.mode = static_cast<abi::InterfaceAssertionMode>(2);
  expectStatus(abi::invokeOperation(abi::RuntimeOperation::InterfaceAssert, &assertion),
               abi::Status::InvalidOperationFrame,
               "unknown interface assertion mode is rejected by the frame consumer");
}

void chapter10() {
  Runtime runtime;
  const abi::TypeDescriptor concrete = counterType();
  const abi::TypeDescriptor interface_type = addInterfaceType();
  const std::int64_t counter = 40;
  abi::EmptyInterface boxed;
  expectStatus(runtime.interfaceBox(concrete, &counter, boxed), abi::Status::Ok,
               "concrete method receiver boxes");
  abi::Interface converted;
  expectStatus(runtime.interfaceConvert(boxed, interface_type, converted), abi::Status::Ok,
               "itab is constructed from stable method identity");
  const std::int64_t argument = 2;
  std::int64_t result = 0;
  expectStatus(runtime.interfaceInvoke(converted, 0, &argument, &result), abi::Status::Ok,
               "non-empty interface dispatch calls itab entry");
  expect(result == 42, "interface method receives direct receiver bits");
  abi::Interface cached;
  expectStatus(runtime.interfaceConvert(boxed, interface_type, cached), abi::Status::Ok,
               "second conversion hits itab cache");
  expect(cached.itab == converted.itab, "itab cache preserves identity");
  abi::TypeDescriptor missing = interface_type;
  const abi::MethodDescriptor requirement[] = {{0xbeef, "Missing", "book06", nullptr}};
  missing.type_hash = 0x3003;
  missing.name = "MissingInterface";
  missing.methods = requirement;
  expectStatus(runtime.interfaceConvert(boxed, missing, cached), abi::Status::MissingMethod,
               "missing interface method fails explicitly");
}

void chapter11() {
  Runtime runtime;
  AdderEnvironment environment{40};
  abi::Closure closure;
  expectStatus(runtime.makeClosure(closureAdd, &adder_environment_type, &environment, closure),
               abi::Status::Ok, "closure captures an owned environment copy");
  environment.captured = 100;
  const std::int64_t argument = 2;
  std::int64_t result = 0;
  expectStatus(runtime.invokeClosure(closure, &argument, &result), abi::Status::Ok,
               "function value performs an indirect call");
  expect(result == 42, "closure observes registration-time capture");
  expectStatus(runtime.invokeClosure({}, &argument, &result), abi::Status::InvalidArgument,
               "nil function value takes the failure path");
}

abi::Closure makeRecordingClosure(Runtime &runtime, std::vector<int> &trace, int value) {
  DeferEnvironment environment{&trace, value};
  abi::Closure closure;
  expectStatus(runtime.makeClosure(recordDefer, &defer_environment_type, &environment, closure),
               abi::Status::Ok, "defer fixture closure builds");
  return closure;
}

void chapter12() {
  Runtime runtime;
  std::unique_ptr<ExecutionContext> context = runtime.makeExecutionContext();
  std::vector<int> trace;
  expectStatus(runtime.registerDefer(*context, makeRecordingClosure(runtime, trace, 1)),
               abi::Status::Ok, "first defer registers");
  expectStatus(runtime.registerDefer(*context, makeRecordingClosure(runtime, trace, 2)),
               abi::Status::Ok, "second defer registers");
  expectStatus(runtime.runDefers(*context), abi::Status::Ok, "normal return runs linked defers");
  expect(trace == std::vector<int>({2, 1}), "linked defers execute in LIFO order");
}

void chapter13() {
  Runtime runtime;
  const std::int64_t panic_value = 42;
  abi::EmptyInterface payload;
  expectStatus(runtime.interfaceBox(int_type, &panic_value, payload), abi::Status::Ok,
               "panic payload boxes");
  std::unique_ptr<ExecutionContext> fatal_context = runtime.makeExecutionContext();
  expectStatus(runtime.beginPanic(*fatal_context, payload), abi::Status::Panic,
               "panic without defer/recover is fatal to the language frame");

  std::unique_ptr<ExecutionContext> recovered_context = runtime.makeExecutionContext();
  bool recovered = false;
  std::int64_t recovered_value = 0;
  RecoverEnvironment environment{&recovered, &recovered_value};
  abi::Closure recover_closure;
  expectStatus(
      runtime.makeClosure(recoverDefer, &recover_environment_type, &environment, recover_closure),
      abi::Status::Ok, "recover defer captures output locations");
  std::vector<int> cleanup_trace;
  expectStatus(
      runtime.registerDefer(*recovered_context, makeRecordingClosure(runtime, cleanup_trace, 1)),
      abi::Status::Ok, "cleanup defer registers before recover defer");
  expectStatus(runtime.registerDefer(*recovered_context, recover_closure), abi::Status::Ok,
               "recover defer registers");
  expectStatus(runtime.beginPanic(*recovered_context, payload), abi::Status::Ok,
               "direct deferred recover stops panic propagation");
  expect(recovered && recovered_value == 42, "recover observes the active panic payload");
  expect(cleanup_trace == std::vector<int>({1}),
         "defers registered before the recovering defer still execute");
  expectStatus(runtime.runDefers(*recovered_context), abi::Status::Ok,
               "recovered panic leaves no deferred cleanup behind");
  expect(cleanup_trace == std::vector<int>({1}),
         "remaining defer executes exactly once during panic recovery");

  std::unique_ptr<ExecutionContext> normal_context = runtime.makeExecutionContext();
  recovered = false;
  recovered_value = 0;
  expectStatus(runtime.registerDefer(*normal_context, recover_closure), abi::Status::Ok,
               "recover closure registers on a normal-return path");
  expectStatus(runtime.runDefers(*normal_context), abi::Status::Ok,
               "recover during a non-panicking deferred invocation returns nil");
  expect(!recovered && recovered_value == 0, "recover has no payload without an active panic");
}

void chapter14() {
  Runtime runtime;
  std::unique_ptr<ExecutionContext> context = runtime.makeExecutionContext();
  std::vector<int> trace;
  const abi::Closure slots[] = {makeRecordingClosure(runtime, trace, 1),
                                makeRecordingClosure(runtime, trace, 2),
                                makeRecordingClosure(runtime, trace, 3)};
  std::uint64_t bits = 0b111;
  expectStatus(runtime.runOpenDefers(*context, bits, slots, 3), abi::Status::Ok,
               "open-coded bitset executes populated slots");
  expect(bits == 0 && trace == std::vector<int>({3, 2, 1}),
         "open-coded defer is LIFO-equivalent to linked defer");
  bits = 0b1000;
  expectStatus(runtime.runOpenDefers(*context, bits, slots, 3), abi::Status::InvalidArgument,
               "open-coded metadata rejects bits beyond the slot table");
}

void chapter15() {
  Runtime runtime;
  const abi::FieldDescriptor fields[] = {{"left", &int_type, offsetof(Pair, left), 0, 0},
                                         {"right", &int_type, offsetof(Pair, right), 0, 0}};
  abi::TypeDescriptor reflected = pair_type;
  reflected.fields = fields;
  reflected.field_count = 2;
  reflected.methods = counter_methods;
  reflected.method_count = 1;
  const lions::runtime::ReflectionType view = runtime.reflectType(reflected);
  expect(view.name() == "book06.Pair" && view.kind() == abi::TypeKind::Struct &&
             view.size() == sizeof(Pair),
         "reflection exposes stable identity, kind, and size");
  expect(view.fieldCount() == 2 && view.field(1)->offset == offsetof(Pair, right),
         "reflection enumerates field metadata");
  expect(view.methodCount() == 1 && view.method(0)->identity == 0xadd1,
         "reflection enumerates method identity");
  AdderEnvironment environment{39};
  abi::Closure closure;
  expectStatus(runtime.makeClosure(closureAdd, &adder_environment_type, &environment, closure),
               abi::Status::Ok, "reflection call fixture builds");
  const std::int64_t argument = 3;
  std::int64_t result = 0;
  expectStatus(runtime.reflectCall(closure, &argument, &result), abi::Status::Ok,
               "reflection dynamic call uses canonical closure ABI");
  expect(result == 42, "reflection call returns the dynamic result");
}

void chapter16() {
  expect(sizeof(abi::String) == 16 && alignof(abi::String) == alignof(void *),
         "Sizeof and Alignof are target-native on x86-64");
  expect(offsetof(abi::Slice, length) == sizeof(void *) &&
             offsetof(abi::Slice, capacity) == 2 * sizeof(void *),
         "Offsetof matches the slice ABI shell");
  expect(offsetof(Pair, right) == sizeof(std::int64_t),
         "struct field offset follows target layout");
  std::uintptr_t bits = 0;
  void *pointer = reinterpret_cast<void *>(bits);
  bits = reinterpret_cast<std::uintptr_t>(pointer);
  expect(bits == 0, "pointer/uintptr round-trip preserves a live raw value");
}

void chapter17(const std::string &artifact_directory) {
  invalid_frame_rejections = 0;
  const auto expectFrameRejection = [](abi::Status actual, std::string_view message) {
    expectStatus(actual, abi::Status::InvalidOperationFrame, message);
    if (actual == abi::Status::InvalidOperationFrame) {
      ++invalid_frame_rejections;
    }
  };
  Runtime runtime;
  auto allocate =
      abi::makeOperationFrame<abi::AllocateFrame>(abi::RuntimeOperation::Allocate, &runtime);
  allocate.type = &pair_type;
  allocate.count = 1;
  void *object = nullptr;
  allocate.result = &object;
  expectStatus(abi::invokeOperation(abi::RuntimeOperation::Allocate, &allocate), abi::Status::Ok,
               "compiler-shaped allocate frame reaches runtime consumer");
  Pair source{20, 22};
  auto copy =
      abi::makeOperationFrame<abi::TypedCopyFrame>(abi::RuntimeOperation::TypedCopy, &runtime);
  copy.type = &pair_type;
  copy.destination = object;
  copy.source = &source;
  expectStatus(abi::invokeOperation(abi::RuntimeOperation::TypedCopy, &copy), abi::Status::Ok,
               "compiler-shaped typed-copy frame reaches runtime consumer");
  expect(static_cast<Pair *>(object)->left + static_cast<Pair *>(object)->right == 42,
         "operation frames preserve payload offsets");
  auto invalid = copy;
  invalid.header.frame_size -= 1;
  expectFrameRejection(abi::invokeOperation(abi::RuntimeOperation::TypedCopy, &invalid),
                       "wrong frame size is rejected before dereference");
  invalid = copy;
  ++invalid.header.helper_version;
  expectFrameRejection(abi::invokeOperation(abi::RuntimeOperation::TypedCopy, &invalid),
                       "wrong helper version is rejected before dereference");
  invalid = copy;
  invalid.header.operation = abi::RuntimeOperation::Allocate;
  expectFrameRejection(abi::invokeOperation(abi::RuntimeOperation::TypedCopy, &invalid),
                       "wrong operation ordinal is rejected before dereference");
  invalid = copy;
  invalid.header.reserved = 1;
  expectFrameRejection(abi::invokeOperation(abi::RuntimeOperation::TypedCopy, &invalid),
                       "non-zero reserved header is rejected before dereference");
  expectFrameRejection(abi::invokeOperation(abi::RuntimeOperation::TypedCopy, nullptr),
                       "null operation frame is rejected before dereference");
  expect(invalid_frame_rejections == 5,
         "chapter 17 records all five invalid-frame rejection classes");

  if (!artifact_directory.empty()) {
    const std::string path = artifact_directory + "/book06-runtime-abi.json";
    expect(writeRuntimeAbiReport(path), "runtime ABI report writes every v0 layout field");
  }
}

void runChapter(std::string_view chapter, const std::string &artifact_directory) {
  if (chapter == "00")
    chapter00();
  else if (chapter == "01")
    chapter01();
  else if (chapter == "02")
    chapter02();
  else if (chapter == "03")
    chapter03();
  else if (chapter == "04")
    chapter04();
  else if (chapter == "05")
    chapter05();
  else if (chapter == "06")
    chapter06();
  else if (chapter == "07")
    chapter07();
  else if (chapter == "08")
    chapter08();
  else if (chapter == "09")
    chapter09();
  else if (chapter == "10")
    chapter10();
  else if (chapter == "11")
    chapter11();
  else if (chapter == "12")
    chapter12();
  else if (chapter == "13")
    chapter13();
  else if (chapter == "14")
    chapter14();
  else if (chapter == "15")
    chapter15();
  else if (chapter == "16")
    chapter16();
  else if (chapter == "17")
    chapter17(artifact_directory);
  else {
    std::cerr << "unknown Book 6 chapter: " << chapter << '\n';
    ++failures;
  }
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 2 || argc > 3) {
    std::cerr << "usage: lions-book06-tests CHAPTER [ARTIFACT-DIRECTORY]\n";
    return 2;
  }
  const std::string artifact_directory = argc == 3 ? argv[2] : "";
  runChapter(argv[1], artifact_directory);
  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 6 object/runtime chapter " << argv[1];
  if (std::string_view(argv[1]) == "17") {
    std::cout << " invalid-frame-rejections=" << invalid_frame_rejections;
  }
  std::cout << '\n';
  return 0;
}
