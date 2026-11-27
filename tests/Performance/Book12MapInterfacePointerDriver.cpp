// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/OperationABI.h"

#include <array>
#include <cstdint>
#include <cstdio>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::Map;
using lions::runtime::Runtime;

extern "C" Map *makeInterfacePointerFirst(std::int64_t *)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMakeInterfacePointerFirst");
extern "C" Map *makeInterfacePointerPromoted(std::int64_t *)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMakeInterfacePointerPromoted");
extern "C" std::int64_t lookupInterfacePointer(Map *, std::int64_t *)
    asm("lions$book12$2Fcoverage$2Dmatrix$2ELookupInterfacePointer");
extern "C" std::int64_t lookupInterfaceScalar(Map *, std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2ELookupInterfaceScalar");
extern "C" std::int64_t deleteInterfacePointer(Map *, std::int64_t *)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EDeleteInterfacePointer");
extern "C" std::int64_t clearInterfacePointer(Map *)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EClearInterfacePointer");

abi::TypeDescriptor intType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Int;
  type.alignment = alignof(std::int64_t);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(std::int64_t);
  type.type_hash = UINT64_C(0xb012c001);
  type.name = "book12.production.pointer-target-int";
  return type;
}

void countFinalizer(void *, void *context) noexcept {
  if (context != nullptr)
    ++*static_cast<std::uint64_t *>(context);
}

bool reap(Runtime &runtime) {
  return runtime.collectStopTheWorld() == abi::Status::Ok &&
         runtime.runFinalizers() == abi::Status::Ok &&
         runtime.collectStopTheWorld() == abi::Status::Ok;
}

} // namespace

int main() {
  Runtime &runtime = abi::defaultRuntime();
  if (!reap(runtime))
    return 1;
  const std::uint64_t baseline_live = runtime.allocationStats().live_bytes;
  std::array<void *, 2> roots{};
  const std::array<std::uint8_t, 2> bitmap{1, 1};
  const abi::RootRange root_range{
      roots.data(), sizeof(roots), bitmap.data(), bitmap.size()};
  abi::ModuleDescriptor module;
  module.module_name = "book12.m02-interface-pointer-production";
  module.roots = &root_range;
  module.root_count = 1;
  if (runtime.registerModule(module) != abi::Status::Ok)
    return 2;

  const abi::TypeDescriptor int_type = intType();
  std::uint64_t finalizer_calls = 0;
  void *first_target = nullptr;
  if (runtime.allocate(int_type, 1, first_target) != abi::Status::Ok ||
      first_target == nullptr ||
      runtime.setFinalizer(first_target, countFinalizer, &finalizer_calls) != abi::Status::Ok)
    return 3;
  *static_cast<std::int64_t *>(first_target) = 101;
  auto *first = makeInterfacePointerFirst(static_cast<std::int64_t *>(first_target));
  roots[0] = first;
  if (first == nullptr || runtime.collectStopTheWorld() != abi::Status::Ok ||
      finalizer_calls != 0 ||
      lookupInterfacePointer(first, static_cast<std::int64_t *>(first_target)) != 1061)
    return 4;
  if (deleteInterfacePointer(first, static_cast<std::int64_t *>(first_target)) != 0 ||
      !reap(runtime) || finalizer_calls != 1)
    return 5;

  void *promoted_target = nullptr;
  if (runtime.allocate(int_type, 1, promoted_target) != abi::Status::Ok ||
      promoted_target == nullptr ||
      runtime.setFinalizer(promoted_target, countFinalizer, &finalizer_calls) != abi::Status::Ok)
    return 6;
  *static_cast<std::int64_t *>(promoted_target) = 211;
  auto *promoted = makeInterfacePointerPromoted(static_cast<std::int64_t *>(promoted_target));
  roots[1] = promoted;
  if (promoted == nullptr || runtime.collectStopTheWorld() != abi::Status::Ok ||
      finalizer_calls != 1 ||
      lookupInterfacePointer(promoted, static_cast<std::int64_t *>(promoted_target)) != 2182 ||
      lookupInterfaceScalar(promoted, 17) != 1732)
    return 7;
  if (clearInterfacePointer(promoted) != 0 || !reap(runtime) || finalizer_calls != 2)
    return 8;

  roots = {};
  if (!reap(runtime) || runtime.allocationStats().live_bytes != baseline_live)
    return 9;
  std::printf("PASS Book 12 M02 interface pointer production: first=1061 promoted=2182 "
              "scalar=1732 finalizers=2 roots=0 live=%llu\n",
              static_cast<unsigned long long>(baseline_live));
  return 0;
}
