// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/OperationABI.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::Runtime;

struct Node final {
  std::int64_t token = 0;
};

extern "C" std::int64_t
pointerSliceStore(Node **, std::int64_t, std::int64_t,
                  Node *) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2PointerSliceStore");
extern "C" std::int64_t
pointerSliceCopy(Node **, std::int64_t,
                 std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2PointerSliceCopy");
extern "C" std::int64_t
pointerSliceClear(Node **, std::int64_t,
                  std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2PointerSliceClear");

abi::TypeDescriptor nodeType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Node);
  type.flags = abi::TypeRegularMemory;
  type.size = sizeof(Node);
  type.type_hash = UINT64_C(0xb012d201);
  type.name = "book12.v2.pointer-slice-node";
  return type;
}

abi::TypeDescriptor pointerType() {
  static constexpr std::uint8_t bitmap = 1;
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Pointer;
  type.alignment = alignof(Node *);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(Node *);
  type.pointer_bytes = sizeof(Node *);
  type.pointer_bitmap = &bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0xb012d202);
  type.name = "book12.v2.pointer-slice-node-pointer";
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

bool drainConcurrent(Runtime &runtime) {
  for (std::size_t step = 0; step < 1U << 20U; ++step) {
    std::uint64_t processed = 0;
    if (runtime.markConcurrent(256, processed) != abi::Status::Ok)
      return false;
    if (processed == 0)
      return true;
  }
  return false;
}

bool finishConcurrent(Runtime &runtime) {
  return drainConcurrent(runtime) && runtime.finishConcurrentMark() == abi::Status::Ok;
}

Node *allocateNode(Runtime &runtime, const abi::TypeDescriptor &nodeType, std::int64_t token) {
  void *storage = nullptr;
  if (runtime.allocate(nodeType, 1, storage) != abi::Status::Ok || storage == nullptr)
    return nullptr;
  auto *node = static_cast<Node *>(storage);
  node->token = token;
  return node;
}

bool makeFixture(Runtime &runtime, const abi::TypeDescriptor &nodeType,
                 const abi::TypeDescriptor &pointerType, abi::Slice &slice) {
  if (runtime.sliceMake(pointerType, 4, 4, slice) != abi::Status::Ok)
    return false;
  auto **slots = static_cast<Node **>(slice.data);
  for (std::int64_t index = 0; index < 4; ++index) {
    Node *node = allocateNode(runtime, nodeType, index + 1);
    if (node == nullptr || runtime.typedCopy(pointerType, slots + index, &node) != abi::Status::Ok)
      return false;
  }
  return true;
}

} // namespace

int main(int argc, char **) {
  if (argc != 1)
    return 2;

  Runtime &runtime = abi::defaultRuntime();
  if (!reap(runtime))
    return 3;
  const std::uint64_t baselineLive = runtime.allocationStats().live_bytes;
  const abi::TypeDescriptor node = nodeType();
  const abi::TypeDescriptor pointer = pointerType();
  void *roots[] = {nullptr};
  const std::uint8_t bitmap[] = {1};
  const abi::RootRange rootRange{roots, sizeof(roots), bitmap, 1};
  abi::ModuleDescriptor module;
  module.module_name = "book12.v2-pointer-slice-production";
  module.roots = &rootRange;
  module.root_count = 1;
  if (runtime.registerModule(module) != abi::Status::Ok)
    return 4;

  std::uint64_t replacementFinalizers = 0;
  abi::Slice slice;
  if (!makeFixture(runtime, node, pointer, slice))
    return 5;
  roots[0] = slice.data;
  Node *replacement = allocateNode(runtime, node, 99);
  if (replacement == nullptr ||
      runtime.setFinalizer(replacement, countFinalizer, &replacementFinalizers) != abi::Status::Ok)
    return 6;
  if (runtime.beginConcurrentMark() != abi::Status::Ok || !drainConcurrent(runtime))
    return 6;
  const std::int64_t stored =
      pointerSliceStore(static_cast<Node **>(slice.data), 4, 4, replacement);
  if (!finishConcurrent(runtime) || runtime.runFinalizers() != abi::Status::Ok || stored != 1094 ||
      replacementFinalizers != 0 || static_cast<Node **>(slice.data)[1] != replacement) {
    std::fprintf(stderr, "pointer slice store failure: result=%lld finalizers=%llu exact=%d\n",
                 static_cast<long long>(stored),
                 static_cast<unsigned long long>(replacementFinalizers),
                 static_cast<Node **>(slice.data)[1] == replacement ? 1 : 0);
    return 6;
  }
  roots[0] = nullptr;
  if (!reap(runtime) || replacementFinalizers != 1 ||
      runtime.allocationStats().live_bytes != baselineLive)
    return 7;

  if (!makeFixture(runtime, node, pointer, slice))
    return 8;
  roots[0] = slice.data;
  if (runtime.beginConcurrentMark() != abi::Status::Ok ||
      pointerSliceCopy(static_cast<Node **>(slice.data), 4, 4) != 116 ||
      !finishConcurrent(runtime)) {
    return 9;
  }
  auto **copied = static_cast<Node **>(slice.data);
  if (copied[0] == nullptr || copied[1] != copied[0] || copied[2] == nullptr ||
      copied[3] == nullptr || copied[0]->token != 1 || copied[2]->token != 2 ||
      copied[3]->token != 3)
    return 10;
  roots[0] = nullptr;
  if (!reap(runtime) || runtime.allocationStats().live_bytes != baselineLive)
    return 11;

  if (!makeFixture(runtime, node, pointer, slice))
    return 12;
  roots[0] = slice.data;
  if (runtime.beginConcurrentMark() != abi::Status::Ok ||
      pointerSliceClear(static_cast<Node **>(slice.data), 4, 4) != 54 || !finishConcurrent(runtime))
    return 13;
  auto **cleared = static_cast<Node **>(slice.data);
  if (cleared[0] == nullptr || cleared[1] != nullptr || cleared[2] != nullptr ||
      cleared[3] == nullptr || cleared[0]->token != 1 || cleared[3]->token != 4)
    return 14;
  roots[0] = nullptr;
  if (!reap(runtime) || runtime.allocationStats().live_bytes != baselineLive)
    return 15;

  std::printf("PASS Book 12 v2 pointer slice production: store=1094 copy=116 clear=54 "
              "replacement-finalizers=1 roots=0 live=%llu\n",
              static_cast<unsigned long long>(baselineLive));
  return 0;
}
