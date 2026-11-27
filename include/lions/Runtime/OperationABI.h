// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_OPERATION_ABI_H
#define LIONS_RUNTIME_OPERATION_ABI_H

#include "lions/Runtime/Core.h"

#include <cstdint>

namespace lions::runtime::abi {

enum class RuntimeOperation : std::uint32_t {
  Allocate = 0,
  TypedCopy = 1,
  MapLookup = 2,
  MapInsert = 3,
  MapIter = 4,
  InterfaceBox = 5,
  InterfaceAssert = 6,
  MakeClosure = 7,
  IndirectCall = 8,
  RegisterDefer = 9,
  RunDefers = 10,
  BeginPanic = 11,
  Recover = 12,
  Spawn = 13,
  ChannelSend = 14,
  ChannelReceive = 15,
  ChannelClose = 16,
  Select = 17,
  SafepointPoll = 18,
  ForeignCall = 19,
  RangeNext = 20,
};

enum class InterfaceAssertionMode : std::uint32_t {
  Panicking = 0,
  CommaOk = 1,
};

struct OperationFrameHeader final {
  std::uint32_t helper_version = helper_abi_version;
  std::uint32_t frame_size = 0;
  RuntimeOperation operation = RuntimeOperation::SafepointPoll;
  std::uint32_t reserved = 0;
  Runtime *runtime = nullptr;
};

struct AllocateFrame final {
  OperationFrameHeader header;
  const TypeDescriptor *type = nullptr;
  std::uintptr_t count = 0;
  void **result = nullptr;
};

struct TypedCopyFrame final {
  OperationFrameHeader header;
  const TypeDescriptor *type = nullptr;
  void *destination = nullptr;
  const void *source = nullptr;
};

struct MapLookupFrame final {
  OperationFrameHeader header;
  Map *map = nullptr;
  const void *key = nullptr;
  void *value = nullptr;
  bool *found = nullptr;
};

struct MapInsertFrame final {
  OperationFrameHeader header;
  Map *map = nullptr;
  const void *key = nullptr;
  const void *value = nullptr;
};

struct MapIterFrame final {
  OperationFrameHeader header;
  Map *map = nullptr;
  MapIterator **iterator = nullptr;
  void *key = nullptr;
  void *value = nullptr;
  bool *valid = nullptr;
};

struct InterfaceBoxFrame final {
  OperationFrameHeader header;
  const TypeDescriptor *type = nullptr;
  const void *source = nullptr;
  EmptyInterface *result = nullptr;
};

struct InterfaceAssertFrame final {
  OperationFrameHeader header;
  const EmptyInterface *source = nullptr;
  const TypeDescriptor *target = nullptr;
  void *result = nullptr;
  bool *ok = nullptr;
  InterfaceAssertionMode mode = InterfaceAssertionMode::Panicking;
};

struct MakeClosureFrame final {
  OperationFrameHeader header;
  ClosureFunction code = nullptr;
  const TypeDescriptor *environment_type = nullptr;
  const void *environment = nullptr;
  Closure *result = nullptr;
};

struct IndirectCallFrame final {
  OperationFrameHeader header;
  const Closure *closure = nullptr;
  const void *arguments = nullptr;
  void *result = nullptr;
};

struct RegisterDeferFrame final {
  OperationFrameHeader header;
  ExecutionContext *context = nullptr;
  Closure closure;
};

struct RunDefersFrame final {
  OperationFrameHeader header;
  ExecutionContext *context = nullptr;
};

struct BeginPanicFrame final {
  OperationFrameHeader header;
  ExecutionContext *context = nullptr;
  EmptyInterface payload;
};

struct RecoverFrame final {
  OperationFrameHeader header;
  const DeferInvocation *invocation = nullptr;
  EmptyInterface *payload = nullptr;
  std::uint64_t invocation_version = 0;
};

struct OpaqueFrame final {
  OperationFrameHeader header;
  void *payload = nullptr;
};

template <typename Frame>
[[nodiscard]] Frame makeOperationFrame(RuntimeOperation operation,
                                       Runtime *runtime = nullptr) noexcept {
  Frame frame{};
  frame.header.helper_version = helper_abi_version;
  frame.header.frame_size = sizeof(Frame);
  frame.header.operation = operation;
  frame.header.runtime = runtime;
  return frame;
}

[[nodiscard]] Runtime &defaultRuntime();
[[nodiscard]] Status invokeOperation(RuntimeOperation operation, void *frame) noexcept;

} // namespace lions::runtime::abi

#endif
