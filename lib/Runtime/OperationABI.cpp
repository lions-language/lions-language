// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/OperationABI.h"

#include <memory>

namespace lions::runtime::abi {
namespace {

template <typename Frame> Frame *checkedFrame(RuntimeOperation operation, void *raw) noexcept {
  if (raw == nullptr) {
    return nullptr;
  }
  auto *frame = static_cast<Frame *>(raw);
  if (frame->header.helper_version != helper_abi_version ||
      frame->header.frame_size != sizeof(Frame) || frame->header.operation != operation ||
      frame->header.reserved != 0) {
    return nullptr;
  }
  return frame;
}

Runtime &frameRuntime(const OperationFrameHeader &header) noexcept {
  return header.runtime == nullptr ? defaultRuntime() : *header.runtime;
}

} // namespace

Runtime &defaultRuntime() {
  static Runtime runtime;
  return runtime;
}

Status invokeOperation(RuntimeOperation operation, void *raw) noexcept {
  switch (operation) {
  case RuntimeOperation::Allocate: {
    AllocateFrame *frame = checkedFrame<AllocateFrame>(operation, raw);
    if (frame == nullptr || frame->type == nullptr || frame->result == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).allocate(*frame->type, frame->count, *frame->result);
  }
  case RuntimeOperation::TypedCopy: {
    TypedCopyFrame *frame = checkedFrame<TypedCopyFrame>(operation, raw);
    if (frame == nullptr || frame->type == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).typedCopy(*frame->type, frame->destination, frame->source);
  }
  case RuntimeOperation::MapLookup: {
    MapLookupFrame *frame = checkedFrame<MapLookupFrame>(operation, raw);
    if (frame == nullptr || frame->found == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header)
        .mapLookup(frame->map, frame->key, frame->value, *frame->found);
  }
  case RuntimeOperation::MapInsert: {
    MapInsertFrame *frame = checkedFrame<MapInsertFrame>(operation, raw);
    if (frame == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).mapAssign(frame->map, frame->key, frame->value);
  }
  case RuntimeOperation::MapIter: {
    MapIterFrame *frame = checkedFrame<MapIterFrame>(operation, raw);
    if (frame == nullptr || frame->iterator == nullptr || frame->valid == nullptr) {
      return Status::InvalidOperationFrame;
    }
    Runtime &runtime = frameRuntime(frame->header);
    if (*frame->iterator == nullptr) {
      std::unique_ptr<MapIterator> iterator;
      const Status status = runtime.mapIter(frame->map, iterator);
      if (status != Status::Ok) {
        return status;
      }
      *frame->iterator = iterator.release();
    }
    if (*frame->iterator == nullptr) {
      *frame->valid = false;
      return Status::Ok;
    }
    return runtime.mapIterNext(**frame->iterator, frame->key, frame->value, *frame->valid);
  }
  case RuntimeOperation::InterfaceBox: {
    InterfaceBoxFrame *frame = checkedFrame<InterfaceBoxFrame>(operation, raw);
    if (frame == nullptr || frame->type == nullptr || frame->result == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).interfaceBox(*frame->type, frame->source, *frame->result);
  }
  case RuntimeOperation::InterfaceAssert: {
    InterfaceAssertFrame *frame = checkedFrame<InterfaceAssertFrame>(operation, raw);
    if (frame == nullptr || frame->source == nullptr || frame->target == nullptr) {
      return Status::InvalidOperationFrame;
    }
    if ((frame->mode == InterfaceAssertionMode::CommaOk && frame->ok == nullptr) ||
        (frame->mode == InterfaceAssertionMode::Panicking && frame->ok != nullptr) ||
        (frame->mode != InterfaceAssertionMode::CommaOk &&
         frame->mode != InterfaceAssertionMode::Panicking)) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header)
        .interfaceUnbox(*frame->source, *frame->target, frame->result,
                        frame->mode == InterfaceAssertionMode::CommaOk ? frame->ok : nullptr);
  }
  case RuntimeOperation::MakeClosure: {
    MakeClosureFrame *frame = checkedFrame<MakeClosureFrame>(operation, raw);
    if (frame == nullptr || frame->result == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header)
        .makeClosure(frame->code, frame->environment_type, frame->environment, *frame->result);
  }
  case RuntimeOperation::IndirectCall: {
    IndirectCallFrame *frame = checkedFrame<IndirectCallFrame>(operation, raw);
    if (frame == nullptr || frame->closure == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header)
        .invokeClosure(*frame->closure, frame->arguments, frame->result);
  }
  case RuntimeOperation::RegisterDefer: {
    RegisterDeferFrame *frame = checkedFrame<RegisterDeferFrame>(operation, raw);
    if (frame == nullptr || frame->context == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).registerDefer(*frame->context, frame->closure);
  }
  case RuntimeOperation::RunDefers: {
    RunDefersFrame *frame = checkedFrame<RunDefersFrame>(operation, raw);
    if (frame == nullptr || frame->context == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).runDefers(*frame->context);
  }
  case RuntimeOperation::BeginPanic: {
    BeginPanicFrame *frame = checkedFrame<BeginPanicFrame>(operation, raw);
    if (frame == nullptr || frame->context == nullptr) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).beginPanic(*frame->context, frame->payload);
  }
  case RuntimeOperation::Recover: {
    RecoverFrame *frame = checkedFrame<RecoverFrame>(operation, raw);
    if (frame == nullptr || frame->invocation == nullptr || frame->payload == nullptr ||
        frame->invocation_version != 0) {
      return Status::InvalidOperationFrame;
    }
    return frameRuntime(frame->header).recover(*frame->invocation, *frame->payload);
  }
  case RuntimeOperation::SafepointPoll: {
    OpaqueFrame *frame = checkedFrame<OpaqueFrame>(operation, raw);
    return frame == nullptr ? Status::InvalidOperationFrame : Status::Ok;
  }
  case RuntimeOperation::Spawn:
  case RuntimeOperation::ChannelSend:
  case RuntimeOperation::ChannelReceive:
  case RuntimeOperation::ChannelClose:
  case RuntimeOperation::Select:
  case RuntimeOperation::ForeignCall:
  case RuntimeOperation::RangeNext:
    return Status::InvalidOperationFrame;
  }
  return Status::InvalidOperationFrame;
}

} // namespace lions::runtime::abi

extern "C" std::int32_t lions_rt_v0_allocate(void *frame) noexcept __asm__("lions.rt.v0.allocate");
extern "C" void lions_rt_v0_typed_copy(void *frame) noexcept __asm__("lions.rt.v0.typed_copy");
extern "C" std::int32_t lions_rt_v0_map_lookup(void *frame) noexcept
    __asm__("lions.rt.v0.map_lookup");
extern "C" std::int32_t lions_rt_v0_map_insert(void *frame) noexcept
    __asm__("lions.rt.v0.map_insert");
extern "C" std::int32_t lions_rt_v0_map_iter(void *frame) noexcept __asm__("lions.rt.v0.map_iter");
extern "C" std::int32_t lions_rt_v0_interface_box(void *frame) noexcept
    __asm__("lions.rt.v0.interface_box");
extern "C" std::int32_t lions_rt_v0_interface_assert(void *frame) noexcept
    __asm__("lions.rt.v0.interface_assert");
extern "C" std::int32_t lions_rt_v0_make_closure(void *frame) noexcept
    __asm__("lions.rt.v0.make_closure");
extern "C" std::int32_t lions_rt_v0_indirect_call(void *frame) noexcept
    __asm__("lions.rt.v0.indirect_call");
extern "C" std::int32_t lions_rt_v0_register_defer(void *frame) noexcept
    __asm__("lions.rt.v0.register_defer");
extern "C" std::int32_t lions_rt_v0_run_defers(void *frame) noexcept
    __asm__("lions.rt.v0.run_defers");
extern "C" std::int32_t lions_rt_v0_begin_panic(void *frame) noexcept
    __asm__("lions.rt.v0.begin_panic");
extern "C" void lions_rt_v0_recover(void *frame) noexcept __asm__("lions.rt.v0.recover");
extern "C" void lions_rt_v0_safepoint_poll(void *frame) noexcept
    __asm__("lions.rt.v0.safepoint_poll");
extern "C" std::int32_t lions_rt_v0_spawn(void *frame) noexcept __asm__("lions.rt.v0.spawn");
extern "C" std::int32_t lions_rt_v0_channel_send(void *frame) noexcept
    __asm__("lions.rt.v0.channel_send");
extern "C" std::int32_t lions_rt_v0_channel_receive(void *frame) noexcept
    __asm__("lions.rt.v0.channel_receive");
extern "C" std::int32_t lions_rt_v0_channel_close(void *frame) noexcept
    __asm__("lions.rt.v0.channel_close");
extern "C" std::int32_t lions_rt_v0_select(void *frame) noexcept __asm__("lions.rt.v0.select");
extern "C" std::int32_t lions_rt_v0_foreign_call(void *frame) noexcept
    __asm__("lions.rt.v0.foreign_call");
extern "C" std::int32_t lions_rt_v0_range_next(void *frame) noexcept
    __asm__("lions.rt.v0.range_next");

extern "C" std::int32_t lions_rt_v0_allocate(void *frame) noexcept {
  return static_cast<std::int32_t>(
      lions::runtime::abi::invokeOperation(lions::runtime::abi::RuntimeOperation::Allocate, frame));
}
extern "C" void lions_rt_v0_typed_copy(void *frame) noexcept {
  static_cast<void>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::TypedCopy, frame));
}
extern "C" std::int32_t lions_rt_v0_map_lookup(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::MapLookup, frame));
}
extern "C" std::int32_t lions_rt_v0_map_insert(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::MapInsert, frame));
}
extern "C" std::int32_t lions_rt_v0_map_iter(void *frame) noexcept {
  return static_cast<std::int32_t>(
      lions::runtime::abi::invokeOperation(lions::runtime::abi::RuntimeOperation::MapIter, frame));
}
extern "C" std::int32_t lions_rt_v0_interface_box(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::InterfaceBox, frame));
}
extern "C" std::int32_t lions_rt_v0_interface_assert(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::InterfaceAssert, frame));
}
extern "C" std::int32_t lions_rt_v0_make_closure(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::MakeClosure, frame));
}
extern "C" std::int32_t lions_rt_v0_indirect_call(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::IndirectCall, frame));
}
extern "C" std::int32_t lions_rt_v0_register_defer(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::RegisterDefer, frame));
}
extern "C" std::int32_t lions_rt_v0_run_defers(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::RunDefers, frame));
}
extern "C" std::int32_t lions_rt_v0_begin_panic(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::BeginPanic, frame));
}
extern "C" void lions_rt_v0_recover(void *frame) noexcept {
  static_cast<void>(
      lions::runtime::abi::invokeOperation(lions::runtime::abi::RuntimeOperation::Recover, frame));
}
extern "C" void lions_rt_v0_safepoint_poll(void *frame) noexcept {
  static_cast<void>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::SafepointPoll, frame));
}
extern "C" std::int32_t lions_rt_v0_spawn(void *frame) noexcept {
  return static_cast<std::int32_t>(
      lions::runtime::abi::invokeOperation(lions::runtime::abi::RuntimeOperation::Spawn, frame));
}
extern "C" std::int32_t lions_rt_v0_channel_send(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::ChannelSend, frame));
}
extern "C" std::int32_t lions_rt_v0_channel_receive(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::ChannelReceive, frame));
}
extern "C" std::int32_t lions_rt_v0_channel_close(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::ChannelClose, frame));
}
extern "C" std::int32_t lions_rt_v0_select(void *frame) noexcept {
  return static_cast<std::int32_t>(
      lions::runtime::abi::invokeOperation(lions::runtime::abi::RuntimeOperation::Select, frame));
}
extern "C" std::int32_t lions_rt_v0_foreign_call(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::ForeignCall, frame));
}
extern "C" std::int32_t lions_rt_v0_range_next(void *frame) noexcept {
  return static_cast<std::int32_t>(lions::runtime::abi::invokeOperation(
      lions::runtime::abi::RuntimeOperation::RangeNext, frame));
}
