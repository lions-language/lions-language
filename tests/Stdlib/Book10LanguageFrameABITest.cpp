// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/LanguageFrameABI.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace abi = lions::runtime::abi;
namespace frameabi = lions::runtime::frameabi;

int failures = 0;
int rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expectRejected(std::int32_t status, std::string_view message) {
  const bool correct = status == static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  expect(correct, message);
  if (correct)
    ++rejected;
}

struct DeferredAction final {
  std::uint64_t *trace = nullptr;
  std::uint64_t digit = 0;
  bool recover = false;
  const abi::TypeDescriptor *payload_type = nullptr;
  void *payload_data = nullptr;
  bool require_non_nil_payload = false;
};

abi::Status deferred(lions::runtime::Runtime &runtime, void *environment,
                     const void *arguments, void *) noexcept {
  auto *action = static_cast<DeferredAction *>(environment);
  if (action == nullptr || action->trace == nullptr)
    return abi::Status::InvalidArgument;
  if (!action->recover) {
    *action->trace = *action->trace * 10 + action->digit;
    return abi::Status::Ok;
  }
  if (arguments == nullptr)
    return abi::Status::InvalidArgument;
  abi::EmptyInterface payload;
  const abi::Status status = runtime.recover(
      *static_cast<const lions::runtime::DeferInvocation *>(arguments), payload);
  const bool payload_matches =
      action->require_non_nil_payload
          ? payload.type != nullptr && payload.data != nullptr
          : payload.type == action->payload_type && payload.data == action->payload_data;
  if (status != abi::Status::Recovered || !payload_matches)
    return abi::Status::InvalidArgument;
  return status;
}

abi::Closure closure(DeferredAction &action) { return abi::Closure{deferred, &action}; }

std::int32_t enter(lions::runtime::Runtime &runtime,
                   lions::runtime::ExecutionContext &context, std::uint64_t &token) {
  auto frame = frameabi::makeFrame<frameabi::EnterFrameV1>(&runtime);
  frame.header.context = &context;
  frame.token = &token;
  return lions_rt_v1_enter_language_frame(&frame);
}

std::int32_t tokenCall(lions::runtime::Runtime &runtime,
                       lions::runtime::ExecutionContext &context, std::uint64_t token,
                       bool leave) {
  auto frame = frameabi::makeFrame<frameabi::TokenFrameV1>(&runtime);
  frame.header.context = &context;
  frame.token = token;
  return leave ? lions_rt_v1_leave_language_frame(&frame)
               : lions_rt_v1_run_frame_defers(&frame);
}

std::int32_t registerDefer(lions::runtime::Runtime &runtime,
                           lions::runtime::ExecutionContext &context, std::uint64_t token,
                           abi::Closure deferred_closure) {
  auto frame = frameabi::makeFrame<frameabi::RegisterDeferFrameV1>(&runtime);
  frame.header.context = &context;
  frame.token = token;
  frame.closure = deferred_closure;
  return lions_rt_v1_register_frame_defer(&frame);
}

std::int32_t checkpoint(lions::runtime::Runtime &runtime,
                        lions::runtime::ExecutionContext &context, std::uint64_t token,
                        lions::runtime::LanguageFrameDisposition &disposition) {
  auto frame = frameabi::makeFrame<frameabi::CheckpointFrameV1>(&runtime);
  frame.header.context = &context;
  frame.token = token;
  frame.disposition = &disposition;
  return lions_rt_v1_language_frame_checkpoint(&frame);
}

} // namespace

int main() {
  expect(sizeof(frameabi::HeaderV1) == 32 && sizeof(frameabi::EnterFrameV1) == 40 &&
             sizeof(frameabi::TokenFrameV1) == 40 &&
             sizeof(frameabi::RegisterDeferFrameV1) == 56 &&
             sizeof(frameabi::BeginPanicFrameV1) == 64 &&
             sizeof(frameabi::CheckpointFrameV1) == 48 &&
             offsetof(frameabi::HeaderV1, context) == 16 &&
             offsetof(frameabi::RegisterDeferFrameV1, closure) == 40 &&
             offsetof(frameabi::BeginPanicFrameV1, payload) == 40 &&
             offsetof(frameabi::BeginPanicFrameV1, recovery_owner) == 56,
         "language-frame provider ABI v1 layouts are frozen");
  expect(&lions_rt_v1_enter_language_frame != nullptr &&
             &lions_rt_v1_leave_language_frame != nullptr &&
             &lions_rt_v1_register_frame_defer != nullptr &&
             &lions_rt_v1_run_frame_defers != nullptr &&
             &lions_rt_v1_begin_frame_panic != nullptr &&
             &lions_rt_v1_language_frame_checkpoint != nullptr,
         "Runtime exports all six language-frame provider v1 symbols");

  lions::runtime::Runtime runtime;
  auto context = runtime.makeExecutionContext();
  const auto ok = static_cast<std::int32_t>(abi::Status::Ok);

  std::uint64_t normal_trace = 0;
  DeferredAction outer_normal{&normal_trace, 1};
  DeferredAction inner_normal{&normal_trace, 2};
  std::uint64_t outer = 0;
  std::uint64_t inner = 0;
  expect(enter(runtime, *context, outer) == ok && outer != 0 &&
             registerDefer(runtime, *context, outer, closure(outer_normal)) == ok &&
             enter(runtime, *context, inner) == ok && inner != 0 && inner != outer &&
             registerDefer(runtime, *context, inner, closure(inner_normal)) == ok,
         "nested normal language frames register distinct owner-bound defers");
  expect(tokenCall(runtime, *context, inner, false) == ok && normal_trace == 2 &&
             tokenCall(runtime, *context, inner, true) == ok && normal_trace == 2,
         "normal inner return runs only the inner frame defer chain");
  lions::runtime::LanguageFrameDisposition disposition =
      lions::runtime::LanguageFrameDisposition::Unwind;
  expect(checkpoint(runtime, *context, outer, disposition) == ok &&
             disposition == lions::runtime::LanguageFrameDisposition::Continue &&
             tokenCall(runtime, *context, outer, false) == ok && normal_trace == 21 &&
             tokenCall(runtime, *context, outer, true) == ok,
         "caller defer remains pending until its own normal return");

  abi::TypeDescriptor payload_type;
  payload_type.kind = abi::TypeKind::Int;
  std::uint64_t payload_value = 42;
  std::uint64_t panic_trace = 0;
  DeferredAction outer_record{&panic_trace, 1};
  DeferredAction outer_recover{&panic_trace, 0, true, &payload_type, &payload_value};
  DeferredAction middle_record{&panic_trace, 2};
  DeferredAction inner_record{&panic_trace, 3};
  std::uint64_t middle = 0;
  expect(enter(runtime, *context, outer) == ok &&
             registerDefer(runtime, *context, outer, closure(outer_record)) == ok &&
             registerDefer(runtime, *context, outer, closure(outer_recover)) == ok &&
             enter(runtime, *context, middle) == ok &&
             registerDefer(runtime, *context, middle, closure(middle_record)) == ok &&
             enter(runtime, *context, inner) == ok &&
             registerDefer(runtime, *context, inner, closure(inner_record)) == ok,
         "three language frames publish owner-bound panic defer chains");
  auto panic = frameabi::makeFrame<frameabi::BeginPanicFrameV1>(&runtime);
  panic.header.context = context.get();
  panic.token = inner;
  panic.payload = {&payload_type, &payload_value};
  std::uint64_t recovery_owner = 0;
  panic.recovery_owner = &recovery_owner;
  expect(lions_rt_v1_begin_frame_panic(&panic) == ok && recovery_owner == outer &&
             panic_trace == 321,
         "panic walks inner/middle/outer defers and finishes remaining owner defers");
  disposition = lions::runtime::LanguageFrameDisposition::Continue;
  expect(checkpoint(runtime, *context, inner, disposition) == ok &&
             disposition == lions::runtime::LanguageFrameDisposition::Unwind,
         "inner frame checkpoint requests upward-only unwinding");
  expect(tokenCall(runtime, *context, outer, true) ==
             static_cast<std::int32_t>(abi::Status::InvalidArgument),
         "out-of-order owner leave fails closed while inner is active");
  expect(tokenCall(runtime, *context, inner, true) == ok &&
             checkpoint(runtime, *context, middle, disposition) == ok &&
             disposition == lions::runtime::LanguageFrameDisposition::Unwind &&
             tokenCall(runtime, *context, middle, true) == ok &&
             checkpoint(runtime, *context, outer, disposition) == ok &&
             disposition == lions::runtime::LanguageFrameDisposition::RecoveryOwner &&
             tokenCall(runtime, *context, outer, true) == ok,
         "intermediate frames unwind and recovery owner consumes the continuation");

  auto other_context = runtime.makeExecutionContext();
  std::uint64_t first_context_token = 0;
  std::uint64_t other_context_token = 0;
  expect(enter(runtime, *context, first_context_token) == ok &&
             enter(runtime, *other_context, other_context_token) == ok &&
             first_context_token != other_context_token &&
             registerDefer(runtime, *context, other_context_token,
                           closure(outer_normal)) ==
                 static_cast<std::int32_t>(abi::Status::InvalidArgument) &&
             tokenCall(runtime, *other_context, other_context_token, true) == ok &&
             tokenCall(runtime, *context, first_context_token, true) == ok,
         "language-frame tokens are unique and cannot cross execution contexts");

  std::uint64_t nil_trace = 0;
  DeferredAction nil_recover{&nil_trace, 0, true, nullptr, nullptr, true};
  expect(enter(runtime, *context, outer) == ok &&
             registerDefer(runtime, *context, outer, closure(nil_recover)) == ok,
         "nil panic fixture registers a direct recovery owner");
  panic = frameabi::makeFrame<frameabi::BeginPanicFrameV1>(&runtime);
  panic.header.context = context.get();
  panic.token = outer;
  panic.recovery_owner = &recovery_owner;
  recovery_owner = 0;
  expect(lions_rt_v1_begin_frame_panic(&panic) == ok && recovery_owner == outer &&
             checkpoint(runtime, *context, outer, disposition) == ok &&
             disposition == lions::runtime::LanguageFrameDisposition::RecoveryOwner &&
             tokenCall(runtime, *context, outer, true) == ok,
         "panic(nil) recovers a non-nil runtime payload at the owner epilogue");

  auto valid_enter = frameabi::makeFrame<frameabi::EnterFrameV1>(&runtime);
  std::uint64_t mutation_token = 0;
  valid_enter.header.context = context.get();
  valid_enter.token = &mutation_token;
  expectRejected(lions_rt_v1_enter_language_frame(nullptr), "null frame is rejected");
  auto enter_mutation = valid_enter;
  ++enter_mutation.header.abi_version;
  expectRejected(lions_rt_v1_enter_language_frame(&enter_mutation),
                 "unknown ABI version is rejected");
  enter_mutation = valid_enter;
  --enter_mutation.header.frame_size;
  expectRejected(lions_rt_v1_enter_language_frame(&enter_mutation),
                 "wrong frame size is rejected");
  enter_mutation = valid_enter;
  enter_mutation.header.context = nullptr;
  expectRejected(lions_rt_v1_enter_language_frame(&enter_mutation),
                 "missing execution context is rejected");
  enter_mutation = valid_enter;
  enter_mutation.header.flags = 1;
  expectRejected(lions_rt_v1_enter_language_frame(&enter_mutation),
                 "unknown flags are rejected");
  enter_mutation = valid_enter;
  enter_mutation.header.reserved = 1;
  expectRejected(lions_rt_v1_enter_language_frame(&enter_mutation),
                 "nonzero reserved field is rejected");
  enter_mutation = valid_enter;
  enter_mutation.token = nullptr;
  expectRejected(lions_rt_v1_enter_language_frame(&enter_mutation),
                 "missing enter token result is rejected");

  auto token_mutation = frameabi::makeFrame<frameabi::TokenFrameV1>(&runtime);
  token_mutation.header.context = context.get();
  expectRejected(lions_rt_v1_leave_language_frame(&token_mutation),
                 "zero leave token is rejected");
  auto register_mutation = frameabi::makeFrame<frameabi::RegisterDeferFrameV1>(&runtime);
  register_mutation.header.context = context.get();
  register_mutation.token = 1;
  expectRejected(lions_rt_v1_register_frame_defer(&register_mutation),
                 "missing deferred closure is rejected");
  auto panic_mutation = frameabi::makeFrame<frameabi::BeginPanicFrameV1>(&runtime);
  panic_mutation.header.context = context.get();
  panic_mutation.token = 1;
  expectRejected(lions_rt_v1_begin_frame_panic(&panic_mutation),
                 "missing recovery-owner result is rejected");
  auto checkpoint_mutation = frameabi::makeFrame<frameabi::CheckpointFrameV1>(&runtime);
  checkpoint_mutation.header.context = context.get();
  checkpoint_mutation.token = 1;
  expectRejected(lions_rt_v1_language_frame_checkpoint(&checkpoint_mutation),
                 "missing checkpoint result is rejected");

  if (failures != 0)
    return 1;
  std::cout << "PASS Book 10 language-frame provider ABI v1: owner token, nested normal/panic "
               "LIFO, outer recovery checkpoint, "
            << rejected << " invalid mutations\n";
  return 0;
}
