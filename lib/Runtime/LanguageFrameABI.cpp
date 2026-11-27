// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/LanguageFrameABI.h"

#include "lions/Runtime/OperationABI.h"

namespace {

using lions::runtime::Runtime;
using lions::runtime::abi::Status;
using lions::runtime::frameabi::HeaderV1;

template <typename Frame> Frame *checked(void *raw) noexcept {
  if (raw == nullptr)
    return nullptr;
  auto *frame = static_cast<Frame *>(raw);
  const HeaderV1 &header = frame->header;
  if (header.abi_version != lions::runtime::frameabi::abiVersionV1 ||
      header.frame_size != sizeof(Frame) || header.context == nullptr ||
      header.flags != 0 || header.reserved != 0)
    return nullptr;
  return frame;
}

Runtime &runtime(const HeaderV1 &header) noexcept {
  return header.runtime == nullptr ? lions::runtime::abi::defaultRuntime() : *header.runtime;
}

std::int32_t status(Status value) noexcept { return static_cast<std::int32_t>(value); }

} // namespace

extern "C" std::int32_t lions_rt_v1_enter_language_frame(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = checked<frameabi::EnterFrameV1>(raw);
  if (frame == nullptr || frame->token == nullptr)
    return status(abi::Status::InvalidOperationFrame);
  return status(runtime(frame->header).enterLanguageFrame(*frame->header.context, *frame->token));
}

extern "C" std::int32_t lions_rt_v1_leave_language_frame(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = checked<frameabi::TokenFrameV1>(raw);
  if (frame == nullptr || frame->token == 0)
    return status(abi::Status::InvalidOperationFrame);
  return status(runtime(frame->header).leaveLanguageFrame(*frame->header.context, frame->token));
}

extern "C" std::int32_t lions_rt_v1_register_frame_defer(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = checked<frameabi::RegisterDeferFrameV1>(raw);
  if (frame == nullptr || frame->token == 0 || frame->closure.code == nullptr)
    return status(abi::Status::InvalidOperationFrame);
  return status(runtime(frame->header)
                    .registerFrameDefer(*frame->header.context, frame->token, frame->closure));
}

extern "C" std::int32_t lions_rt_v1_run_frame_defers(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = checked<frameabi::TokenFrameV1>(raw);
  if (frame == nullptr || frame->token == 0)
    return status(abi::Status::InvalidOperationFrame);
  return status(runtime(frame->header).runFrameDefers(*frame->header.context, frame->token));
}

extern "C" std::int32_t lions_rt_v1_begin_frame_panic(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = checked<frameabi::BeginPanicFrameV1>(raw);
  if (frame == nullptr || frame->token == 0 || frame->recovery_owner == nullptr)
    return status(abi::Status::InvalidOperationFrame);
  return status(runtime(frame->header)
                    .beginFramePanic(*frame->header.context, frame->token, frame->payload,
                                     *frame->recovery_owner));
}

extern "C" std::int32_t lions_rt_v1_language_frame_checkpoint(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = checked<frameabi::CheckpointFrameV1>(raw);
  if (frame == nullptr || frame->token == 0 || frame->disposition == nullptr)
    return status(abi::Status::InvalidOperationFrame);
  return status(runtime(frame->header)
                    .languageFrameCheckpoint(*frame->header.context, frame->token,
                                             *frame->disposition));
}

extern "C" std::int32_t
lions_rt_v2_enter_language_frame(lions::runtime::ExecutionContext **context,
                                 std::uint64_t *token) noexcept {
  using namespace lions::runtime;
  if (context == nullptr || token == nullptr)
    return status(abi::Status::InvalidOperationFrame);
  *context = nullptr;
  *token = 0;
  Runtime &selected = abi::defaultRuntime();
  std::uint64_t goroutine_id = 0;
  const abi::Status current = selected.currentExecutionContext(*context, goroutine_id);
  if (current != abi::Status::Ok)
    return status(current);
  return status(selected.enterLanguageFrame(**context, *token));
}

extern "C" std::int32_t
lions_rt_v2_leave_language_frame(lions::runtime::ExecutionContext *context,
                                 std::uint64_t token) noexcept {
  using namespace lions::runtime;
  if (context == nullptr || token == 0)
    return status(abi::Status::InvalidOperationFrame);
  return status(abi::defaultRuntime().leaveLanguageFrame(*context, token));
}

extern "C" std::int32_t lions_rt_v2_language_frame_checkpoint(
    lions::runtime::ExecutionContext *context, std::uint64_t token,
    lions::runtime::LanguageFrameDisposition *disposition) noexcept {
  using namespace lions::runtime;
  if (context == nullptr || token == 0 || disposition == nullptr)
    return status(abi::Status::InvalidOperationFrame);
  return status(abi::defaultRuntime().languageFrameCheckpoint(*context, token, *disposition));
}
