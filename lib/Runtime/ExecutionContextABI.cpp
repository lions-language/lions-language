// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/ExecutionContextABI.h"

#include "lions/Runtime/Core.h"
#include "lions/Runtime/OperationABI.h"

extern "C" std::int32_t lions_rt_v1_current_execution_context(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<contextabi::CurrentFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != contextabi::abiVersionV1 ||
      frame->frame_size != sizeof(contextabi::CurrentFrameV1) || frame->result == nullptr ||
      frame->goroutine_id == nullptr || frame->flags != 0 || frame->reserved != 0)
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(
      runtime.currentExecutionContext(*frame->result, *frame->goroutine_id));
}
