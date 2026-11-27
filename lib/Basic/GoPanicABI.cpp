// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/GoPanicABI.h"

#include <cstdint>

namespace lions::panicabi {
namespace {

bool failedUpperBound(const FrameV1 &frame) noexcept {
  if ((frame.flags & SignedOperand) != 0U) {
    return frame.bound >= 0 && (frame.value < 0 || frame.value >= frame.bound);
  }
  return frame.bound >= 0 &&
         static_cast<std::uint64_t>(frame.value) >=
             static_cast<std::uint64_t>(frame.bound);
}

bool failedSliceBound(const FrameV1 &frame) noexcept {
  if ((frame.flags & SignedOperand) != 0U) {
    return frame.bound >= 0 && (frame.value < 0 || frame.value > frame.bound);
  }
  return frame.bound >= 0 &&
         static_cast<std::uint64_t>(frame.value) >
             static_cast<std::uint64_t>(frame.bound);
}

} // namespace

ValidationError validateFrameV1(const FrameV1 *frame) noexcept {
  if (frame == nullptr)
    return ValidationError::NullFrame;
  if (frame->abi_version != abiVersionV1)
    return ValidationError::Version;
  if (frame->frame_size != sizeof(FrameV1))
    return ValidationError::Size;
  if (static_cast<std::uint32_t>(frame->reason) >
      static_cast<std::uint32_t>(ReasonV1::RuntimeStatus))
    return ValidationError::Reason;
  if ((frame->flags & ~static_cast<std::uint32_t>(SignedOperand)) != 0U)
    return ValidationError::Flags;
  if (frame->reserved != 0U)
    return ValidationError::Reserved;

  if (frame->reason == ReasonV1::RuntimeStatus) {
    if (frame->bound != 0 || frame->runtime_status <= statusOk ||
        frame->runtime_status > maximumRuntimeStatusV0)
      return ValidationError::Status;
    return ValidationError::None;
  }
  if (frame->runtime_status != statusBounds)
    return ValidationError::Status;

  switch (frame->reason) {
  case ReasonV1::Index:
    return failedUpperBound(*frame) ? ValidationError::None : ValidationError::Operand;
  case ReasonV1::SliceLow:
  case ReasonV1::SliceHigh:
    return failedSliceBound(*frame) ? ValidationError::None : ValidationError::Operand;
  case ReasonV1::MakeSliceLength:
    return frame->bound == 0 && (frame->flags & SignedOperand) != 0U && frame->value < 0
               ? ValidationError::None
               : ValidationError::Operand;
  case ReasonV1::RuntimeStatus:
    return ValidationError::None;
  }
  return ValidationError::Reason;
}

} // namespace lions::panicabi
