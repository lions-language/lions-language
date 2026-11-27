// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/DebugPrintABI.h"

namespace lions::debugprintabi {

ValidationError validateFrameV1(const FrameV1 *frame) noexcept {
  if (frame == nullptr)
    return ValidationError::NullFrame;
  if (frame->abi_version != abiVersionV1)
    return ValidationError::Version;
  if (frame->frame_size != sizeof(FrameV1))
    return ValidationError::Size;
  if (static_cast<std::uint32_t>(frame->kind) >
      static_cast<std::uint32_t>(KindV1::Newline))
    return ValidationError::Kind;
  if (frame->flags != 0U)
    return ValidationError::Flags;
  if (frame->kind == KindV1::String) {
    return frame->bits == 0U && frame->length <= maximumStringBytesV1 &&
                   (frame->length == 0U || frame->data != nullptr)
               ? ValidationError::None
               : ValidationError::String;
  }
  if (frame->data != nullptr || frame->length != 0U)
    return ValidationError::Scalar;
  if (frame->kind == KindV1::Boolean && frame->bits > 1U)
    return ValidationError::Scalar;
  if (frame->kind == KindV1::Newline && frame->bits != 0U)
    return ValidationError::Scalar;
  return ValidationError::None;
}

} // namespace lions::debugprintabi
