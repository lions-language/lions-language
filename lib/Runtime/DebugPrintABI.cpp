// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/DebugPrintABI.h"

#include <cinttypes>
#include <cstdio>
#include <cstdlib>

extern "C" void lions_rt_v1_debug_print(const void *raw) noexcept {
  using lions::debugprintabi::FrameV1;
  using lions::debugprintabi::KindV1;
  const auto *frame = static_cast<const FrameV1 *>(raw);
  if (lions::debugprintabi::validateFrameV1(frame) !=
      lions::debugprintabi::ValidationError::None) {
    std::abort();
  }
  switch (frame->kind) {
  case KindV1::String:
    if (frame->length != 0U)
      static_cast<void>(std::fwrite(frame->data, 1, static_cast<std::size_t>(frame->length), stderr));
    break;
  case KindV1::SignedInteger:
    static_cast<void>(std::fprintf(stderr, "%" PRId64,
                                   static_cast<std::int64_t>(frame->bits)));
    break;
  case KindV1::UnsignedInteger:
    static_cast<void>(std::fprintf(stderr, "%" PRIu64, frame->bits));
    break;
  case KindV1::Pointer:
    static_cast<void>(std::fprintf(stderr, "%p",
                                   reinterpret_cast<const void *>(frame->bits)));
    break;
  case KindV1::Boolean:
    static_cast<void>(std::fputs(frame->bits == 0U ? "false" : "true", stderr));
    break;
  case KindV1::Newline:
    static_cast<void>(std::fputc('\n', stderr));
    break;
  }
}
