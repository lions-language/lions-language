// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/GoPanicABI.h"

#include <cstdlib>

extern "C" [[noreturn]] void lions_rt_v1_go_panic(const void *raw) noexcept {
  const auto *frame = static_cast<const lions::panicabi::FrameV1 *>(raw);
  static_cast<void>(lions::panicabi::validateFrameV1(frame));
  std::abort();
}
