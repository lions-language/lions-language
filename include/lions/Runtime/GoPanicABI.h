// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_GO_PANIC_ABI_H
#define LIONS_RUNTIME_GO_PANIC_ABI_H

#include "lions/Basic/GoPanicABI.h"

extern "C" [[noreturn]] void lions_rt_v1_go_panic(const void *frame) noexcept
    __asm__("lions.rt.v1.go_panic");

#endif
