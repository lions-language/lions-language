// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_DEBUG_PRINT_ABI_H
#define LIONS_RUNTIME_DEBUG_PRINT_ABI_H

#include "lions/Basic/DebugPrintABI.h"

extern "C" void lions_rt_v1_debug_print(const void *frame) noexcept
    __asm__("lions.rt.v1.debug_print");

#endif
