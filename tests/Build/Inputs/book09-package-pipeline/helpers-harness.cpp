// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstdint>

extern "C" std::int64_t book09HelpersAnswer()
    asm("lions$book09$2Fhelpers$2EAnswer");

int main() { return book09HelpersAnswer() == 42 ? 0 : 1; }
