// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstdint>

extern "C" std::int64_t book09Answer()
    asm("lions$book09$2Fpipeline$2EAnswer");

int main() { return book09Answer() == 42 ? 0 : 1; }
