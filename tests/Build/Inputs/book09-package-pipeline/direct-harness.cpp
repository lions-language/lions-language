// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstdint>

extern "C" std::int64_t directAnswer() asm("lions$direct$2EAnswer");

int main() { return directAnswer() == 42 ? 0 : 1; }
