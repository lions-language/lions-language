// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstdint>

extern "C" void book09GlobalInit()
    asm("lions$book09$2Fglobal$2Einit$24b$2Ego$240");
extern "C" std::int64_t book09GlobalAnswer()
    asm("lions$book09$2Fglobal$2EAnswer");

int main() {
  book09GlobalInit();
  return book09GlobalAnswer() == 42 ? 0 : 1;
}
