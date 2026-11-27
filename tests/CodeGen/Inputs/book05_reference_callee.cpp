// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

extern "C" long book05ReferenceCallee() asm("lions$book05$2Freference$2Dcallee");

extern "C" long book05ReferenceCallee() { return 42; }
