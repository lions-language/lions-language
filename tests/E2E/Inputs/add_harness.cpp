// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

extern "C" long lions_probe_add(long, long) asm("lions.probe.add");

int main() { return lions_probe_add(20, 22) == 42 ? 0 : 1; }
