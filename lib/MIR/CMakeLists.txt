# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME MIR
  TYPE STATIC
  SOURCES
    MIR.cpp
    Core.cpp
    ExecutableLowering.cpp
    Analysis.cpp
    Interpreter.cpp
  PUBLIC_DEPS
    Basic
    HIR
)
