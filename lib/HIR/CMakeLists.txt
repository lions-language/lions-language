# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME HIR
  TYPE STATIC
  SOURCES
    HIR.cpp
    TypedHIR.cpp
    ExecutableHIR.cpp
  PUBLIC_DEPS
    Basic
    AST
    Parse
    Sema
)
