# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME AST
  TYPE STATIC
  SOURCES
    ASTContext.cpp
    ASTDumper.cpp
    ASTNode.cpp
    ASTWalker.cpp
  PUBLIC_DEPS Basic
)
