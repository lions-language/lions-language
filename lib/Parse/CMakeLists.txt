# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME Parse
  TYPE STATIC
  SOURCES
    SyntaxParser.cpp
    Parser.cpp
    SyntaxTree.cpp
  PUBLIC_DEPS
    Basic
    Lex
    AST
)
