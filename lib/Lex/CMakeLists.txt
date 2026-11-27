# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME Lex
  TYPE STATIC
  SOURCES
    Lexer.cpp
    Token.cpp
    Unicode.cpp
  PUBLIC_DEPS Basic
)
