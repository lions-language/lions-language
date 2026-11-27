# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME Sema
  TYPE STATIC
  SOURCES
    Generics.cpp
    MethodAndTypeSet.cpp
    Constant.cpp
    Operations.cpp
    PackageModel.cpp
    Sema.cpp
    SemanticDiagnostics.cpp
    SemanticCore.cpp
    SemanticModel.cpp
    SemanticQuery.cpp
    SourceChecker.cpp
    StatementsAndInitialization.cpp
  PUBLIC_DEPS
    Basic
    AST
    Lex
    Parse
)
