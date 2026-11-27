# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

set(lions_frontend_external_configuration EXTERNAL_PRIVATE_DEPS LLVM stdc++fs)
if(LLVM_INCLUDE_DIRS)
  list(APPEND lions_frontend_external_configuration PRIVATE_SYSTEM_INCLUDE_DIRS ${LLVM_INCLUDE_DIRS})
endif()
if(LLVM_DEFINITIONS_LIST)
  list(APPEND lions_frontend_external_configuration PRIVATE_COMPILE_DEFINITIONS ${LLVM_DEFINITIONS_LIST})
endif()

lions_add_component(
  NAME Frontend
  TYPE STATIC
  SOURCES
    CompilationSession.cpp
    CompilerInvocation.cpp
    DescriptorEmission.cpp
    ExportMetadata.cpp
    FrontendAction.cpp
    ImportedGeneric.cpp
    PackageCompilation.cpp
    PackageExport.cpp
    PortableGenericBody.cpp
    QueryContext.cpp
    SemanticOnlyAction.cpp
    SemanticQuerySupport.cpp
    SourcePackageLoader.cpp
  PUBLIC_DEPS
    Basic
    Sema
  PRIVATE_DEPS
    Lex
    Parse
    HIR
    MIR
    CodeGen
  ${lions_frontend_external_configuration}
)
