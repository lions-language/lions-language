# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

set(lions_codegen_external_configuration EXTERNAL_PRIVATE_DEPS LLVM)
if(LLVM_INCLUDE_DIRS)
  list(APPEND lions_codegen_external_configuration PRIVATE_SYSTEM_INCLUDE_DIRS ${LLVM_INCLUDE_DIRS})
endif()
if(LLVM_DEFINITIONS_LIST)
  list(APPEND lions_codegen_external_configuration PRIVATE_COMPILE_DEFINITIONS ${LLVM_DEFINITIONS_LIST})
endif()

lions_add_component(
  NAME CodeGen
  TYPE STATIC
  SOURCES
    CodeGen.cpp
    GCMetadata.cpp
    ProductionBackend.cpp
  PUBLIC_DEPS
    Basic
    MIR
  ${lions_codegen_external_configuration}
)
