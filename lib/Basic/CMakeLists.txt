# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

set(lions_basic_external_configuration EXTERNAL_PRIVATE_DEPS LLVM)
if(LLVM_INCLUDE_DIRS)
  list(APPEND lions_basic_external_configuration PRIVATE_SYSTEM_INCLUDE_DIRS ${LLVM_INCLUDE_DIRS})
endif()
if(LLVM_DEFINITIONS_LIST)
  list(APPEND lions_basic_external_configuration PRIVATE_COMPILE_DEFINITIONS ${LLVM_DEFINITIONS_LIST})
endif()

lions_add_component(
  NAME Basic
  TYPE STATIC
  SOURCES
    DebugPrintABI.cpp
    DescriptorABI.cpp
    Diagnostic.cpp
    GoPanicABI.cpp
    SourceManager.cpp
    TextDiagnostic.cpp
    Version.cpp
  ${lions_basic_external_configuration}
)
