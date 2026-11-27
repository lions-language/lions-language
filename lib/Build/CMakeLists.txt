# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

set(lions_build_external_configuration EXTERNAL_PRIVATE_DEPS LLVM Threads::Threads ZLIB::ZLIB)
if(LLVM_INCLUDE_DIRS)
  list(APPEND lions_build_external_configuration PRIVATE_SYSTEM_INCLUDE_DIRS ${LLVM_INCLUDE_DIRS})
endif()
if(LLVM_DEFINITIONS_LIST)
  list(APPEND lions_build_external_configuration PRIVATE_COMPILE_DEFINITIONS ${LLVM_DEFINITIONS_LIST})
endif()

lions_add_component(
  NAME Build
  TYPE STATIC
  SOURCES ActionExecutor.cpp ActionIdentity.cpp ArtifactCache.cpp BuildContract.cpp CommandWorkflow.cpp LionsArchive.cpp LinkUnit.cpp LocalBuild.cpp Manifest.cpp ModuleResolution.cpp PackagePlanning.cpp SourceSelection.cpp
  PUBLIC_DEPS Basic Frontend
  ${lions_build_external_configuration}
)
