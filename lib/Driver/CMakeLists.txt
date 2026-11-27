# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME Driver
  TYPE STATIC
  SOURCES Driver.cpp WorkflowDriver.cpp
  PUBLIC_DEPS Basic Frontend Build Stdlib
  PRIVATE_COMPILE_DEFINITIONS LIONS_DEFAULT_LINKER_PATH="${LLVM_TOOLS_BINARY_DIR}/clang++"
)
