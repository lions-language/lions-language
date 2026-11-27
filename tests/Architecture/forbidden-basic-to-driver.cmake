# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED LIONS_SOURCE_DIR)
  message(FATAL_ERROR "LIONS_SOURCE_DIR is required")
endif()

list(APPEND CMAKE_MODULE_PATH "${LIONS_SOURCE_DIR}/cmake")
include(LionsComponents)
lions_load_component_manifest(
  "${LIONS_SOURCE_DIR}/config/architecture/component-graph.json"
)

# Basic is a bottom component. This call must terminate script-mode CMake with
# the stable diagnostic checked by CTest.
lions_assert_component_dependency(Basic Driver)
message(FATAL_ERROR "negative architecture fixture unexpectedly succeeded")
