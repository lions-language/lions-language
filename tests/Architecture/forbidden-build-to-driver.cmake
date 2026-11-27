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

# Build policy sits below Driver and must never call back into command parsing.
lions_assert_component_dependency(Build Driver)
message(FATAL_ERROR "negative Build architecture fixture unexpectedly succeeded")
