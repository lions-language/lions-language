# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

cmake_minimum_required(VERSION 3.25)
project(LionsForbiddenDirectLink LANGUAGES CXX)

if(NOT DEFINED LIONS_SOURCE_DIR)
  message(FATAL_ERROR "LIONS_SOURCE_DIR is required")
endif()

add_library(lions_project_options INTERFACE)
list(APPEND CMAKE_MODULE_PATH "${LIONS_SOURCE_DIR}/cmake")
include(LionsComponents)
lions_load_component_manifest(
  "${LIONS_SOURCE_DIR}/config/architecture/component-graph.json"
)
lions_add_component_subdirectories()

# This deliberately bypasses lions_add_component. The final graph audit must
# still discover and reject the forbidden internal target edge.
target_link_libraries(lionsBasic PRIVATE Lions::Driver)
lions_finalize_component_graph()
