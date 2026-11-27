# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

include_guard(GLOBAL)
include(CMakeParseArguments)

function(_lions_component_property output name property_name)
  get_property(
    property_is_set
    GLOBAL
    PROPERTY "LIONS_COMPONENT_${name}_${property_name}"
    SET
  )
  if(NOT property_is_set AND NOT property_name STREQUAL "DEPENDENCIES")
    message(FATAL_ERROR "component ${name} has no ${property_name} metadata")
  endif()
  get_property(value GLOBAL PROPERTY "LIONS_COMPONENT_${name}_${property_name}")
  set(${output} "${value}" PARENT_SCOPE)
endfunction()

function(lions_load_component_manifest manifest_path)
  get_property(already_loaded GLOBAL PROPERTY LIONS_COMPONENT_MANIFEST_LOADED)
  if(already_loaded)
    message(FATAL_ERROR "the Lions component manifest may only be loaded once")
  endif()

  get_filename_component(manifest_path "${manifest_path}" REALPATH)
  if(NOT EXISTS "${manifest_path}")
    message(FATAL_ERROR "missing Lions component manifest: ${manifest_path}")
  endif()
  file(READ "${manifest_path}" manifest_json)

  string(JSON schema_version GET "${manifest_json}" schema_version)
  string(JSON edge_semantics GET "${manifest_json}" edge_semantics)
  if(NOT schema_version EQUAL 1)
    message(FATAL_ERROR "unsupported Lions component schema version: ${schema_version}")
  endif()
  if(NOT edge_semantics STREQUAL "consumer-to-direct-dependency")
    message(FATAL_ERROR "unsupported component edge semantics: ${edge_semantics}")
  endif()

  string(JSON component_count LENGTH "${manifest_json}" components)
  if(component_count LESS 1)
    message(FATAL_ERROR "the Lions component manifest is empty")
  endif()

  set(component_names "")
  math(EXPR component_last "${component_count} - 1")
  foreach(index RANGE 0 ${component_last})
    string(JSON name GET "${manifest_json}" components ${index} name)
    string(JSON target GET "${manifest_json}" components ${index} target)
    string(JSON alias GET "${manifest_json}" components ${index} alias)
    string(JSON layer GET "${manifest_json}" components ${index} layer)
    string(JSON implementation GET "${manifest_json}" components ${index} implementation)
    string(JSON public_include GET "${manifest_json}" components ${index} public_include)
    string(JSON private_source GET "${manifest_json}" components ${index} private_source)

    if(name IN_LIST component_names)
      message(FATAL_ERROR "duplicate Lions component name: ${name}")
    endif()
    list(APPEND component_names "${name}")

    string(JSON dependency_count LENGTH "${manifest_json}" components ${index} allowed_direct_dependencies)
    set(dependencies "")
    if(dependency_count GREATER 0)
      math(EXPR dependency_last "${dependency_count} - 1")
      foreach(dependency_index RANGE 0 ${dependency_last})
        string(JSON dependency GET "${manifest_json}" components ${index} allowed_direct_dependencies ${dependency_index})
        list(APPEND dependencies "${dependency}")
      endforeach()
    endif()

    set_property(GLOBAL PROPERTY "LIONS_COMPONENT_${name}_TARGET" "${target}")
    set_property(GLOBAL PROPERTY "LIONS_COMPONENT_${name}_ALIAS" "${alias}")
    set_property(GLOBAL PROPERTY "LIONS_COMPONENT_${name}_LAYER" "${layer}")
    set_property(GLOBAL PROPERTY "LIONS_COMPONENT_${name}_IMPLEMENTATION" "${implementation}")
    set_property(GLOBAL PROPERTY "LIONS_COMPONENT_${name}_PUBLIC_INCLUDE" "${public_include}")
    set_property(GLOBAL PROPERTY "LIONS_COMPONENT_${name}_PRIVATE_SOURCE" "${private_source}")
    set_property(GLOBAL PROPERTY "LIONS_COMPONENT_${name}_DEPENDENCIES" "${dependencies}")
  endforeach()

  foreach(name IN LISTS component_names)
    _lions_component_property(layer "${name}" LAYER)
    _lions_component_property(dependencies "${name}" DEPENDENCIES)
    if(name STREQUAL "Basic" AND dependencies)
      message(FATAL_ERROR "Basic must not depend on another Lions component")
    endif()
    if(name STREQUAL "Runtime" AND NOT dependencies STREQUAL "Basic")
      message(FATAL_ERROR "Runtime may depend only on the Basic cross-stage ABI component")
    endif()
    foreach(dependency IN LISTS dependencies)
      if(NOT dependency IN_LIST component_names)
        message(FATAL_ERROR "component ${name} references unknown dependency ${dependency}")
      endif()
      if(dependency STREQUAL "Runtime")
        message(FATAL_ERROR "compiler component ${name} must not depend on Runtime")
      endif()
      _lions_component_property(dependency_layer "${dependency}" LAYER)
      if(NOT dependency_layer LESS layer)
        message(FATAL_ERROR
          "component dependency must point to a lower layer: "
          "${name}[${layer}] -> ${dependency}[${dependency_layer}]"
        )
      endif()
      list(FIND component_names "${dependency}" dependency_position)
      list(FIND component_names "${name}" component_position)
      if(NOT dependency_position LESS component_position)
        message(FATAL_ERROR
          "component manifest is not in topological order: ${name} -> ${dependency}"
        )
      endif()
    endforeach()
  endforeach()

  get_filename_component(manifest_directory "${manifest_path}" DIRECTORY)
  get_filename_component(repository_root "${manifest_directory}/../.." REALPATH)
  set_property(GLOBAL PROPERTY LIONS_COMPONENT_MANIFEST_LOADED TRUE)
  set_property(GLOBAL PROPERTY LIONS_COMPONENT_NAMES "${component_names}")
  set_property(GLOBAL PROPERTY LIONS_COMPONENT_REPOSITORY_ROOT "${repository_root}")
endfunction()

function(lions_assert_component_dependency consumer dependency)
  get_property(component_names GLOBAL PROPERTY LIONS_COMPONENT_NAMES)
  if(NOT consumer IN_LIST component_names)
    message(FATAL_ERROR "unknown Lions component: ${consumer}")
  endif()
  if(NOT dependency IN_LIST component_names)
    message(FATAL_ERROR "unknown Lions component dependency: ${dependency}")
  endif()
  _lions_component_property(allowed "${consumer}" DEPENDENCIES)
  if(NOT dependency IN_LIST allowed)
    string(REPLACE ";" ", " allowed_text "${allowed}")
    if(NOT allowed_text)
      set(allowed_text "<none>")
    endif()
    message(FATAL_ERROR
      "forbidden component dependency: ${consumer} -> ${dependency}; "
      "allowed direct dependencies: ${allowed_text}"
    )
  endif()
endfunction()

function(_lions_component_link target visibility consumer)
  foreach(dependency IN LISTS ARGN)
    lions_assert_component_dependency("${consumer}" "${dependency}")
    _lions_component_property(dependency_alias "${dependency}" ALIAS)
    target_link_libraries("${target}" ${visibility} "${dependency_alias}")
  endforeach()
endfunction()

function(lions_add_component)
  cmake_parse_arguments(
    ARG
    ""
    "NAME;TYPE"
    "SOURCES;PUBLIC_DEPS;PRIVATE_DEPS;INTERFACE_DEPS;EXTERNAL_PRIVATE_DEPS;PRIVATE_SYSTEM_INCLUDE_DIRS;PRIVATE_COMPILE_DEFINITIONS"
    ${ARGN}
  )
  if(ARG_UNPARSED_ARGUMENTS)
    message(FATAL_ERROR
      "lions_add_component received unknown arguments: ${ARG_UNPARSED_ARGUMENTS}"
    )
  endif()
  if(ARG_KEYWORDS_MISSING_VALUES)
    message(FATAL_ERROR
      "lions_add_component has keywords without values: ${ARG_KEYWORDS_MISSING_VALUES}"
    )
  endif()
  if(NOT ARG_NAME OR NOT ARG_TYPE)
    message(FATAL_ERROR "lions_add_component requires NAME and TYPE")
  endif()

  get_property(component_names GLOBAL PROPERTY LIONS_COMPONENT_NAMES)
  if(NOT ARG_NAME IN_LIST component_names)
    message(FATAL_ERROR "${ARG_NAME} is not declared in the component manifest")
  endif()
  _lions_component_property(target "${ARG_NAME}" TARGET)
  _lions_component_property(alias "${ARG_NAME}" ALIAS)
  _lions_component_property(implementation "${ARG_NAME}" IMPLEMENTATION)
  _lions_component_property(public_include "${ARG_NAME}" PUBLIC_INCLUDE)
  _lions_component_property(private_source "${ARG_NAME}" PRIVATE_SOURCE)
  get_property(repository_root GLOBAL PROPERTY LIONS_COMPONENT_REPOSITORY_ROOT)

  get_filename_component(expected_source "${repository_root}/${private_source}" REALPATH)
  get_filename_component(actual_source "${CMAKE_CURRENT_SOURCE_DIR}" REALPATH)
  if(NOT actual_source STREQUAL expected_source)
    message(FATAL_ERROR
      "component ${ARG_NAME} must be declared from ${expected_source}; found ${actual_source}"
    )
  endif()

  if(ARG_TYPE STREQUAL "STATIC")
    if(NOT implementation STREQUAL "compiled-static")
      message(FATAL_ERROR "component ${ARG_NAME} is not marked compiled-static")
    endif()
    if(NOT ARG_SOURCES)
      message(FATAL_ERROR "STATIC component ${ARG_NAME} requires SOURCES")
    endif()
    if(ARG_INTERFACE_DEPS)
      message(FATAL_ERROR "STATIC component ${ARG_NAME} cannot declare INTERFACE_DEPS")
    endif()
    add_library("${target}" STATIC ${ARG_SOURCES})
    target_include_directories(
      "${target}"
      PUBLIC
        "$<BUILD_INTERFACE:${repository_root}/include>"
        "$<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/include>"
    )
    target_link_libraries("${target}" PRIVATE lions_project_options)
    if(ARG_PRIVATE_SYSTEM_INCLUDE_DIRS)
      target_include_directories(
        "${target}"
        SYSTEM PRIVATE ${ARG_PRIVATE_SYSTEM_INCLUDE_DIRS}
      )
    endif()
    if(ARG_PRIVATE_COMPILE_DEFINITIONS)
      target_compile_definitions("${target}" PRIVATE ${ARG_PRIVATE_COMPILE_DEFINITIONS})
    endif()
    foreach(external_dependency IN LISTS ARG_EXTERNAL_PRIVATE_DEPS)
      foreach(candidate IN LISTS component_names)
        _lions_component_property(candidate_target "${candidate}" TARGET)
        _lions_component_property(candidate_alias "${candidate}" ALIAS)
        if(external_dependency STREQUAL candidate_target OR
           external_dependency STREQUAL candidate_alias)
          message(FATAL_ERROR
            "Lions dependency ${external_dependency} must use PUBLIC_DEPS or PRIVATE_DEPS"
          )
        endif()
      endforeach()
    endforeach()
    target_link_libraries("${target}" PRIVATE ${ARG_EXTERNAL_PRIVATE_DEPS})
    _lions_component_link("${target}" PUBLIC "${ARG_NAME}" ${ARG_PUBLIC_DEPS})
    _lions_component_link("${target}" PRIVATE "${ARG_NAME}" ${ARG_PRIVATE_DEPS})
  elseif(ARG_TYPE STREQUAL "INTERFACE")
    if(NOT implementation STREQUAL "reserved-interface")
      message(FATAL_ERROR "component ${ARG_NAME} is not marked reserved-interface")
    endif()
    if(ARG_SOURCES OR ARG_PUBLIC_DEPS OR ARG_PRIVATE_DEPS OR ARG_INTERFACE_DEPS OR
       ARG_EXTERNAL_PRIVATE_DEPS OR ARG_PRIVATE_SYSTEM_INCLUDE_DIRS OR
       ARG_PRIVATE_COMPILE_DEFINITIONS)
      message(FATAL_ERROR
        "reserved INTERFACE component ${ARG_NAME} cannot declare sources or dependencies"
      )
    endif()
    add_library("${target}" INTERFACE)
    target_include_directories(
      "${target}"
      INTERFACE
        "$<BUILD_INTERFACE:${repository_root}/include>"
        "$<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/include>"
    )
    target_link_libraries("${target}" INTERFACE lions_project_options)
  else()
    message(FATAL_ERROR "component ${ARG_NAME} has unsupported TYPE ${ARG_TYPE}")
  endif()

  add_library("${alias}" ALIAS "${target}")
  set_property(TARGET "${target}" PROPERTY LIONS_COMPONENT_NAME "${ARG_NAME}")
  get_property(registered GLOBAL PROPERTY LIONS_REGISTERED_COMPONENTS)
  list(APPEND registered "${ARG_NAME}")
  set_property(GLOBAL PROPERTY LIONS_REGISTERED_COMPONENTS "${registered}")
endfunction()

function(lions_add_component_subdirectories)
  get_property(component_names GLOBAL PROPERTY LIONS_COMPONENT_NAMES)
  get_property(repository_root GLOBAL PROPERTY LIONS_COMPONENT_REPOSITORY_ROOT)
  foreach(name IN LISTS component_names)
    _lions_component_property(private_source "${name}" PRIVATE_SOURCE)
    add_subdirectory("${repository_root}/${private_source}" "components/${name}")
  endforeach()
endfunction()

function(lions_finalize_component_graph)
  get_property(component_names GLOBAL PROPERTY LIONS_COMPONENT_NAMES)
  get_property(registered GLOBAL PROPERTY LIONS_REGISTERED_COMPONENTS)
  if(NOT registered STREQUAL component_names)
    message(FATAL_ERROR
      "registered component order does not match the manifest; "
      "expected=${component_names}; actual=${registered}"
    )
  endif()

  foreach(name IN LISTS component_names)
    _lions_component_property(target "${name}" TARGET)
    foreach(property_name LINK_LIBRARIES INTERFACE_LINK_LIBRARIES)
      get_target_property(link_entries "${target}" "${property_name}")
      if(link_entries MATCHES "-NOTFOUND$")
        continue()
      endif()
      string(REGEX MATCHALL "Lions::[A-Z][A-Za-z0-9]*" aliases "${link_entries}")
      string(REGEX MATCHALL "lions[A-Z][A-Za-z0-9]*" raw_targets "${link_entries}")
      foreach(link_entry IN LISTS aliases raw_targets)
        set(dependency "")
        foreach(candidate IN LISTS component_names)
          _lions_component_property(candidate_target "${candidate}" TARGET)
          _lions_component_property(candidate_alias "${candidate}" ALIAS)
          if(link_entry STREQUAL candidate_target OR link_entry STREQUAL candidate_alias)
            set(dependency "${candidate}")
            break()
          endif()
        endforeach()
        if(dependency)
          lions_assert_component_dependency("${name}" "${dependency}")
        endif()
      endforeach()
    endforeach()
  endforeach()
endfunction()
