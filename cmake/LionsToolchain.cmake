# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

function(lions_validate_host_toolchain)
  if(NOT LIONS_STRICT_TOOLCHAIN)
    message(WARNING "LIONS_STRICT_TOOLCHAIN=OFF: this build is not Book 1 reference evidence")
    return()
  endif()

  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Book 1 reference host requires Linux; found ${CMAKE_SYSTEM_NAME}")
  endif()
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    message(FATAL_ERROR "Book 1 reference host requires x86_64; found ${CMAKE_SYSTEM_PROCESSOR}")
  endif()
  if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Book 1 reference host requires a 64-bit data model")
  endif()
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR
      "Lions reference builds require Clang 23 from the configured LLVM SDK; "
      "found ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION} at ${CMAKE_CXX_COMPILER}"
    )
  endif()
  if(NOT CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL "23.0.0" OR
     CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL "24.0.0")
    message(FATAL_ERROR
      "Lions reference builds require Clang major 23; "
      "found ${CMAKE_CXX_COMPILER_VERSION} at ${CMAKE_CXX_COMPILER}"
    )
  endif()
endfunction()

function(lions_validate_llvm_package)
  if(NOT LIONS_STRICT_TOOLCHAIN)
    return()
  endif()

  if(NOT LLVM_PACKAGE_VERSION STREQUAL "23.0.0git")
    message(FATAL_ERROR "Lions requires LLVM 23.0.0git; found ${LLVM_PACKAGE_VERSION} at ${LLVM_DIR}")
  endif()
  if(NOT LLVM_BUILD_TYPE STREQUAL "Release")
    message(FATAL_ERROR "Book 1 LLVM SDK must use CMAKE_BUILD_TYPE=Release; found ${LLVM_BUILD_TYPE}")
  endif()
  if(NOT LLVM_LINK_LLVM_DYLIB)
    message(FATAL_ERROR "Book 1 LLVM SDK must be built with LLVM_LINK_LLVM_DYLIB=ON")
  endif()
  if(NOT TARGET LLVM)
    message(FATAL_ERROR "Book 1 LLVM SDK must export the monolithic LLVM shared target")
  endif()
  if(NOT LLVM_ENABLE_ASSERTIONS)
    message(FATAL_ERROR "Book 1 LLVM SDK must be built with LLVM_ENABLE_ASSERTIONS=ON")
  endif()
  if(LLVM_ENABLE_EH)
    message(FATAL_ERROR "Book 1 LLVM SDK must be built with LLVM_ENABLE_EH=OFF")
  endif()
  if(LLVM_ENABLE_RTTI)
    message(FATAL_ERROR "Book 1 LLVM SDK must be built with LLVM_ENABLE_RTTI=OFF")
  endif()
  if(NOT "X86" IN_LIST LLVM_TARGETS_TO_BUILD)
    message(FATAL_ERROR "Book 1 LLVM SDK must contain the X86 target")
  endif()

  get_filename_component(lions_compiler_real "${CMAKE_CXX_COMPILER}" REALPATH)
  get_filename_component(lions_compiler_dir "${lions_compiler_real}" DIRECTORY)
  get_filename_component(lions_llvm_prefix "${LLVM_DIR}/../../.." REALPATH)
  get_filename_component(lions_expected_compiler_dir "${lions_llvm_prefix}/bin" REALPATH)
  if(NOT lions_compiler_dir STREQUAL lions_expected_compiler_dir)
    message(FATAL_ERROR
      "Clang and LLVMConfig.cmake must come from the same SDK prefix; "
      "compiler=${lions_compiler_real}, LLVM_DIR=${LLVM_DIR}"
    )
  endif()

  list(GET LLVM_INCLUDE_DIRS 0 lions_llvm_include_dir)
  set(lions_vcs_revision_header "${lions_llvm_include_dir}/llvm/Support/VCSRevision.h")
  if(NOT EXISTS "${lions_vcs_revision_header}")
    message(FATAL_ERROR "LLVM SDK is missing ${lions_vcs_revision_header}")
  endif()
  file(READ "${lions_vcs_revision_header}" lions_vcs_revision)
  if(NOT lions_vcs_revision MATCHES "dad32c83e5248803030a8600d6f3e822f58fbdd3")
    message(FATAL_ERROR "LLVM SDK revision does not match the Book 1 baseline")
  endif()
endfunction()
