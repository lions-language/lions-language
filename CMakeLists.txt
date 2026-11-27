# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

cmake_minimum_required(VERSION 3.25)

project(
  Lions
  VERSION 0.1.0
  DESCRIPTION "A production-oriented Go-source-compatible language toolchain"
  LANGUAGES CXX
)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(LionsToolchain)
include(LionsComponents)

option(LIONS_STRICT_TOOLCHAIN "Require the Book 1 reference host and LLVM toolchain" ON)
option(LIONS_ENABLE_WERROR "Treat Lions warnings as errors" ON)
option(LIONS_BUILD_FUZZERS "Build long-running libFuzzer entry points" OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

lions_validate_host_toolchain()

find_package(LLVM REQUIRED CONFIG)
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)
lions_validate_llvm_package()

message(STATUS "Lions ${PROJECT_VERSION}")
message(STATUS "Using LLVM ${LLVM_PACKAGE_VERSION} from ${LLVM_DIR}")
message(STATUS "LLVM assertions=${LLVM_ENABLE_ASSERTIONS} EH=${LLVM_ENABLE_EH} RTTI=${LLVM_ENABLE_RTTI}")

add_library(lions_project_options INTERFACE)
target_compile_features(lions_project_options INTERFACE cxx_std_20)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(
    lions_project_options
    INTERFACE
      -Wall
      -Wextra
      -Wpedantic
      $<$<BOOL:${LIONS_ENABLE_WERROR}>:-Werror>
  )
endif()

configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/Version.inc.in"
  "${CMAKE_CURRENT_BINARY_DIR}/include/lions/Config/Version.inc"
  @ONLY
)

separate_arguments(LLVM_DEFINITIONS_LIST NATIVE_COMMAND "${LLVM_DEFINITIONS}")

lions_load_component_manifest(
  "${CMAKE_CURRENT_SOURCE_DIR}/config/architecture/component-graph.json"
)
lions_add_component_subdirectories()
lions_finalize_component_graph()

add_executable(lions-toolchain-probe tools/toolchain-probe/main.cpp)
target_include_directories(lions-toolchain-probe SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(lions-toolchain-probe PRIVATE ${LLVM_DEFINITIONS_LIST})
target_link_libraries(
  lions-toolchain-probe
  PRIVATE
    Lions::Basic
    lions_project_options
    LLVM
)

add_executable(lion tools/lion/main.cpp)
target_link_libraries(lion PRIVATE Lions::Driver lions_project_options)

if(LIONS_BUILD_FUZZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "LIONS_BUILD_FUZZERS requires Clang")
  endif()
  add_executable(
    lions-syntax-parser-fuzzer
    fuzz/SyntaxParserFuzzer.cpp
    fuzz/StructuredFuzzerDriver.cpp
  )
  target_link_libraries(
    lions-syntax-parser-fuzzer
    PRIVATE Lions::Lex Lions::Parse lions_project_options
  )
  target_compile_options(lions-syntax-parser-fuzzer PRIVATE -fsanitize=address,undefined)
  target_link_options(lions-syntax-parser-fuzzer PRIVATE -fsanitize=address,undefined)

  add_executable(
    lions-lexer-fuzzer
    fuzz/LexerFuzzer.cpp
    fuzz/StructuredFuzzerDriver.cpp
  )
  target_link_libraries(lions-lexer-fuzzer PRIVATE Lions::Lex lions_project_options)
  target_compile_options(lions-lexer-fuzzer PRIVATE -fsanitize=address,undefined)
  target_link_options(lions-lexer-fuzzer PRIVATE -fsanitize=address,undefined)
endif()

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 3.7 REQUIRED COMPONENTS Interpreter)

  add_test(NAME book01.toolchain-probe COMMAND lions-toolchain-probe)
  set_tests_properties(
    book01.toolchain-probe
    PROPERTIES
      PASS_REGULAR_EXPRESSION "LLVM: 23\\.0\\.0git[\r\n]+Default target: x86_64-unknown-linux-gnu"
  )

  add_executable(lions-basic-unit-tests tests/Basic/SourceManagerTest.cpp)
  target_link_libraries(
    lions-basic-unit-tests
    PRIVATE Lions::Basic lions_project_options
  )
  add_test(
    NAME book01.basic-unit
    COMMAND
      lions-basic-unit-tests
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Basic/Inputs/physical.go"
  )

  add_executable(lions-diagnostic-unit-tests tests/Basic/DiagnosticTest.cpp)
  target_link_libraries(
    lions-diagnostic-unit-tests
    PRIVATE Lions::Basic lions_project_options
  )
  add_test(NAME book01.diagnostic-unit COMMAND lions-diagnostic-unit-tests)

  add_executable(lions-lex-unit-tests tests/Lex/LexerTest.cpp)
  target_link_libraries(
    lions-lex-unit-tests
    PRIVATE Lions::Lex lions_project_options
  )
  add_test(NAME book01.lex-unit COMMAND lions-lex-unit-tests)

  add_executable(lions-ast-unit-tests tests/AST/ASTTest.cpp)
  target_link_libraries(
    lions-ast-unit-tests
    PRIVATE Lions::AST lions_project_options
  )
  add_test(NAME book01.ast-unit COMMAND lions-ast-unit-tests)

  add_executable(lions-parse-unit-tests tests/Parse/ParserTest.cpp)
  target_link_libraries(
    lions-parse-unit-tests
    PRIVATE Lions::Parse lions_project_options
  )
  add_test(NAME book01.parse-unit COMMAND lions-parse-unit-tests)

  add_executable(lions-sema-unit-tests tests/Sema/SemaTest.cpp)
  target_link_libraries(
    lions-sema-unit-tests
    PRIVATE Lions::Lex Lions::Parse Lions::Sema lions_project_options
  )
  add_test(NAME book01.sema-unit COMMAND lions-sema-unit-tests)

  add_executable(lions-ir-unit-tests tests/IR/IRTest.cpp)
  target_link_libraries(
    lions-ir-unit-tests
    PRIVATE
      Lions::Lex
      Lions::Parse
      Lions::Sema
      Lions::HIR
      Lions::MIR
      lions_project_options
  )
  add_test(NAME book01.ir-unit COMMAND lions-ir-unit-tests)

  add_executable(lions-codegen-unit-tests tests/CodeGen/CodeGenTest.cpp)
  target_link_libraries(
    lions-codegen-unit-tests
    PRIVATE
      Lions::Lex
      Lions::Parse
      Lions::Sema
      Lions::HIR
      Lions::MIR
      Lions::CodeGen
      lions_project_options
  )
  add_test(
    NAME book01.codegen-unit
    COMMAND
      lions-codegen-unit-tests
      "${CMAKE_CURRENT_BINARY_DIR}/codegen-unit.o"
  )

  add_executable(lions-frontend-unit-tests tests/Frontend/FrontendTest.cpp)
  target_link_libraries(
    lions-frontend-unit-tests
    PRIVATE Lions::Frontend lions_project_options
  )
  add_test(
    NAME book01.frontend-unit
    COMMAND
      lions-frontend-unit-tests
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Frontend/Inputs/vertical.go"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Lex/Inputs/invalid.go"
      "${CMAKE_CURRENT_BINARY_DIR}/frontend-unit.o"
  )

  add_executable(lions-driver-unit-tests tests/Driver/DriverTest.cpp)
  target_link_libraries(
    lions-driver-unit-tests
    PRIVATE Lions::Driver lions_project_options
  )
  add_test(NAME book01.driver-unit COMMAND lions-driver-unit-tests)

  add_test(
    NAME book01.lion-cli
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Driver/cli_test.py"
      --lion
      "$<TARGET_FILE:lion>"
      --clang
      "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj
      "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --probe
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/E2E/Inputs/probe.go"
      --harness
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/E2E/Inputs/add_harness.cpp"
  )

  add_test(
    NAME book01.vertical-golden
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Golden/golden_test.py"
      --lion
      "$<TARGET_FILE:lion>"
      --input
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Frontend/Inputs/vertical.go"
      --expected
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Golden/vertical.expected"
      --output
      "${CMAKE_CURRENT_BINARY_DIR}/vertical-golden.o"
  )

  add_test(
    NAME book01.go-compatibility-inventory
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/compatibility/generate_go_inventory.py"
      --check
  )

  add_test(
    NAME book01.performance-harness-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/self_test.py"
      --plan
      "${CMAKE_CURRENT_SOURCE_DIR}/config/performance/book-01-go-baseline.json"
  )
  set_tests_properties(
    book01.performance-harness-selftest
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 180
      PASS_REGULAR_EXPRESSION "PASS performance harness self-test"
  )

  add_test(
    NAME book01.component-architecture
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/architecture/check_component_graph.py"
      --check
  )
  set_tests_properties(
    book01.component-architecture
    PROPERTIES
      PASS_REGULAR_EXPRESSION "PASS component architecture: 13 components, 2 consumer roots"
  )

  add_test(
    NAME book01.component-architecture-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/architecture/check_component_graph.py"
      --self-test
  )
  set_tests_properties(
    book01.component-architecture-selftest
    PROPERTIES
      PASS_REGULAR_EXPRESSION "PASS component architecture self-test: 6 mutations rejected"
  )

  add_test(
    NAME book01.component-dependency-negative
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/architecture/check_component_graph.py"
      --cmake-negative
      --cmake
      "${CMAKE_COMMAND}"
  )
  set_tests_properties(
    book01.component-dependency-negative
    PROPERTIES
      PASS_REGULAR_EXPRESSION "PASS CMake dependency negative: 2 Basic paths and Build -> Driver rejected"
  )

  add_test(
    NAME book02.grammar-coverage
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/syntax/check_go_grammar.py"
      --check
  )
  set_tests_properties(
    book02.grammar-coverage
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "PASS Go grammar coverage: 166 productions, 14 lexical sections, 7 compatibility requirements, 27 ownership groups"
  )

  add_test(
    NAME book02.grammar-coverage-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/syntax/check_go_grammar.py"
      --self-test
  )
  set_tests_properties(
    book02.grammar-coverage-selftest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "PASS Go grammar coverage self-test: 8 invalid mutations rejected"
  )

  add_executable(lions-unicode-lexer-tests tests/Syntax/UnicodeLexerTest.cpp)
  target_link_libraries(
    lions-unicode-lexer-tests
    PRIVATE Lions::Lex lions_project_options
  )
  target_include_directories(
    lions-unicode-lexer-tests
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/lib/Lex"
  )
  add_test(NAME book02.unicode-lexer COMMAND lions-unicode-lexer-tests)
  set_tests_properties(
    book02.unicode-lexer
    PROPERTIES
      PASS_REGULAR_EXPRESSION "PASS Unicode lexer/UTF-8/BOM/source-position tests"
  )

  add_test(
    NAME book02.unicode-table-generation
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/syntax/generate_unicode_tables.py"
      --check
  )
  set_tests_properties(
    book02.unicode-table-generation
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 180
      PASS_REGULAR_EXPRESSION "PASS Go Unicode 15\\.0\\.0 tables: 136052 letters/657, 670 digits/63 ranges"
  )

  add_executable(lions-complete-syntax-tests tests/Syntax/CompleteSyntaxTest.cpp)
  target_link_libraries(
    lions-complete-syntax-tests
    PRIVATE Lions::Lex Lions::Parse lions_project_options
  )
  add_test(
    NAME book02.complete-syntax
    COMMAND
      lions-complete-syntax-tests
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Syntax/Inputs/full.go"
  )
  set_tests_properties(
    book02.complete-syntax
    PROPERTIES
      PASS_REGULAR_EXPRESSION "PASS complete Go 1\\.24 lexer/parser/lossless/directive tests"
  )

  add_executable(lions-syntax-fuzz-smoke-tests tests/Syntax/SyntaxFuzzSmokeTest.cpp)
  target_link_libraries(
    lions-syntax-fuzz-smoke-tests
    PRIVATE Lions::Lex Lions::Parse lions_project_options
  )
  add_test(NAME book02.syntax-fuzz-smoke COMMAND lions-syntax-fuzz-smoke-tests)
  set_tests_properties(
    book02.syntax-fuzz-smoke
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION "PASS deterministic syntax fuzz smoke: 2048 mutations, seed 0x4c494f4e53594e54"
  )

  add_test(
    NAME book02.go-parse-differential
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/syntax/run_differential.py"
      --lion
      "$<TARGET_FILE:lion>"
      --report
      "${CMAKE_CURRENT_BINARY_DIR}/book02-differential.json"
  )
  set_tests_properties(
    book02.go-parse-differential
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 600
      PASS_REGULAR_EXPRESSION "PASS Go parse differential: 6035 production, 56 focused, 0 differences"
  )

  add_executable(lions-semantic-query-tests tests/Sema/SemanticQueryTest.cpp)
  target_link_libraries(
    lions-semantic-query-tests
    PRIVATE Lions::Frontend Lions::Sema lions_project_options
  )
  add_test(NAME book03.semantic-query-contract COMMAND lions-semantic-query-tests)
  set_tests_properties(
    book03.semantic-query-contract
    PROPERTIES
      PASS_REGULAR_EXPRESSION "PASS Book 3 semantic package query/recovery contract tests"
  )

  add_executable(lions-semantic-core-tests tests/Sema/SemanticCoreTest.cpp)
  target_link_libraries(
    lions-semantic-core-tests
    PRIVATE Lions::Frontend Lions::Sema Lions::Lex Lions::Parse lions_project_options
  )
  add_test(NAME book03.chapter-01 COMMAND lions-semantic-core-tests 01)
  add_test(
    NAME book03.chapter-02
    COMMAND
      lions-semantic-core-tests
      02
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/Sema/Inputs/source-root"
  )
  add_test(NAME book03.chapter-03 COMMAND lions-semantic-core-tests 03)
  add_test(NAME book03.chapter-04 COMMAND lions-semantic-core-tests 04)
  add_test(NAME book03.chapter-05 COMMAND lions-semantic-core-tests 05)
  add_test(NAME book03.chapter-06 COMMAND lions-semantic-core-tests 06)
  add_test(NAME book03.chapter-07 COMMAND lions-semantic-core-tests 07)
  add_test(NAME book03.chapter-08 COMMAND lions-semantic-core-tests 08)
  add_test(NAME book03.chapter-09 COMMAND lions-semantic-core-tests 09)
  add_test(NAME book03.chapter-10 COMMAND lions-semantic-core-tests 10)
  foreach(chapter_number 01 02 03 04 05 06 07 08 09 10)
    set_tests_properties(
      book03.chapter-${chapter_number}
      PROPERTIES PASS_REGULAR_EXPRESSION "PASS Book 3 semantic core chapter ${chapter_number}"
    )
  endforeach()

  add_executable(lions-advanced-semantics-tests tests/Sema/AdvancedSemanticsTest.cpp)
  target_link_libraries(
    lions-advanced-semantics-tests
    PRIVATE Lions::Sema lions_project_options
  )
  add_test(NAME book03.chapter-11 COMMAND lions-advanced-semantics-tests 11)
  add_test(NAME book03.chapter-12 COMMAND lions-advanced-semantics-tests 12)
  add_test(NAME book03.chapter-13 COMMAND lions-advanced-semantics-tests 13)
  add_test(NAME book03.chapter-14 COMMAND lions-advanced-semantics-tests 14)
  add_test(NAME book03.chapter-15 COMMAND lions-advanced-semantics-tests 15)
  add_test(NAME book03.chapter-16 COMMAND lions-advanced-semantics-tests 16)
  add_test(NAME book03.chapter-17 COMMAND lions-advanced-semantics-tests 17)
  foreach(chapter_number 11 12 13 14 15 16 17)
    set_tests_properties(
      book03.chapter-${chapter_number}
      PROPERTIES
        PASS_REGULAR_EXPRESSION
          "PASS Book 3 advanced semantics chapter ${chapter_number}"
    )
  endforeach()

  add_executable(
    lions-semantic-differential-tests
    tests/Sema/SemanticDifferentialTest.cpp
  )
  target_link_libraries(
    lions-semantic-differential-tests
    PRIVATE Lions::Sema Lions::Parse Lions::Lex lions_project_options
  )
  add_test(
    NAME book03.chapter-18
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/semantics/run_semantic_differential.py"
      --lions
      "$<TARGET_FILE:lions-semantic-differential-tests>"
      --report
      "${CMAKE_CURRENT_BINARY_DIR}/book03-semantic-differential.json"
  )
  set_tests_properties(
    book03.chapter-18
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 120
      PASS_REGULAR_EXPRESSION
        "PASS Go semantic differential: 12 focused cases, 0 differences, 342 types corpus and 3250 compile corpus inventoried"
  )

  add_test(
    NAME book03.static-semantics-coverage
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/semantics/check_go_semantics.py"
      --check
  )
  set_tests_properties(
    book03.static-semantics-coverage
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "PASS Go static semantics coverage: 128 headings classified, 108 in scope, 19 chapters, 19 verified/0 implemented records"
  )

  add_test(
    NAME book03.static-semantics-coverage-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/semantics/check_go_semantics.py"
      --self-test
  )
  set_tests_properties(
    book03.static-semantics-coverage-selftest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "PASS Go static semantics coverage self-test: 8 invalid mutations rejected"
  )

  add_executable(lions-book04-tests tests/MIR/Book04Test.cpp)
  target_link_libraries(
    lions-book04-tests
    PRIVATE
      Lions::Lex
      Lions::Parse
      Lions::Sema
      Lions::HIR
      Lions::MIR
      lions_project_options
  )
  foreach(chapter_name 00 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18)
    if(chapter_name STREQUAL "11")
      add_test(
        NAME book04.chapter-${chapter_name}
        COMMAND
          lions-book04-tests
          ${chapter_name}
          "${CMAKE_CURRENT_BINARY_DIR}/book04-generic-baseline.json"
      )
    elseif(chapter_name STREQUAL "16")
      add_test(
        NAME book04.chapter-${chapter_name}
        COMMAND
          lions-book04-tests
          ${chapter_name}
          "${CMAKE_CURRENT_BINARY_DIR}/book04-pass-report.json"
      )
    elseif(chapter_name STREQUAL "17")
      add_test(
        NAME book04.chapter-${chapter_name}
        COMMAND
          lions-book04-tests
          ${chapter_name}
          "${CMAKE_CURRENT_BINARY_DIR}/book04-interpreter-report.json"
      )
    else()
      add_test(
        NAME book04.chapter-${chapter_name}
        COMMAND lions-book04-tests ${chapter_name}
      )
    endif()
    set_tests_properties(
      book04.chapter-${chapter_name}
      PROPERTIES
        TIMEOUT 60
        PASS_REGULAR_EXPRESSION "PASS Book 4 HIR/MIR chapter ${chapter_name}"
    )
  endforeach()

  add_test(
    NAME book04.mir-differential
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/mir/run_differential.py"
      --lions
      "$<TARGET_FILE:lions-book04-tests>"
      --go
      "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --report
      "${CMAKE_CURRENT_BINARY_DIR}/book04-mir-differential.json"
  )
  set_tests_properties(
    book04.mir-differential
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 120
      PASS_REGULAR_EXPRESSION
        "PASS MIR differential: 5 deterministic cases, O0/optimized, 0 differences"
  )

  add_test(
    NAME book04.manifest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book04.py"
      --check
  )
  set_tests_properties(
    book04.manifest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 4 manifest: 19 chapters, 22 tests, 5 passes, 5 Go differential cases"
  )

  add_test(
    NAME book04.manifest-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book04.py"
      --self-test
  )
  set_tests_properties(
    book04.manifest-selftest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 4 manifest self-test: 8 invalid mutations rejected"
  )

  add_executable(lions-book05-tests tests/CodeGen/Book05Test.cpp)
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/book05-artifacts")
  target_link_libraries(
    lions-book05-tests
    PRIVATE Lions::MIR Lions::CodeGen lions_project_options
  )
  foreach(chapter_name 00 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19)
    add_test(
      NAME book05.chapter-${chapter_name}
      COMMAND
        lions-book05-tests
        ${chapter_name}
        "${CMAKE_CURRENT_BINARY_DIR}/book05-artifacts"
    )
    set_tests_properties(
      book05.chapter-${chapter_name}
      PROPERTIES
        TIMEOUT 90
        PASS_REGULAR_EXPRESSION "PASS Book 5 LLVM/backend chapter ${chapter_name}"
    )
  endforeach()

  add_test(
    NAME book05.conformance
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/codegen/run_book05_conformance.py"
      --lions "$<TARGET_FILE:lions-book05-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --llvm-dwarfdump "${LLVM_TOOLS_BINARY_DIR}/llvm-dwarfdump"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --go-source "${CMAKE_CURRENT_SOURCE_DIR}/tests/CodeGen/Inputs/book05_baseline.go"
      --reference-callee "${CMAKE_CURRENT_SOURCE_DIR}/tests/CodeGen/Inputs/book05_reference_callee.cpp"
      --allocation-kernel-source "${CMAKE_CURRENT_SOURCE_DIR}/tests/CodeGen/Inputs/book05_allocation_free_kernels.go"
      --allocation-go-driver "${CMAKE_CURRENT_SOURCE_DIR}/tests/CodeGen/Inputs/book05_allocation_free_driver.go"
      --allocation-lions-driver "${CMAKE_CURRENT_SOURCE_DIR}/tests/CodeGen/Inputs/book05_allocation_free_driver.cpp"
      --work-dir "${CMAKE_CURRENT_BINARY_DIR}/book05-conformance"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book05-conformance.json"
  )
  set_tests_properties(
    book05.conformance
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 180
      PASS_REGULAR_EXPRESSION
        "PASS Book 5 conformance: x86-64 O0/default/O2 link\\+run, DWARF/unwind, AArch64 object\\+disassembly, 3 allocation-free kernels, 0 differences"
  )

  add_test(
    NAME book05.manifest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book05.py"
      --check
  )
  set_tests_properties(
    book05.manifest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 5 manifest: 20 chapters, 23 tests, x86 O0/O2, AArch64 object, 3 allocation-free kernels, 21 runtime declarations"
  )

  add_test(
    NAME book05.manifest-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book05.py"
      --self-test
  )
  set_tests_properties(
    book05.manifest-selftest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 5 manifest self-test: 11 invalid mutations rejected"
  )

  add_executable(lions-book06-tests tests/Runtime/Book06Test.cpp)
  add_executable(lions-book06-benchmark tests/Runtime/Book06Benchmark.cpp)
  add_executable(
    lions-book06-reference-inspector
    tests/Runtime/Inputs/book06_reference_inspector.cpp
  )
  target_link_libraries(lions-book06-reference-inspector PRIVATE lions_project_options)
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/book06-artifacts")
  target_link_libraries(
    lions-book06-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  target_link_libraries(
    lions-book06-benchmark
    PRIVATE Lions::Runtime lions_project_options
  )
  foreach(chapter_name 00 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17)
    add_test(
      NAME book06.chapter-${chapter_name}
      COMMAND
        lions-book06-tests
        ${chapter_name}
        "${CMAKE_CURRENT_BINARY_DIR}/book06-artifacts"
    )
    set_tests_properties(
      book06.chapter-${chapter_name}
      PROPERTIES
        TIMEOUT 60
        PASS_REGULAR_EXPRESSION "PASS Book 6 object/runtime chapter ${chapter_name}"
    )
  endforeach()

  add_test(
    NAME book06.conformance
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book06_conformance.py"
      --runtime-test "$<TARGET_FILE:lions-book06-tests>"
      --inspector "$<TARGET_FILE:lions-book06-reference-inspector>"
      --nm "${CMAKE_NM}"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --work-dir "${CMAKE_CURRENT_BINARY_DIR}/book06-conformance"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book06-conformance.json"
  )
  set_tests_properties(
    book06.conformance
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 6 conformance: 230 ABI measurements, 27 exact symbols, 5 invalid-frame rejections"
  )

  add_test(
    NAME book06.performance
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book06_performance.py"
      --lions "$<TARGET_FILE:lions-book06-benchmark>"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --go-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Runtime/Inputs/book06_benchmark.go"
      --work-dir "${CMAKE_CURRENT_BINARY_DIR}/book06-performance"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book06-performance.json"
  )
  set_tests_properties(
    book06.performance
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 120
      PASS_REGULAR_EXPRESSION
        "PASS Book 6 performance: 6 object kernels, Lions/Go checksums equal, trend-only"
  )

  add_test(
    NAME book06.manifest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book06.py"
      --check
  )
  set_tests_properties(
    book06.manifest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 6 manifest: 18 chapters, 22 tests, 27 runtime symbols, 6 object kernels"
  )

  add_test(
    NAME book06.manifest-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book06.py"
      --self-test
  )
  set_tests_properties(
    book06.manifest-selftest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 6 manifest self-test: 11 invalid mutations rejected"
  )

  add_executable(lions-book07-abi-tests tests/Runtime/Book07ABITest.cpp)
  target_link_libraries(
    lions-book07-abi-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME book07.slice-01-abi COMMAND lions-book07-abi-tests)
  set_tests_properties(
    book07.slice-01-abi
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 01 ABI: 3 records, 13 invalid mutations rejected"
  )

  add_executable(lions-book07-arena-tests tests/Runtime/Book07ArenaTest.cpp)
  target_link_libraries(
    lions-book07-arena-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME book07.slice-02a-virtual-arena COMMAND lions-book07-arena-tests)
  set_tests_properties(
    book07.slice-02a-virtual-arena
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 02A virtual arena: reserve/commit/decommit bounds exact"
  )

  add_executable(lions-book07-allocation-tests tests/Runtime/Book07AllocationTest.cpp)
  target_link_libraries(
    lions-book07-allocation-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME book07.slice-02b-object-allocation COMMAND lions-book07-allocation-tests)
  set_tests_properties(
    book07.slice-02b-object-allocation
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 02B allocation: size classes, limits, zeroing exact"
  )

  add_executable(lions-book07-stw-tests tests/Runtime/Book07STWTest.cpp)
  target_link_libraries(
    lions-book07-stw-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME book07.slice-02c-precise-stw COMMAND lions-book07-stw-tests)
  set_tests_properties(
    book07.slice-02c-precise-stw
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 02C precise STW: roots, cycles, sweep, finalizer exact"
  )

  add_executable(lions-book07-runtime-integration-tests
    tests/Runtime/Book07RuntimeIntegrationTest.cpp
  )
  target_link_libraries(
    lions-book07-runtime-integration-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-02d-runtime-integration
    COMMAND lions-book07-runtime-integration-tests
  )
  set_tests_properties(
    book07.slice-02d-runtime-integration
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 02D Runtime integration: explicit STW and module roots exact"
  )

  add_executable(lions-book07-stackmap-parser-tests
    tests/Runtime/Book07StackMapParserTest.cpp
  )
  target_link_libraries(
    lions-book07-stackmap-parser-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-03a-stackmap-parser
    COMMAND lions-book07-stackmap-parser-tests
  )
  set_tests_properties(
    book07.slice-03a-stackmap-parser
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 03A stack-map parser: v3/v0 exact join, invalid corpus rejected"
  )

  add_executable(lions-book07-stack-walker-tests
    tests/Runtime/Book07StackWalkerTest.cpp
  )
  target_link_libraries(
    lions-book07-stack-walker-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-03b-stackmap-walker
    COMMAND lions-book07-stack-walker-tests
  )
  set_tests_properties(
    book07.slice-03b-stackmap-walker
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 03B stack walker: x86-64 locations and interior bases exact"
  )

  add_executable(lions-book07-gc-metadata-tests
    tests/CodeGen/Book07GCMetadataTest.cpp
  )
  target_link_libraries(
    lions-book07-gc-metadata-tests
    PRIVATE Lions::CodeGen Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-03c1-gc-metadata
    COMMAND
      lions-book07-gc-metadata-tests
      "${CMAKE_CURRENT_SOURCE_DIR}/include/lions/CodeGen/GCMetadata.h"
      "${CMAKE_CURRENT_SOURCE_DIR}/lib/CodeGen/GCMetadata.cpp"
  )
  set_tests_properties(
    book07.slice-03c1-gc-metadata
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 03C1 GC metadata: stable IDs, exact ordinals, 12 invalid inputs rejected"
  )

  add_executable(lions-book07-llvm-stackmap-tests
    tests/CodeGen/Book07LLVMStackMapTest.cpp
  )
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/book07-stackmap-intrinsic")
  target_link_libraries(
    lions-book07-llvm-stackmap-tests
    PRIVATE Lions::CodeGen Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-03c2-llvm-stackmap
    COMMAND
      lions-book07-llvm-stackmap-tests
      "${CMAKE_CURRENT_BINARY_DIR}/book07-stackmap-intrinsic"
      physical
  )
  set_tests_properties(
    book07.slice-03c2-llvm-stackmap
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 03C2 LLVM stack maps: O0/O2 IDs and 3-value ordinals exact"
  )

  add_test(
    NAME book07.slice-03c3-semantic-section
    COMMAND
      lions-book07-llvm-stackmap-tests
      "${CMAKE_CURRENT_BINARY_DIR}/book07-stackmap-intrinsic"
      semantic
  )
  set_tests_properties(
    book07.slice-03c3-semantic-section
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 03C3 semantic section: O0/O2 exact bytes and zero join differences"
  )

  add_test(
    NAME book07.slice-03d-object-e2e
    COMMAND
      lions-book07-llvm-stackmap-tests
      "${CMAKE_CURRENT_BINARY_DIR}/book07-stackmap-intrinsic"
      e2e
  )
  set_tests_properties(
    book07.slice-03d-object-e2e
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 03D object E2E: O0/O2 two safepoints, 13 roots, zero differences"
  )

  add_executable(lions-book07-concurrent-mark-tests
    tests/Runtime/Book07ConcurrentMarkTest.cpp
  )
  target_link_libraries(
    lions-book07-concurrent-mark-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-04a-incremental-mark
    COMMAND lions-book07-concurrent-mark-tests
  )
  set_tests_properties(
    book07.slice-04a-incremental-mark
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 04A incremental mark: roots, budgets, phases, sweep exact"
  )

  add_executable(lions-book07-barrier-tests tests/Runtime/Book07BarrierTest.cpp)
  target_link_libraries(
    lions-book07-barrier-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME book07.slice-04b-write-barriers COMMAND lions-book07-barrier-tests)
  set_tests_properties(
    book07.slice-04b-write-barriers
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 04B barriers: deletion, insertion, root, bulk, zero exact"
  )

  add_executable(lions-book07-concurrent-lifecycle-tests
    tests/Runtime/Book07ConcurrentLifecycleTest.cpp
  )
  target_link_libraries(
    lions-book07-concurrent-lifecycle-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-04c-concurrent-lifecycle
    COMMAND lions-book07-concurrent-lifecycle-tests
  )
  set_tests_properties(
    book07.slice-04c-concurrent-lifecycle
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 04C lifecycle: assist, finalizer, weak, scavenge exact"
  )

  add_executable(lions-book07-concurrent-stress-tests
    tests/Runtime/Book07ConcurrentStressTest.cpp
  )
  target_link_libraries(
    lions-book07-concurrent-stress-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book07.slice-04d-concurrent-stress
    COMMAND lions-book07-concurrent-stress-tests
  )
  set_tests_properties(
    book07.slice-04d-concurrent-stress
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 04D stress: 8192 allocations, 32 cycles, 4 threads exact"
  )

  add_executable(lions-book07-stack-range-tests
    tests/Runtime/Book07StackRangeTest.cpp
  )
  target_link_libraries(
    lions-book07-stack-range-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-05a-stack-ranges
    COMMAND lions-book07-stack-range-tests
  )
  set_tests_properties(
    book07.slice-05a-stack-ranges
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 05A stack ranges: tokens, bounds, phase, prohibition exact"
  )

  add_executable(lions-book07-growing-stack-strategy-tests
    tests/Runtime/Book07GrowingStackStrategyTest.cpp
  )
  target_link_libraries(
    lions-book07-growing-stack-strategy-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-05b-stack-strategies
    COMMAND lions-book07-growing-stack-strategy-tests
  )
  set_tests_properties(
    book07.slice-05b-stack-strategies
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 05B stack strategies: fixed, reserved, copying exact"
  )

  add_executable(lions-book07-stack-adjustment-tests
    tests/Runtime/Book07StackAdjustmentTest.cpp
  )
  target_link_libraries(
    lions-book07-stack-adjustment-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-05c-stack-adjustment
    COMMAND lions-book07-stack-adjustment-tests
  )
  set_tests_properties(
    book07.slice-05c-stack-adjustment
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 05C stack adjustment: interior, external, metadata exact"
  )

  add_executable(lions-book07-safepoint-tests
    tests/Runtime/Book07SafepointTest.cpp
  )
  target_link_libraries(
    lions-book07-safepoint-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-05d1-safepoint-coordinator
    COMMAND lions-book07-safepoint-tests
  )
  set_tests_properties(
    book07.slice-05d1-safepoint-coordinator
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 05D1 safepoints: park, native, quorum, epochs exact"
  )

  add_executable(lions-book07-stack-integration-tests
    tests/Runtime/Book07StackIntegrationTest.cpp
  )
  add_executable(lions-book07-benchmark tests/Runtime/Book07Benchmark.cpp)
  target_link_libraries(
    lions-book07-stack-integration-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  target_link_libraries(
    lions-book07-benchmark
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book07.slice-05d2-stack-integration
    COMMAND lions-book07-stack-integration-tests
  )
  set_tests_properties(
    book07.slice-05d2-stack-integration
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 slice 05D2 integration: recursion, unwind, GC, overflow exact"
  )

  function(lions_add_book07_chapter chapter pass_regex)
    add_test(NAME book07.chapter-${chapter} COMMAND ${ARGN})
    set_tests_properties(
      book07.chapter-${chapter}
      PROPERTIES
        TIMEOUT 90
        PASS_REGULAR_EXPRESSION "${pass_regex}"
    )
  endfunction()

  lions_add_book07_chapter(
    00
    "PASS Book 7 slice 03D object E2E"
    lions-book07-llvm-stackmap-tests
    "${CMAKE_CURRENT_BINARY_DIR}/book07-stackmap-intrinsic"
    e2e
  )
  lions_add_book07_chapter(
    01 "PASS Book 7 slice 02A virtual arena" lions-book07-arena-tests
  )
  lions_add_book07_chapter(
    02 "PASS Book 7 slice 02B allocation" lions-book07-allocation-tests
  )
  lions_add_book07_chapter(
    03 "PASS Book 7 slice 04C lifecycle" lions-book07-concurrent-lifecycle-tests
  )
  lions_add_book07_chapter(
    04 "PASS Book 7 slice 02C precise STW" lions-book07-stw-tests
  )
  lions_add_book07_chapter(
    05 "PASS Book 7 slice 05A stack ranges" lions-book07-stack-range-tests
  )
  lions_add_book07_chapter(
    06 "PASS Book 7 slice 03C1 GC metadata" lions-book07-gc-metadata-tests
    "${CMAKE_CURRENT_SOURCE_DIR}/include/lions/CodeGen/GCMetadata.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/lib/CodeGen/GCMetadata.cpp"
  )
  lions_add_book07_chapter(
    07
    "PASS Book 7 slice 03C2 LLVM stack maps"
    lions-book07-llvm-stackmap-tests
    "${CMAKE_CURRENT_BINARY_DIR}/book07-stackmap-intrinsic"
    physical
  )
  lions_add_book07_chapter(
    08 "PASS Book 7 slice 03B stack walker" lions-book07-stack-walker-tests
  )
  lions_add_book07_chapter(
    09
    "PASS Book 7 slice 03D object E2E"
    lions-book07-llvm-stackmap-tests
    "${CMAKE_CURRENT_BINARY_DIR}/book07-stackmap-intrinsic"
    e2e
  )
  lions_add_book07_chapter(
    10 "PASS Book 7 slice 02C precise STW" lions-book07-stw-tests
  )
  lions_add_book07_chapter(
    11 "PASS Book 7 slice 04B barriers" lions-book07-barrier-tests
  )
  lions_add_book07_chapter(
    12 "PASS Book 7 slice 04A incremental mark" lions-book07-concurrent-mark-tests
  )
  lions_add_book07_chapter(
    13 "PASS Book 7 slice 04C lifecycle" lions-book07-concurrent-lifecycle-tests
  )
  lions_add_book07_chapter(
    14 "PASS Book 7 slice 04D stress" lions-book07-concurrent-stress-tests
  )
  lions_add_book07_chapter(
    15 "PASS Book 7 slice 05B stack strategies"
    lions-book07-growing-stack-strategy-tests
  )
  lions_add_book07_chapter(
    16 "PASS Book 7 slice 05C stack adjustment" lions-book07-stack-adjustment-tests
  )
  lions_add_book07_chapter(
    17 "PASS Book 7 slice 05D1 safepoints" lions-book07-safepoint-tests
  )
  lions_add_book07_chapter(
    18 "PASS Book 7 slice 05D2 integration" lions-book07-stack-integration-tests
  )

  add_test(
    NAME book07.conformance
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book07_conformance.py"
      --abi-test "$<TARGET_FILE:lions-book07-abi-tests>"
      --parser-test "$<TARGET_FILE:lions-book07-stackmap-parser-tests>"
      --walker-test "$<TARGET_FILE:lions-book07-stack-walker-tests>"
      --metadata-test "$<TARGET_FILE:lions-book07-gc-metadata-tests>"
      --metadata-header "${CMAKE_CURRENT_SOURCE_DIR}/include/lions/CodeGen/GCMetadata.h"
      --metadata-source "${CMAKE_CURRENT_SOURCE_DIR}/lib/CodeGen/GCMetadata.cpp"
      --llvm-test "$<TARGET_FILE:lions-book07-llvm-stackmap-tests>"
      --work-dir "${CMAKE_CURRENT_BINARY_DIR}/book07-conformance"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book07-conformance.json"
  )
  set_tests_properties(
    book07.conformance
    PROPERTIES
      TIMEOUT 120
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 conformance: 2 safepoints, 26 roots, 25 invalid mutations, 0 differences"
  )

  add_test(
    NAME book07.torture
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book07_torture.py"
      --stress-test "$<TARGET_FILE:lions-book07-concurrent-stress-tests>"
      --integration-test "$<TARGET_FILE:lions-book07-stack-integration-tests>"
      --barrier-test "$<TARGET_FILE:lions-book07-barrier-tests>"
      --lifecycle-test "$<TARGET_FILE:lions-book07-concurrent-lifecycle-tests>"
      --adjustment-test "$<TARGET_FILE:lions-book07-stack-adjustment-tests>"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book07-torture.json"
  )
  set_tests_properties(
    book07.torture
    PROPERTIES
      TIMEOUT 120
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 torture: 8192 allocations, 32 cycles, 80 frames, 0 failures"
  )

  add_test(
    NAME book07.performance
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book07_performance.py"
      --lions "$<TARGET_FILE:lions-book07-benchmark>"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --go-source "${CMAKE_CURRENT_SOURCE_DIR}/tests/Runtime/Inputs/book07_benchmark.go"
      --work-dir "${CMAKE_CURRENT_BINARY_DIR}/book07-performance"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book07-performance.json"
  )
  set_tests_properties(
    book07.performance
    PROPERTIES
      RUN_SERIAL TRUE
      TIMEOUT 180
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 performance: 3 memory kernels, Lions/Go checksums equal, trend-only"
  )

  add_test(
    NAME book07.soak-smoke
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book07_soak.py"
      --stress-test "$<TARGET_FILE:lions-book07-concurrent-stress-tests>"
      --stack-test "$<TARGET_FILE:lions-book07-stack-integration-tests>"
      --duration 1
      --report "${CMAKE_CURRENT_BINARY_DIR}/book07-soak-smoke.json"
  )
  set_tests_properties(
    book07.soak-smoke
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 soak smoke: 1s requested, not final evidence"
  )

  add_test(
    NAME book07.manifest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book07.py"
      --check
  )
  set_tests_properties(
    book07.manifest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 manifest: 19 chapters, 45 tests, 20 slices, prerelease soak deferred"
  )

  add_test(
    NAME book07.manifest-selftest
    COMMAND
      "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book07.py"
      --self-test
  )
  set_tests_properties(
    book07.manifest-selftest
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 7 manifest self-test: 14 invalid mutations rejected"
  )

  add_executable(lions-book08-scheduler-abi-tests
    tests/Runtime/Book08SchedulerABITest.cpp
  )
  target_link_libraries(
    lions-book08-scheduler-abi-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book08.slice-01a-scheduler-abi
    COMMAND lions-book08-scheduler-abi-tests
  )
  set_tests_properties(
    book08.slice-01a-scheduler-abi
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 01A scheduler ABI: G/M/P ownership, 19 invalid mutations rejected"
  )

  add_executable(lions-book08-scheduler-state-tests
    tests/Runtime/Book08SchedulerStateTest.cpp
  )
  target_link_libraries(
    lions-book08-scheduler-state-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book08.slice-01b-scheduler-registry
    COMMAND lions-book08-scheduler-state-tests
  )
  set_tests_properties(
    book08.slice-01b-scheduler-registry
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 01B scheduler registry: park/ready/exit ownership exact"
  )

  add_executable(lions-book08-run-queue-tests
    tests/Runtime/Book08RunQueueTest.cpp
  )
  target_link_libraries(
    lions-book08-run-queue-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book08.slice-01c-run-queues
    COMMAND lions-book08-run-queue-tests
  )
  set_tests_properties(
    book08.slice-01c-run-queues
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 01C run queues: overflow, steal, runnext fairness exact"
  )

  add_executable(lions-book08-context-tests
    tests/Runtime/Book08ContextTest.cpp
  )
  target_link_libraries(
    lions-book08-context-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book08.slice-02a-context-roundtrip
    COMMAND lions-book08-context-tests
  )
  set_tests_properties(
    book08.slice-02a-context-roundtrip
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 02A context: x86-64 round-trip and cross-host migration exact, 9 invalid inputs rejected"
  )

  add_executable(lions-book08-goroutine-execution-tests
    tests/Runtime/Book08GoroutineExecutionTest.cpp
  )
  target_link_libraries(
    lions-book08-goroutine-execution-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(
    NAME book08.slice-02b-goroutine-execution
    COMMAND lions-book08-goroutine-execution-tests
  )
  set_tests_properties(
    book08.slice-02b-goroutine-execution
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 02B goroutine: entry, yield, park, ready, return exact"
  )

  add_executable(lions-book08-worker-tls-tests
    tests/Runtime/Book08WorkerTLSTest.cpp
  )
  target_link_libraries(
    lions-book08-worker-tls-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book08.slice-02c-worker-tls
    COMMAND lions-book08-worker-tls-tests
  )
  set_tests_properties(
    book08.slice-02c-worker-tls
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 02C worker: TLS, bounded loop, cross-thread steal exact"
  )

  add_executable(lions-book08-mn-stress-tests
    tests/Runtime/Book08MNStressTest.cpp
  )
  target_link_libraries(
    lions-book08-mn-stress-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book08.slice-02d-mn-stress
    COMMAND lions-book08-mn-stress-tests
  )
  set_tests_properties(
    book08.slice-02d-mn-stress
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 02D M:N stress: 128 G, fixed seed, exact completion"
  )

  add_executable(lions-book08-park-sync-tests
    tests/Runtime/Book08ParkSyncTest.cpp
  )
  target_link_libraries(
    lions-book08-park-sync-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book08.slice-03-park-sync
    COMMAND lions-book08-park-sync-tests
  )
  set_tests_properties(
    book08.slice-03-park-sync
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 03 park/sync: commit, cancel, semaphore, mutex, note exact"
  )

  add_executable(lions-book08-channel-select-tests
    tests/Runtime/Book08ChannelSelectTest.cpp
  )
  target_link_libraries(
    lions-book08-channel-select-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book08.slice-04-channel-select
    COMMAND lions-book08-channel-select-tests
  )
  set_tests_properties(
    book08.slice-04-channel-select
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 04 channel/select: buffer, close, stack wait, select exact"
  )

  add_executable(lions-book08-os-runtime-tests
    tests/Runtime/Book08OSRuntimeTest.cpp
  )
  target_link_libraries(
    lions-book08-os-runtime-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book08.slice-05-os-runtime
    COMMAND lions-book08-os-runtime-tests
  )
  set_tests_properties(
    book08.slice-05-os-runtime
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 05 OS runtime: timer, epoll generation, syscall handoff exact"
  )

  add_executable(lions-book08-tcp-echo-tests
    tests/Runtime/Book08TCPEchoTest.cpp
  )
  target_link_libraries(
    lions-book08-tcp-echo-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book08.slice-05b-tcp-echo
    COMMAND lions-book08-tcp-echo-tests
  )
  set_tests_properties(
    book08.slice-05b-tcp-echo
    PROPERTIES
      TIMEOUT 90
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 05B TCP echo: 256 clients, 1 KiB checksum, graceful stop"
  )

  add_executable(lions-book08-preemption-diagnostics-tests
    tests/Runtime/Book08PreemptionDiagnosticsTest.cpp
  )
  target_link_libraries(
    lions-book08-preemption-diagnostics-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book08.slice-06-preemption-diagnostics
    COMMAND lions-book08-preemption-diagnostics-tests
  )
  set_tests_properties(
    book08.slice-06-preemption-diagnostics
    PROPERTIES
      TIMEOUT 60
      PASS_REGULAR_EXPRESSION
        "PASS Book 8 slice 06 preemption/diagnostics: defer, deadlock, dump, trace exact"
  )

  add_executable(lions-book08-benchmark
    tests/Runtime/Book08Benchmark.cpp
  )
  target_link_libraries(
    lions-book08-benchmark
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )

  add_executable(lions-book12-scheduler-scaling
    tests/Performance/Book12SchedulerScalingDriver.cpp
  )
  target_link_libraries(
    lions-book12-scheduler-scaling
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )

  add_executable(lions-book12-gc-shape
    tests/Performance/Book12GCShapeDriver.cpp
  )
  target_link_libraries(
    lions-book12-gc-shape
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book12.mx02-pointer-map-active-gc-smoke
    COMMAND lions-book12-gc-shape
      pointer-map-active-gc interface-pointer interface-pointer mark-active
  )
  add_test(
    NAME book12.mx02-pointer-slice-active-gc-smoke
    COMMAND lions-book12-gc-shape pointer-slice-active-gc append mark-active
  )
  set_tests_properties(
    book12.mx02-pointer-map-active-gc-smoke
    book12.mx02-pointer-slice-active-gc-smoke
    PROPERTIES TIMEOUT 90 LABELS "book12;book12-active;book12-expanded"
  )

  add_executable(lions-book12-gc-lifecycle
    tests/Performance/Book12GCLifecycleDriver.cpp
  )
  target_link_libraries(
    lions-book12-gc-lifecycle
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book12.mx03-automatic-gc-smoke
    COMMAND lions-book12-gc-lifecycle automatic-gc 4 medium
  )
  add_test(
    NAME book12.mx03-concurrent-gc-mutation-smoke
    COMMAND lions-book12-gc-lifecycle
      concurrent-gc-mutation 4 medium map-write
  )
  add_test(
    NAME book12.mx03-gc-assist-pressure-smoke
    COMMAND lions-book12-gc-lifecycle gc-assist-pressure 4 high
  )
  set_tests_properties(
    book12.mx03-automatic-gc-smoke
    book12.mx03-concurrent-gc-mutation-smoke
    book12.mx03-gc-assist-pressure-smoke
    PROPERTIES TIMEOUT 120 LABELS "book12;book12-active;book12-expanded"
  )

  add_executable(lions-book12-map-shape
    tests/Performance/Book12MapShapeDriver.cpp
  )
  target_link_libraries(
    lions-book12-map-shape
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book12.mx04-map-cardinality-smoke
    COMMAND lions-book12-map-shape map-int-cardinality 1024 churn
  )
  add_test(
    NAME book12.mx04-map-float-smoke
    COMMAND lions-book12-map-shape map-float-semantics nan delete
  )
  add_test(
    NAME book12.mx04-map-collision-smoke
    COMMAND lions-book12-map-shape map-collision-corpus 1024 high
  )
  set_tests_properties(
    book12.mx04-map-cardinality-smoke
    book12.mx04-map-float-smoke
    book12.mx04-map-collision-smoke
    PROPERTIES TIMEOUT 120 LABELS "book12;book12-active;book12-expanded"
  )

  add_executable(lions-book12-slice-shape
    tests/Performance/Book12SliceShapeDriver.cpp
  )
  target_link_libraries(
    lions-book12-slice-shape
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(
    NAME book12.mx05-slice-size-class-smoke
    COMMAND lions-book12-slice-shape slice-size-class multiappend 32769 pointer yes
  )
  add_test(
    NAME book12.mx05-slice-copy-overlap-smoke
    COMMAND lions-book12-slice-shape slice-copy-overlap source-before-destination 32768 pointer
  )
  add_test(
    NAME book12.mx05-slice-clear-smoke
    COMMAND lions-book12-slice-shape slice-clear-shape 65536 pointer no
  )
  set_tests_properties(
    book12.mx05-slice-size-class-smoke
    book12.mx05-slice-copy-overlap-smoke
    book12.mx05-slice-clear-smoke
    PROPERTIES TIMEOUT 120 LABELS "book12;book12-active;book12-expanded"
  )

  add_executable(lions-book12-startup-scale
    tests/Performance/Book12StartupScaleDriver.cpp
  )
  target_link_libraries(
    lions-book12-startup-scale
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )

  function(lions_add_book08_chapter chapter pass_regex)
    add_test(NAME book08.chapter-${chapter} COMMAND ${ARGN})
    set_tests_properties(book08.chapter-${chapter} PROPERTIES TIMEOUT 90 PASS_REGULAR_EXPRESSION "${pass_regex}")
  endfunction()
  lions_add_book08_chapter(00 "PASS Book 8 slice 01B" lions-book08-scheduler-state-tests)
  lions_add_book08_chapter(01 "PASS Book 8 slice 02C" lions-book08-worker-tls-tests)
  lions_add_book08_chapter(02 "PASS Book 8 slice 02A" lions-book08-context-tests)
  lions_add_book08_chapter(03 "PASS Book 8 slice 02B" lions-book08-goroutine-execution-tests)
  lions_add_book08_chapter(04 "PASS Book 8 slice 01C" lions-book08-run-queue-tests)
  lions_add_book08_chapter(05 "PASS Book 8 slice 02D" lions-book08-mn-stress-tests)
  lions_add_book08_chapter(06 "PASS Book 8 slice 03" lions-book08-park-sync-tests)
  lions_add_book08_chapter(07 "PASS Book 8 slice 03" lions-book08-park-sync-tests)
  lions_add_book08_chapter(08 "PASS Book 8 slice 04" lions-book08-channel-select-tests)
  lions_add_book08_chapter(09 "PASS Book 8 slice 04" lions-book08-channel-select-tests)
  lions_add_book08_chapter(10 "PASS Book 8 slice 04" lions-book08-channel-select-tests)
  lions_add_book08_chapter(11 "PASS Book 8 slice 05" lions-book08-os-runtime-tests)
  lions_add_book08_chapter(12 "PASS Book 8 slice 05" lions-book08-os-runtime-tests)
  lions_add_book08_chapter(13 "PASS Book 8 slice 05" lions-book08-os-runtime-tests)
  lions_add_book08_chapter(14 "PASS Book 8 slice 06" lions-book08-preemption-diagnostics-tests)
  lions_add_book08_chapter(15 "PASS Book 8 slice 06" lions-book08-preemption-diagnostics-tests)
  lions_add_book08_chapter(16 "PASS Book 8 slice 06" lions-book08-preemption-diagnostics-tests)
  lions_add_book08_chapter(17 "PASS Book 8 slice 04" lions-book08-channel-select-tests)
  lions_add_book08_chapter(18 "PASS Book 8 slice 02D" lions-book08-mn-stress-tests)

  add_test(NAME book08.conformance COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book08_conformance.py"
    --abi "$<TARGET_FILE:lions-book08-scheduler-abi-tests>"
    --mn "$<TARGET_FILE:lions-book08-mn-stress-tests>"
    --sync "$<TARGET_FILE:lions-book08-park-sync-tests>"
    --channel "$<TARGET_FILE:lions-book08-channel-select-tests>"
    --os-runtime "$<TARGET_FILE:lions-book08-os-runtime-tests>"
    --preemption "$<TARGET_FILE:lions-book08-preemption-diagnostics-tests>"
    --report "${CMAKE_CURRENT_BINARY_DIR}/book08-conformance.json")
  set_tests_properties(book08.conformance PROPERTIES TIMEOUT 180 PASS_REGULAR_EXPRESSION
    "PASS Book 8 conformance: 6 workloads, scheduler ABI v0, 0 failures")

  add_test(NAME book08.stress COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book08_stress.py"
    --mn "$<TARGET_FILE:lions-book08-mn-stress-tests>"
    --sync "$<TARGET_FILE:lions-book08-park-sync-tests>"
    --channel "$<TARGET_FILE:lions-book08-channel-select-tests>"
    --os-runtime "$<TARGET_FILE:lions-book08-os-runtime-tests>"
    --preemption "$<TARGET_FILE:lions-book08-preemption-diagnostics-tests>"
    --tcp "$<TARGET_FILE:lions-book08-tcp-echo-tests>"
    --report "${CMAKE_CURRENT_BINARY_DIR}/book08-stress.json")
  set_tests_properties(book08.stress PROPERTIES TIMEOUT 180 PASS_REGULAR_EXPRESSION
    "PASS Book 8 stress: 128 G, stack-copy/channel/IO/preemption, 0 failures")

  add_test(NAME book08.performance COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book08_performance.py"
    --lions "$<TARGET_FILE:lions-book08-benchmark>"
    --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
    --go-source "${CMAKE_CURRENT_SOURCE_DIR}/tests/Runtime/Inputs/book08_benchmark.go"
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/book08-performance"
    --report "${CMAKE_CURRENT_BINARY_DIR}/book08-performance.json")
  set_tests_properties(book08.performance PROPERTIES RUN_SERIAL TRUE TIMEOUT 300 PASS_REGULAR_EXPRESSION
    "PASS Book 8 performance delta: 6 kernels, Lions/Go checksums equal, trend-only")

  add_test(NAME book08.soak-smoke COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/runtime/run_book08_soak.py"
    --workload "$<TARGET_FILE:lions-book08-mn-stress-tests>"
    --workload "$<TARGET_FILE:lions-book08-channel-select-tests>"
    --workload "$<TARGET_FILE:lions-book08-os-runtime-tests>"
    --workload "$<TARGET_FILE:lions-book08-preemption-diagnostics-tests>"
    --workload "$<TARGET_FILE:lions-book08-tcp-echo-tests>"
    --duration 1 --report "${CMAKE_CURRENT_BINARY_DIR}/book08-soak-smoke.json")
  set_tests_properties(book08.soak-smoke PROPERTIES TIMEOUT 30 PASS_REGULAR_EXPRESSION
    "PASS Book 8 soak smoke: 1s requested, not stage evidence")

  add_test(NAME book08.manifest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book08.py" --check)
  set_tests_properties(book08.manifest PROPERTIES TIMEOUT 30 PASS_REGULAR_EXPRESSION
    "PASS Book 8 manifest: 19 chapters, 37 tests, 300-second stage policy")
  add_test(NAME book08.manifest-selftest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book08.py" --self-test)
  set_tests_properties(book08.manifest-selftest PROPERTIES TIMEOUT 30 PASS_REGULAR_EXPRESSION
    "PASS Book 8 manifest self-test: 13 invalid mutations rejected")

  add_executable(lions-book09-contract-tests tests/Build/Book09ContractTest.cpp)
  target_link_libraries(
    lions-book09-contract-tests
    PRIVATE Lions::Build lions_project_options
  )
  add_test(NAME book09.slice-00-contract COMMAND lions-book09-contract-tests)
  add_test(NAME book09.chapter-00 COMMAND lions-book09-contract-tests)
  set_tests_properties(
    book09.slice-00-contract book09.chapter-00
    PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION
        "PASS Book 9 slice 00 contract: persistent identities and deterministic graphs, 20 invalid mutations rejected"
  )
  add_test(NAME book09.manifest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book09.py" --check)
  set_tests_properties(book09.manifest PROPERTIES TIMEOUT 30 PASS_REGULAR_EXPRESSION
    "PASS Book 9 manifest: 39 planned tests, 39 active S0-S11 tests, 4 locked corpora")
  add_test(NAME book09.manifest-selftest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book09.py" --self-test)
  set_tests_properties(book09.manifest-selftest PROPERTIES TIMEOUT 30 PASS_REGULAR_EXPRESSION
    "PASS Book 9 manifest self-test: 12 invalid mutations rejected")

  add_executable(lions-book09-source-selection-tests
    tests/Build/Book09SourceSelectionTest.cpp)
  target_link_libraries(
    lions-book09-source-selection-tests
    PRIVATE Lions::Build lions_project_options
  )
  foreach(book09_source_test book09.slice-01-source-selection book09.chapter-01)
    add_test(NAME ${book09_source_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_source_selection.py"
      --selector "$<TARGET_FILE:lions-book09-source-selection-tests>"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_source_test}.json")
    set_tests_properties(${book09_source_test} PROPERTIES TIMEOUT 120 PASS_REGULAR_EXPRESSION
      "PASS Book 9 source selection: 4 Go 1.24.6 matrices, 10 invalid mutations, 0 differences")
  endforeach()

  add_executable(lions-book09-package-planning-tests
    tests/Build/Book09PackagePlanningTest.cpp)
  target_link_libraries(
    lions-book09-package-planning-tests
    PRIVATE Lions::Build lions_project_options
  )
  foreach(book09_package_test book09.slice-02-package-graph book09.chapter-03 book09.chapter-04)
    add_test(NAME ${book09_package_test} COMMAND lions-book09-package-planning-tests
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_package_test}.json")
    set_tests_properties(${book09_package_test} PROPERTIES TIMEOUT 60 PASS_REGULAR_EXPRESSION
      "PASS Book 9 package graph: diamond/variants/failures/init exact, 6 negative cases")
  endforeach()

  add_executable(lions-book09-package-pipeline-tests
    tests/Build/Book09PackagePipelineTest.cpp)
  target_link_libraries(
    lions-book09-package-pipeline-tests
    PRIVATE Lions::Build lions_project_options
  )
  add_executable(lions-book09-export-metadata-tests
    tests/Build/Book09ExportMetadataTest.cpp)
  target_link_libraries(
    lions-book09-export-metadata-tests
    PRIVATE Lions::Frontend lions_project_options
  )
  foreach(book09_pipeline_test book09.slice-03-package-pipeline book09.chapter-02)
    add_test(NAME ${book09_pipeline_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_package_pipeline.py"
      --producer "$<TARGET_FILE:lions-book09-package-pipeline-tests>"
      --lion "$<TARGET_FILE:lion>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --harness
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-package-pipeline/harness.cpp"
      --direct-harness
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-package-pipeline/direct-harness.cpp"
      --global-harness
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-package-pipeline/global-harness.cpp"
      --helpers-harness
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-package-pipeline/helpers-harness.cpp"
      --direct-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-package-pipeline/a.go"
      --direct-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-package-pipeline/b.go"
      --direct-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-package-pipeline/c.go"
      --artifact-directory
        "${CMAKE_CURRENT_BINARY_DIR}/${book09_pipeline_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_pipeline_test}.json")
    set_tests_properties(${book09_pipeline_test} PROPERTIES TIMEOUT 120 PASS_REGULAR_EXPRESSION
      "PASS Book 9 package pipeline: 3 packages, O0/O2 link-run, order exact, fail closed")
  endforeach()

  foreach(book09_export_test book09.slice-04-export-generics book09.chapter-05)
    add_test(NAME ${book09_export_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_export_generics.py"
      --producer "$<TARGET_FILE:lions-book09-export-metadata-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --go-fixture
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-export-generics"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${book09_export_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_export_test}.json")
    set_tests_properties(${book09_export_test} PROPERTIES TIMEOUT 120 PASS_REGULAR_EXPRESSION
      "PASS Book 9 export generics: semantic metadata, B/C COMDAT reuse, Go exact")
  endforeach()

  add_executable(lions-book09-archive-link-tests
    tests/Build/Book09ArchiveLinkTest.cpp)
  target_include_directories(lions-book09-archive-link-tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
  target_compile_definitions(lions-book09-archive-link-tests PRIVATE ${LLVM_DEFINITIONS_LIST})
  target_link_libraries(
    lions-book09-archive-link-tests
    PRIVATE Lions::Build Lions::CodeGen lions_project_options LLVM
  )
  foreach(book09_archive_test book09.slice-05-archive-link book09.chapter-06)
    add_test(NAME ${book09_archive_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_archive_link.py"
      --producer "$<TARGET_FILE:lions-book09-archive-link-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --go-fixture
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-archive-link"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${book09_archive_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_archive_test}.json")
    set_tests_properties(${book09_archive_test} PROPERTIES TIMEOUT 180 PASS_REGULAR_EXPRESSION
      "PASS Book 9 archive/link: deterministic .lia, archive-only LLD, Go init exact")
  endforeach()

  add_executable(lions-book09-cache-parallel-tests
    tests/Build/Book09CacheParallelTest.cpp)
  target_link_libraries(
    lions-book09-cache-parallel-tests
    PRIVATE Lions::Build lions_project_options Threads::Threads
  )
  foreach(book09_cache_test book09.slice-06-cache-parallel book09.chapter-07 book09.chapter-08)
    add_test(NAME ${book09_cache_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_cache_parallel.py"
      --producer "$<TARGET_FILE:lions-book09-cache-parallel-tests>"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${book09_cache_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_cache_test}.json")
    set_tests_properties(${book09_cache_test} PROPERTIES TIMEOUT 120 PASS_REGULAR_EXPRESSION
      "PASS Book 9 cache/parallel: ActionID exact, cache fail-closed, bounded DAG")
  endforeach()

  add_executable(lions-book09-module-manifest-tests
    tests/Build/Book09ModuleManifestTest.cpp)
  target_link_libraries(
    lions-book09-module-manifest-tests
    PRIVATE Lions::Build lions_project_options
  )
  foreach(book09_manifest_test book09.slice-07-module-manifest book09.chapter-09 book09.chapter-10)
    add_test(NAME ${book09_manifest_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_module_manifest.py"
      --producer "$<TARGET_FILE:lions-book09-module-manifest-tests>"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --fixture-root "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-module-graphs"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${book09_manifest_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_manifest_test}.json")
    set_tests_properties(${book09_manifest_test} PROPERTIES TIMEOUT 120 PASS_REGULAR_EXPRESSION
      "PASS Book 9 module manifest: four formats, Go roots exact, readonly")
  endforeach()

  add_executable(lions-book09-module-resolution-tests
    tests/Build/Book09ModuleResolutionTest.cpp)
  target_link_libraries(
    lions-book09-module-resolution-tests
    PRIVATE Lions::Build lions_project_options
  )
  foreach(book09_resolution_test book09.slice-08-module-resolution book09.chapter-11 book09.chapter-12)
    add_test(NAME ${book09_resolution_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_module_resolution.py"
      --producer "$<TARGET_FILE:lions-book09-module-resolution-tests>"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --fixture-root "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-module-resolution"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${book09_resolution_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_resolution_test}.json")
    set_tests_properties(${book09_resolution_test} PROPERTIES TIMEOUT 120 PASS_REGULAR_EXPRESSION
      "PASS Book 9 module resolution: MVS/proxy/checksum/private/vendor/offline exact")
  endforeach()

  add_executable(lions-book09-command-workflow-helper
    tests/Build/Book09CommandWorkflowHelper.cpp)
  target_link_libraries(
    lions-book09-command-workflow-helper
    PRIVATE lions_project_options
  )
  foreach(book09_build_cli_test book09.slice-09a-build-cli book09.chapter-13)
    add_test(NAME ${book09_build_cli_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_command_workflow.py"
      --mode build-cli
      --lion "$<TARGET_FILE:lion>"
      --helper "$<TARGET_FILE:lions-book09-command-workflow-helper>"
      --fixture-root "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-cli"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${book09_build_cli_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_build_cli_test}.json")
    set_tests_properties(${book09_build_cli_test} PROPERTIES TIMEOUT 120
      PASS_REGULAR_EXPRESSION
        "PASS Book 9 build CLI: list/env/build/run/install/cache/fail-closed exact")
  endforeach()
  foreach(book09_test_generate_test book09.slice-09b-test-generate book09.chapter-14)
    add_test(NAME ${book09_test_generate_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_command_workflow.py"
      --mode test-generate
      --lion "$<TARGET_FILE:lion>"
      --helper "$<TARGET_FILE:lions-book09-command-workflow-helper>"
      --fixture-root "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-cli"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${book09_test_generate_test}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${book09_test_generate_test}.json")
    set_tests_properties(${book09_test_generate_test} PROPERTIES TIMEOUT 120
      PASS_REGULAR_EXPRESSION
        "PASS Book 9 test/generate: variants/provider/interrupt/mutation exact")
  endforeach()

  function(add_book09_final_audit_test test_name mode success_marker)
    add_test(NAME ${test_name} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_final_audit.py"
      --mode ${mode}
      --lion "$<TARGET_FILE:lion>"
      --helper "$<TARGET_FILE:lions-book09-command-workflow-helper>"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --fixture-root "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-cli"
      --module-manifest-producer "$<TARGET_FILE:lions-book09-module-manifest-tests>"
      --module-resolution-producer "$<TARGET_FILE:lions-book09-module-resolution-tests>"
      --cache-producer "$<TARGET_FILE:lions-book09-cache-parallel-tests>"
      --module-graphs "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-module-graphs"
      --module-resolution-fixture
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-module-resolution"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${test_name}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${test_name}.json")
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 300
      PASS_REGULAR_EXPRESSION "PASS Book 9 final audit ${success_marker}")
  endfunction()

  add_book09_final_audit_test(
    book09.slice-10-final-differential final-differential final-differential)
  add_book09_final_audit_test(book09.chapter-15 final-differential final-differential)
  add_book09_final_audit_test(book09.conformance conformance conformance)
  add_book09_final_audit_test(
    book09.module-differential module-differential module-differential)
  add_book09_final_audit_test(book09.reproducibility reproducibility reproducibility)
  add_book09_final_audit_test(book09.security security security)
  add_book09_final_audit_test(book09.stage-smoke stage stage)

  function(add_book09_local_production_test test_name mode schema success_marker)
    add_test(NAME ${test_name} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/build/run_book09_local_production.py"
      --mode ${mode}
      --lion "$<TARGET_FILE:lion>"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --fixture-root
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Build/Inputs/book09-local-production"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/${test_name}"
      --report "${CMAKE_CURRENT_BINARY_DIR}/${test_name}.json"
      --schema "${CMAKE_CURRENT_SOURCE_DIR}/config/quality/schemas/${schema}")
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 300
      PASS_REGULAR_EXPRESSION "${success_marker}")
  endfunction()

  add_book09_local_production_test(
    book09.slice-11-local-production direct
    book-09-local-production-build-v1.schema.json
    "PASS Book 9 S11 local production: diamond archives, serial LinkUnit, negatives exact")
  add_book09_local_production_test(
    book09.local-build-differential differential
    book-09-local-build-differential-v1.schema.json
    "PASS Book 9 local differential: Go 1.24.6 graph/source/result, 10 clean exact")
  add_book09_local_production_test(
    book09.local-build-invalidation invalidation
    book-09-local-build-invalidation-v1.schema.json
    "PASS Book 9 local invalidation: clean/warm/stable-ABI/ABI-change 10 rounds exact")
  add_book09_local_production_test(
    book09.consumer-v2-selftest consumer
    book-09-consumer-v2-selftest-v1.schema.json
    "PASS Book 9 consumer v2 selftest: ready/book-10, five production capabilities")

  add_executable(lions-book10-contract-tests tests/Stdlib/Book10ContractTest.cpp)
  target_link_libraries(
    lions-book10-contract-tests
    PRIVATE Lions::Stdlib lions_project_options
  )
  add_test(NAME stdlib.inventory-bootstrap-contract-v1
    COMMAND lions-book10-contract-tests)
  set_tests_properties(stdlib.inventory-bootstrap-contract-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 slice 00 contract: inventory/provider/bootstrap canonical, 28 invalid mutations rejected")

  add_executable(lions-book10-descriptor-abi-tests
    tests/Stdlib/Book10DescriptorABITest.cpp)
  target_include_directories(lions-book10-descriptor-abi-tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
  target_compile_definitions(lions-book10-descriptor-abi-tests PRIVATE ${LLVM_DEFINITIONS_LIST})
  target_link_libraries(
    lions-book10-descriptor-abi-tests
    PRIVATE Lions::Runtime Lions::Build Lions::Basic lions_project_options LLVM
  )
  add_test(NAME stdlib.descriptor-abi-v1 COMMAND lions-book10-descriptor-abi-tests)
  set_tests_properties(stdlib.descriptor-abi-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 descriptor ABI v1: canonical codec, 7 codec mutations, Runtime scalar/aggregate register/invoke/panic bounds")

  add_executable(lions-book10-go-panic-abi-tests
    tests/Stdlib/Book10GoPanicABITest.cpp)
  target_link_libraries(
    lions-book10-go-panic-abi-tests
    PRIVATE Lions::Runtime Lions::Basic lions_project_options
  )
  add_test(NAME stdlib.go-panic-provider-abi-v1 COMMAND lions-book10-go-panic-abi-tests)
  set_tests_properties(stdlib.go-panic-provider-abi-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 Go panic provider ABI v1: 40-byte frame, 6 canonical paths, 11 invalid mutations")

  add_executable(lions-book10-map-abi-tests
    tests/Stdlib/Book10MapABITest.cpp)
  target_link_libraries(
    lions-book10-map-abi-tests
    PRIVATE Lions::Runtime Lions::Basic lions_project_options
  )
  add_test(NAME stdlib.map-provider-abi-v1 COMMAND lions-book10-map-abi-tests)
  set_tests_properties(stdlib.map-provider-abi-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 map providers ABI v1/v2/v3: managed/stack/hinted make, 40/48/32/24/56-byte frames, v3 direct, v4 regular/interface, v5 fast64/faststr and v6 trusted fast64/faststr paths, stable and mutation-safe range, pointer/string roots/STW/active-mark/delete/clear/finalizer lifetime, interface pointer key promotion/managed-handle lifetime, 51 invalid mutations")

  add_executable(lions-book10-slice-abi-tests
    tests/Stdlib/Book10SliceABITest.cpp)
  target_link_libraries(
    lions-book10-slice-abi-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME stdlib.slice-clear-provider-abi-v1
    COMMAND lions-book10-slice-abi-tests)
  set_tests_properties(stdlib.slice-clear-provider-abi-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 slice providers ABI v1/v2: clear=40 copy=80-byte frames, pointer-free make, scalar/pointer/overlap/nil, 7 clear, 9 copy, and 5 make invalid mutations")

  add_executable(lions-book10-channel-abi-tests
    tests/Stdlib/Book10ChannelABITest.cpp)
  target_link_libraries(
    lions-book10-channel-abi-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME stdlib.channel-provider-abi-v1
    COMMAND lions-book10-channel-abi-tests)
  set_tests_properties(stdlib.channel-provider-abi-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 channel provider ABI v1 with managed make v2: channel=48/48/24/32/40/16 select=40/48-byte case/frame, buffered/root-STW/active-mark-frame-relocation/typed-select-winner-cancel/closed/wakeup/nil-park semantics, 26 invalid mutations")

  add_executable(lions-book10-execution-context-abi-tests
    tests/Stdlib/Book10ExecutionContextABITest.cpp)
  target_link_libraries(
    lions-book10-execution-context-abi-tests
    PRIVATE Lions::Runtime lions_project_options Threads::Threads
  )
  add_test(NAME stdlib.execution-context-provider-abi-v1
    COMMAND lions-book10-execution-context-abi-tests)
  set_tests_properties(stdlib.execution-context-provider-abi-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 current execution-context provider ABI v1: 40-byte frame, bootstrap/G/migration exact, 7 invalid mutations")

  add_executable(lions-book10-language-frame-abi-tests
    tests/Stdlib/Book10LanguageFrameABITest.cpp)
  target_link_libraries(
    lions-book10-language-frame-abi-tests
    PRIVATE Lions::Runtime lions_project_options
  )
  add_test(NAME stdlib.language-frame-provider-abi-v1
    COMMAND lions-book10-language-frame-abi-tests)
  set_tests_properties(stdlib.language-frame-provider-abi-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 language-frame provider ABI v1: owner token, nested normal/panic LIFO, outer recovery checkpoint, 11 invalid mutations")

  add_executable(lions-book10-publication-tests
    tests/Stdlib/Book10PublicationTest.cpp)
  target_link_libraries(
    lions-book10-publication-tests
    PRIVATE Lions::Stdlib lions_project_options
  )
  add_test(NAME stdlib.package-publication-v1 COMMAND lions-book10-publication-tests)
  set_tests_properties(stdlib.package-publication-v1 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 package publication v1: foundation/portable/deferred/portable-body, 16 invalid mutations")

  add_executable(lions-book10-internal-abi-probe
    tests/Stdlib/Book10InternalABIProbe.cpp)
  target_link_libraries(
    lions-book10-internal-abi-probe
    PRIVATE Lions::Build lions_project_options
  )
  add_test(NAME stdlib.internal-abi-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_abi_probe.py"
      --probe "$<TARGET_FILE:lions-book10-internal-abi-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-abi-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-abi-production-probe.json")
  set_tests_properties(stdlib.internal-abi-production-probe PROPERTIES TIMEOUT 300
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/abi probe: all selected Go bodies compile to a production archive, SDK publication remains blocked by 5 deferred Book 18 providers")

  add_executable(lions-book10-package-probe
    tests/Stdlib/Book10PackageProbe.cpp)
  target_link_libraries(
    lions-book10-package-probe
    PRIVATE Lions::Build lions_project_options
  )
  add_executable(lions-book10-encoding-surface-tests
    tests/Stdlib/Book10EncodingSurfaceTest.cpp)
  target_link_libraries(
    lions-book10-encoding-surface-tests
    PRIVATE Lions::Build lions_project_options
  )
  add_executable(lions-book10-container-list-surface-tests
    tests/Stdlib/Book10ContainerListSurfaceTest.cpp)
  target_link_libraries(
    lions-book10-container-list-surface-tests
    PRIVATE Lions::Build lions_project_options
  )
  add_test(NAME stdlib.encoding-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_encoding_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --surface-inspector "$<TARGET_FILE:lions-book10-encoding-surface-tests>"
      --descriptor-inspector "$<TARGET_FILE:lions-book10-descriptor-abi-tests>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.encoding-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.encoding-production-probe.json")
  set_tests_properties(stdlib.encoding-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 encoding: production archive, 6 interface types/methods, 12 API records, descriptor/export exact, 3 mutations")
  add_test(NAME stdlib.container-list-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_container_list_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --surface-inspector "$<TARGET_FILE:lions-book10-container-list-surface-tests>"
      --descriptor-inspector "$<TARGET_FILE:lions-book10-descriptor-abi-tests>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.container-list-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.container-list-production-probe.json")
  set_tests_properties(stdlib.container-list-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 container/list: production archive, 23 bodies, 21 API records, 10 upstream behavior vectors, heap typed-copy barrier, allocation panic")
  add_test(NAME stdlib.internal-byteorder-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_byteorder_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-byteorder-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-byteorder-production-probe.json")
  set_tests_properties(stdlib.internal-byteorder-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/byteorder: production archive, 18 functions, LE/BE vectors, append reuse/growth, 3 panic paths")

  add_test(NAME stdlib.internal-runtime-math-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_runtime_math_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-runtime-math-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-runtime-math-production-probe.json")
  set_tests_properties(stdlib.internal-runtime-math-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/runtime/math: production archive, 3 multi-result functions, 8 arithmetic vectors")

  add_test(NAME stdlib.internal-runtime-sys-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_runtime_sys_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-runtime-sys-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-runtime-sys-production-probe.json")
  set_tests_properties(stdlib.internal-runtime-sys-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/runtime/sys: 15 portable bodies, 39 vectors, zero runtime relocations; SDK publication remains blocked by 2 Book 18 providers")

  add_test(NAME stdlib.internal-itoa-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_itoa_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-itoa-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-itoa-production-probe.json")
  set_tests_properties(stdlib.internal-itoa-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/itoa: production archive, 3 functions, 24 conversion vectors, allocation panic")

  add_test(NAME stdlib.internal-godebugs-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_godebugs_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-godebugs-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-godebugs-production-probe.json")
  set_tests_properties(stdlib.internal-godebugs-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/godebugs: production archive, 42 records, 10 Lookup vectors, backing identity")

  add_test(NAME stdlib.internal-profilerecord-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_profilerecord_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-profilerecord-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-profilerecord-production-probe.json")
  set_tests_properties(stdlib.internal-profilerecord-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/profilerecord: production archive, 3 layouts, 2 pointer methods, 8 vectors")

  add_test(NAME stdlib.internal-coverage-rtcov-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_coverage_rtcov_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-rtcov-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-rtcov-production-probe.json")
  set_tests_properties(stdlib.internal-coverage-rtcov-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/coverage/rtcov: production archive, AddMeta aggregate append, map make/lookup/insert, 4 provider-status panics")

  add_test(NAME stdlib.internal-coverage-uleb128-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_coverage_uleb128_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-uleb128-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-uleb128-production-probe.json")
  set_tests_properties(stdlib.internal-coverage-uleb128-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/coverage/uleb128: production archive, 5 encodings, append reuse/growth, allocation panic")

  add_test(NAME stdlib.internal-coverage-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_coverage_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-production-probe.json")
  set_tests_properties(stdlib.internal-coverage-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/coverage: production archive, enum/string switches, inferred array globals, 33 link-run cases, zero providers")

  add_test(NAME stdlib.internal-coverage-calloc-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_coverage_calloc_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-calloc-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-coverage-calloc-production-probe.json")
  set_tests_properties(stdlib.internal-coverage-calloc-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal/coverage/calloc: production archive, uint32 batch allocation/reuse, bounds and allocation-status panics")

  add_test(NAME stdlib.internal-sanitizer-stubs-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_internal_sanitizer_stubs_probe.py"
      --probe "$<TARGET_FILE:lions-book10-package-probe>"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-sanitizer-stubs-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.internal-sanitizer-stubs-production-probe.json")
  set_tests_properties(stdlib.internal-sanitizer-stubs-production-probe PROPERTIES TIMEOUT 180
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 internal sanitizer fallbacks: asan/msan production archives, 7 no-op functions, zero provider relocations")

  add_executable(lions-book10-string-slice-global-tests
    tests/Stdlib/Book10StringSliceGlobalTest.cpp)
  target_link_libraries(
    lions-book10-string-slice-global-tests
    PRIVATE Lions::Build lions_project_options
  )
  add_test(NAME stdlib.string-slice-global
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_string_slice_global.py"
      --producer "$<TARGET_FILE:lions-book10-string-slice-global-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.string-slice-global"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.string-slice-global.json")
  set_tests_properties(stdlib.string-slice-global PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 aggregate/pointer/string/map fixture: keyed globals, map len/delete/clear/range normal/nil/missing/break/continue/growth/status, slice clear/copy scalar/pointer/nil/status, NoEscape, TypeWord, varint loop, fixed/dynamic/pointer/three-index/unsafe slice, named-result zero values, direct/multi-result method, promoted field, integer switch, shadow scope, array/slice range, debug print, cap, make/copy/aggregate, append reuse/growth/typed-ellipsis-overlap, checked new object, string switch, 17 negatives")

  add_executable(lions-book10-core-capsule-producer
    tests/Stdlib/Book10CoreCapsuleTest.cpp)
  target_link_libraries(
    lions-book10-core-capsule-producer
    PRIVATE Lions::Build lions_project_options
  )
  # The capsule links the Runtime archive from its Python driver.  Keep that
  # file-level input fresh even when this focused producer target is built
  # instead of the default all target.
  add_dependencies(lions-book10-core-capsule-producer lionsRuntime)

  add_executable(lions-book12-coverage-capsule-producer
    tests/Performance/Book12CoverageCapsuleProducer.cpp)
  target_link_libraries(
    lions-book12-coverage-capsule-producer
    PRIVATE Lions::Build lions_project_options
  )
  add_dependencies(lions-book12-coverage-capsule-producer lionsRuntime)
  set(book10_core_capsule_sanitizer_argument)
  if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=")
    list(APPEND book10_core_capsule_sanitizer_argument --sanitize-runtime)
  endif()
  add_test(NAME book10.slice-06-capsule
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_core_capsules.py"
      --producer "$<TARGET_FILE:lions-book10-core-capsule-producer>"
      --source "${CMAKE_CURRENT_SOURCE_DIR}/tests/Stdlib/Inputs/book10_core_capsules.go"
      --driver "${CMAKE_CURRENT_SOURCE_DIR}/tests/Stdlib/Book10CoreCapsuleDriver.cpp"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/book10.slice-06-capsule"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book10.slice-06-capsule.json"
      ${book10_core_capsule_sanitizer_argument})
  set_tests_properties(book10.slice-06-capsule PROPERTIES TIMEOUT 240
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 core capsules: 4/4 frozen Go/Lions checksums, production source/object/input identity exact, performance_conclusion=false")

  set(book11_core_protocol_sanitizer_argument)
  if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=")
    list(APPEND book11_core_protocol_sanitizer_argument --sanitize-runtime)
  endif()
  add_test(NAME book11.core-benchmark-protocol
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/check_book11_protocol.py"
      --producer "$<TARGET_FILE:lions-book10-core-capsule-producer>"
      --source "${CMAKE_CURRENT_SOURCE_DIR}/tests/Stdlib/Inputs/book10_core_capsules.go"
      --book10-handoff "${CMAKE_CURRENT_SOURCE_DIR}/config/performance/book-11-core-input.json"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/book11.core-benchmark-protocol"
      --report "${CMAKE_CURRENT_BINARY_DIR}/book11.core-benchmark-protocol.json"
      ${book11_core_protocol_sanitizer_argument})
  set_tests_properties(book11.core-benchmark-protocol PROPERTIES TIMEOUT 300
    LABELS "book11;book11-active"
    PASS_REGULAR_EXPRESSION
      "PASS Book 11 core benchmark protocol: frozen source, 4/4 checksums, 4/4 Go/Lions metric and sink contracts exact, performance_conclusion=false")

  get_filename_component(book12_build_profile "${CMAKE_CURRENT_BINARY_DIR}" NAME)
  add_test(NAME book12.m02-interface-pointer-production
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_map_interface_pointer.py"
      --producer "$<TARGET_FILE:lions-book12-coverage-capsule-producer>"
      --source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_map_interface_pointer.go"
      --driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12MapInterfacePointerDriver.cpp"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --basic-library "$<TARGET_FILE:lionsBasic>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/m02-correctness-20260907/${book12_build_profile}/production"
      --report
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/m02-correctness-20260907/${book12_build_profile}/production/report.json"
      ${book10_core_capsule_sanitizer_argument})
  set_tests_properties(book12.m02-interface-pointer-production PROPERTIES TIMEOUT 180
    LABELS "book12;book12-active"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 M02 interface pointer production: first=1061 promoted=2182 scalar=1732 finalizers=2 roots=0 live=0")

  add_test(NAME book12.m02-small-map-production
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_map_small.py"
      --producer "$<TARGET_FILE:lions-book12-coverage-capsule-producer>"
      --source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_map_small.go"
      --driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12MapSmallDriver.cpp"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --basic-library "$<TARGET_FILE:lionsBasic>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/m02-small-20260908/${book12_build_profile}/production"
      --report
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/m02-small-20260908/${book12_build_profile}/production/report.json"
      ${book10_core_capsule_sanitizer_argument})
  set_tests_properties(book12.m02-small-map-production PROPERTIES TIMEOUT 180
    LABELS "book12;book12-active"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 M02 small map production: zero=0 one=4123 eight=31624 nine=37854 managed-allocations=0 live=0")

  add_test(NAME book12.m04-slice-growth-production
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_slice_growth.py"
      --producer "$<TARGET_FILE:lions-book12-coverage-capsule-producer>"
      --source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_slice_growth.go"
      --driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12SliceGrowthDriver.cpp"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --basic-library "$<TARGET_FILE:lionsBasic>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/m04-grow-20260907/${book12_build_profile}/production"
      --report
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/m04-grow-20260907/${book12_build_profile}/production/report.json"
      ${book10_core_capsule_sanitizer_argument})
  set_tests_properties(book12.m04-slice-growth-production PROPERTIES TIMEOUT 180
    LABELS "book12;book12-active"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 M04 slice growth production: grow=64064065 small=5006006 threshold=257512001 smooth=513832001 allocations=7 live=0")

  add_test(NAME book12.v2-production-generality-smoke
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_v2_production_generality.py"
      --producer "$<TARGET_FILE:lions-book12-coverage-capsule-producer>"
      --contract
        "${CMAKE_CURRENT_SOURCE_DIR}/config/performance/book-12-v2-mx10-batch1.json"
      --source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_production_generality.go"
      --map-hint-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_map_hint_capability.go"
      --driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12V2ProductionGeneralityDriver.cpp"
      --go-adapter
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_production_generality_main.go.inc"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --basic-library "$<TARGET_FILE:lionsBasic>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/post-v2-r4/${book12_build_profile}/v2-generality-regression"
      --report
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/post-v2-r4/${book12_build_profile}/v2-generality-regression/report.json"
      ${book10_core_capsule_sanitizer_argument})
  set_tests_properties(book12.v2-production-generality-smoke PROPERTIES TIMEOUT 300
    LABELS "book12;book12-active;book12-v2"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 v2 production generality: 66/66 semantic oracles exact, 11/11 production bodies, map-hint capability=pass, performance_conclusion=false")

  add_test(NAME book12.v2-type-escape-smoke
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_v2_type_escape.py"
      --contract
        "${CMAKE_CURRENT_SOURCE_DIR}/config/performance/book-12-v2-mx10-batch2.json"
      --producer "$<TARGET_FILE:lions-book12-coverage-capsule-producer>"
      --types-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_production_types.go"
      --types-driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12V2ProductionTypesDriver.cpp"
      --types-go-adapter
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_production_types_main.go.inc"
      --pointer-slice-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_pointer_slice_ops.go"
      --pointer-slice-driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12V2PointerSliceDriver.cpp"
      --pointer-slice-make-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_pointer_slice_make_capability.go"
      --interface-slice-make-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_interface_slice_make_capability.go"
      --nested-map-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_nested_map_capability.go"
      --nested-slice-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_nested_slice_capability.go"
      --map-escape-runner
        "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_map_interface_pointer.py"
      --map-escape-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_map_interface_pointer.go"
      --map-escape-driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12MapInterfacePointerDriver.cpp"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --basic-library "$<TARGET_FILE:lionsBasic>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/post-v2-r4/${book12_build_profile}/v2-type-escape-regression"
      --report
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/post-v2-r4/${book12_build_profile}/v2-type-escape-regression/report.json"
      ${book10_core_capsule_sanitizer_argument})
  set_tests_properties(book12.v2-type-escape-smoke PROPERTIES TIMEOUT 300
    LABELS "book12;book12-active;book12-v2"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 v2 type/escape: 28 pass, 4 capability probes, deferred=0, 2 general lowering regressions closed, performance_conclusion=false")

  add_test(NAME book12.post-v2-r4-capabilities
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_post_v2_capabilities.py"
      --producer "$<TARGET_FILE:lions-book12-coverage-capsule-producer>"
      --map-hint-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_map_hint_capability.go"
      --map-placement-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_post_v2_map_placement.go"
      --pointer-slice-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_pointer_slice_make_capability.go"
      --interface-slice-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_interface_slice_make_capability.go"
      --nested-map-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_nested_map_capability.go"
      --nested-slice-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_v2_nested_slice_capability.go"
      --driver
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Book12PostV2CapabilitiesDriver.cpp"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --basic-library "$<TARGET_FILE:lionsBasic>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/post-v2-r4/${book12_build_profile}/capabilities"
      --report
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/post-v2-r4/${book12_build_profile}/capabilities/report.json"
      ${book10_core_capsule_sanitizer_argument})
  set_tests_properties(book12.post-v2-r4-capabilities PROPERTIES TIMEOUT 300
    LABELS "book12;book12-active;book12-post-v2"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 post-v2 R4 capabilities: map-hint=345344 pointer-slice=77 interface-slice=99 nested-map=161 nested-slice=61 gaps=0 allocations=0 live=0")

  add_test(NAME book12.v2-completion-audit
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_v2_completion.py"
      --contract
        "${CMAKE_CURRENT_SOURCE_DIR}/config/performance/book-12-expanded-matrix-v2.json"
      --scheduler "$<TARGET_FILE:lions-book12-scheduler-scaling>"
      --scheduler-source
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/Performance/Inputs/book12_scheduler_scaling.go"
      --binary-directory "${CMAKE_CURRENT_BINARY_DIR}"
      --lion "$<TARGET_FILE:lion>"
      --linker "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --go "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go/bin/go"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/matrix-expansion-v2-20260910/V2-MX15/${book12_build_profile}/final-audit"
      --report
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/matrix-expansion-v2-20260910/V2-MX15/${book12_build_profile}/final-audit/report.json")
  set_tests_properties(book12.v2-completion-audit PROPERTIES TIMEOUT 900
    LABELS "book12;book12-active;book12-v2"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 v2 completion: new=48 pass=37 diagnostic=3 deferred=8 planned=0 invalid=0 missing-runner=0")

  add_test(NAME book12.warm-cache-invalidation
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/check_book12_warm_cache.py"
      --artifact-directory
        "${CMAKE_CURRENT_SOURCE_DIR}/out/book-12-optimization/gates/${book12_build_profile}/warm-cache"
      --source "${CMAKE_CURRENT_SOURCE_DIR}/tests/Stdlib/Inputs/book10_core_capsules.go"
      --book10-handoff "${CMAKE_CURRENT_SOURCE_DIR}/config/performance/book-11-core-input.json"
      --producer "$<TARGET_FILE:lions-book10-core-capsule-producer>"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      ${book11_core_protocol_sanitizer_argument})
  set_tests_properties(book12.warm-cache-invalidation PROPERTIES TIMEOUT 300
    LABELS "book12;book12-active"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 warm cache: clean=executed-stored, exact=hit-no-rewrite")

  add_test(NAME book11.checkpoint-report-contract
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book11.py"
      --schema-self-test)
  set_tests_properties(book11.checkpoint-report-contract PROPERTIES TIMEOUT 60
    LABELS "book11;book11-active"
    PASS_REGULAR_EXPRESSION
      "PASS Book 11 checkpoint report contract: 15 invalid mutations rejected")

  add_test(NAME book12.final-report-contract
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12.py"
      --schema-self-test)
  set_tests_properties(book12.final-report-contract PROPERTIES TIMEOUT 60
    LABELS "book12;book12-active;book12-final"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 final report contract: 18 invalid mutations rejected")

  add_test(NAME book12.expanded-matrix-contract
    COMMAND "${Python3_EXECUTABLE}" -B
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/performance/run_book12_expanded_matrix.py"
      --schema-self-test)
  set_tests_properties(book12.expanded-matrix-contract PROPERTIES TIMEOUT 60
    LABELS "book12;book12-active;book12-expanded"
    PASS_REGULAR_EXPRESSION
      "PASS Book 12 expanded matrix report contract: 12 invalid mutations rejected")

  add_executable(lions-book10-panic-production-tests
    tests/Stdlib/Book10PanicProductionTest.cpp)
  target_link_libraries(
    lions-book10-panic-production-tests
    PRIVATE Lions::Build lions_project_options
  )
  add_test(NAME stdlib.panic-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_panic_production.py"
      --producer "$<TARGET_FILE:lions-book10-panic-production-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.panic-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.panic-production-probe.json")
  set_tests_properties(stdlib.panic-production-probe PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 panic production: int/string/string-expression/pointer/interface payloads, current-context, begin-panic, provider failures and aggregate negative exact")

  add_executable(lions-book10-defer-production-tests
    tests/Stdlib/Book10DeferProductionTest.cpp)
  target_link_libraries(
    lions-book10-defer-production-tests
    PRIVATE Lions::Build lions_project_options
  )
  add_test(NAME stdlib.defer-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_defer_production.py"
      --producer "$<TARGET_FILE:lions-book10-defer-production-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.defer-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.defer-production-probe.json")
  set_tests_properties(stdlib.defer-production-probe PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 defer/recover production: capture, LIFO, panic unwind, direct recover, nil/indirect rules, context and failures exact")

  add_executable(lions-book10-frame-unwind-production-tests
    tests/Stdlib/Book10FrameUnwindProductionTest.cpp)
  target_link_libraries(
    lions-book10-frame-unwind-production-tests
    PRIVATE Lions::Build lions_project_options
  )
  set(book10_frame_unwind_sanitizer_argument)
  if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=")
    list(APPEND book10_frame_unwind_sanitizer_argument --sanitize-runtime)
  endif()
  add_test(NAME stdlib.frame-unwind-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_frame_unwind_production.py"
      --producer "$<TARGET_FILE:lions-book10-frame-unwind-production-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      ${book10_frame_unwind_sanitizer_argument}
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.frame-unwind-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.frame-unwind-production-probe.json")
  set_tests_properties(stdlib.frame-unwind-production-probe PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 frame unwind production: outer recover skips inner/middle/outer post-panic paths, per-frame defers exactly once, normal nesting, nested replacement/repanic, panic[(]nil[)], unrecovered terminal")

  add_executable(lions-book10-channel-production-tests
    tests/Stdlib/Book10ChannelProductionTest.cpp)
  target_link_libraries(
    lions-book10-channel-production-tests
    PRIVATE Lions::Build lions_project_options
  )
  set(book10_channel_sanitizer_argument)
  if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=")
    list(APPEND book10_channel_sanitizer_argument --sanitize-runtime)
  endif()
  add_test(NAME stdlib.channel-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_channel_production.py"
      --producer "$<TARGET_FILE:lions-book10-channel-production-tests>"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      ${book10_channel_sanitizer_argument}
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.channel-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.channel-production-probe.json")
  set_tests_properties(stdlib.channel-production-probe PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 channel production: make/len/cap/send/receive/close, pointer/aggregate buffered roots survive STW, active-mark unbuffered staging delivers and releases, nil blocking, nil/double/send-closed recover, buffered/unbuffered and wakeups exact")

  add_executable(lions-book10-select-mir-tests
    tests/Stdlib/Book10SelectMIRTest.cpp)
  target_link_libraries(
    lions-book10-select-mir-tests
    PRIVATE Lions::MIR Lions::CodeGen lions_project_options
  )
  set(book10_select_mir_sanitizer_argument)
  if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=")
    list(APPEND book10_select_mir_sanitizer_argument --sanitize-runtime)
  endif()
  add_test(NAME stdlib.channel-select-mir-provider-v1
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_select_mir.py"
      --producer "$<TARGET_FILE:lions-book10-select-mir-tests>"
      --driver "${CMAKE_CURRENT_SOURCE_DIR}/tests/Stdlib/Book10SelectMIRDriver.cpp"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      ${book10_select_mir_sanitizer_argument}
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.channel-select-mir-provider-v1"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.channel-select-mir-provider-v1.json")
  set_tests_properties(stdlib.channel-select-mir-provider-v1 PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 typed Select MIR: v1 frame producer, 12 verifier mutations, winner/default/close/cancel/empty park exact")

  add_executable(lions-book10-select-production-tests
    tests/Stdlib/Book10SelectProductionTest.cpp)
  target_link_libraries(
    lions-book10-select-production-tests
    PRIVATE Lions::Build lions_project_options
  )
  set(book10_select_production_sanitizer_argument)
  if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=")
    list(APPEND book10_select_production_sanitizer_argument --sanitize-runtime)
  endif()
  add_test(NAME stdlib.channel-select-production-probe
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_select_production.py"
      --producer "$<TARGET_FILE:lions-book10-select-production-tests>"
      --driver "${CMAKE_CURRENT_SOURCE_DIR}/tests/Stdlib/Book10SelectProductionDriver.cpp"
      --clang "${LLVM_TOOLS_BINARY_DIR}/clang++"
      --llvm-readobj "${LLVM_TOOLS_BINARY_DIR}/llvm-readobj"
      --llvm-objdump "${LLVM_TOOLS_BINARY_DIR}/llvm-objdump"
      --llvm-objcopy "${LLVM_TOOLS_BINARY_DIR}/llvm-objcopy"
      --include-root "${CMAKE_CURRENT_SOURCE_DIR}/include"
      --runtime-library "$<TARGET_FILE:lionsRuntime>"
      ${book10_select_production_sanitizer_argument}
      --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/stdlib.channel-select-production-probe"
      --report "${CMAKE_CURRENT_BINARY_DIR}/stdlib.channel-select-production-probe.json")
  set_tests_properties(stdlib.channel-select-production-probe PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 source Select: HIR/MIR/LLVM v1 producer, scalar/pointer/aggregate/interface roots, default/break/blocking exact")

  add_test(NAME book10.inventory COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/generate_book10_inventory.py" --check)
  set_tests_properties(book10.inventory PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 inventory: 345 packages, 169 API packages, 18911 records, 452 provider requirements")

  add_test(NAME book10.inventory-selftest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/generate_book10_inventory.py" --self-test)
  set_tests_properties(book10.inventory-selftest PROPERTIES TIMEOUT 120
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 inventory self-test: 14 invalid mutations rejected")

  add_test(NAME book10.legacy-priority-scope COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/generate_book10_priority_scope.py" --check)
  set_tests_properties(book10.legacy-priority-scope PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 legacy priority scope: superseded, 52 roots -> 92/253 historical split")

  foreach(book10_scope_test book10.slice-00-scope book10.chapter-00 book10.scope)
    add_test(NAME ${book10_scope_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/generate_book10_capability_scope.py" --check)
    set_tests_properties(${book10_scope_test} PROPERTIES
      PASS_REGULAR_EXPRESSION
        "PASS Book 10 capability scope: 23/23 closed, 4/4 workloads frozen, 345 owners, 0 unclassified")
  endforeach()

  foreach(book10_stage_case
      "book10.slice-01-zero-builtin;S1"
      "book10.slice-02-slice-string;S2"
      "book10.slice-03-map;S3"
      "book10.slice-04-gc-stack;S4"
      "book10.slice-05-scheduler;S5"
      "book10.slice-07-final;S7"
      "book10.chapter-01;S1"
      "book10.chapter-02;S2"
      "book10.chapter-03;S3"
      "book10.chapter-04;S2"
      "book10.chapter-05;S4"
      "book10.chapter-06;S5"
      "book10.chapter-07;S6"
      "book10.chapter-08;S7")
    list(GET book10_stage_case 0 book10_stage_test)
    list(GET book10_stage_case 1 book10_stage)
    add_test(NAME ${book10_stage_test} COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book10_closure.py"
      --stage ${book10_stage})
    set_tests_properties(${book10_stage_test} PROPERTIES
      PASS_REGULAR_EXPRESSION "PASS Book 10 ${book10_stage} closure:")
  endforeach()

  add_test(NAME book10.regression-book01-09 COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book10_closure.py"
    --history-build-directory "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(book10.regression-book01-09 PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 regression contract: 234 Book 01-09 tests registered")

  add_test(NAME book10.report COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book10_closure.py" --report-contract)
  set_tests_properties(book10.report PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 final/core report contract: 28 invalid mutations rejected")

  add_test(NAME book10.scope-selftest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/generate_book10_capability_scope.py" --self-test)
  set_tests_properties(book10.scope-selftest PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 capability scope self-test: 19 invalid mutations rejected")

  add_test(NAME book10.consumer-v2-selftest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/check_book10_consumer.py"
    --report "${CMAKE_CURRENT_BINARY_DIR}/book10.consumer-v2-selftest.json")
  set_tests_properties(book10.consumer-v2-selftest PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 consumer: Book 09 schema v2 ready, 5 production capabilities, 345 packages locked")

  add_test(NAME book10.foundation-sdk COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/stdlib/run_book10_sdk_bootstrap.py"
    --lion "$<TARGET_FILE:lion>"
    --descriptor-inspector "$<TARGET_FILE:lions-book10-descriptor-abi-tests>"
    --go-root "${CMAKE_CURRENT_SOURCE_DIR}/../go-compiler-research/workspace/go"
    --artifact-directory "${CMAKE_CURRENT_BINARY_DIR}/book10.foundation-sdk"
    --report "${CMAKE_CURRENT_BINARY_DIR}/book10.foundation-sdk.json")
  set_tests_properties(book10.foundation-sdk PROPERTIES TIMEOUT 300
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 S1 SDK bootstrap: 345-node graph, 6 foundation \\+ 13 portable archives, 2 clean byte-exact builds, 19 descriptor sections, 6 negatives")

  add_test(NAME book10.manifest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book10.py" --check)
  set_tests_properties(book10.manifest PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 final manifest: 26/26 active, 72 evidence tests, 23/23 capabilities, 4/4 workloads")

  add_test(NAME book10.manifest-selftest COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/utils/quality/check_book10.py" --self-test)
  set_tests_properties(book10.manifest-selftest PROPERTIES
    PASS_REGULAR_EXPRESSION
      "PASS Book 10 final manifest self-test: 17 invalid mutations rejected")

  set_tests_properties(
    book10.slice-00-scope
    book10.chapter-00
    book10.scope
    book10.scope-selftest
    book10.inventory
    book10.inventory-selftest
    book10.consumer-v2-selftest
    book10.manifest
    book10.manifest-selftest
    book10.slice-01-zero-builtin
    book10.slice-02-slice-string
    book10.slice-03-map
    book10.slice-04-gc-stack
    book10.slice-05-scheduler
    book10.slice-06-capsule
    book10.slice-07-final
    book10.chapter-01
    book10.chapter-02
    book10.chapter-03
    book10.chapter-04
    book10.chapter-05
    book10.chapter-06
    book10.chapter-07
    book10.chapter-08
    book10.regression-book01-09
    book10.report
    PROPERTIES LABELS "book10;required-book10;book10-active;book10-final")

  set_tests_properties(
    stdlib.descriptor-abi-v1
    stdlib.go-panic-provider-abi-v1
    stdlib.map-provider-abi-v1
    stdlib.slice-clear-provider-abi-v1
    stdlib.channel-provider-abi-v1
    stdlib.execution-context-provider-abi-v1
    stdlib.language-frame-provider-abi-v1
    stdlib.panic-production-probe
    stdlib.defer-production-probe
    stdlib.frame-unwind-production-probe
    stdlib.channel-production-probe
    stdlib.channel-select-mir-provider-v1
    stdlib.channel-select-production-probe
    stdlib.package-publication-v1
    stdlib.internal-abi-production-probe
    stdlib.internal-byteorder-production-probe
    stdlib.internal-runtime-math-production-probe
    stdlib.internal-runtime-sys-production-probe
    stdlib.internal-godebugs-production-probe
    stdlib.internal-profilerecord-production-probe
    stdlib.internal-coverage-rtcov-production-probe
    stdlib.internal-sanitizer-stubs-production-probe
    stdlib.string-slice-global
    PROPERTIES LABELS "book10;required-book10;book10-final")

  set_property(TEST
    book07.slice-02b-object-allocation
    book07.slice-02c-precise-stw
    book07.slice-02d-runtime-integration
    book07.slice-03c1-gc-metadata
    book07.slice-03c2-llvm-stackmap
    book07.slice-03c3-semantic-section
    book07.slice-03d-object-e2e
    book07.slice-04a-incremental-mark
    book07.slice-04b-write-barriers
    book07.slice-04c-concurrent-lifecycle
    book07.slice-04d-concurrent-stress
    book07.slice-05c-stack-adjustment
    book07.slice-05d1-safepoint-coordinator
    book07.slice-05d2-stack-integration
    book07.conformance
    book08.slice-01b-scheduler-registry
    book08.slice-01c-run-queues
    book08.slice-02b-goroutine-execution
    book08.slice-02d-mn-stress
    book08.slice-03-park-sync
    book08.slice-04-channel-select
    book08.slice-06-preemption-diagnostics
    book08.conformance
    APPEND PROPERTY LABELS "book10-final")

  set_tests_properties(
    stdlib.encoding-production-probe
    stdlib.container-list-production-probe
    stdlib.internal-itoa-production-probe
    stdlib.internal-coverage-uleb128-production-probe
    stdlib.internal-coverage-production-probe
    stdlib.internal-coverage-calloc-production-probe
    PROPERTIES LABELS "book10;opportunistic-later-book")

  set_tests_properties(
    stdlib.inventory-bootstrap-contract-v1
    book10.foundation-sdk
    book10.legacy-priority-scope
    PROPERTIES LABELS "book10;development-only")

endif()
