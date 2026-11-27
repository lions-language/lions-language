# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

lions_add_component(
  NAME Runtime
  TYPE STATIC
  EXTERNAL_PRIVATE_DEPS Threads::Threads
  SOURCES
    Channel.cpp
    ChannelABI.cpp
    Context.cpp
    Core.cpp
    DebugPrintABI.cpp
    DescriptorABI.cpp
    ExecutionContextABI.cpp
    GoPanicABI.cpp
    GrowingStack.cpp
    Heap.cpp
    LanguageFrameABI.cpp
    Map.cpp
    MapABI.cpp
    Control.cpp
    Memory.cpp
    OperationABI.cpp
    OSRuntime.cpp
    Safepoint.cpp
    Scheduler.cpp
    SliceABI.cpp
    StackMap.cpp
    Sync.cpp
  PUBLIC_DEPS
    Basic
)

# Copying stacks walk the native runtime frames that separate a parked provider
# call from its compiler-emitted statepoint. Preserve that frame-chain ABI in
# optimized builds as well as Debug/Sanitize builds.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(lionsRuntime PRIVATE -fno-omit-frame-pointer)
endif()
