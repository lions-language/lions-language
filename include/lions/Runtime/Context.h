// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_CONTEXT_H
#define LIONS_RUNTIME_CONTEXT_H

#include <cstddef>
#include <cstdint>

namespace lions::runtime {

enum class ContextStatus : std::uint8_t {
  Ok,
  InvalidArgument,
  UnsupportedTarget,
  StackTooSmall,
  StackOverflow,
  InvalidContext,
};

[[nodiscard]] const char *contextStatusName(ContextStatus status) noexcept;

using ContextEntry = void (*)(void *argument) noexcept;
using ContextReturn = void (*)(void *argument) noexcept;

// Linux x86-64 System V context. The first 80 bytes are consumed directly by
// Context.cpp's assembly switch primitive and therefore have an exact layout.
// Caller-saved registers are deliberately absent. The initial_argument slot is
// only used on first entry; it has no preservation guarantee after a switch.
struct NativeContext final {
  std::uint64_t rbx = 0;
  std::uint64_t rbp = 0;
  std::uint64_t r12 = 0;
  std::uint64_t r13 = 0;
  std::uint64_t r14 = 0;
  std::uint64_t r15 = 0;
  std::uint64_t stack_pointer = 0;
  std::uint64_t program_counter = 0;
  std::uint64_t initial_argument = 0;
  std::uint32_t mxcsr = 0;
  std::uint16_t x87_control = 0;
  std::uint16_t reserved = 0;

  void *stack_bottom = nullptr;
  std::uint64_t stack_size = 0;
  void *sanitizer_fake_stack = nullptr;
  NativeContext *pending_previous = nullptr;
};

// A bootstrap must remain at a stable address until the new context has
// entered once. Scheduler-owned goroutines satisfy this by embedding it in the
// stable G allocation; tests may keep it in their calling frame.
struct ContextBootstrap final {
  NativeContext *context = nullptr;
  ContextEntry entry = nullptr;
  void *argument = nullptr;
  ContextReturn return_handler = nullptr;
};

[[nodiscard]] ContextStatus initializeContext(NativeContext &context,
                                              ContextBootstrap &bootstrap,
                                              void *stack_bottom,
                                              std::uint64_t stack_size,
                                              ContextEntry entry,
                                              void *argument,
                                              ContextReturn return_handler) noexcept;

[[nodiscard]] ContextStatus validateContext(const NativeContext &context) noexcept;

// Returns when `from` is restored by a later switch. Both objects must have
// stable addresses while suspended. The first call may use a zero-initialized
// `from`; its continuation is populated before control transfers to `to`.
[[nodiscard]] ContextStatus switchContext(NativeContext &from, NativeContext &to) noexcept;

} // namespace lions::runtime

#endif
