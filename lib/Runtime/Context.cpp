// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Context.h"

#include <cstdlib>
#include <cstring>
#include <limits>

#if defined(__linux__) && defined(__x86_64__)

// Keep this in the Clang-compiled translation unit so the project does not
// acquire a second, accidentally unpinned assembler toolchain. Offsets are
// checked against NativeContext below.
asm(R"(
  .text
  .p2align 4
  .globl lions_runtime_context_switch_amd64
  .type lions_runtime_context_switch_amd64,@function
lions_runtime_context_switch_amd64:
  .cfi_startproc
  movq %rbx, 0(%rdi)
  movq %rbp, 8(%rdi)
  movq %r12, 16(%rdi)
  movq %r13, 24(%rdi)
  movq %r14, 32(%rdi)
  movq %r15, 40(%rdi)
  leaq 8(%rsp), %rax
  movq %rax, 48(%rdi)
  movq (%rsp), %rax
  movq %rax, 56(%rdi)
  movq $0, 64(%rdi)
  stmxcsr 72(%rdi)
  fnstcw 76(%rdi)

  ldmxcsr 72(%rsi)
  fldcw 76(%rsi)
  movq 0(%rsi), %rbx
  movq 8(%rsi), %rbp
  movq 16(%rsi), %r12
  movq 24(%rsi), %r13
  movq 32(%rsi), %r14
  movq 40(%rsi), %r15
  movq 48(%rsi), %rax
  movq 56(%rsi), %rdx
  movq 64(%rsi), %rdi
  movq %rax, %rsp
  jmp *%rdx
  .cfi_endproc
  .size lions_runtime_context_switch_amd64, .-lions_runtime_context_switch_amd64
)");

extern "C" void lions_runtime_context_switch_amd64(lions::runtime::NativeContext *from,
                                                    lions::runtime::NativeContext *to) noexcept;

#endif

#if defined(__GNUC__) || defined(__clang__)
extern "C" void __sanitizer_start_switch_fiber(void **fake_stack_save,
                                                const void *bottom,
                                                std::size_t size) __attribute__((weak));
extern "C" void __sanitizer_finish_switch_fiber(void *fake_stack_save,
                                                 const void **bottom_old,
                                                 std::size_t *size_old) __attribute__((weak));
#endif

namespace lions::runtime {
namespace {

constexpr std::uint64_t minimum_stack_bytes = 4096;

bool sanitizerFiberHooksAvailable() noexcept {
#if defined(__GNUC__) || defined(__clang__)
  return __sanitizer_start_switch_fiber != nullptr &&
         __sanitizer_finish_switch_fiber != nullptr;
#else
  return false;
#endif
}

void notePreviousStack(NativeContext *previous, const void *bottom,
                       std::size_t size) noexcept {
  if (previous == nullptr || bottom == nullptr || size == 0) {
    return;
  }
  if (previous->stack_bottom == nullptr && previous->stack_size == 0) {
    previous->stack_bottom = const_cast<void *>(bottom);
    previous->stack_size = size;
  }
}

#if defined(__clang__)
__attribute__((no_sanitize("address")))
#endif
void finishInitialSwitch(NativeContext &current) noexcept {
  if (!sanitizerFiberHooksAvailable()) {
    current.pending_previous = nullptr;
    return;
  }
  const void *old_bottom = nullptr;
  std::size_t old_size = 0;
  __sanitizer_finish_switch_fiber(nullptr, &old_bottom, &old_size);
  notePreviousStack(current.pending_previous, old_bottom, old_size);
  current.pending_previous = nullptr;
}

[[noreturn]] void unexpectedContextReturn() noexcept { std::abort(); }

#if defined(__clang__)
__attribute__((no_sanitize("address")))
#endif
extern "C" [[noreturn]] void lions_runtime_context_entry(void *raw_bootstrap) noexcept {
  auto *bootstrap = static_cast<ContextBootstrap *>(raw_bootstrap);
  if (bootstrap == nullptr || bootstrap->context == nullptr || bootstrap->entry == nullptr ||
      bootstrap->return_handler == nullptr) {
    std::abort();
  }
  finishInitialSwitch(*bootstrap->context);
  bootstrap->entry(bootstrap->argument);
  bootstrap->return_handler(bootstrap->argument);
  unexpectedContextReturn();
}

void captureFloatingPointControl(NativeContext &context) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  asm volatile("stmxcsr %0" : "=m"(context.mxcsr));
  asm volatile("fnstcw %0" : "=m"(context.x87_control));
#else
  context.mxcsr = 0;
  context.x87_control = 0;
#endif
}

bool rangeContains(const NativeContext &context, std::uint64_t address) noexcept {
  if (context.stack_bottom == nullptr || context.stack_size == 0) {
    return true;
  }
  const std::uint64_t bottom = reinterpret_cast<std::uintptr_t>(context.stack_bottom);
  return address >= bottom && address - bottom < context.stack_size;
}

} // namespace

const char *contextStatusName(ContextStatus status) noexcept {
  switch (status) {
  case ContextStatus::Ok:
    return "ok";
  case ContextStatus::InvalidArgument:
    return "invalid-argument";
  case ContextStatus::UnsupportedTarget:
    return "unsupported-target";
  case ContextStatus::StackTooSmall:
    return "stack-too-small";
  case ContextStatus::StackOverflow:
    return "stack-overflow";
  case ContextStatus::InvalidContext:
    return "invalid-context";
  }
  return "unknown";
}

ContextStatus initializeContext(NativeContext &context, ContextBootstrap &bootstrap,
                                void *stack_bottom, std::uint64_t stack_size,
                                ContextEntry entry, void *argument,
                                ContextReturn return_handler) noexcept {
#if !defined(__linux__) || !defined(__x86_64__)
  (void)context;
  (void)bootstrap;
  (void)stack_bottom;
  (void)stack_size;
  (void)entry;
  (void)argument;
  (void)return_handler;
  return ContextStatus::UnsupportedTarget;
#else
  context = {};
  bootstrap = {};
  if (stack_bottom == nullptr || entry == nullptr || return_handler == nullptr) {
    return ContextStatus::InvalidArgument;
  }
  if (stack_size < minimum_stack_bytes) {
    return ContextStatus::StackTooSmall;
  }
  if (stack_size > std::numeric_limits<std::size_t>::max()) {
    return ContextStatus::StackOverflow;
  }
  const std::uint64_t bottom = reinterpret_cast<std::uintptr_t>(stack_bottom);
  if (stack_size > std::numeric_limits<std::uint64_t>::max() - bottom) {
    return ContextStatus::StackOverflow;
  }
  const std::uint64_t unaligned_top = bottom + stack_size;
  const std::uint64_t aligned_top = unaligned_top & ~std::uint64_t{0x0fU};
  if (aligned_top < bottom + sizeof(std::uint64_t)) {
    return ContextStatus::StackTooSmall;
  }
  const std::uint64_t initial_sp = aligned_top - sizeof(std::uint64_t);
  const std::uint64_t return_address =
      reinterpret_cast<std::uintptr_t>(&unexpectedContextReturn);
  std::memcpy(reinterpret_cast<void *>(initial_sp), &return_address,
              sizeof(return_address));

  bootstrap.context = &context;
  bootstrap.entry = entry;
  bootstrap.argument = argument;
  bootstrap.return_handler = return_handler;
  context.stack_pointer = initial_sp;
  context.program_counter =
      reinterpret_cast<std::uintptr_t>(&lions_runtime_context_entry);
  context.initial_argument = reinterpret_cast<std::uintptr_t>(&bootstrap);
  context.stack_bottom = stack_bottom;
  context.stack_size = stack_size;
  captureFloatingPointControl(context);
  return validateContext(context);
#endif
}

ContextStatus validateContext(const NativeContext &context) noexcept {
#if !defined(__linux__) || !defined(__x86_64__)
  (void)context;
  return ContextStatus::UnsupportedTarget;
#else
  if (context.stack_pointer == 0 || context.program_counter == 0 ||
      (context.mxcsr & 0xffff0000U) != 0 || context.reserved != 0) {
    return ContextStatus::InvalidContext;
  }
  if ((context.stack_pointer & 0x07U) != 0 ||
      !rangeContains(context, context.stack_pointer)) {
    return ContextStatus::InvalidContext;
  }
  if ((context.stack_bottom == nullptr) != (context.stack_size == 0)) {
    return ContextStatus::InvalidContext;
  }
  if (context.stack_bottom != nullptr) {
    const std::uint64_t bottom = reinterpret_cast<std::uintptr_t>(context.stack_bottom);
    if (context.stack_size > std::numeric_limits<std::uint64_t>::max() - bottom) {
      return ContextStatus::InvalidContext;
    }
  }
  return ContextStatus::Ok;
#endif
}

#if defined(__clang__)
__attribute__((no_sanitize("address")))
#endif
ContextStatus switchContext(NativeContext &from, NativeContext &to) noexcept {
#if !defined(__linux__) || !defined(__x86_64__)
  (void)from;
  (void)to;
  return ContextStatus::UnsupportedTarget;
#else
  if (&from == &to || validateContext(to) != ContextStatus::Ok ||
      to.pending_previous != nullptr) {
    return ContextStatus::InvalidContext;
  }
  to.pending_previous = &from;
  if (sanitizerFiberHooksAvailable()) {
    __sanitizer_start_switch_fiber(&from.sanitizer_fake_stack, to.stack_bottom,
                                   static_cast<std::size_t>(to.stack_size));
  }
  lions_runtime_context_switch_amd64(&from, &to);
  if (sanitizerFiberHooksAvailable()) {
    const void *old_bottom = nullptr;
    std::size_t old_size = 0;
    __sanitizer_finish_switch_fiber(from.sanitizer_fake_stack, &old_bottom, &old_size);
    // A fiber may resume on a different host thread than the machine named by
    // this suspended call's `to` reference. pending_previous is set by the
    // context that actually resumed `from`, so it is the only correct owner
    // for the old stack range reported by the sanitizer hook.
    notePreviousStack(from.pending_previous, old_bottom, old_size);
  }
  from.pending_previous = nullptr;
  return ContextStatus::Ok;
#endif
}

static_assert(sizeof(NativeContext) == 112);
static_assert(offsetof(NativeContext, stack_pointer) == 48);
static_assert(offsetof(NativeContext, program_counter) == 56);
static_assert(offsetof(NativeContext, initial_argument) == 64);
static_assert(offsetof(NativeContext, mxcsr) == 72);
static_assert(offsetof(NativeContext, x87_control) == 76);
static_assert(offsetof(NativeContext, stack_bottom) == 80);
static_assert(offsetof(NativeContext, sanitizer_fake_stack) == 96);

} // namespace lions::runtime
