// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Context.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <memory>
#include <string_view>
#include <thread>

namespace {

using lions::runtime::ContextBootstrap;
using lions::runtime::ContextStatus;
using lions::runtime::NativeContext;

constexpr std::size_t fiber_stack_size = 64U * 1024U;

struct Harness final {
  NativeContext main_context;
  NativeContext fiber_context;
  ContextBootstrap bootstrap;
  std::byte *stack_bottom = nullptr;
  std::uint64_t stack_size = 0;
  std::uint64_t phase = 0;
  std::uintptr_t observed_stack_address = 0;
  ContextStatus first_resume = ContextStatus::InvalidContext;
  ContextStatus second_resume = ContextStatus::InvalidContext;
  bool returned = false;
};

struct MigrationHarness final {
  NativeContext host_contexts[3];
  NativeContext fiber_context;
  ContextBootstrap bootstrap;
  std::uint64_t phase = 0;
  ContextStatus resumes[3]{ContextStatus::InvalidContext,
                           ContextStatus::InvalidContext,
                           ContextStatus::InvalidContext};
};

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void unexpectedReturn(void *raw) noexcept {
  static_cast<Harness *>(raw)->returned = true;
}

void fiberEntry(void *raw) noexcept {
  auto *harness = static_cast<Harness *>(raw);
#if defined(__x86_64__)
  std::uintptr_t physical_stack_pointer = 0;
  asm volatile("movq %%rsp, %0" : "=r"(physical_stack_pointer));
  harness->observed_stack_address = physical_stack_pointer;
#else
  harness->observed_stack_address = 0;
#endif
  harness->phase = 1;
  harness->first_resume =
      lions::runtime::switchContext(harness->fiber_context, harness->main_context);
  harness->phase = 2;
  harness->second_resume =
      lions::runtime::switchContext(harness->fiber_context, harness->main_context);
  harness->phase = 3;
  unexpectedReturn(raw);
}

void migrationUnexpectedReturn(void *) noexcept {}

void migrationFiberEntry(void *raw) noexcept {
  auto *harness = static_cast<MigrationHarness *>(raw);
  harness->phase = 1;
  harness->resumes[0] = lions::runtime::switchContext(
      harness->fiber_context, harness->host_contexts[0]);
  harness->phase = 2;
  harness->resumes[1] = lions::runtime::switchContext(
      harness->fiber_context, harness->host_contexts[1]);
  harness->phase = 3;
  harness->resumes[2] = lions::runtime::switchContext(
      harness->fiber_context, harness->host_contexts[2]);
  harness->phase = 4;
  migrationUnexpectedReturn(raw);
}

} // namespace

extern "C" bool lions_book08_context_switch_once(void *raw) noexcept {
  auto *harness = static_cast<Harness *>(raw);
  return lions::runtime::switchContext(harness->main_context, harness->fiber_context) ==
         ContextStatus::Ok;
}

#if defined(__x86_64__)
asm(R"(
  .text
  .p2align 4
  .globl lions_book08_context_callee_saved_probe
  .type lions_book08_context_callee_saved_probe,@function
lions_book08_context_callee_saved_probe:
  pushq %rbx
  pushq %rbp
  pushq %r12
  pushq %r13
  pushq %r14
  pushq %r15
  subq $8, %rsp
  movabsq $0x1111222233334444, %rbx
  movabsq $0x3333444455556666, %r12
  movabsq $0x4444555566667777, %r13
  movabsq $0x5555666677778888, %r14
  movabsq $0x6666777788889999, %r15
  call lions_book08_context_switch_once
  testb %al, %al
  jz .Lbook08_context_probe_failed
  movabsq $0x1111222233334444, %rax
  cmpq %rax, %rbx
  jne .Lbook08_context_probe_failed
  cmpq 40(%rsp), %rbp
  jne .Lbook08_context_probe_failed
  movabsq $0x3333444455556666, %rax
  cmpq %rax, %r12
  jne .Lbook08_context_probe_failed
  movabsq $0x4444555566667777, %rax
  cmpq %rax, %r13
  jne .Lbook08_context_probe_failed
  movabsq $0x5555666677778888, %rax
  cmpq %rax, %r14
  jne .Lbook08_context_probe_failed
  movabsq $0x6666777788889999, %rax
  cmpq %rax, %r15
  jne .Lbook08_context_probe_failed
  movl $1, %eax
  jmp .Lbook08_context_probe_done
.Lbook08_context_probe_failed:
  xorl %eax, %eax
.Lbook08_context_probe_done:
  addq $8, %rsp
  popq %r15
  popq %r14
  popq %r13
  popq %r12
  popq %rbp
  popq %rbx
  ret
  .size lions_book08_context_callee_saved_probe, .-lions_book08_context_callee_saved_probe
)");

extern "C" bool lions_book08_context_callee_saved_probe(void *raw) noexcept;
#endif

int main() {
  auto stack = std::make_unique<std::byte[]>(fiber_stack_size);
  Harness harness;
  harness.stack_bottom = stack.get();
  harness.stack_size = fiber_stack_size;
  expect(lions::runtime::initializeContext(
             harness.fiber_context, harness.bootstrap, stack.get(), fiber_stack_size,
             fiberEntry, &harness, unexpectedReturn) == ContextStatus::Ok &&
             lions::runtime::validateContext(harness.fiber_context) == ContextStatus::Ok &&
             harness.fiber_context.stack_pointer % 16U == 8U,
         "initial fiber context has SysV entry alignment and valid control state");

#if defined(__x86_64__)
  const bool first_switch_ok = lions_book08_context_callee_saved_probe(&harness);
#else
  const bool first_switch_ok = false;
#endif
  expect(first_switch_ok &&
             harness.phase == 1 &&
             harness.observed_stack_address >=
                 reinterpret_cast<std::uintptr_t>(stack.get()) &&
             harness.observed_stack_address - reinterpret_cast<std::uintptr_t>(stack.get()) <
                 fiber_stack_size &&
             lions::runtime::validateContext(harness.main_context) == ContextStatus::Ok &&
             lions::runtime::validateContext(harness.fiber_context) == ContextStatus::Ok,
         "first switch enters the alternate stack and captures both continuations");

  const std::uint64_t first_fiber_sp = harness.fiber_context.stack_pointer;
  const std::uint64_t first_fiber_pc = harness.fiber_context.program_counter;
  expect(lions::runtime::switchContext(harness.main_context, harness.fiber_context) ==
                 ContextStatus::Ok &&
             harness.phase == 2 && harness.first_resume == ContextStatus::Ok &&
             harness.fiber_context.stack_pointer == first_fiber_sp &&
             harness.fiber_context.program_counter == first_fiber_pc && !harness.returned,
         "second switch resumes after the suspended call without re-entering the trampoline");

  NativeContext same;
  same = harness.main_context;
  expect(lions::runtime::switchContext(same, same) == ContextStatus::InvalidContext,
         "self-switch fails closed");
  {
    NativeContext invalid = harness.fiber_context;
    invalid.program_counter = 0;
    expect(lions::runtime::validateContext(invalid) == ContextStatus::InvalidContext,
           "zero PC fails closed");
  }
  {
    NativeContext invalid = harness.fiber_context;
    invalid.stack_pointer = reinterpret_cast<std::uintptr_t>(stack.get()) - 8U;
    expect(lions::runtime::validateContext(invalid) == ContextStatus::InvalidContext,
           "SP outside the owned stack fails closed");
  }
  {
    NativeContext invalid = harness.fiber_context;
    invalid.reserved = 1;
    expect(lions::runtime::validateContext(invalid) == ContextStatus::InvalidContext,
           "reserved context bits fail closed");
  }
  {
    NativeContext invalid = harness.fiber_context;
    invalid.mxcsr = 0x10000U;
    expect(lions::runtime::validateContext(invalid) == ContextStatus::InvalidContext,
           "MXCSR reserved bits fail closed before ldmxcsr");
  }

  NativeContext rejected;
  ContextBootstrap rejected_bootstrap;
  expect(lions::runtime::initializeContext(rejected, rejected_bootstrap, nullptr,
                                           fiber_stack_size, fiberEntry, &harness,
                                           unexpectedReturn) == ContextStatus::InvalidArgument &&
             lions::runtime::initializeContext(rejected, rejected_bootstrap, stack.get(), 1024,
                                               fiberEntry, &harness, unexpectedReturn) ==
                 ContextStatus::StackTooSmall &&
             lions::runtime::initializeContext(rejected, rejected_bootstrap, stack.get(),
                                               std::numeric_limits<std::uint64_t>::max(),
                                               fiberEntry, &harness, unexpectedReturn) ==
                 ContextStatus::StackOverflow &&
             lions::runtime::initializeContext(rejected, rejected_bootstrap, stack.get(),
                                               fiber_stack_size, nullptr, &harness,
                                               unexpectedReturn) ==
                 ContextStatus::InvalidArgument,
         "null, undersized, overflowing and missing-entry inputs fail closed");

  auto migration_stack = std::make_unique<std::byte[]>(fiber_stack_size);
  MigrationHarness migration;
  expect(lions::runtime::initializeContext(
             migration.fiber_context, migration.bootstrap, migration_stack.get(),
             fiber_stack_size, migrationFiberEntry, &migration,
             migrationUnexpectedReturn) == ContextStatus::Ok &&
             lions::runtime::switchContext(migration.host_contexts[0],
                                           migration.fiber_context) ==
                 ContextStatus::Ok &&
             migration.phase == 1,
         "migration fixture starts on the first host context");

  std::atomic<bool> first_host_resumed{false};
  std::atomic<bool> release_first_host{false};
  std::thread first_host([&] {
    const ContextStatus status = lions::runtime::switchContext(
        migration.host_contexts[1], migration.fiber_context);
    expect(status == ContextStatus::Ok && migration.phase == 2,
           "fiber migrates to the second host context");
    first_host_resumed.store(true, std::memory_order_release);
    while (!release_first_host.load(std::memory_order_acquire))
      std::this_thread::yield();
  });
  while (!first_host_resumed.load(std::memory_order_acquire))
    std::this_thread::yield();

  std::thread second_host([&] {
    const ContextStatus status = lions::runtime::switchContext(
        migration.host_contexts[2], migration.fiber_context);
    expect(status == ContextStatus::Ok && migration.phase == 3,
           "fiber migrates to the third host context");
  });
  second_host.join();

  const bool both_host_ranges_untracked =
      migration.host_contexts[1].stack_bottom == nullptr &&
      migration.host_contexts[2].stack_bottom == nullptr;
  const bool both_host_ranges_distinct =
      migration.host_contexts[1].stack_bottom != nullptr &&
      migration.host_contexts[2].stack_bottom != nullptr &&
      migration.host_contexts[1].stack_bottom !=
          migration.host_contexts[2].stack_bottom;
  expect(migration.resumes[0] == ContextStatus::Ok &&
             migration.resumes[1] == ContextStatus::Ok &&
             lions::runtime::validateContext(migration.host_contexts[1]) ==
                 ContextStatus::Ok &&
             lions::runtime::validateContext(migration.host_contexts[2]) ==
                 ContextStatus::Ok &&
             (both_host_ranges_untracked || both_host_ranges_distinct),
         "migrated fiber attributes sanitizer stack ranges to the actual resuming hosts");
  release_first_host.store(true, std::memory_order_release);
  first_host.join();

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 02A context: x86-64 round-trip and cross-host migration exact, 9 invalid inputs rejected\n";
  return 0;
}
