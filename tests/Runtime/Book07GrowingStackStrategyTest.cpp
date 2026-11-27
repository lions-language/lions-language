// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

using lions::runtime::GrowingStack;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::StackStrategy;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

HeapConfig config() {
  HeapConfig value;
  value.reserve_bytes = 64U * 1024U;
  value.heap_limit_bytes = value.reserve_bytes;
  value.automatic_collections = false;
  return value;
}

void fill(GrowingStack &stack, std::uint64_t bytes, std::uint8_t seed) {
  auto *data = static_cast<std::byte *>(stack.base());
  for (std::uint64_t index = 0; index < bytes; ++index) {
    data[index] = static_cast<std::byte>(seed + index);
  }
}

bool matches(const GrowingStack &stack, std::uint64_t bytes, std::uint8_t seed) {
  const auto *data = static_cast<const std::byte *>(stack.base());
  for (std::uint64_t index = 0; index < bytes; ++index) {
    if (data[index] != static_cast<std::byte>(seed + index)) {
      return false;
    }
  }
  return true;
}

} // namespace

int main() {
  Heap heap(config());
  GrowingStack invalid_zero(heap, 0, 64, StackStrategy::Copying);
  GrowingStack invalid_bounds(heap, 65, 64, StackStrategy::Fixed);
  GrowingStack invalid_strategy(heap, 16, 64, static_cast<StackStrategy>(99));
  expect(invalid_zero.status() == MemoryStatus::InvalidArgument &&
             invalid_bounds.status() == MemoryStatus::InvalidArgument &&
             invalid_strategy.status() == MemoryStatus::InvalidArgument,
         "invalid initial, maximum, and strategy configurations fail closed");

  GrowingStack fixed(heap, 64, 256, StackStrategy::Fixed);
  expect(fixed.status() == MemoryStatus::Ok && fixed.setUsed(48) == MemoryStatus::Ok,
         "fixed stack initializes and accepts an in-capacity used extent");
  fill(fixed, 48, 3);
  void *fixed_base = fixed.base();
  expect(fixed.grow(64, {}) == MemoryStatus::Ok && fixed.base() == fixed_base &&
             fixed.grow(65, {}) == MemoryStatus::StackOverflow &&
             fixed.grow(257, {}) == MemoryStatus::StackOverflow && fixed.metrics().capacity == 64 &&
             fixed.metrics().growth_count == 0 && matches(fixed, 48, 3),
         "fixed strategy preserves bytes and rejects every capacity extension");

  GrowingStack reserved(heap, 4096, 16384, StackStrategy::Reserved);
  expect(reserved.status() == MemoryStatus::Ok && reserved.setUsed(3072) == MemoryStatus::Ok,
         "reserved stack initializes its first committed extent");
  fill(reserved, 3072, 7);
  void *reserved_base = reserved.base();
  expect(reserved.grow(8193, {}) == MemoryStatus::Ok && reserved.base() == reserved_base &&
             reserved.metrics().capacity == 16384 && reserved.metrics().growth_count == 1 &&
             reserved.metrics().copied_bytes == 0 && matches(reserved, 3072, 7) &&
             reserved.setUsed(16385) == MemoryStatus::InvalidArgument &&
             reserved.grow(16385, {}) == MemoryStatus::StackOverflow,
         "reserved strategy commits geometrically in place without copying");

  GrowingStack copying(heap, 32, 128, StackStrategy::Copying);
  expect(copying.status() == MemoryStatus::Ok && copying.setUsed(24) == MemoryStatus::Ok,
         "copying stack initializes a small active frame extent");
  fill(copying, 24, 11);
  void *copy_base = copying.base();
  expect(copying.grow(33, {}) == MemoryStatus::Ok && copying.base() != copy_base &&
             copying.metrics().capacity == 64 && copying.metrics().growth_count == 1 &&
             copying.metrics().copied_bytes == 24 && matches(copying, 24, 11),
         "copying strategy doubles capacity and preserves the used bytes exactly");
  expect(copying.setUsed(60) == MemoryStatus::Ok, "copying stack expands its used extent");
  fill(copying, 60, 13);
  copy_base = copying.base();
  expect(copying.grow(65, {}) == MemoryStatus::Ok && copying.base() != copy_base &&
             copying.metrics().capacity == 128 && copying.metrics().growth_count == 2 &&
             copying.metrics().copied_bytes == 84 && matches(copying, 60, 13) &&
             copying.at(127) != nullptr && copying.at(128) == nullptr &&
             copying.grow(129, {}) == MemoryStatus::StackOverflow,
         "copying metrics account each move and maximum bounds exactly");

  expect(heap.safepointEpoch() == 3,
         "each successful reserved/copying capacity change advances one safepoint epoch");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 05B stack strategies: fixed, reserved, copying exact\n";
  return 0;
}
