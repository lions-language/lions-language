// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <utility>

namespace {

using lions::runtime::MemoryStatus;
using lions::runtime::VirtualArena;

int failures = 0;

void expect(bool condition, const char *message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

} // namespace

int main() {
  VirtualArena arena;
  const std::uint64_t page = arena.pageSize();
  expect(page >= 4096 && (page & (page - 1U)) == 0,
         "host page size is a nonzero power of two");
  expect(arena.reserve(page * 3U - 17U) == MemoryStatus::Ok,
         "reservation rounds an unaligned request to host pages");
  expect(arena.reservedBytes() == page * 3U && arena.committedBytes() == 0,
         "PROT_NONE reservation starts with zero committed pages");
  expect(arena.reserve(page) == MemoryStatus::InvalidArgument,
         "an active arena cannot be reserved twice");

  auto *base = static_cast<std::byte *>(arena.data());
  expect(arena.contains(base) && arena.contains(base + page * 3U - 1U) &&
             !arena.contains(base + page * 3U),
         "address classification uses a half-open reservation");
  expect(!arena.committed(base + page + 17U), "reserved page is not reported committed");

  expect(arena.commit(page + 17U, 1) == MemoryStatus::Ok,
         "commit rounds an interior byte range to its containing page");
  expect(arena.committedBytes() == page && arena.committed(base + page + 17U),
         "committed accounting counts one physical page");
  *reinterpret_cast<std::uint64_t *>(base + page + 32U) = 0x7007U;
  expect(*reinterpret_cast<std::uint64_t *>(base + page + 32U) == 0x7007U,
         "committed pages are writable and readable");
  expect(arena.commit(page + 1U, 32U) == MemoryStatus::Ok &&
             arena.committedBytes() == page,
         "overlapping commit is idempotent in accounting");
  expect(arena.commit(page * 2U, page) == MemoryStatus::Ok &&
             arena.committedBytes() == page * 2U,
         "a second page commits independently");

  expect(arena.decommit(page, page) == MemoryStatus::Ok &&
             arena.committedBytes() == page && !arena.committed(base + page),
         "page-aligned decommit returns one page to PROT_NONE");
  expect(arena.decommit(page + 1U, page) == MemoryStatus::InvalidArgument,
         "decommit rejects a range that could discard neighboring objects");
  expect(arena.commit(page * 3U, 1) == MemoryStatus::InvalidArgument &&
             arena.decommit(page * 3U, page) == MemoryStatus::InvalidArgument,
         "commit and decommit reject out-of-reservation ranges");

  VirtualArena moved(std::move(arena));
  expect(arena.data() == nullptr && moved.data() == base && moved.committedBytes() == page,
         "arena move transfers sole mapping ownership");
  moved.release();
  moved.release();
  expect(moved.data() == nullptr && moved.reservedBytes() == 0 &&
             moved.committedBytes() == 0,
         "release is idempotent and clears accounting");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 02A virtual arena: reserve/commit/decommit bounds exact\n";
  return 0;
}
