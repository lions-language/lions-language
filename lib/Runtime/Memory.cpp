// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <algorithm>
#include <limits>
#include <new>
#include <sys/mman.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace lions::runtime {
namespace {

std::uint64_t alignUp(std::uint64_t value, std::uint64_t alignment) noexcept {
  const std::uint64_t remainder = value % alignment;
  return remainder == 0 ? value : value + alignment - remainder;
}

} // namespace

const char *memoryStatusName(MemoryStatus status) noexcept {
  switch (status) {
  case MemoryStatus::Ok:
    return "ok";
  case MemoryStatus::InvalidArgument:
    return "invalid-argument";
  case MemoryStatus::VersionMismatch:
    return "version-mismatch";
  case MemoryStatus::InvalidStackMap:
    return "invalid-stack-map";
  case MemoryStatus::AllocationFailure:
    return "allocation-failure";
  case MemoryStatus::HeapLimit:
    return "heap-limit";
  case MemoryStatus::UnknownObject:
    return "unknown-object";
  case MemoryStatus::InvalidPointer:
    return "invalid-pointer";
  case MemoryStatus::RootViolation:
    return "root-violation";
  case MemoryStatus::PhaseViolation:
    return "phase-violation";
  case MemoryStatus::StackOverflow:
    return "stack-overflow";
  case MemoryStatus::SafepointRequired:
    return "safepoint-required";
  }
  return "unknown";
}

class VirtualArena::Impl final {
public:
  ~Impl() {
    if (base != nullptr) {
      static_cast<void>(::munmap(base, static_cast<std::size_t>(reserved_bytes)));
    }
  }

  void *base = nullptr;
  std::uint64_t reserved_bytes = 0;
  std::uint64_t page_size = 4096;
  std::vector<std::uint8_t> committed_pages;
};

VirtualArena::VirtualArena() : impl_(std::make_unique<Impl>()) {
  const long host_page_size = ::sysconf(_SC_PAGESIZE);
  if (host_page_size > 0) {
    impl_->page_size = static_cast<std::uint64_t>(host_page_size);
  }
}

VirtualArena::~VirtualArena() { release(); }
VirtualArena::VirtualArena(VirtualArena &&) noexcept = default;
VirtualArena &VirtualArena::operator=(VirtualArena &&) noexcept = default;

MemoryStatus VirtualArena::reserve(std::uint64_t bytes) noexcept {
  if (impl_ == nullptr || impl_->base != nullptr || bytes == 0 ||
      bytes > std::numeric_limits<std::uint64_t>::max() - (impl_->page_size - 1U) ||
      bytes > std::numeric_limits<std::size_t>::max()) {
    return MemoryStatus::InvalidArgument;
  }
  const std::uint64_t rounded = alignUp(bytes, impl_->page_size);
  if (rounded > std::numeric_limits<std::size_t>::max()) {
    return MemoryStatus::AllocationFailure;
  }
  void *mapping = ::mmap(nullptr, static_cast<std::size_t>(rounded), PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mapping == MAP_FAILED) {
    return MemoryStatus::AllocationFailure;
  }
  try {
    impl_->committed_pages.assign(static_cast<std::size_t>(rounded / impl_->page_size), 0);
  } catch (const std::bad_alloc &) {
    static_cast<void>(::munmap(mapping, static_cast<std::size_t>(rounded)));
    return MemoryStatus::AllocationFailure;
  }
  impl_->base = mapping;
  impl_->reserved_bytes = rounded;
  return MemoryStatus::Ok;
}

MemoryStatus VirtualArena::commit(std::uint64_t offset, std::uint64_t bytes) noexcept {
  if (impl_ == nullptr || impl_->base == nullptr || bytes == 0 || offset > impl_->reserved_bytes ||
      bytes > impl_->reserved_bytes - offset) {
    return MemoryStatus::InvalidArgument;
  }
  const std::uint64_t first_page = offset / impl_->page_size;
  const std::uint64_t last_page = alignUp(offset + bytes, impl_->page_size) / impl_->page_size;
  std::uint64_t page = first_page;
  while (page < last_page) {
    while (page < last_page && impl_->committed_pages[static_cast<std::size_t>(page)] != 0) {
      ++page;
    }
    if (page == last_page)
      break;
    const std::uint64_t run_begin = page;
    while (page < last_page && impl_->committed_pages[static_cast<std::size_t>(page)] == 0) {
      ++page;
    }
    const std::uint64_t run_bytes = (page - run_begin) * impl_->page_size;
    auto *begin = static_cast<std::byte *>(impl_->base) + run_begin * impl_->page_size;
    if (::mprotect(begin, static_cast<std::size_t>(run_bytes), PROT_READ | PROT_WRITE) != 0)
      return MemoryStatus::AllocationFailure;
    for (std::uint64_t committed = run_begin; committed < page; ++committed)
      impl_->committed_pages[static_cast<std::size_t>(committed)] = 1;
  }
  return MemoryStatus::Ok;
}

MemoryStatus VirtualArena::decommit(std::uint64_t offset, std::uint64_t bytes) noexcept {
  if (impl_ == nullptr || impl_->base == nullptr || bytes == 0 || offset % impl_->page_size != 0 ||
      bytes % impl_->page_size != 0 || offset > impl_->reserved_bytes ||
      bytes > impl_->reserved_bytes - offset) {
    return MemoryStatus::InvalidArgument;
  }
  auto *begin = static_cast<std::byte *>(impl_->base) + offset;
  if (::madvise(begin, static_cast<std::size_t>(bytes), MADV_DONTNEED) != 0 ||
      ::mprotect(begin, static_cast<std::size_t>(bytes), PROT_NONE) != 0) {
    return MemoryStatus::AllocationFailure;
  }
  const std::uint64_t first_page = offset / impl_->page_size;
  const std::uint64_t last_page = first_page + bytes / impl_->page_size;
  for (std::uint64_t page = first_page; page < last_page; ++page) {
    impl_->committed_pages[static_cast<std::size_t>(page)] = 0;
  }
  return MemoryStatus::Ok;
}

void VirtualArena::release() noexcept {
  if (impl_ == nullptr || impl_->base == nullptr) {
    return;
  }
  static_cast<void>(::munmap(impl_->base, static_cast<std::size_t>(impl_->reserved_bytes)));
  impl_->base = nullptr;
  impl_->reserved_bytes = 0;
  impl_->committed_pages.clear();
}

void *VirtualArena::data() const noexcept { return impl_ == nullptr ? nullptr : impl_->base; }

std::uint64_t VirtualArena::reservedBytes() const noexcept {
  return impl_ == nullptr ? 0 : impl_->reserved_bytes;
}

std::uint64_t VirtualArena::committedBytes() const noexcept {
  if (impl_ == nullptr) {
    return 0;
  }
  return static_cast<std::uint64_t>(
             std::count(impl_->committed_pages.begin(), impl_->committed_pages.end(), 1)) *
         impl_->page_size;
}

std::uint64_t VirtualArena::pageSize() const noexcept {
  return impl_ == nullptr ? 0 : impl_->page_size;
}

bool VirtualArena::contains(const void *pointer) const noexcept {
  if (impl_ == nullptr || impl_->base == nullptr || pointer == nullptr) {
    return false;
  }
  const auto address = reinterpret_cast<std::uintptr_t>(pointer);
  const auto begin = reinterpret_cast<std::uintptr_t>(impl_->base);
  return address >= begin && address - begin < impl_->reserved_bytes;
}

bool VirtualArena::committed(const void *pointer) const noexcept {
  if (!contains(pointer)) {
    return false;
  }
  const auto offset =
      reinterpret_cast<std::uintptr_t>(pointer) - reinterpret_cast<std::uintptr_t>(impl_->base);
  return impl_->committed_pages[static_cast<std::size_t>(offset / impl_->page_size)] != 0;
}

} // namespace lions::runtime
