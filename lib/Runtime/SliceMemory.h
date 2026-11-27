// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_LIB_RUNTIME_SLICE_MEMORY_H
#define LIONS_LIB_RUNTIME_SLICE_MEMORY_H

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace lions::runtime::detail {

inline void moveSliceBytes(void *destination, const void *source, std::size_t bytes) noexcept {
  if (bytes == 0 || destination == source)
    return;
  const auto output = reinterpret_cast<std::uintptr_t>(destination);
  const auto input = reinterpret_cast<std::uintptr_t>(source);
  constexpr std::size_t block_size = 128;
  if (bytes >= block_size && output < input && input - output < bytes) {
    // Some system memmove implementations choose a slow byte-string copy
    // for closely overlapping forward ranges. Load each block completely
    // before writing into it. Subsequent source blocks remain untouched.
    auto *out = static_cast<std::byte *>(destination);
    const auto *in = static_cast<const std::byte *>(source);
    do {
      std::byte block[block_size];
      std::memcpy(block, in, block_size);
      std::memcpy(out, block, block_size);
      out += block_size;
      in += block_size;
      bytes -= block_size;
    } while (bytes >= block_size);
    if (bytes != 0)
      std::memmove(out, in, bytes);
    return;
  }
  std::memmove(destination, source, bytes);
}

} // namespace lions::runtime::detail

#endif
