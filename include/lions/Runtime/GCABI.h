// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_GC_ABI_H
#define LIONS_RUNTIME_GC_ABI_H

#include <cstddef>
#include <cstdint>

namespace lions::runtime::gcabi {

// This is the consumer-side declaration of the provisional Book 7 side-table
// format. CodeGen deliberately owns an independent producer declaration. The
// bilateral gate compares the bytes instead of creating a compiler -> runtime
// component dependency.
inline constexpr std::uint64_t stack_map_magic = 0x4c494f4e53474337ULL;
inline constexpr std::uint32_t stack_map_version = 0;
inline constexpr std::uint16_t stack_map_header_size = 24;
inline constexpr std::uint16_t stack_map_site_size = 32;
inline constexpr std::uint16_t stack_map_root_size = 16;

enum class RootKind : std::uint8_t {
  Direct = 0,
  Interior = 1,
};

enum RootFlag : std::uint8_t {
  RootNone = 0,
  RootBaseAlsoLive = 1U << 0U,
  RootDynamic = 1U << 1U,
};

enum SiteFlag : std::uint32_t {
  SiteNone = 0,
  SiteRelocatesStackPointers = 1U << 0U,
};

struct StackMapHeader final {
  std::uint64_t magic = stack_map_magic;
  std::uint32_t version = stack_map_version;
  std::uint16_t header_size = stack_map_header_size;
  std::uint16_t site_size = stack_map_site_size;
  std::uint32_t site_count = 0;
  std::uint32_t root_count = 0;
};

struct StackMapSite final {
  std::uint64_t patchpoint_id = 0;
  std::uint64_t function_id = 0;
  std::uint32_t safepoint_id = 0;
  std::uint32_t root_count = 0;
  std::uint32_t first_root = 0;
  std::uint32_t flags = 0;
};

struct StackMapRoot final {
  std::uint32_t local_id = 0;
  std::uint32_t base_local_id = 0;
  std::uint16_t location_index = 0;
  std::uint16_t base_location_index = 0xffffU;
  RootKind kind = RootKind::Direct;
  std::uint8_t flags = RootNone;
  std::uint16_t reserved = 0;
};

[[nodiscard]] constexpr bool validHeader(const StackMapHeader &header) noexcept {
  return header.magic == stack_map_magic && header.version == stack_map_version &&
         header.header_size == stack_map_header_size &&
         header.site_size == stack_map_site_size;
}

[[nodiscard]] constexpr bool validSite(const StackMapHeader &header,
                                       const StackMapSite &site) noexcept {
  return validHeader(header) && site.patchpoint_id != 0 && site.function_id != 0 &&
         site.safepoint_id != 0 && site.first_root <= header.root_count &&
         site.root_count <= header.root_count - site.first_root &&
         (site.flags & ~static_cast<std::uint32_t>(SiteRelocatesStackPointers)) == 0;
}

[[nodiscard]] constexpr bool validRoot(const StackMapRoot &root) noexcept {
  if (root.local_id == 0 || root.reserved != 0 ||
      (root.flags & ~static_cast<std::uint8_t>(RootBaseAlsoLive | RootDynamic)) != 0) {
    return false;
  }
  if (root.kind == RootKind::Direct) {
    return root.base_local_id == 0 && root.base_location_index == 0xffffU &&
           (root.flags == RootNone || root.flags == RootDynamic);
  }
  if (root.kind == RootKind::Interior) {
    return root.base_local_id != 0 && root.base_location_index != 0xffffU &&
           (root.flags & RootDynamic) == 0;
  }
  return false;
}

static_assert(sizeof(StackMapHeader) == stack_map_header_size);
static_assert(sizeof(StackMapSite) == stack_map_site_size);
static_assert(sizeof(StackMapRoot) == stack_map_root_size);
static_assert(offsetof(StackMapSite, function_id) == 8);
static_assert(offsetof(StackMapRoot, location_index) == 8);

} // namespace lions::runtime::gcabi

#endif
