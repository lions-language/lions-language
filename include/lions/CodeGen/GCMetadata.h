// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_CODEGEN_GC_METADATA_H
#define LIONS_CODEGEN_GC_METADATA_H

#include "lions/Basic/Result.h"
#include "lions/MIR/Analysis.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lions::codegen::production {

// This is the producer-side declaration of the provisional Book 7 side-table
// format. It deliberately does not depend on Runtime's consumer declaration;
// the object-level bilateral gate is responsible for detecting wire drift.
namespace gcmetadata {

inline constexpr std::uint64_t stack_map_magic = 0x4c494f4e53474337ULL;
inline constexpr std::uint32_t stack_map_version = 0;
inline constexpr std::uint16_t stack_map_header_size = 24;
inline constexpr std::uint16_t stack_map_site_size = 32;
inline constexpr std::uint16_t stack_map_root_size = 16;
inline constexpr std::uint16_t no_location = 0xffffU;

enum class RootKind : std::uint8_t {
  Direct = 0,
  Interior = 1,
};

enum RootFlag : std::uint8_t {
  RootNone = 0,
  RootBaseAlsoLive = 1U << 0U,
  // The word is the data member of a dynamic interface.  It is a root only
  // when the runtime value belongs to the managed heap; scalar direct-interface
  // bits and native pointers are intentionally ignored by the collector.
  RootDynamic = 1U << 1U,
};

enum SiteFlag : std::uint32_t {
  SiteNone = 0,
  // The physical record contains compiler-selected native-stack pointer slots
  // that a copying stack must relocate before the parked frame resumes.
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
  std::uint16_t base_location_index = no_location;
  RootKind kind = RootKind::Direct;
  std::uint8_t flags = RootNone;
  std::uint16_t reserved = 0;
};

static_assert(sizeof(StackMapHeader) == stack_map_header_size);
static_assert(sizeof(StackMapSite) == stack_map_site_size);
static_assert(sizeof(StackMapRoot) == stack_map_root_size);
static_assert(offsetof(StackMapSite, function_id) == 8);
static_assert(offsetof(StackMapRoot, location_index) == 8);

} // namespace gcmetadata

enum class GCMetadataErrorCode : std::uint8_t {
  InvalidBody,
  InputIdentityMismatch,
  InvalidSafepoint,
  DuplicateSafepoint,
  InvalidRoot,
  DuplicateRoot,
  UnsupportedRootKind,
  LocationOverflow,
  CountOverflow,
  PatchpointCollision,
};

struct GCMetadataError final {
  GCMetadataErrorCode code = GCMetadataErrorCode::InvalidBody;
  std::string message;
};

template <typename Value> using GCMetadataResult = Result<Value, GCMetadataError>;

struct StackMapSitePlan final {
  std::uint64_t patchpoint_id = 0;
  std::uint64_t function_id = 0;
  mir::core::SafepointID safepoint;
  mir::core::BasicBlockID block;
  mir::core::RuntimeOp operation = mir::core::RuntimeOp::Allocate;
  std::vector<mir::core::LocalID> location_locals;
  // Empty for a direct local.  Otherwise each index walks one LLVM aggregate
  // field/array element before loading the pointer word published at the site.
  std::vector<std::vector<std::uint32_t>> location_paths;
  std::vector<bool> location_dynamic;
};

struct SemanticStackMapArtifact final {
  std::vector<std::byte> bytes;
  std::vector<StackMapSitePlan> sites;
  std::vector<gcmetadata::StackMapSite> wire_sites;
  std::vector<gcmetadata::StackMapRoot> wire_roots;
};

class GCMetadataProducer final {
public:
  [[nodiscard]] static GCMetadataResult<SemanticStackMapArtifact>
  build(const mir::core::Body &body, const mir::core::LivenessResult &liveness);
  [[nodiscard]] static GCMetadataResult<SemanticStackMapArtifact>
  merge(const std::vector<SemanticStackMapArtifact> &artifacts);
};

} // namespace lions::codegen::production

#endif
