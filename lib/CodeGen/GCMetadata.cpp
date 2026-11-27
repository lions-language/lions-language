// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/GCMetadata.h"

#include <algorithm>
#include <limits>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace lions::codegen::production {
namespace {

using gcmetadata::RootBaseAlsoLive;
using gcmetadata::RootDynamic;
using gcmetadata::RootKind;
using gcmetadata::RootNone;
using gcmetadata::StackMapHeader;
using gcmetadata::StackMapRoot;
using gcmetadata::StackMapSite;
using mir::core::BasicBlock;
using mir::core::Body;
using mir::core::Effect;
using mir::core::LivenessResult;
using mir::core::LocalDecl;
using mir::core::LocalID;
using mir::core::PointerShape;
using mir::core::RootEntry;
using mir::core::RootSet;
using mir::core::RuntimeOp;
using mir::core::TerminatorKind;
using mir::core::TypeRef;
using mir::core::TypeShape;

constexpr std::uint64_t fnv_offset = 14695981039346656037ULL;
constexpr std::uint64_t fnv_prime = 1099511628211ULL;

template <typename Value>
GCMetadataResult<Value> failure(GCMetadataErrorCode code, std::string message) {
  return GCMetadataResult<Value>::failure(GCMetadataError{code, std::move(message)});
}

struct AggregateRootPath final {
  std::vector<std::uint32_t> indices;
  bool dynamic = false;
};

bool appendAggregateRootPaths(const TypeRef &type, std::vector<std::uint32_t> &path,
                              std::vector<AggregateRootPath> &result,
                              std::size_t depth = 0U) {
  if (depth > 64U)
    return false;
  if (type.managed_reference) {
    result.push_back(AggregateRootPath{path, false});
    return true;
  }
  if (type.shape == TypeShape::Interface) {
    path.push_back(1U);
    result.push_back(AggregateRootPath{path, true});
    path.pop_back();
    return true;
  }
  if (type.shape == TypeShape::Array) {
    if (type.element_types.size() != 1U)
      return false;
    for (std::uint64_t index = 0; index < type.array_length; ++index) {
      if (index > std::numeric_limits<std::uint32_t>::max())
        return false;
      path.push_back(static_cast<std::uint32_t>(index));
      if (!appendAggregateRootPaths(type.element_types.front(), path, result, depth + 1U))
        return false;
      path.pop_back();
      if (result.size() > std::numeric_limits<std::uint16_t>::max())
        return false;
    }
    return true;
  }
  if (type.shape == TypeShape::Aggregate) {
    if (type.field_types.size() != type.field_shapes.size())
      return false;
    for (std::size_t index = 0; index < type.field_types.size(); ++index) {
      if (index > std::numeric_limits<std::uint32_t>::max())
        return false;
      path.push_back(static_cast<std::uint32_t>(index));
      if (!appendAggregateRootPaths(type.field_types[index], path, result, depth + 1U))
        return false;
      path.pop_back();
    }
    return true;
  }
  return true;
}

void hashByte(std::uint64_t &hash, std::uint8_t byte) noexcept {
  hash ^= byte;
  hash *= fnv_prime;
}

template <typename Integer> void hashLittleEndian(std::uint64_t &hash, Integer value) noexcept {
  std::uint64_t remaining = static_cast<std::uint64_t>(value);
  for (std::size_t index = 0; index < sizeof(Integer); ++index) {
    hashByte(hash, static_cast<std::uint8_t>(remaining & 0xffU));
    remaining >>= 8U;
  }
}

void hashString(std::uint64_t &hash, std::string_view value) noexcept {
  hashLittleEndian(hash, static_cast<std::uint64_t>(value.size()));
  for (const unsigned char byte : value) {
    hashByte(hash, byte);
  }
}

std::uint64_t normalizeID(std::uint64_t value) noexcept {
  if (value == 0 || value == std::numeric_limits<std::uint64_t>::max()) {
    value ^= 0x9e3779b97f4a7c15ULL;
  }
  return value == 0 || value == std::numeric_limits<std::uint64_t>::max() ? 1 : value;
}

std::uint64_t functionID(const Body &body) noexcept {
  std::uint64_t hash = fnv_offset;
  constexpr std::string_view domain = "lions.gc.function.v0";
  for (const unsigned char byte : domain) {
    hashByte(hash, byte);
  }
  hashByte(hash, 0);
  hashLittleEndian(hash, body.id.owner().owner().value());
  hashLittleEndian(hash, body.id.owner().index());
  hashLittleEndian(hash, body.id.index());
  hashString(hash, body.stable_name);
  return normalizeID(hash);
}

std::uint64_t patchpointID(std::uint64_t function_id, mir::core::SafepointID safepoint) noexcept {
  std::uint64_t hash = fnv_offset;
  constexpr std::string_view domain = "lions.gc.patchpoint.v0";
  for (const unsigned char byte : domain) {
    hashByte(hash, byte);
  }
  hashByte(hash, 0);
  hashLittleEndian(hash, function_id);
  hashLittleEndian(hash, safepoint.value());
  return normalizeID(hash);
}

template <typename Integer> void appendLittleEndian(std::vector<std::byte> &bytes, Integer value) {
  std::uint64_t remaining = static_cast<std::uint64_t>(value);
  for (std::size_t index = 0; index < sizeof(Integer); ++index) {
    bytes.push_back(static_cast<std::byte>(remaining & 0xffU));
    remaining >>= 8U;
  }
}

void appendHeader(std::vector<std::byte> &bytes, const StackMapHeader &header) {
  appendLittleEndian(bytes, header.magic);
  appendLittleEndian(bytes, header.version);
  appendLittleEndian(bytes, header.header_size);
  appendLittleEndian(bytes, header.site_size);
  appendLittleEndian(bytes, header.site_count);
  appendLittleEndian(bytes, header.root_count);
}

void appendSite(std::vector<std::byte> &bytes, const StackMapSite &site) {
  appendLittleEndian(bytes, site.patchpoint_id);
  appendLittleEndian(bytes, site.function_id);
  appendLittleEndian(bytes, site.safepoint_id);
  appendLittleEndian(bytes, site.root_count);
  appendLittleEndian(bytes, site.first_root);
  appendLittleEndian(bytes, site.flags);
}

void appendRoot(std::vector<std::byte> &bytes, const StackMapRoot &root) {
  appendLittleEndian(bytes, root.local_id);
  appendLittleEndian(bytes, root.base_local_id);
  appendLittleEndian(bytes, root.location_index);
  appendLittleEndian(bytes, root.base_location_index);
  appendLittleEndian(bytes, static_cast<std::uint8_t>(root.kind));
  appendLittleEndian(bytes, root.flags);
  appendLittleEndian(bytes, root.reserved);
}

bool validSafepointOwner(const Body &body, const RootSet &root) noexcept {
  const BasicBlock *block = body.block(root.block);
  if (!root.id.isValid() || block == nullptr || body.sourceInfo(root.source) == nullptr ||
      block->terminator.source != root.source ||
      (!block->terminator.effects.contains(Effect::MaySafepoint) &&
       !block->terminator.effects.contains(Effect::MayBlock))) {
    return false;
  }
  if (block->terminator.kind == TerminatorKind::Runtime) {
    return root.operation == block->terminator.runtime_op;
  }
  return block->terminator.kind == TerminatorKind::Call &&
         root.operation == RuntimeOp::IndirectCall;
}

} // namespace

GCMetadataResult<SemanticStackMapArtifact>
GCMetadataProducer::build(const Body &body, const LivenessResult &liveness) {
  const auto body_status = mir::core::Verifier::verify(body);
  if (!body_status) {
    return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::InvalidBody,
                                             body_status.error().message);
  }
  if (!liveness.matches(body)) {
    return failure<SemanticStackMapArtifact>(
        GCMetadataErrorCode::InputIdentityMismatch,
        "GC metadata liveness identity or revision does not match its MIR body");
  }
  if (liveness.root_sets.size() > std::numeric_limits<std::uint32_t>::max()) {
    return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::CountOverflow,
                                             "GC metadata site count exceeds uint32");
  }

  const std::uint64_t function_id = functionID(body);
  std::unordered_set<std::uint32_t> safepoints;
  std::unordered_set<std::uint64_t> patchpoints;
  std::vector<StackMapSite> sites;
  std::vector<StackMapRoot> roots;
  SemanticStackMapArtifact artifact;
  sites.reserve(liveness.root_sets.size());
  artifact.sites.reserve(liveness.root_sets.size());

  for (const RootSet &root_set : liveness.root_sets) {
    if (!validSafepointOwner(body, root_set)) {
      return failure<SemanticStackMapArtifact>(
          GCMetadataErrorCode::InvalidSafepoint,
          "GC metadata root set is not owned by its MIR safepoint terminator");
    }
    if (!safepoints.insert(root_set.id.value()).second) {
      return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::DuplicateSafepoint,
                                               "GC metadata contains a duplicate safepoint ID");
    }
    const std::uint64_t patchpoint_id = patchpointID(function_id, root_set.id);
    if (!patchpoints.insert(patchpoint_id).second) {
      return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::PatchpointCollision,
                                               "stable patchpoint ID collision");
    }
    std::unordered_set<std::uint32_t> root_locals;
    for (const RootEntry &root : root_set.roots) {
      if (!root.local.isValid() || body.local(root.local) == nullptr) {
        return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::InvalidRoot,
                                                 "GC root local does not belong to the MIR body");
      }
      if (!root_locals.insert(root.local.value()).second) {
        return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::DuplicateRoot,
                                                 "GC root set contains a duplicate local");
      }
    }

    StackMapSitePlan plan;
    plan.patchpoint_id = patchpoint_id;
    plan.function_id = function_id;
    plan.safepoint = root_set.id;
    plan.block = root_set.block;
    plan.operation = root_set.operation;
    std::vector<std::uint32_t> ordinals(body.locals.size() + 1,
                                        std::numeric_limits<std::uint32_t>::max());
    const auto locationFor =
        [&](LocalID local, const std::vector<std::uint32_t> &path, bool dynamic,
            std::vector<LocalID> &locations,
            std::vector<std::uint32_t> &indices) -> GCMetadataResult<std::uint16_t> {
      if (path.empty() && !dynamic) {
        const std::uint32_t existing = indices[local.value()];
        if (existing != std::numeric_limits<std::uint32_t>::max()) {
          return GCMetadataResult<std::uint16_t>::success(static_cast<std::uint16_t>(existing));
        }
      }
      if (locations.size() > std::numeric_limits<std::uint16_t>::max()) {
        return failure<std::uint16_t>(GCMetadataErrorCode::LocationOverflow,
                                      "a safepoint requires more than 65536 locations");
      }
      const auto ordinal = static_cast<std::uint16_t>(locations.size());
      if (path.empty() && !dynamic)
        indices[local.value()] = ordinal;
      locations.push_back(local);
      plan.location_paths.push_back(path);
      plan.location_dynamic.push_back(dynamic);
      return GCMetadataResult<std::uint16_t>::success(ordinal);
    };

    const std::uint32_t first_root = static_cast<std::uint32_t>(roots.size());
    const bool statepoint_locations = root_set.operation == RuntimeOp::ChannelSend ||
                                      root_set.operation == RuntimeOp::ChannelReceive ||
                                      root_set.operation == RuntimeOp::ChannelSelect;
    // LLVM's statepoint stack-map record prefixes three constant metadata
    // locations, then emits one base/derived pair per gc-live operand.  Lions
    // managed roots are the gc-live prefix and use the derived member of each
    // pair; stack-derived payload locations follow them but are not GC roots.
    const auto wireLocation = [&](std::uint16_t logical)
        -> GCMetadataResult<std::uint16_t> {
      if (!statepoint_locations)
        return GCMetadataResult<std::uint16_t>::success(logical);
      constexpr std::uint32_t statepoint_prefix = 3;
      constexpr std::uint32_t derived_member = 1;
      const std::uint32_t physical = statepoint_prefix +
                                     static_cast<std::uint32_t>(logical) * 2U + derived_member;
      if (physical > std::numeric_limits<std::uint16_t>::max()) {
        return failure<std::uint16_t>(GCMetadataErrorCode::LocationOverflow,
                                      "statepoint root location exceeds uint16");
      }
      return GCMetadataResult<std::uint16_t>::success(
          static_cast<std::uint16_t>(physical));
    };
    std::uint32_t next_projected_root = static_cast<std::uint32_t>(body.locals.size());
    for (const RootEntry &root : root_set.roots) {
      const LocalDecl *local = body.local(root.local);
      if (root.kind == mir::core::RootKind::Direct) {
        if (local->pointer_shape != PointerShape::Managed || root.base.isValid()) {
          return failure<SemanticStackMapArtifact>(
              GCMetadataErrorCode::InvalidRoot,
              "direct GC root must be a managed local without a base relation");
        }
        auto location = locationFor(root.local, {}, false, plan.location_locals, ordinals);
        if (!location)
          return failure<SemanticStackMapArtifact>(location.error().code,
                                                   location.error().message);
        auto wire_location = wireLocation(location.value());
        if (!wire_location)
          return failure<SemanticStackMapArtifact>(wire_location.error().code,
                                                   wire_location.error().message);
        StackMapRoot record;
        record.local_id = root.local.value();
        record.location_index = wire_location.value();
        record.kind = RootKind::Direct;
        roots.push_back(record);
      } else if (root.kind == mir::core::RootKind::Interior) {
        const LocalDecl *base = body.local(root.base);
        if (local->pointer_shape != PointerShape::Interior || base == nullptr ||
            root.base == root.local || local->interior_base != root.base ||
            base->pointer_shape != PointerShape::Managed) {
          return failure<SemanticStackMapArtifact>(
              GCMetadataErrorCode::InvalidRoot,
              "interior GC root must retain its distinct managed base relation");
        }
        auto location = locationFor(root.local, {}, false, plan.location_locals, ordinals);
        if (!location)
          return failure<SemanticStackMapArtifact>(location.error().code,
                                                   location.error().message);
        auto wire_location = wireLocation(location.value());
        if (!wire_location)
          return failure<SemanticStackMapArtifact>(wire_location.error().code,
                                                   wire_location.error().message);
        auto base_location = locationFor(root.base, {}, false, plan.location_locals, ordinals);
        if (!base_location) {
          return failure<SemanticStackMapArtifact>(base_location.error().code,
                                                   base_location.error().message);
        }
        if (base_location.value() == gcmetadata::no_location) {
          return failure<SemanticStackMapArtifact>(
              GCMetadataErrorCode::LocationOverflow,
              "interior base location collides with the v0 no-location sentinel");
        }
        StackMapRoot record;
        record.local_id = root.local.value();
        record.location_index = wire_location.value();
        record.base_local_id = root.base.value();
        auto wire_base = wireLocation(base_location.value());
        if (!wire_base) {
          return failure<SemanticStackMapArtifact>(wire_base.error().code,
                                                   wire_base.error().message);
        }
        record.base_location_index = wire_base.value();
        record.kind = RootKind::Interior;
        record.flags =
            root_locals.find(root.base.value()) != root_locals.end() ? RootBaseAlsoLive : RootNone;
        roots.push_back(record);
      } else if (root.kind == mir::core::RootKind::Aggregate) {
        if (local->pointer_shape != PointerShape::Aggregate || root.base.isValid()) {
          return failure<SemanticStackMapArtifact>(
              GCMetadataErrorCode::InvalidRoot,
              "aggregate GC root must be an aggregate-shaped local without a base relation");
        }
        std::vector<AggregateRootPath> paths;
        std::vector<std::uint32_t> path;
        if (!appendAggregateRootPaths(local->type, path, paths) || paths.empty()) {
          return failure<SemanticStackMapArtifact>(
              GCMetadataErrorCode::UnsupportedRootKind,
              "aggregate GC root has no finite managed field projection");
        }
        for (const AggregateRootPath &projection : paths) {
          if (next_projected_root == std::numeric_limits<std::uint32_t>::max()) {
            return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::CountOverflow,
                                                     "projected GC root identity overflows uint32");
          }
          auto location = locationFor(root.local, projection.indices, projection.dynamic,
                                      plan.location_locals, ordinals);
          if (!location)
            return failure<SemanticStackMapArtifact>(location.error().code,
                                                     location.error().message);
          auto wire_location = wireLocation(location.value());
          if (!wire_location)
            return failure<SemanticStackMapArtifact>(wire_location.error().code,
                                                     wire_location.error().message);
          StackMapRoot record;
          record.local_id = ++next_projected_root;
          record.location_index = wire_location.value();
          record.kind = RootKind::Direct;
          record.flags = projection.dynamic ? RootDynamic : RootNone;
          roots.push_back(record);
        }
      } else {
        return failure<SemanticStackMapArtifact>(
            GCMetadataErrorCode::UnsupportedRootKind,
            "Book 7 stack maps reject conservative roots");
      }
      if (roots.size() > std::numeric_limits<std::uint32_t>::max()) {
        return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::CountOverflow,
                                                 "GC metadata root count exceeds uint32");
      }
    }

    StackMapSite site;
    site.patchpoint_id = patchpoint_id;
    site.function_id = function_id;
    site.safepoint_id = root_set.id.value();
    site.root_count = static_cast<std::uint32_t>(roots.size() - first_root);
    site.first_root = first_root;
    if (statepoint_locations) {
      site.flags = gcmetadata::SiteRelocatesStackPointers;
    }
    sites.push_back(site);
    artifact.sites.push_back(std::move(plan));
  }

  StackMapHeader header;
  header.site_count = static_cast<std::uint32_t>(sites.size());
  header.root_count = static_cast<std::uint32_t>(roots.size());
  const std::size_t site_bytes = sites.size() * gcmetadata::stack_map_site_size;
  const std::size_t root_bytes = roots.size() * gcmetadata::stack_map_root_size;
  if (site_bytes > std::numeric_limits<std::size_t>::max() - gcmetadata::stack_map_header_size ||
      root_bytes > std::numeric_limits<std::size_t>::max() - gcmetadata::stack_map_header_size -
                       site_bytes) {
    return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::CountOverflow,
                                             "GC metadata byte size overflows size_t");
  }
  artifact.bytes.reserve(gcmetadata::stack_map_header_size + site_bytes + root_bytes);
  appendHeader(artifact.bytes, header);
  for (const StackMapSite &site : sites) {
    appendSite(artifact.bytes, site);
  }
  for (const StackMapRoot &root : roots) {
    appendRoot(artifact.bytes, root);
  }
  artifact.wire_sites = std::move(sites);
  artifact.wire_roots = std::move(roots);
  return GCMetadataResult<SemanticStackMapArtifact>::success(std::move(artifact));
}

GCMetadataResult<SemanticStackMapArtifact>
GCMetadataProducer::merge(const std::vector<SemanticStackMapArtifact> &artifacts) {
  SemanticStackMapArtifact merged;
  std::unordered_set<std::uint64_t> patchpoints;
  std::size_t site_count = 0;
  std::size_t root_count = 0;
  for (const SemanticStackMapArtifact &artifact : artifacts) {
    if (artifact.wire_sites.size() > std::numeric_limits<std::uint32_t>::max() - site_count ||
        artifact.wire_roots.size() > std::numeric_limits<std::uint32_t>::max() - root_count) {
      return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::CountOverflow,
                                               "merged GC metadata count exceeds uint32");
    }
    site_count += artifact.wire_sites.size();
    root_count += artifact.wire_roots.size();
  }
  try {
    merged.sites.reserve(site_count);
    merged.wire_sites.reserve(site_count);
    merged.wire_roots.reserve(root_count);
    for (const SemanticStackMapArtifact &artifact : artifacts) {
      const std::uint32_t root_base = static_cast<std::uint32_t>(merged.wire_roots.size());
      merged.sites.insert(merged.sites.end(), artifact.sites.begin(), artifact.sites.end());
      merged.wire_roots.insert(merged.wire_roots.end(), artifact.wire_roots.begin(),
                               artifact.wire_roots.end());
      for (StackMapSite site : artifact.wire_sites) {
        if (!patchpoints.insert(site.patchpoint_id).second) {
          return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::PatchpointCollision,
                                                   "merged stable patchpoint ID collision");
        }
        if (site.first_root > std::numeric_limits<std::uint32_t>::max() - root_base) {
          return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::CountOverflow,
                                                   "merged GC root index exceeds uint32");
        }
        site.first_root += root_base;
        merged.wire_sites.push_back(site);
      }
    }
  } catch (const std::bad_alloc &) {
    return failure<SemanticStackMapArtifact>(GCMetadataErrorCode::CountOverflow,
                                             "merged GC metadata exhausted native memory");
  }

  StackMapHeader header;
  header.site_count = static_cast<std::uint32_t>(merged.wire_sites.size());
  header.root_count = static_cast<std::uint32_t>(merged.wire_roots.size());
  const std::size_t site_bytes = merged.wire_sites.size() * gcmetadata::stack_map_site_size;
  const std::size_t root_bytes = merged.wire_roots.size() * gcmetadata::stack_map_root_size;
  merged.bytes.reserve(gcmetadata::stack_map_header_size + site_bytes + root_bytes);
  appendHeader(merged.bytes, header);
  for (const StackMapSite &site : merged.wire_sites) {
    appendSite(merged.bytes, site);
  }
  for (const StackMapRoot &root : merged.wire_roots) {
    appendRoot(merged.bytes, root);
  }
  return GCMetadataResult<SemanticStackMapArtifact>::success(std::move(merged));
}

} // namespace lions::codegen::production
