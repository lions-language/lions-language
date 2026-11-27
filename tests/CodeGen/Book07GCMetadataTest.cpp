// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/GCMetadata.h"
#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace core = lions::mir::core;
namespace metadata = lions::codegen::production::gcmetadata;
namespace production = lions::codegen::production;
namespace runtime = lions::runtime;
namespace typed = lions::hir::typed;

int failures = 0;
int invalid_inputs_rejected = 0;

const core::TypeRef void_type{lions::sema::TypeID(1), core::TypeShape::Void};
const core::TypeRef pointer_type{lions::sema::TypeID(2), core::TypeShape::Pointer};
const core::TypeRef interior_type{lions::sema::TypeID(3), core::TypeShape::Pointer};

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

typed::BodyID bodyID() {
  constexpr std::uint64_t owner = 0x4c494f4e53495231ULL;
  return typed::BodyID(typed::DefID(typed::PackageOwner(owner), 7), 31);
}

struct Fixture final {
  core::Body body;
  core::LocalID base;
  core::LocalID direct;
  core::LocalID interior;
};

Fixture makeFixture() {
  core::BodyBuilder builder(bodyID(), "book07/gc-metadata");
  const auto source =
      builder.addSource({}, core::SourceOrigin::Synthetic, "Book 7 GC metadata fixture");
  static_cast<void>(builder.addLocal(void_type, core::LocalRole::Return, "return", source));
  const auto base = builder.addLocal(pointer_type, core::LocalRole::Parameter, "base", source,
                                     core::PointerShape::Managed);
  const auto direct = builder.addLocal(pointer_type, core::LocalRole::Parameter, "direct", source,
                                       core::PointerShape::Managed);
  const auto interior = builder.addLocal(interior_type, core::LocalRole::Parameter, "interior",
                                         source, core::PointerShape::Interior, base);
  const auto entry = builder.addBlock(source);
  const auto normal = builder.addBlock(source);
  core::Terminator poll;
  poll.kind = core::TerminatorKind::Runtime;
  poll.source = source;
  poll.runtime_op = core::RuntimeOp::SafepointPoll;
  poll.effects = core::requiredEffects(core::RuntimeOp::SafepointPoll);
  poll.arguments = {
      core::Operand::copy(core::Place::localPlace(direct, pointer_type)),
      core::Operand::copy(core::Place::localPlace(interior, interior_type)),
  };
  poll.edges = {{core::EdgeKind::Normal, normal, 0}};
  builder.terminate(entry, std::move(poll));
  builder.terminate(normal, core::Terminator::returnValue({}, source));
  auto built = builder.finish();
  expect(built.hasValue(), "GC metadata MIR fixture verifies");
  return Fixture{built ? std::move(built).value() : core::Body{}, base, direct, interior};
}

core::LivenessResult analyze(const core::Body &body) {
  auto result = core::LivenessAnalysis::run(body, core::CfgAnalysis::run(body));
  expect(result.hasValue(), "GC metadata liveness analysis succeeds");
  return result ? std::move(result).value() : core::LivenessResult{};
}

template <typename Integer>
Integer readLittleEndian(const std::vector<std::byte> &bytes, std::size_t offset) {
  Integer value = 0;
  for (std::size_t index = 0; index < sizeof(Integer); ++index) {
    value |= static_cast<Integer>(std::to_integer<std::uint8_t>(bytes[offset + index]))
             << (index * 8U);
  }
  return value;
}

void expectRejected(
    const production::GCMetadataResult<production::SemanticStackMapArtifact> &result,
    production::GCMetadataErrorCode code, std::string_view message) {
  const bool rejected = !result && result.error().code == code;
  expect(rejected, message);
  invalid_inputs_rejected += rejected ? 1 : 0;
}

std::string readFile(const std::string &path) {
  std::ifstream input(path);
  return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

void checkValidArtifact() {
  Fixture fixture = makeFixture();
  const core::LivenessResult liveness = analyze(fixture.body);
  expect(liveness.root_sets.size() == 1 && liveness.root_sets[0].roots.size() == 2,
         "fixture exposes one safepoint with direct and interior roots");

  const auto first = production::GCMetadataProducer::build(fixture.body, liveness);
  const auto second = production::GCMetadataProducer::build(fixture.body, liveness);
  expect(first && second && first.value().bytes == second.value().bytes,
         "identical MIR identity produces byte-identical semantic metadata");
  if (!first) {
    return;
  }

  const auto &artifact = first.value();
  expect(artifact.bytes.size() == metadata::stack_map_header_size + metadata::stack_map_site_size +
                                      2 * metadata::stack_map_root_size,
         "wire artifact has exact header/site/root extent");
  expect(readLittleEndian<std::uint64_t>(artifact.bytes, 0) == metadata::stack_map_magic &&
             readLittleEndian<std::uint32_t>(artifact.bytes, 8) == metadata::stack_map_version &&
             readLittleEndian<std::uint16_t>(artifact.bytes, 12) ==
                 metadata::stack_map_header_size &&
             readLittleEndian<std::uint16_t>(artifact.bytes, 14) == metadata::stack_map_site_size &&
             readLittleEndian<std::uint32_t>(artifact.bytes, 16) == 1 &&
             readLittleEndian<std::uint32_t>(artifact.bytes, 20) == 2,
         "producer writes the independent v0 header in little-endian order");

  const std::size_t site = metadata::stack_map_header_size;
  const std::uint64_t patchpoint = readLittleEndian<std::uint64_t>(artifact.bytes, site);
  const std::uint64_t function = readLittleEndian<std::uint64_t>(artifact.bytes, site + 8);
  expect(patchpoint == 0xa33db6be02e80345ULL && function == 0x2ed4645db503397eULL &&
             readLittleEndian<std::uint32_t>(artifact.bytes, site + 16) == 1 &&
             readLittleEndian<std::uint32_t>(artifact.bytes, site + 20) == 2 &&
             readLittleEndian<std::uint32_t>(artifact.bytes, site + 24) == 0 &&
             readLittleEndian<std::uint32_t>(artifact.bytes, site + 28) == 0,
         "site carries non-sentinel stable identities and an exact root subrange");

  expect(artifact.sites.size() == 1 && artifact.sites[0].patchpoint_id == patchpoint &&
             artifact.sites[0].function_id == function &&
             artifact.sites[0].location_locals ==
                 std::vector<core::LocalID>{fixture.direct, fixture.interior, fixture.base},
         "physical location plan is first-use ordered and includes an implicit interior base");

  const std::size_t direct = site + metadata::stack_map_site_size;
  const std::size_t interior = direct + metadata::stack_map_root_size;
  expect(readLittleEndian<std::uint32_t>(artifact.bytes, direct) == fixture.direct.value() &&
             readLittleEndian<std::uint32_t>(artifact.bytes, direct + 4) == 0 &&
             readLittleEndian<std::uint16_t>(artifact.bytes, direct + 8) == 0 &&
             readLittleEndian<std::uint16_t>(artifact.bytes, direct + 10) ==
                 metadata::no_location &&
             readLittleEndian<std::uint8_t>(artifact.bytes, direct + 12) ==
                 static_cast<std::uint8_t>(metadata::RootKind::Direct) &&
             readLittleEndian<std::uint8_t>(artifact.bytes, direct + 13) == metadata::RootNone,
         "direct root maps to ordinal zero without a base");
  expect(readLittleEndian<std::uint32_t>(artifact.bytes, interior) == fixture.interior.value() &&
             readLittleEndian<std::uint32_t>(artifact.bytes, interior + 4) ==
                 fixture.base.value() &&
             readLittleEndian<std::uint16_t>(artifact.bytes, interior + 8) == 1 &&
             readLittleEndian<std::uint16_t>(artifact.bytes, interior + 10) == 2 &&
             readLittleEndian<std::uint8_t>(artifact.bytes, interior + 12) ==
                 static_cast<std::uint8_t>(metadata::RootKind::Interior) &&
             readLittleEndian<std::uint8_t>(artifact.bytes, interior + 13) == metadata::RootNone,
         "interior root preserves distinct value/base location ordinals");

  runtime::SemanticStackMap consumed;
  std::string consumer_error;
  expect(runtime::parseSemanticStackMap(artifact.bytes.data(), artifact.bytes.size(), consumed,
                                        consumer_error) == runtime::MemoryStatus::Ok &&
             consumed.sites.size() == 1 && consumed.roots.size() == 2 &&
             consumed.sites[0].patchpoint_id == patchpoint &&
             consumed.roots[1].base_location_index == 2,
         "Runtime consumer accepts the independent producer bytes without wire drift");

  core::Body new_revision = fixture.body;
  core::LivenessResult new_liveness = liveness;
  ++new_revision.revision;
  ++new_liveness.revision;
  const auto rebuilt = production::GCMetadataProducer::build(new_revision, new_liveness);
  expect(rebuilt && rebuilt.value().bytes == artifact.bytes,
         "analysis revision changes do not perturb stable metadata identity");

  core::LivenessResult base_live = liveness;
  base_live.root_sets[0].roots.push_back(core::RootEntry{fixture.base, core::RootKind::Direct, {}});
  const auto base_live_artifact = production::GCMetadataProducer::build(fixture.body, base_live);
  expect(base_live_artifact &&
             readLittleEndian<std::uint8_t>(base_live_artifact.value().bytes, interior + 13) ==
                 metadata::RootBaseAlsoLive &&
             base_live_artifact.value().sites[0].location_locals ==
                 std::vector<core::LocalID>{fixture.direct, fixture.interior, fixture.base},
         "an independently live base reuses its ordinal and sets RootBaseAlsoLive");
}

void checkInvalidInputs() {
  Fixture fixture = makeFixture();
  const core::LivenessResult valid = analyze(fixture.body);

  core::LivenessResult mismatch = valid;
  ++mismatch.revision;
  expectRejected(production::GCMetadataProducer::build(fixture.body, mismatch),
                 production::GCMetadataErrorCode::InputIdentityMismatch,
                 "stale liveness revision is rejected");

  core::LivenessResult duplicate_safepoint = valid;
  duplicate_safepoint.root_sets.push_back(duplicate_safepoint.root_sets.front());
  expectRejected(production::GCMetadataProducer::build(fixture.body, duplicate_safepoint),
                 production::GCMetadataErrorCode::DuplicateSafepoint,
                 "duplicate safepoint identity is rejected");

  core::LivenessResult duplicate_root = valid;
  duplicate_root.root_sets[0].roots.push_back(duplicate_root.root_sets[0].roots.front());
  expectRejected(production::GCMetadataProducer::build(fixture.body, duplicate_root),
                 production::GCMetadataErrorCode::DuplicateRoot,
                 "duplicate root local is rejected");

  core::LivenessResult foreign_local = valid;
  foreign_local.root_sets[0].roots[0].local = core::LocalID(999);
  expectRejected(production::GCMetadataProducer::build(fixture.body, foreign_local),
                 production::GCMetadataErrorCode::InvalidRoot,
                 "root outside the MIR body is rejected");

  core::LivenessResult direct_with_base = valid;
  direct_with_base.root_sets[0].roots[0].base = fixture.base;
  expectRejected(production::GCMetadataProducer::build(fixture.body, direct_with_base),
                 production::GCMetadataErrorCode::InvalidRoot,
                 "direct root with a base relation is rejected");

  core::LivenessResult wrong_base = valid;
  wrong_base.root_sets[0].roots[1].base = fixture.direct;
  expectRejected(production::GCMetadataProducer::build(fixture.body, wrong_base),
                 production::GCMetadataErrorCode::InvalidRoot,
                 "interior root with the wrong owning base is rejected");

  core::LivenessResult unsupported = valid;
  unsupported.root_sets[0].roots[0].kind = core::RootKind::ConservativeUnknown;
  expectRejected(production::GCMetadataProducer::build(fixture.body, unsupported),
                 production::GCMetadataErrorCode::UnsupportedRootKind,
                 "conservative unknown root is rejected");

  core::LivenessResult wrong_block = valid;
  wrong_block.root_sets[0].block = core::BasicBlockID(2);
  expectRejected(production::GCMetadataProducer::build(fixture.body, wrong_block),
                 production::GCMetadataErrorCode::InvalidSafepoint,
                 "root set attached to a non-safepoint block is rejected");

  core::LivenessResult wrong_operation = valid;
  wrong_operation.root_sets[0].operation = core::RuntimeOp::Allocate;
  expectRejected(production::GCMetadataProducer::build(fixture.body, wrong_operation),
                 production::GCMetadataErrorCode::InvalidSafepoint,
                 "root set with mismatched runtime operation is rejected");

  core::Body invalid_body = fixture.body;
  invalid_body.stable_name.clear();
  expectRejected(production::GCMetadataProducer::build(invalid_body, valid),
                 production::GCMetadataErrorCode::InvalidBody,
                 "body without stable identity is rejected");

  core::Body overflow_body = fixture.body;
  core::LivenessResult overflow_liveness = valid;
  for (std::uint32_t id = 5; id <= 65538; ++id) {
    core::LocalDecl local;
    local.id = core::LocalID(id);
    local.type = pointer_type;
    local.role = core::LocalRole::Parameter;
    local.pointer_shape = core::PointerShape::Managed;
    local.source = core::SourceInfoID(1);
    local.name = "overflow";
    overflow_body.locals.push_back(std::move(local));
    overflow_liveness.root_sets[0].roots.push_back(
        core::RootEntry{core::LocalID(id), core::RootKind::Direct, {}});
  }
  expectRejected(production::GCMetadataProducer::build(overflow_body, overflow_liveness),
                 production::GCMetadataErrorCode::LocationOverflow,
                 "more than 65536 physical locations is rejected before ordinal truncation");

  core::Body sentinel_body = fixture.body;
  core::LivenessResult sentinel_liveness = valid;
  const core::RootEntry interior = sentinel_liveness.root_sets[0].roots.back();
  sentinel_liveness.root_sets[0].roots.pop_back();
  for (std::uint32_t id = 5; id <= 65537; ++id) {
    core::LocalDecl local;
    local.id = core::LocalID(id);
    local.type = pointer_type;
    local.role = core::LocalRole::Parameter;
    local.pointer_shape = core::PointerShape::Managed;
    local.source = core::SourceInfoID(1);
    local.name = "sentinel";
    sentinel_body.locals.push_back(std::move(local));
    sentinel_liveness.root_sets[0].roots.push_back(
        core::RootEntry{core::LocalID(id), core::RootKind::Direct, {}});
  }
  sentinel_liveness.root_sets[0].roots.push_back(interior);
  expectRejected(production::GCMetadataProducer::build(sentinel_body, sentinel_liveness),
                 production::GCMetadataErrorCode::LocationOverflow,
                 "interior base ordinal cannot collide with the 0xffff no-location sentinel");

  expect(invalid_inputs_rejected == 12, "all 12 invalid producer inputs fail closed");
}

void checkComponentBoundary(const std::string &header_path, const std::string &source_path) {
  const std::string header = readFile(header_path);
  const std::string source = readFile(source_path);
  expect(!header.empty() && !source.empty(), "producer boundary fixture reads both source files");
  expect(header.find("lions/Runtime/") == std::string::npos &&
             source.find("lions/Runtime/") == std::string::npos,
         "CodeGen producer has no Runtime header dependency");
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::cerr << "usage: lions-book07-gc-metadata-tests <header> <source>\n";
    return 2;
  }
  checkValidArtifact();
  checkInvalidInputs();
  checkComponentBoundary(argv[1], argv[2]);
  if (failures != 0) {
    std::cerr << failures << " Book 7 GC metadata assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 7 slice 03C1 GC metadata: stable IDs, exact ordinals, "
               "12 invalid inputs rejected\n";
  return 0;
}
