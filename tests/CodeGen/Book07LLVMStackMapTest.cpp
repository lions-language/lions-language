// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/GCMetadata.h"
#include "lions/CodeGen/ProductionBackend.h"
#include "lions/Runtime/Memory.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace core = lions::mir::core;
namespace production = lions::codegen::production;
namespace runtime = lions::runtime;
namespace typed = lions::hir::typed;

int failures = 0;

const core::TypeRef pointer_type{lions::sema::TypeID(1), core::TypeShape::Pointer};
const core::TypeRef interior_type{lions::sema::TypeID(2), core::TypeShape::Pointer};

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

typed::BodyID bodyID() {
  constexpr std::uint64_t owner = 0x4c494f4e53495231ULL;
  return typed::BodyID(typed::DefID(typed::PackageOwner(owner), 7), 32);
}

struct Fixture final {
  core::Body body;
  core::LocalID base;
  core::LocalID direct;
  core::LocalID interior;
};

struct PressureFixture final {
  core::Body body;
  std::vector<core::LocalID> managed;
  core::LocalID base;
  core::LocalID interior;
};

Fixture makeFixture() {
  core::BodyBuilder builder(bodyID(), "book07/llvm-stackmap");
  const auto source =
      builder.addSource({}, core::SourceOrigin::Synthetic, "Book 7 LLVM stack-map fixture");
  static_cast<void>(builder.addLocal(pointer_type, core::LocalRole::Return, "ret.direct", source));
  static_cast<void>(
      builder.addLocal(interior_type, core::LocalRole::Return, "ret.interior", source));
  const auto base = builder.addLocal(pointer_type, core::LocalRole::Parameter, "base", source,
                                     core::PointerShape::Managed);
  const auto direct = builder.addLocal(pointer_type, core::LocalRole::Parameter, "direct", source,
                                       core::PointerShape::Managed);
  const auto interior = builder.addLocal(interior_type, core::LocalRole::Parameter, "interior",
                                         source, core::PointerShape::Interior, base);
  const auto frame =
      builder.addLocal(pointer_type, core::LocalRole::Parameter, "runtime.frame", source);
  const auto entry = builder.addBlock(source);
  const auto normal = builder.addBlock(source);
  core::Terminator poll;
  poll.kind = core::TerminatorKind::Runtime;
  poll.source = source;
  poll.runtime_op = core::RuntimeOp::SafepointPoll;
  poll.effects = core::requiredEffects(core::RuntimeOp::SafepointPoll);
  poll.arguments = {
      core::Operand::copy(core::Place::localPlace(frame, pointer_type)),
  };
  poll.edges = {{core::EdgeKind::Normal, normal, 0}};
  builder.terminate(entry, std::move(poll));
  builder.terminate(normal,
                    core::Terminator::returnValue(
                        {core::Operand::copy(core::Place::localPlace(direct, pointer_type)),
                         core::Operand::copy(core::Place::localPlace(interior, interior_type))},
                        source));
  auto built = builder.finish();
  expect(built.hasValue(), "LLVM stack-map MIR fixture verifies");
  return Fixture{built ? std::move(built).value() : core::Body{}, base, direct, interior};
}

PressureFixture makePressureFixture() {
  constexpr std::size_t direct_root_count = 12;
  core::BodyBuilder builder(
      typed::BodyID(typed::DefID(typed::PackageOwner(0x4c494f4e53495231ULL), 7), 33),
      "book07/llvm-stackmap-pressure");
  const auto source =
      builder.addSource({}, core::SourceOrigin::Synthetic, "Book 7 register-pressure fixture");
  for (std::size_t index = 0; index < direct_root_count; ++index) {
    static_cast<void>(builder.addLocal(pointer_type, core::LocalRole::Return,
                                       "ret.direct." + std::to_string(index), source));
  }
  static_cast<void>(
      builder.addLocal(interior_type, core::LocalRole::Return, "ret.interior", source));

  std::vector<core::LocalID> managed;
  managed.reserve(direct_root_count);
  for (std::size_t index = 0; index < direct_root_count; ++index) {
    managed.push_back(builder.addLocal(pointer_type, core::LocalRole::Parameter,
                                       "managed." + std::to_string(index), source,
                                       core::PointerShape::Managed));
  }
  const core::LocalID base = managed.front();
  const core::LocalID interior =
      builder.addLocal(interior_type, core::LocalRole::Parameter, "interior", source,
                       core::PointerShape::Interior, base);
  const core::LocalID frame =
      builder.addLocal(pointer_type, core::LocalRole::Parameter, "runtime.frame", source);

  const auto first = builder.addBlock(source);
  const auto second = builder.addBlock(source);
  const auto done = builder.addBlock(source);
  const auto poll = [&](core::BasicBlockID target) {
    core::Terminator result;
    result.kind = core::TerminatorKind::Runtime;
    result.source = source;
    result.runtime_op = core::RuntimeOp::SafepointPoll;
    result.effects = core::requiredEffects(core::RuntimeOp::SafepointPoll);
    result.arguments = {
        core::Operand::copy(core::Place::localPlace(frame, pointer_type)),
    };
    result.edges = {{core::EdgeKind::Normal, target, 0}};
    return result;
  };
  builder.terminate(first, poll(second));
  builder.terminate(second, poll(done));
  std::vector<core::Operand> returned;
  returned.reserve(managed.size() + 1);
  for (core::LocalID local : managed) {
    returned.push_back(core::Operand::copy(core::Place::localPlace(local, pointer_type)));
  }
  returned.push_back(core::Operand::copy(core::Place::localPlace(interior, interior_type)));
  builder.terminate(done, core::Terminator::returnValue(std::move(returned), source));
  auto built = builder.finish();
  expect(built.hasValue(), "register-pressure MIR fixture verifies");
  return PressureFixture{built ? std::move(built).value() : core::Body{}, std::move(managed), base,
                         interior};
}

core::LivenessResult analyze(const core::Body &body) {
  auto result = core::LivenessAnalysis::run(body, core::CfgAnalysis::run(body));
  expect(result.hasValue(), "LLVM stack-map liveness analysis succeeds");
  return result ? std::move(result).value() : core::LivenessResult{};
}

production::BackendOptions options(production::BackendOptimization optimization) {
  production::BackendOptions result;
  result.target_triple = "x86_64-unknown-linux-gnu";
  result.optimization = optimization;
  result.emit_debug_info = false;
  result.position_independent = true;
  return result;
}

std::string printIR(const production::ProductionArtifact &artifact) {
  std::ostringstream stream;
  artifact.printLLVM(stream);
  return stream.str();
}

std::size_t countOccurrences(std::string_view text, std::string_view needle) {
  std::size_t count = 0;
  std::size_t offset = 0;
  while ((offset = text.find(needle, offset)) != std::string_view::npos) {
    ++count;
    offset += needle.size();
  }
  return count;
}

std::vector<std::byte> readFile(const std::string &path) {
  std::ifstream input(path, std::ios::binary);
  std::vector<char> chars{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
  std::vector<std::byte> bytes;
  bytes.reserve(chars.size());
  for (char value : chars) {
    bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
  }
  return bytes;
}

template <typename Integer>
bool readLittleEndian(const std::vector<std::byte> &bytes, std::size_t offset, Integer &value) {
  if (offset > bytes.size() || sizeof(Integer) > bytes.size() - offset) {
    return false;
  }
  std::uint64_t decoded = 0;
  for (std::size_t index = 0; index < sizeof(Integer); ++index) {
    decoded |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(bytes[offset + index]))
               << (index * 8U);
  }
  value = static_cast<Integer>(decoded);
  return true;
}

bool rangeInside(std::size_t size, std::uint64_t offset, std::uint64_t extent) {
  return offset <= size && extent <= size - static_cast<std::size_t>(offset);
}

bool extractELF64Section(const std::vector<std::byte> &object, std::string_view wanted,
                         std::vector<std::byte> &section, std::uint64_t *alignment = nullptr) {
  section.clear();
  if (object.size() < 64 || object[0] != std::byte{0x7f} || object[1] != std::byte{'E'} ||
      object[2] != std::byte{'L'} || object[3] != std::byte{'F'} || object[4] != std::byte{2} ||
      object[5] != std::byte{1}) {
    return false;
  }
  std::uint64_t section_offset = 0;
  std::uint16_t section_entry_size = 0;
  std::uint16_t section_count = 0;
  std::uint16_t names_index = 0;
  if (!readLittleEndian(object, 0x28, section_offset) ||
      !readLittleEndian(object, 0x3a, section_entry_size) ||
      !readLittleEndian(object, 0x3c, section_count) ||
      !readLittleEndian(object, 0x3e, names_index) || section_entry_size < 64 ||
      section_count == 0 || names_index >= section_count ||
      !rangeInside(object.size(), section_offset,
                   static_cast<std::uint64_t>(section_entry_size) * section_count)) {
    return false;
  }
  const std::size_t names_header =
      static_cast<std::size_t>(section_offset) + names_index * section_entry_size;
  std::uint64_t names_offset = 0;
  std::uint64_t names_size = 0;
  if (!readLittleEndian(object, names_header + 24, names_offset) ||
      !readLittleEndian(object, names_header + 32, names_size) ||
      !rangeInside(object.size(), names_offset, names_size)) {
    return false;
  }
  for (std::uint16_t index = 0; index < section_count; ++index) {
    const std::size_t header =
        static_cast<std::size_t>(section_offset) + index * section_entry_size;
    std::uint32_t name_offset = 0;
    std::uint64_t data_offset = 0;
    std::uint64_t data_size = 0;
    std::uint64_t data_alignment = 0;
    if (!readLittleEndian(object, header, name_offset) ||
        !readLittleEndian(object, header + 24, data_offset) ||
        !readLittleEndian(object, header + 32, data_size) ||
        !readLittleEndian(object, header + 48, data_alignment) || name_offset >= names_size ||
        !rangeInside(object.size(), data_offset, data_size)) {
      return false;
    }
    const std::size_t name_begin = static_cast<std::size_t>(names_offset) + name_offset;
    std::size_t name_end = name_begin;
    const std::size_t names_end = static_cast<std::size_t>(names_offset + names_size);
    while (name_end < names_end && object[name_end] != std::byte{0}) {
      ++name_end;
    }
    if (name_end == names_end) {
      return false;
    }
    std::string name;
    name.reserve(name_end - name_begin);
    for (std::size_t byte = name_begin; byte < name_end; ++byte) {
      name.push_back(static_cast<char>(std::to_integer<unsigned char>(object[byte])));
    }
    if (name == wanted) {
      const auto first = object.begin() + static_cast<std::ptrdiff_t>(data_offset);
      section.assign(first, first + static_cast<std::ptrdiff_t>(data_size));
      if (alignment != nullptr) {
        *alignment = data_alignment;
      }
      return true;
    }
  }
  return false;
}

const runtime::LLVMStackMapRecord *findPhysicalRecord(const runtime::LLVMStackMap &physical,
                                                      std::uint64_t patchpoint_id) {
  for (const runtime::LLVMStackMapRecord &record : physical.records) {
    if (record.patchpoint_id == patchpoint_id) {
      return &record;
    }
  }
  return nullptr;
}

const runtime::gcabi::StackMapSite *findSemanticSite(const runtime::SemanticStackMap &semantic,
                                                     std::uint64_t patchpoint_id) {
  for (const runtime::gcabi::StackMapSite &site : semantic.sites) {
    if (site.patchpoint_id == patchpoint_id) {
      return &site;
    }
  }
  return nullptr;
}

std::uintptr_t addSignedOffset(std::uintptr_t base, std::int32_t offset) {
  return offset >= 0 ? base + static_cast<std::uint32_t>(offset)
                     : base - static_cast<std::uintptr_t>(-static_cast<std::int64_t>(offset));
}

struct FrameFixture final {
  runtime::FrameContext frame;
  std::vector<std::uintptr_t> location_values;
};

FrameFixture makeFrameFixture(const runtime::LLVMStackMap &physical,
                              const runtime::LLVMStackMapRecord &record) {
  FrameFixture result;
  const auto registerValue = [&](std::uint16_t dwarf_register) {
    for (const runtime::RegisterValue &entry : result.frame.registers) {
      if (entry.dwarf_register == dwarf_register) {
        return entry.value;
      }
    }
    const std::uintptr_t value = static_cast<std::uintptr_t>(0x100000000ULL) +
                                 static_cast<std::uintptr_t>(dwarf_register) * 0x100000U;
    result.frame.registers.push_back(runtime::RegisterValue{dwarf_register, value});
    return value;
  };
  for (const runtime::LLVMLocation &location : record.locations) {
    if (location.kind == runtime::LLVMLocationKind::Register ||
        location.kind == runtime::LLVMLocationKind::Direct ||
        location.kind == runtime::LLVMLocationKind::Indirect) {
      static_cast<void>(registerValue(location.dwarf_register));
    }
  }

  std::vector<std::pair<std::uintptr_t, std::uintptr_t>> stack_words;
  result.location_values.reserve(record.locations.size());
  for (std::size_t index = 0; index < record.locations.size(); ++index) {
    const runtime::LLVMLocation &location = record.locations[index];
    std::uintptr_t value = 0;
    switch (location.kind) {
    case runtime::LLVMLocationKind::Register:
      value = registerValue(location.dwarf_register);
      break;
    case runtime::LLVMLocationKind::Direct:
      value = addSignedOffset(registerValue(location.dwarf_register), location.offset_or_constant);
      break;
    case runtime::LLVMLocationKind::Indirect: {
      const std::uintptr_t address =
          addSignedOffset(registerValue(location.dwarf_register), location.offset_or_constant);
      const auto existing = std::find_if(stack_words.begin(), stack_words.end(),
                                         [&](const auto &entry) { return entry.first == address; });
      if (existing != stack_words.end()) {
        value = existing->second;
      } else {
        value = static_cast<std::uintptr_t>(0x700000000ULL) + index * 0x1000U;
        stack_words.push_back({address, value});
      }
      break;
    }
    case runtime::LLVMLocationKind::Constant:
      value = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(location.offset_or_constant));
      break;
    case runtime::LLVMLocationKind::ConstantIndex:
      if (location.offset_or_constant >= 0 &&
          static_cast<std::size_t>(location.offset_or_constant) < physical.constants.size()) {
        value = static_cast<std::uintptr_t>(
            physical.constants[static_cast<std::size_t>(location.offset_or_constant)]);
      }
      break;
    }
    result.location_values.push_back(value);
  }
  for (const auto &[address, value] : stack_words) {
    runtime::MemoryImage image;
    image.address = address;
    image.bytes.resize(sizeof(std::uintptr_t));
    std::uintptr_t remaining = value;
    for (std::size_t byte = 0; byte < image.bytes.size(); ++byte) {
      image.bytes[byte] = static_cast<std::byte>(remaining & 0xffU);
      remaining >>= 8U;
    }
    result.frame.memory.push_back(std::move(image));
  }
  return result;
}

void checkProfile(const Fixture &fixture, const core::LivenessResult &liveness,
                  const production::SemanticStackMapArtifact &semantic,
                  production::BackendOptimization optimization, std::string_view label,
                  std::string_view mode, const std::string &output_directory) {
  auto generated =
      production::ProductionBackend::generate(fixture.body, liveness, options(optimization));
  expect(generated.hasValue(), std::string(label) + " liveness-aware backend generation succeeds");
  if (!generated) {
    std::cerr << generated.error().message << '\n';
    return;
  }
  production::ProductionArtifact &artifact = generated.value();
  const production::LoweringAudit &audit = artifact.audit();
  expect(audit.runtime_declarations == 1 && audit.safepoint_markers == 1 &&
             audit.stack_map_intrinsics == 1,
         std::string(label) + " audit records one runtime safepoint and one stack-map intrinsic");

  const std::string llvm_ir = printIR(artifact);
  constexpr std::string_view call_prefix = "call void (i64, i32, ...) @llvm.experimental.stackmap";
  const std::size_t call = llvm_ir.find(call_prefix);
  const std::size_t line_end = llvm_ir.find('\n', call);
  const std::string_view call_line = call == std::string::npos
                                         ? std::string_view{}
                                         : std::string_view(llvm_ir).substr(call, line_end - call);
  const std::size_t direct = call_line.find("%direct.stackmap");
  const std::size_t interior = call_line.find("%interior.stackmap");
  const std::size_t base = call_line.find("%base.stackmap");
  expect(countOccurrences(llvm_ir, call_prefix) == 1 &&
             call_line.find("i32 0") != std::string_view::npos &&
             direct != std::string_view::npos && direct < interior && interior < base,
         std::string(label) + " IR preserves direct/interior/base operand ordinals");
  expect(artifact.verify().hasValue(), std::string(label) + " stack-map LLVM IR verifies");

  const std::string object_path =
      output_directory + "/book07-stackmap-" + std::string(mode) + "-" + std::string(label) + ".o";
  expect(artifact.emitObject(object_path).hasValue(),
         std::string(label) + " stack-map object emits");
  const std::vector<std::byte> object = readFile(object_path);
  std::vector<std::byte> physical_bytes;
  expect(extractELF64Section(object, ".llvm_stackmaps", physical_bytes),
         std::string(label) + " ELF object contains .llvm_stackmaps");

  runtime::LLVMStackMap physical;
  std::string parser_error;
  expect(runtime::parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical,
                                    parser_error) == runtime::MemoryStatus::Ok,
         std::string(label) + " emitted LLVM v3 section parses in Runtime");
  if (physical.records.size() == 1 && semantic.sites.size() == 1) {
    const auto &record = physical.records[0];
    expect(record.patchpoint_id == semantic.sites[0].patchpoint_id &&
               record.locations.size() == semantic.sites[0].location_locals.size() &&
               record.locations.size() == 3,
           std::string(label) + " physical ID and location count match the producer plan");
    bool pointer_sized_values = true;
    for (const runtime::LLVMLocation &location : record.locations) {
      pointer_sized_values &=
          location.size == 8 && (location.kind == runtime::LLVMLocationKind::Register ||
                                 location.kind == runtime::LLVMLocationKind::Indirect);
    }
    expect(pointer_sized_values,
           std::string(label) + " records pointer values, not direct alloca addresses");
  } else {
    expect(false, std::string(label) + " object contains exactly one physical record");
  }

  if (mode == "semantic") {
    std::vector<std::byte> semantic_bytes;
    std::uint64_t semantic_alignment = 0;
    expect(extractELF64Section(object, ".lions.stackmaps", semantic_bytes, &semantic_alignment) &&
               semantic_bytes == semantic.bytes && semantic_alignment == 8,
           std::string(label) +
               " object publishes the exact producer semantic bytes at 8-byte alignment");
    runtime::SemanticStackMap parsed_semantic;
    std::string semantic_error;
    expect(runtime::parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(),
                                          parsed_semantic,
                                          semantic_error) == runtime::MemoryStatus::Ok,
           std::string(label) + " emitted Lions v0 section parses in Runtime");
    std::uint64_t differences = 1;
    std::string join_error;
    expect(runtime::correlateStackMaps(physical, parsed_semantic, differences, join_error) ==
                   runtime::MemoryStatus::Ok &&
               differences == 0,
           std::string(label) + " physical and semantic sections exact-join with zero differences");
  }
}

void checkPlainPath(const Fixture &fixture, const std::string &output_directory) {
  auto generated = production::ProductionBackend::generate(
      fixture.body, options(production::BackendOptimization::O0));
  expect(generated.hasValue() && generated.value().audit().stack_map_intrinsics == 0,
         "ordinary backend path has no implicit GC analysis or marker");
  if (!generated) {
    return;
  }
  const std::string path = output_directory + "/book07-stackmap-plain.o";
  expect(generated.value().emitObject(path).hasValue(), "ordinary backend object emits");
  const std::vector<std::byte> object = readFile(path);
  std::vector<std::byte> section;
  expect(!extractELF64Section(object, ".llvm_stackmaps", section) &&
             !extractELF64Section(object, ".lions.stackmaps", section),
         "ordinary backend path emits neither GC stack-map section");
}

void checkPressureProfile(const PressureFixture &fixture, const core::LivenessResult &liveness,
                          const production::SemanticStackMapArtifact &semantic,
                          production::BackendOptimization optimization, std::string_view label,
                          bool require_stack_location, const std::string &output_directory) {
  auto generated =
      production::ProductionBackend::generate(fixture.body, liveness, options(optimization));
  expect(generated.hasValue(), std::string(label) + " pressure backend generation succeeds");
  if (!generated) {
    std::cerr << generated.error().message << '\n';
    return;
  }
  production::ProductionArtifact &artifact = generated.value();
  expect(artifact.audit().runtime_declarations == 2 && artifact.audit().safepoint_markers == 2 &&
             artifact.audit().stack_map_intrinsics == 2,
         std::string(label) + " pressure audit records two safepoints and two stack maps");

  const std::string object_path =
      output_directory + "/book07-stackmap-e2e-" + std::string(label) + ".o";
  expect(artifact.emitObject(object_path).hasValue(),
         std::string(label) + " pressure object emits");
  const std::vector<std::byte> object = readFile(object_path);
  std::vector<std::byte> physical_bytes;
  std::vector<std::byte> semantic_bytes;
  std::uint64_t semantic_alignment = 0;
  expect(extractELF64Section(object, ".llvm_stackmaps", physical_bytes),
         std::string(label) + " pressure object contains LLVM stack maps");
  expect(extractELF64Section(object, ".lions.stackmaps", semantic_bytes, &semantic_alignment) &&
             semantic_bytes == semantic.bytes && semantic_alignment == 8,
         std::string(label) + " pressure object preserves exact semantic bytes and alignment");

  runtime::LLVMStackMap physical;
  runtime::SemanticStackMap parsed_semantic;
  std::string error;
  expect(runtime::parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical,
                                    error) == runtime::MemoryStatus::Ok,
         std::string(label) + " pressure LLVM section parses");
  expect(runtime::parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(),
                                        parsed_semantic, error) == runtime::MemoryStatus::Ok,
         std::string(label) + " pressure semantic section parses");
  std::uint64_t differences = 1;
  expect(runtime::correlateStackMaps(physical, parsed_semantic, differences, error) ==
                 runtime::MemoryStatus::Ok &&
             differences == 0,
         std::string(label) + " pressure sections exact-join with zero differences");
  expect(physical.functions.size() == 1 && physical.functions[0].record_count == 2 &&
             physical.records.size() == 2 && parsed_semantic.sites.size() == 2 &&
             liveness.root_sets.size() == 2 && semantic.sites.size() == 2,
         std::string(label) + " pressure path preserves two records through every layer");

  std::size_t indirect_locations = 0;
  for (const production::StackMapSitePlan &plan : semantic.sites) {
    const runtime::LLVMStackMapRecord *record = findPhysicalRecord(physical, plan.patchpoint_id);
    const runtime::gcabi::StackMapSite *site =
        findSemanticSite(parsed_semantic, plan.patchpoint_id);
    const core::RootSet *root_set = nullptr;
    for (const core::RootSet &candidate : liveness.root_sets) {
      if (candidate.id == plan.safepoint) {
        root_set = &candidate;
        break;
      }
    }
    expect(record != nullptr && site != nullptr && root_set != nullptr,
           std::string(label) + " pressure patchpoint exists in MIR/semantic/physical layers");
    if (record == nullptr || site == nullptr || root_set == nullptr) {
      continue;
    }
    expect(plan.block == root_set->block && site->safepoint_id == root_set->id.value() &&
               site->root_count == root_set->roots.size() &&
               record->locations.size() == plan.location_locals.size() &&
               plan.location_locals.size() > 6,
           std::string(label) + " pressure root and location counts match at one safepoint");
    for (const runtime::LLVMLocation &location : record->locations) {
      expect(location.size == sizeof(void *),
             std::string(label) + " pressure physical root is pointer-sized");
      indirect_locations += location.kind == runtime::LLVMLocationKind::Indirect ? 1U : 0U;
    }

    bool semantic_matches_mir = site->root_count == root_set->roots.size();
    for (std::uint32_t index = 0; semantic_matches_mir && index < site->root_count; ++index) {
      const core::RootEntry &mir_root = root_set->roots[index];
      const runtime::gcabi::StackMapRoot &semantic_root =
          parsed_semantic.roots[site->first_root + index];
      semantic_matches_mir = semantic_root.local_id == mir_root.local.value() &&
                             semantic_root.location_index < plan.location_locals.size() &&
                             plan.location_locals[semantic_root.location_index] == mir_root.local;
      if (mir_root.kind == core::RootKind::Direct) {
        semantic_matches_mir &=
            semantic_root.kind == runtime::gcabi::RootKind::Direct &&
            semantic_root.base_local_id == 0 &&
            semantic_root.base_location_index == std::numeric_limits<std::uint16_t>::max();
      } else if (mir_root.kind == core::RootKind::Interior) {
        semantic_matches_mir &=
            semantic_root.kind == runtime::gcabi::RootKind::Interior &&
            semantic_root.base_local_id == mir_root.base.value() &&
            semantic_root.base_location_index < plan.location_locals.size() &&
            plan.location_locals[semantic_root.base_location_index] == mir_root.base &&
            semantic_root.flags == runtime::gcabi::RootBaseAlsoLive;
      } else {
        semantic_matches_mir = false;
      }
    }
    expect(semantic_matches_mir,
           std::string(label) + " pressure semantic roots and base ordinals match MIR roots");

    FrameFixture frame = makeFrameFixture(physical, *record);
    std::vector<runtime::ResolvedStackRoot> resolved;
    std::string walker_error;
    const runtime::MemoryStatus walker_status = runtime::StackWalker::roots(
        physical, parsed_semantic, plan.patchpoint_id, frame.frame, resolved, walker_error);
    bool walker_matches =
        walker_status == runtime::MemoryStatus::Ok && resolved.size() == site->root_count;
    for (std::uint32_t index = 0; walker_matches && index < site->root_count; ++index) {
      const runtime::gcabi::StackMapRoot &semantic_root =
          parsed_semantic.roots[site->first_root + index];
      const runtime::ResolvedStackRoot &root = resolved[index];
      walker_matches = root.local_id == semantic_root.local_id &&
                       reinterpret_cast<std::uintptr_t>(root.value) ==
                           frame.location_values[semantic_root.location_index];
      if (semantic_root.kind == runtime::gcabi::RootKind::Interior) {
        walker_matches &= root.base_local_id == semantic_root.base_local_id &&
                          reinterpret_cast<std::uintptr_t>(root.base) ==
                              frame.location_values[semantic_root.base_location_index];
      } else {
        walker_matches &= root.base == nullptr;
      }
    }
    expect(walker_matches,
           std::string(label) + " pressure Runtime walker resolves every direct/interior root");
  }
  expect(!require_stack_location || indirect_locations != 0,
         std::string(label) + " optimized pressure object contains a stack-resident root");
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3 ||
      (std::string_view(argv[2]) != "physical" && std::string_view(argv[2]) != "semantic" &&
       std::string_view(argv[2]) != "e2e")) {
    std::cerr << "usage: lions-book07-llvm-stackmap-tests <output-directory> "
                 "<physical|semantic|e2e>\n";
    return 2;
  }
  const std::string_view mode = argv[2];
  if (mode == "e2e") {
    const PressureFixture pressure = makePressureFixture();
    const core::LivenessResult pressure_liveness = analyze(pressure.body);
    const auto pressure_semantic =
        production::GCMetadataProducer::build(pressure.body, pressure_liveness);
    bool pressure_plan = pressure_semantic.hasValue() && pressure_liveness.root_sets.size() == 2 &&
                         pressure_semantic.value().sites.size() == 2;
    for (const core::RootSet &root_set : pressure_liveness.root_sets) {
      pressure_plan &= root_set.roots.size() == pressure.managed.size() + 1;
      const auto interior = std::find_if(
          root_set.roots.begin(), root_set.roots.end(),
          [&](const core::RootEntry &root) { return root.local == pressure.interior; });
      pressure_plan &= interior != root_set.roots.end() &&
                       interior->kind == core::RootKind::Interior &&
                       interior->base == pressure.base;
    }
    expect(pressure_plan, "pressure MIR supplies two 13-root safepoints");
    if (pressure_semantic) {
      checkPressureProfile(pressure, pressure_liveness, pressure_semantic.value(),
                           production::BackendOptimization::O0, "o0", false, argv[1]);
      checkPressureProfile(pressure, pressure_liveness, pressure_semantic.value(),
                           production::BackendOptimization::O2, "o2", true, argv[1]);
    }
    if (failures != 0) {
      std::cerr << failures << " Book 7 object E2E assertion(s) failed\n";
      return 1;
    }
    std::cout << "PASS Book 7 slice 03D object E2E: O0/O2 two safepoints, 13 roots, "
                 "zero differences\n";
    return 0;
  }
  const Fixture fixture = makeFixture();
  const core::LivenessResult liveness = analyze(fixture.body);
  const auto semantic = production::GCMetadataProducer::build(fixture.body, liveness);
  expect(semantic.hasValue() && semantic.value().sites.size() == 1 &&
             semantic.value().sites[0].location_locals ==
                 std::vector<core::LocalID>{fixture.direct, fixture.interior, fixture.base},
         "semantic producer supplies one direct/interior/base physical plan");

  core::LivenessResult stale = liveness;
  ++stale.revision;
  const auto rejected = production::ProductionBackend::generate(
      fixture.body, stale, options(production::BackendOptimization::O0));
  expect(!rejected && rejected.error().code == production::BackendErrorCode::InvalidGCMetadata,
         "liveness-aware backend rejects stale analysis before LLVM lowering");

  if (semantic) {
    checkProfile(fixture, liveness, semantic.value(), production::BackendOptimization::O0, "o0",
                 mode, argv[1]);
    checkProfile(fixture, liveness, semantic.value(), production::BackendOptimization::O2, "o2",
                 mode, argv[1]);
  }
  if (mode == "semantic") {
    checkPlainPath(fixture, argv[1]);
  }
  if (failures != 0) {
    std::cerr << failures << " Book 7 LLVM stack-map assertion(s) failed\n";
    return 1;
  }
  if (mode == "physical") {
    std::cout << "PASS Book 7 slice 03C2 LLVM stack maps: O0/O2 IDs and 3-value ordinals exact\n";
  } else {
    std::cout << "PASS Book 7 slice 03C3 semantic section: O0/O2 exact bytes and zero join "
                 "differences\n";
  }
  return 0;
}
