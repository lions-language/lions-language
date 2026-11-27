// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

namespace gcabi = lions::runtime::gcabi;
using lions::runtime::correlateStackMaps;
using lions::runtime::EmbeddedStackMapBytes;
using lions::runtime::embeddedStackMapBytes;
using lions::runtime::LLVMLocationKind;
using lions::runtime::LLVMStackMap;
using lions::runtime::MemoryStatus;
using lions::runtime::parseLLVMStackMap;
using lions::runtime::parseSemanticStackMap;
using lions::runtime::SemanticStackMap;

int failures = 0;

void expect(bool condition, const char *message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void appendU8(std::vector<std::byte> &bytes, std::uint8_t value) {
  bytes.push_back(static_cast<std::byte>(value));
}

void appendU16(std::vector<std::byte> &bytes, std::uint16_t value) {
  appendU8(bytes, static_cast<std::uint8_t>(value));
  appendU8(bytes, static_cast<std::uint8_t>(value >> 8U));
}

void appendU32(std::vector<std::byte> &bytes, std::uint32_t value) {
  for (std::uint32_t byte = 0; byte < 4; ++byte) {
    appendU8(bytes, static_cast<std::uint8_t>(value >> (byte * 8U)));
  }
}

void appendU64(std::vector<std::byte> &bytes, std::uint64_t value) {
  for (std::uint32_t byte = 0; byte < 8; ++byte) {
    appendU8(bytes, static_cast<std::uint8_t>(value >> (byte * 8U)));
  }
}

void writeU16(std::vector<std::byte> &bytes, std::size_t offset, std::uint16_t value) {
  bytes[offset] = static_cast<std::byte>(value & 0xffU);
  bytes[offset + 1] = static_cast<std::byte>(value >> 8U);
}

void writeU32(std::vector<std::byte> &bytes, std::size_t offset, std::uint32_t value) {
  for (std::uint32_t byte = 0; byte < 4; ++byte) {
    bytes[offset + byte] = static_cast<std::byte>((value >> (byte * 8U)) & 0xffU);
  }
}

void writeU64(std::vector<std::byte> &bytes, std::size_t offset, std::uint64_t value) {
  for (std::uint32_t byte = 0; byte < 8; ++byte) {
    bytes[offset + byte] = static_cast<std::byte>((value >> (byte * 8U)) & 0xffU);
  }
}

void align(std::vector<std::byte> &bytes, std::size_t alignment) {
  while (bytes.size() % alignment != 0) {
    appendU8(bytes, 0);
  }
}

void appendPhysicalRecord(std::vector<std::byte> &bytes, std::uint64_t id) {
  appendU64(bytes, id);
  appendU32(bytes, 0x24);
  appendU16(bytes, 0);
  appendU16(bytes, 3);

  appendU8(bytes, static_cast<std::uint8_t>(LLVMLocationKind::Register));
  appendU8(bytes, 0);
  appendU16(bytes, 8);
  appendU16(bytes, 3);
  appendU16(bytes, 0);
  appendU32(bytes, 0);

  appendU8(bytes, static_cast<std::uint8_t>(LLVMLocationKind::Indirect));
  appendU8(bytes, 0);
  appendU16(bytes, 8);
  appendU16(bytes, 6);
  appendU16(bytes, 0);
  appendU32(bytes, static_cast<std::uint32_t>(-16));

  appendU8(bytes, static_cast<std::uint8_t>(LLVMLocationKind::Direct));
  appendU8(bytes, 0);
  appendU16(bytes, 8);
  appendU16(bytes, 6);
  appendU16(bytes, 0);
  appendU32(bytes, static_cast<std::uint32_t>(-32));

  align(bytes, 8);
  appendU16(bytes, 0);
  appendU16(bytes, 1);
  appendU16(bytes, 3);
  appendU8(bytes, 0);
  appendU8(bytes, 8);
  align(bytes, 8);
}

std::vector<std::byte> physicalBytes(const std::vector<std::uint64_t> &ids) {
  std::vector<std::byte> bytes;
  appendU8(bytes, 3);
  appendU8(bytes, 0);
  appendU16(bytes, 0);
  appendU32(bytes, 1);
  appendU32(bytes, 0);
  appendU32(bytes, static_cast<std::uint32_t>(ids.size()));
  appendU64(bytes, 0x1000);
  appendU64(bytes, 64);
  appendU64(bytes, ids.size());
  for (const std::uint64_t id : ids) {
    appendPhysicalRecord(bytes, id);
  }
  return bytes;
}

void appendSemanticRoot(std::vector<std::byte> &bytes, std::uint32_t local_id,
                        std::uint32_t base_local_id, std::uint16_t location_index,
                        std::uint16_t base_location_index, gcabi::RootKind kind,
                        std::uint8_t flags = 0) {
  appendU32(bytes, local_id);
  appendU32(bytes, base_local_id);
  appendU16(bytes, location_index);
  appendU16(bytes, base_location_index);
  appendU8(bytes, static_cast<std::uint8_t>(kind));
  appendU8(bytes, flags);
  appendU16(bytes, 0);
}

std::vector<std::byte> semanticBytes(const std::vector<std::uint64_t> &ids) {
  std::vector<std::byte> bytes;
  appendU64(bytes, gcabi::stack_map_magic);
  appendU32(bytes, gcabi::stack_map_version);
  appendU16(bytes, gcabi::stack_map_header_size);
  appendU16(bytes, gcabi::stack_map_site_size);
  appendU32(bytes, static_cast<std::uint32_t>(ids.size()));
  appendU32(bytes, static_cast<std::uint32_t>(ids.size() * 2U));
  for (std::size_t index = 0; index < ids.size(); ++index) {
    appendU64(bytes, ids[index]);
    appendU64(bytes, 0x70000001U + index);
    appendU32(bytes, static_cast<std::uint32_t>(index + 1U));
    appendU32(bytes, 2);
    appendU32(bytes, static_cast<std::uint32_t>(index * 2U));
    appendU32(bytes, 0);
  }
  for (std::size_t index = 0; index < ids.size(); ++index) {
    appendSemanticRoot(bytes, 1, 0, 0, 0xffffU, gcabi::RootKind::Direct);
    appendSemanticRoot(bytes, 2, 3, 1, 2, gcabi::RootKind::Interior);
  }
  return bytes;
}

bool rejectsPhysical(const std::vector<std::byte> &bytes) {
  LLVMStackMap parsed;
  std::string error;
  return parseLLVMStackMap(bytes.data(), bytes.size(), parsed, error) != MemoryStatus::Ok &&
         !error.empty() && parsed.records.empty();
}

bool rejectsSemantic(const std::vector<std::byte> &bytes) {
  SemanticStackMap parsed;
  std::string error;
  return parseSemanticStackMap(bytes.data(), bytes.size(), parsed, error) != MemoryStatus::Ok &&
         !error.empty() && parsed.sites.empty();
}

} // namespace

int main() {
  constexpr std::uint64_t patchpoint_id = 0x7000000000000001ULL;
  const std::vector<std::byte> physical_bytes = physicalBytes({patchpoint_id});
  const std::vector<std::byte> semantic_bytes = semanticBytes({patchpoint_id});
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  std::uint64_t differences = 99;

  expect(parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical, error) ==
                 MemoryStatus::Ok &&
             physical.version == 3 && physical.functions.size() == 1 &&
             physical.functions[0].record_count == 1 && physical.records.size() == 1 &&
             physical.records[0].function_index == 0 && physical.records[0].locations.size() == 3 &&
             physical.records[0].locations[1].kind == LLVMLocationKind::Indirect &&
             physical.records[0].locations[1].offset_or_constant == -16 &&
             physical.records[0].live_outs.size() == 1,
         "LLVM v3 parser preserves function ownership, locations, and live-outs");
  expect(parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(), semantic, error) ==
                 MemoryStatus::Ok &&
             semantic.version == 0 && semantic.sites.size() == 1 && semantic.roots.size() == 2 &&
             semantic.roots[1].kind == gcabi::RootKind::Interior &&
             semantic.roots[1].base_local_id == 3,
         "Lions v0 parser preserves exact direct/interior root relations");
  expect(correlateStackMaps(physical, semantic, differences, error) == MemoryStatus::Ok &&
             differences == 0 && error.empty(),
         "physical and semantic records join exactly by patchpoint ID");

  bool physical_prefixes_rejected = true;
  for (std::size_t size = 0; size < physical_bytes.size(); ++size) {
    LLVMStackMap truncated;
    std::string truncated_error;
    physical_prefixes_rejected &= parseLLVMStackMap(physical_bytes.data(), size, truncated,
                                                    truncated_error) != MemoryStatus::Ok &&
                                  !truncated_error.empty();
  }
  expect(physical_prefixes_rejected, "every truncated LLVM v3 byte prefix fails closed");

  bool semantic_prefixes_rejected = true;
  for (std::size_t size = 0; size < semantic_bytes.size(); ++size) {
    SemanticStackMap truncated;
    std::string truncated_error;
    semantic_prefixes_rejected &= parseSemanticStackMap(semantic_bytes.data(), size, truncated,
                                                        truncated_error) != MemoryStatus::Ok &&
                                  !truncated_error.empty();
  }
  expect(semantic_prefixes_rejected, "every truncated Lions v0 byte prefix fails closed");

  std::vector<std::byte> mutation = physical_bytes;
  mutation[0] = std::byte{2};
  expect(rejectsPhysical(mutation), "LLVM parser rejects unknown version");
  mutation = physical_bytes;
  mutation[1] = std::byte{1};
  expect(rejectsPhysical(mutation), "LLVM parser rejects header reserved bits");
  mutation = physical_bytes;
  writeU64(mutation, 40, 0);
  expect(rejectsPhysical(mutation), "LLVM parser rejects zero patchpoint ID");
  mutation = physical_bytes;
  writeU64(mutation, 40, std::numeric_limits<std::uint64_t>::max());
  expect(rejectsPhysical(mutation), "LLVM parser rejects emitter invalid-ID sentinel");
  mutation = physical_bytes;
  writeU16(mutation, 52, 1);
  expect(rejectsPhysical(mutation), "LLVM parser rejects record flags");
  mutation = physical_bytes;
  mutation[56] = std::byte{0};
  expect(rejectsPhysical(mutation), "LLVM parser rejects unknown location kind");
  mutation = physical_bytes;
  mutation[57] = std::byte{1};
  expect(rejectsPhysical(mutation), "LLVM parser rejects location reserved bits");
  mutation = physical_bytes;
  mutation[56] = static_cast<std::byte>(LLVMLocationKind::ConstantIndex);
  expect(rejectsPhysical(mutation), "LLVM parser checks ConstantIndex bounds");
  mutation = physical_bytes;
  mutation[102] = std::byte{1};
  expect(rejectsPhysical(mutation), "LLVM parser rejects live-out reserved bits");
  mutation = physical_bytes;
  writeU64(mutation, 32, 0);
  expect(rejectsPhysical(mutation), "LLVM parser checks function RecordCount sum");
  mutation = physical_bytes;
  mutation.push_back(std::byte{0});
  expect(rejectsPhysical(mutation), "LLVM parser rejects trailing section bytes");
  expect(rejectsPhysical(physicalBytes({patchpoint_id, patchpoint_id})),
         "LLVM parser rejects duplicate patchpoint IDs LLVM itself permits");

  mutation = semantic_bytes;
  writeU64(mutation, 0, 0);
  expect(rejectsSemantic(mutation), "semantic parser rejects magic mismatch");
  mutation = semantic_bytes;
  writeU32(mutation, 8, 1);
  expect(rejectsSemantic(mutation), "semantic parser rejects unknown version");
  mutation = semantic_bytes;
  writeU16(mutation, 12, 16);
  expect(rejectsSemantic(mutation), "semantic parser rejects header size drift");
  mutation = semantic_bytes;
  writeU32(mutation, 48, 3);
  expect(rejectsSemantic(mutation), "semantic parser rejects site root-range overflow");
  mutation = semantic_bytes;
  writeU32(mutation, 52, gcabi::SiteRelocatesStackPointers);
  SemanticStackMap relocation_semantic;
  expect(parseSemanticStackMap(mutation.data(), mutation.size(), relocation_semantic, error) ==
                 MemoryStatus::Ok &&
             relocation_semantic.sites.size() == 1 &&
             relocation_semantic.sites[0].flags == gcabi::SiteRelocatesStackPointers,
         "semantic parser accepts the declared stack-relocation site flag");
  mutation = semantic_bytes;
  writeU32(mutation, 52, 2);
  expect(rejectsSemantic(mutation), "semantic parser rejects unknown site flags");
  mutation = semantic_bytes;
  writeU32(mutation, 60, 1);
  expect(rejectsSemantic(mutation), "semantic parser rejects direct root with base identity");
  mutation = semantic_bytes;
  writeU32(mutation, 76, 0);
  expect(rejectsSemantic(mutation), "semantic parser rejects interior root without base");
  mutation = semantic_bytes;
  writeU16(mutation, 86, 1);
  expect(rejectsSemantic(mutation), "semantic parser rejects root reserved bits");
  mutation = semantic_bytes;
  mutation.push_back(std::byte{0});
  expect(rejectsSemantic(mutation), "semantic parser rejects trailing section bytes");
  expect(rejectsSemantic(semanticBytes({patchpoint_id, patchpoint_id})),
         "semantic parser rejects duplicate patchpoint IDs");

  SemanticStackMap invalid_semantic = semantic;
  invalid_semantic.roots[0].location_index = 99;
  expect(correlateStackMaps(physical, invalid_semantic, differences, error) ==
                 MemoryStatus::InvalidStackMap &&
             differences == 1 && !error.empty(),
         "exact join rejects semantic location outside physical record");
  invalid_semantic = semantic;
  invalid_semantic.roots[1].base_location_index = 99;
  expect(correlateStackMaps(physical, invalid_semantic, differences, error) ==
                 MemoryStatus::InvalidStackMap &&
             differences == 1,
         "exact join rejects interior root with missing physical base");
  LLVMStackMap missing_physical = physical;
  missing_physical.records[0].patchpoint_id += 1;
  expect(correlateStackMaps(missing_physical, semantic, differences, error) ==
                 MemoryStatus::InvalidStackMap &&
             differences == 2,
         "exact join counts IDs missing from both physical and semantic sides");
  LLVMStackMap wrong_owner = physical;
  wrong_owner.records[0].function_index = 1;
  expect(correlateStackMaps(wrong_owner, semantic, differences, error) ==
                 MemoryStatus::InvalidStackMap &&
             differences == 1,
         "correlation independently checks physical function ownership");

  EmbeddedStackMapBytes embedded;
  expect(embeddedStackMapBytes(embedded, error) == MemoryStatus::InvalidStackMap &&
             embedded.physical == nullptr && embedded.physical_size == 0 &&
             embedded.semantic == nullptr && embedded.semantic_size == 0 && !error.empty(),
         "embedded metadata discovery fails closed when linker boundaries are absent");

  if (failures != 0) {
    return 1;
  }
  std::cout
      << "PASS Book 7 slice 03A stack-map parser: v3/v0 exact join, invalid corpus rejected\n";
  return 0;
}
