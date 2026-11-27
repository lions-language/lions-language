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
using lions::runtime::FrameContext;
using lions::runtime::LLVMLocation;
using lions::runtime::LLVMLocationKind;
using lions::runtime::LLVMStackMap;
using lions::runtime::LLVMStackMapFunction;
using lions::runtime::LLVMStackMapRecord;
using lions::runtime::MemoryImage;
using lions::runtime::MemoryStatus;
using lions::runtime::RegisterValue;
using lions::runtime::ResolvedStackRoot;
using lions::runtime::SemanticStackMap;
using lions::runtime::StackWalker;

constexpr std::uint64_t patchpoint_id = 0x7000000000000002ULL;
constexpr std::uint16_t dwarf_rbx = 3;
constexpr std::uint16_t dwarf_rbp = 6;

int failures = 0;

void expect(bool condition, const char *message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

LLVMLocation location(LLVMLocationKind kind, std::uint16_t dwarf_register,
                      std::int32_t offset = 0) {
  return LLVMLocation{kind, sizeof(std::uintptr_t), dwarf_register, offset};
}

LLVMStackMap physicalMap() {
  LLVMStackMap physical;
  physical.version = 3;
  physical.functions.push_back(LLVMStackMapFunction{0x1000, 64, 1});
  physical.constants.push_back(0x3333);
  LLVMStackMapRecord record;
  record.patchpoint_id = patchpoint_id;
  record.instruction_offset = 0x24;
  record.function_index = 0;
  record.locations = {
      location(LLVMLocationKind::Register, dwarf_rbx),
      location(LLVMLocationKind::Indirect, dwarf_rbp, -16),
      location(LLVMLocationKind::Direct, dwarf_rbp, -32),
      location(LLVMLocationKind::Constant, 0, -1),
      location(LLVMLocationKind::ConstantIndex, 0, 0),
  };
  physical.records.push_back(record);
  return physical;
}

SemanticStackMap semanticMap() {
  SemanticStackMap semantic;
  semantic.version = gcabi::stack_map_version;
  semantic.sites.push_back(gcabi::StackMapSite{patchpoint_id, 0x70000002, 2, 4, 0, 0});
  semantic.roots.push_back(
      gcabi::StackMapRoot{1, 0, 0, 0xffffU, gcabi::RootKind::Direct, gcabi::RootNone, 0});
  semantic.roots.push_back(
      gcabi::StackMapRoot{2, 3, 1, 2, gcabi::RootKind::Interior, gcabi::RootBaseAlsoLive, 0});
  semantic.roots.push_back(
      gcabi::StackMapRoot{4, 0, 3, 0xffffU, gcabi::RootKind::Direct, gcabi::RootNone, 0});
  semantic.roots.push_back(
      gcabi::StackMapRoot{5, 0, 4, 0xffffU, gcabi::RootKind::Direct, gcabi::RootNone, 0});
  return semantic;
}

std::vector<std::byte> pointerBytes(std::uintptr_t value) {
  std::vector<std::byte> bytes;
  for (std::size_t byte = 0; byte < sizeof(value); ++byte) {
    bytes.push_back(static_cast<std::byte>(value >> (byte * 8U)));
  }
  return bytes;
}

FrameContext validFrame() {
  FrameContext frame;
  frame.registers = {{dwarf_rbx, 0x1111}, {dwarf_rbp, 0x2000}};
  frame.memory.push_back(MemoryImage{0x1ff0, pointerBytes(0x2222)});
  return frame;
}

bool rejects(const LLVMStackMap &physical, const SemanticStackMap &semantic, std::uint64_t id,
             const FrameContext &frame) {
  std::vector<ResolvedStackRoot> roots(1);
  std::string error;
  return StackWalker::roots(physical, semantic, id, frame, roots, error) != MemoryStatus::Ok &&
         roots.empty() && !error.empty();
}

std::uintptr_t address(const void *pointer) { return reinterpret_cast<std::uintptr_t>(pointer); }

} // namespace

int main() {
  const LLVMStackMap physical = physicalMap();
  const SemanticStackMap semantic = semanticMap();
  const FrameContext frame = validFrame();
  std::vector<ResolvedStackRoot> roots;
  std::string error;
  expect(StackWalker::roots(physical, semantic, patchpoint_id, frame, roots, error) ==
                 MemoryStatus::Ok &&
             roots.size() == 4 && error.empty(),
         "walker resolves an exact joined x86-64 frame");
  expect(roots.size() == 4 && roots[0].local_id == 1 && roots[0].kind == gcabi::RootKind::Direct &&
             address(roots[0].value) == 0x1111 && roots[0].base == nullptr,
         "Register location resolves DWARF RBX value directly");
  expect(roots.size() == 4 && roots[1].local_id == 2 && roots[1].base_local_id == 3 &&
             roots[1].kind == gcabi::RootKind::Interior &&
             roots[1].flags == gcabi::RootBaseAlsoLive && address(roots[1].value) == 0x2222 &&
             address(roots[1].base) == 0x1fe0,
         "Indirect interior value and Direct RBP base relation remain explicit");
  expect(roots.size() == 4 &&
             address(roots[2].value) == std::numeric_limits<std::uintptr_t>::max() &&
             address(roots[3].value) == 0x3333,
         "Constant is sign-extended and ConstantIndex reads the large pool");

  expect(rejects(physical, semantic, patchpoint_id + 1, frame),
         "walker rejects a patchpoint absent from both exact-joined maps");
  FrameContext missing_register = frame;
  missing_register.registers.erase(missing_register.registers.begin());
  expect(rejects(physical, semantic, patchpoint_id, missing_register),
         "walker rejects a missing DWARF register");
  FrameContext duplicate_register = frame;
  duplicate_register.registers.push_back({dwarf_rbx, 0x4444});
  expect(rejects(physical, semantic, patchpoint_id, duplicate_register),
         "walker rejects an ambiguous duplicate DWARF register");
  FrameContext missing_memory = frame;
  missing_memory.memory.clear();
  expect(rejects(physical, semantic, patchpoint_id, missing_memory),
         "walker rejects a missing Indirect memory image");
  FrameContext truncated_memory = frame;
  truncated_memory.memory[0].bytes.resize(sizeof(std::uintptr_t) - 1U);
  expect(rejects(physical, semantic, patchpoint_id, truncated_memory),
         "walker rejects a truncated Indirect pointer word");
  FrameContext ambiguous_memory = frame;
  ambiguous_memory.memory.push_back(frame.memory[0]);
  expect(rejects(physical, semantic, patchpoint_id, ambiguous_memory),
         "walker rejects overlapping memory images for the same word");

  LLVMStackMap wrong_size = physical;
  wrong_size.records[0].locations[0].size = 4;
  expect(rejects(wrong_size, semantic, patchpoint_id, frame),
         "walker rejects a root location that is not pointer-sized");
  LLVMStackMap overflow = physical;
  overflow.records[0].locations[2].offset_or_constant = 1;
  FrameContext overflow_frame = frame;
  overflow_frame.registers[1].value = std::numeric_limits<std::uintptr_t>::max();
  expect(rejects(overflow, semantic, patchpoint_id, overflow_frame),
         "Direct location addition fails closed on uintptr overflow");
  FrameContext underflow_frame = frame;
  underflow_frame.registers[1].value = 0;
  expect(rejects(physical, semantic, patchpoint_id, underflow_frame),
         "Indirect location subtraction fails closed on uintptr underflow");

  SemanticStackMap missing_base = semantic;
  missing_base.roots[1].base_location_index = 99;
  expect(rejects(physical, missing_base, patchpoint_id, frame),
         "walker runs exact correlation before reading a missing interior base");
  LLVMStackMap invalid_constant = physical;
  invalid_constant.records[0].locations[4].offset_or_constant = 1;
  expect(rejects(invalid_constant, semantic, patchpoint_id, frame),
         "walker rejects ConstantIndex outside the physical constant pool");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 03B stack walker: x86-64 locations and interior bases exact\n";
  return 0;
}
