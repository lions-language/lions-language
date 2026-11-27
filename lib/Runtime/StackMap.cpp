// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <limits>
#include <new>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace lions::runtime {

extern "C" const std::byte embeddedLLVMStackMapsBegin[]
    asm("__start_lions_llvm_stackmaps_v0") __attribute__((weak));
extern "C" const std::byte embeddedLLVMStackMapsEnd[]
    asm("__stop_lions_llvm_stackmaps_v0") __attribute__((weak));
extern "C" const std::byte embeddedSemanticStackMapsBegin[]
    asm("__start_lions_semantic_stackmaps_v0") __attribute__((weak));
extern "C" const std::byte embeddedSemanticStackMapsEnd[]
    asm("__stop_lions_semantic_stackmaps_v0") __attribute__((weak));

namespace {

constexpr std::uint8_t llvm_stack_map_version = 3;

MemoryStatus reject(std::string &error, MemoryStatus status, std::string_view message) noexcept {
  try {
    error.assign(message.data(), message.size());
  } catch (...) {
    error.clear();
  }
  return status;
}

class LittleEndianReader final {
public:
  LittleEndianReader(const std::byte *bytes, std::size_t size) noexcept
      : bytes_(bytes), size_(size) {}

  [[nodiscard]] bool readU8(std::uint8_t &value) noexcept {
    if (!available(1)) {
      return false;
    }
    value = std::to_integer<std::uint8_t>(bytes_[offset_]);
    ++offset_;
    return true;
  }

  [[nodiscard]] bool readU16(std::uint16_t &value) noexcept {
    if (!available(2)) {
      return false;
    }
    value = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes_[offset_])) |
            static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes_[offset_ + 1])) << 8U;
    offset_ += 2;
    return true;
  }

  [[nodiscard]] bool readU32(std::uint32_t &value) noexcept {
    if (!available(4)) {
      return false;
    }
    value = 0;
    for (std::uint32_t byte = 0; byte < 4; ++byte) {
      value |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes_[offset_ + byte]))
               << (byte * 8U);
    }
    offset_ += 4;
    return true;
  }

  [[nodiscard]] bool readI32(std::int32_t &value) noexcept {
    std::uint32_t bits = 0;
    if (!readU32(bits)) {
      return false;
    }
    if (bits <= static_cast<std::uint32_t>(std::numeric_limits<std::int32_t>::max())) {
      value = static_cast<std::int32_t>(bits);
    } else {
      value = -1 - static_cast<std::int32_t>(std::numeric_limits<std::uint32_t>::max() - bits);
    }
    return true;
  }

  [[nodiscard]] bool readU64(std::uint64_t &value) noexcept {
    if (!available(8)) {
      return false;
    }
    value = 0;
    for (std::uint32_t byte = 0; byte < 8; ++byte) {
      value |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(bytes_[offset_ + byte]))
               << (byte * 8U);
    }
    offset_ += 8;
    return true;
  }

  [[nodiscard]] bool zeroPadding(std::size_t alignment) noexcept {
    if (alignment == 0) {
      return false;
    }
    const std::size_t padding = (alignment - offset_ % alignment) % alignment;
    if (!available(padding)) {
      return false;
    }
    for (std::size_t byte = 0; byte < padding; ++byte) {
      if (bytes_[offset_ + byte] != std::byte{0}) {
        return false;
      }
    }
    offset_ += padding;
    return true;
  }

  [[nodiscard]] std::size_t remaining() const noexcept { return size_ - offset_; }
  [[nodiscard]] bool atEnd() const noexcept { return offset_ == size_; }

private:
  [[nodiscard]] bool available(std::size_t bytes) const noexcept {
    return bytes <= size_ - offset_;
  }

  const std::byte *bytes_ = nullptr;
  std::size_t size_ = 0;
  std::size_t offset_ = 0;
};

bool validLocationKind(std::uint8_t value) noexcept {
  return value >= static_cast<std::uint8_t>(LLVMLocationKind::Register) &&
         value <= static_cast<std::uint8_t>(LLVMLocationKind::ConstantIndex);
}

bool addWithin(std::uint64_t &total, std::uint64_t value, std::uint64_t limit) noexcept {
  if (value > limit - total) {
    return false;
  }
  total += value;
  return true;
}

MemoryStatus allocationFailure(std::string &error) noexcept {
  return reject(error, MemoryStatus::AllocationFailure,
                "native stack-map metadata allocation failed");
}

} // namespace

MemoryStatus embeddedStackMapBytes(EmbeddedStackMapBytes &result, std::string &error) noexcept {
  result = {};
  error.clear();
  constexpr std::uintptr_t maximum_stack_map_bytes = 64U * 1024U * 1024U;
  const auto physical_begin = reinterpret_cast<std::uintptr_t>(embeddedLLVMStackMapsBegin);
  const auto physical_end = reinterpret_cast<std::uintptr_t>(embeddedLLVMStackMapsEnd);
  const auto semantic_begin = reinterpret_cast<std::uintptr_t>(embeddedSemanticStackMapsBegin);
  const auto semantic_end = reinterpret_cast<std::uintptr_t>(embeddedSemanticStackMapsEnd);
  if (physical_begin == 0 || physical_end <= physical_begin ||
      physical_end - physical_begin > maximum_stack_map_bytes || semantic_begin == 0 ||
      semantic_end <= semantic_begin || semantic_end - semantic_begin > maximum_stack_map_bytes) {
    return reject(error, MemoryStatus::InvalidStackMap,
                  "executable has no bounded embedded stack-map sections");
  }
  result.physical = embeddedLLVMStackMapsBegin;
  result.physical_size = static_cast<std::size_t>(physical_end - physical_begin);
  result.semantic = embeddedSemanticStackMapsBegin;
  result.semantic_size = static_cast<std::size_t>(semantic_end - semantic_begin);
  return MemoryStatus::Ok;
}

MemoryStatus parseLLVMStackMap(const std::byte *bytes, std::size_t size, LLVMStackMap &result,
                               std::string &error) noexcept {
  result = {};
  error.clear();
  if (bytes == nullptr) {
    return reject(error, MemoryStatus::InvalidArgument, "LLVM stack-map bytes are null");
  }

  try {
    LittleEndianReader reader(bytes, size);
    std::uint8_t version = 0;
    std::uint8_t reserved8 = 0;
    std::uint16_t reserved16 = 0;
    std::uint32_t function_count = 0;
    std::uint32_t constant_count = 0;
    std::uint32_t record_count = 0;
    if (!reader.readU8(version) || !reader.readU8(reserved8) || !reader.readU16(reserved16) ||
        !reader.readU32(function_count) || !reader.readU32(constant_count) ||
        !reader.readU32(record_count)) {
      return reject(error, MemoryStatus::InvalidStackMap, "LLVM stack-map header is truncated");
    }
    if (version != llvm_stack_map_version) {
      return reject(error, MemoryStatus::VersionMismatch, "LLVM stack-map version is not v3");
    }
    if (reserved8 != 0 || reserved16 != 0) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "LLVM stack-map header reserved fields are nonzero");
    }
    if (function_count > reader.remaining() / 24U) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "LLVM function-record count exceeds section bounds");
    }

    LLVMStackMap parsed;
    parsed.version = version;
    parsed.functions.reserve(function_count);
    std::uint64_t declared_records = 0;
    for (std::uint32_t index = 0; index < function_count; ++index) {
      LLVMStackMapFunction function;
      if (!reader.readU64(function.address) || !reader.readU64(function.stack_size) ||
          !reader.readU64(function.record_count)) {
        return reject(error, MemoryStatus::InvalidStackMap, "LLVM function record is truncated");
      }
      if (!addWithin(declared_records, function.record_count, record_count)) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "LLVM function record counts exceed NumRecords");
      }
      parsed.functions.push_back(function);
    }
    if (declared_records != record_count) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "LLVM function record counts do not equal NumRecords");
    }
    if (constant_count > reader.remaining() / 8U) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "LLVM constant count exceeds section bounds");
    }
    parsed.constants.reserve(constant_count);
    for (std::uint32_t index = 0; index < constant_count; ++index) {
      std::uint64_t constant = 0;
      if (!reader.readU64(constant)) {
        return reject(error, MemoryStatus::InvalidStackMap, "LLVM constant pool is truncated");
      }
      parsed.constants.push_back(constant);
    }
    if (record_count > reader.remaining() / 24U) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "LLVM record count exceeds minimum section bounds");
    }

    parsed.records.reserve(record_count);
    std::unordered_set<std::uint64_t> patchpoint_ids;
    patchpoint_ids.reserve(record_count);
    std::size_t function_index = 0;
    std::uint64_t function_record_index = 0;
    for (std::uint32_t index = 0; index < record_count; ++index) {
      while (function_index < parsed.functions.size() &&
             function_record_index == parsed.functions[function_index].record_count) {
        ++function_index;
        function_record_index = 0;
      }
      if (function_index >= parsed.functions.size()) {
        return reject(error, MemoryStatus::InvalidStackMap, "LLVM record has no owning function");
      }

      LLVMStackMapRecord record;
      std::uint16_t record_flags = 0;
      std::uint16_t location_count = 0;
      if (!reader.readU64(record.patchpoint_id) || !reader.readU32(record.instruction_offset) ||
          !reader.readU16(record_flags) || !reader.readU16(location_count)) {
        return reject(error, MemoryStatus::InvalidStackMap, "LLVM stack-map record is truncated");
      }
      if (record.patchpoint_id == 0 ||
          record.patchpoint_id == std::numeric_limits<std::uint64_t>::max() ||
          !patchpoint_ids.insert(record.patchpoint_id).second) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "LLVM patchpoint ID is zero, invalid, or duplicated");
      }
      if (record_flags != 0 || location_count > reader.remaining() / 12U) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "LLVM location table has invalid flags or bounds");
      }
      record.locations.reserve(location_count);
      for (std::uint16_t location_index = 0; location_index < location_count; ++location_index) {
        std::uint8_t kind = 0;
        std::uint8_t location_reserved8 = 0;
        std::uint16_t location_reserved16 = 0;
        LLVMLocation location;
        if (!reader.readU8(kind) || !reader.readU8(location_reserved8) ||
            !reader.readU16(location.size) || !reader.readU16(location.dwarf_register) ||
            !reader.readU16(location_reserved16) || !reader.readI32(location.offset_or_constant)) {
          return reject(error, MemoryStatus::InvalidStackMap, "LLVM location record is truncated");
        }
        if (!validLocationKind(kind) || location_reserved8 != 0 || location_reserved16 != 0) {
          return reject(error, MemoryStatus::InvalidStackMap,
                        "LLVM location kind or reserved field is invalid");
        }
        location.kind = static_cast<LLVMLocationKind>(kind);
        if (location.kind == LLVMLocationKind::ConstantIndex &&
            (location.offset_or_constant < 0 ||
             static_cast<std::uint64_t>(location.offset_or_constant) >= parsed.constants.size())) {
          return reject(error, MemoryStatus::InvalidStackMap,
                        "LLVM ConstantIndex lies outside the constant pool");
        }
        record.locations.push_back(location);
      }
      if (!reader.zeroPadding(8)) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "LLVM location padding is truncated or nonzero");
      }

      std::uint16_t live_out_padding = 0;
      std::uint16_t live_out_count = 0;
      if (!reader.readU16(live_out_padding) || !reader.readU16(live_out_count) ||
          live_out_padding != 0 || live_out_count > reader.remaining() / 4U) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "LLVM live-out header has invalid padding or bounds");
      }
      record.live_outs.reserve(live_out_count);
      for (std::uint16_t live_index = 0; live_index < live_out_count; ++live_index) {
        LLVMLiveOut live_out;
        std::uint8_t live_reserved = 0;
        if (!reader.readU16(live_out.dwarf_register) || !reader.readU8(live_reserved) ||
            !reader.readU8(live_out.size)) {
          return reject(error, MemoryStatus::InvalidStackMap, "LLVM live-out record is truncated");
        }
        if (live_reserved != 0) {
          return reject(error, MemoryStatus::InvalidStackMap,
                        "LLVM live-out reserved field is nonzero");
        }
        record.live_outs.push_back(live_out);
      }
      if (!reader.zeroPadding(8)) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "LLVM record padding is truncated or nonzero");
      }
      record.function_index = static_cast<std::uint32_t>(function_index);
      ++function_record_index;
      parsed.records.push_back(std::move(record));
    }
    if (!reader.atEnd()) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "LLVM stack-map section has trailing bytes");
    }
    result = std::move(parsed);
    error.clear();
    return MemoryStatus::Ok;
  } catch (const std::bad_alloc &) {
    result = {};
    return allocationFailure(error);
  } catch (const std::length_error &) {
    result = {};
    return reject(error, MemoryStatus::InvalidStackMap,
                  "LLVM stack-map count exceeds native container bounds");
  }
}

MemoryStatus parseSemanticStackMap(const std::byte *bytes, std::size_t size,
                                   SemanticStackMap &result, std::string &error) noexcept {
  result = {};
  error.clear();
  if (bytes == nullptr) {
    return reject(error, MemoryStatus::InvalidArgument, "Lions semantic stack-map bytes are null");
  }

  try {
    LittleEndianReader reader(bytes, size);
    gcabi::StackMapHeader header;
    if (!reader.readU64(header.magic) || !reader.readU32(header.version) ||
        !reader.readU16(header.header_size) || !reader.readU16(header.site_size) ||
        !reader.readU32(header.site_count) || !reader.readU32(header.root_count)) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "Lions semantic stack-map header is truncated");
    }
    if (header.version != gcabi::stack_map_version) {
      return reject(error, MemoryStatus::VersionMismatch,
                    "Lions semantic stack-map version is not v0");
    }
    if (!gcabi::validHeader(header)) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "Lions semantic stack-map header identity is invalid");
    }
    if (header.site_count > reader.remaining() / gcabi::stack_map_site_size) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "Lions semantic site count exceeds section bounds");
    }

    SemanticStackMap parsed;
    parsed.version = header.version;
    parsed.sites.reserve(header.site_count);
    std::unordered_set<std::uint64_t> patchpoint_ids;
    patchpoint_ids.reserve(header.site_count);
    for (std::uint32_t index = 0; index < header.site_count; ++index) {
      gcabi::StackMapSite site;
      if (!reader.readU64(site.patchpoint_id) || !reader.readU64(site.function_id) ||
          !reader.readU32(site.safepoint_id) || !reader.readU32(site.root_count) ||
          !reader.readU32(site.first_root) || !reader.readU32(site.flags)) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "Lions semantic site record is truncated");
      }
      if (!gcabi::validSite(header, site) || !patchpoint_ids.insert(site.patchpoint_id).second) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "Lions semantic site identity, root range, or uniqueness is invalid");
      }
      parsed.sites.push_back(site);
    }
    if (header.root_count > reader.remaining() / gcabi::stack_map_root_size) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "Lions semantic root count exceeds section bounds");
    }
    parsed.roots.reserve(header.root_count);
    for (std::uint32_t index = 0; index < header.root_count; ++index) {
      gcabi::StackMapRoot root;
      std::uint8_t kind = 0;
      if (!reader.readU32(root.local_id) || !reader.readU32(root.base_local_id) ||
          !reader.readU16(root.location_index) || !reader.readU16(root.base_location_index) ||
          !reader.readU8(kind) || !reader.readU8(root.flags) || !reader.readU16(root.reserved)) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "Lions semantic root record is truncated");
      }
      root.kind = static_cast<gcabi::RootKind>(kind);
      if (!gcabi::validRoot(root)) {
        return reject(error, MemoryStatus::InvalidStackMap,
                      "Lions semantic root identity or base relation is invalid");
      }
      parsed.roots.push_back(root);
    }
    if (!reader.atEnd()) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "Lions semantic stack-map section has trailing bytes");
    }
    for (const gcabi::StackMapSite &site : parsed.sites) {
      std::unordered_set<std::uint32_t> local_ids;
      local_ids.reserve(site.root_count);
      for (std::uint32_t root_index = 0; root_index < site.root_count; ++root_index) {
        const gcabi::StackMapRoot &root = parsed.roots[site.first_root + root_index];
        if (!local_ids.insert(root.local_id).second) {
          return reject(error, MemoryStatus::InvalidStackMap,
                        "Lions semantic site contains a duplicate local root ID");
        }
      }
    }
    result = std::move(parsed);
    error.clear();
    return MemoryStatus::Ok;
  } catch (const std::bad_alloc &) {
    result = {};
    return allocationFailure(error);
  } catch (const std::length_error &) {
    result = {};
    return reject(error, MemoryStatus::InvalidStackMap,
                  "Lions semantic count exceeds native container bounds");
  }
}

MemoryStatus correlateStackMaps(const LLVMStackMap &physical, const SemanticStackMap &semantic,
                                std::uint64_t &differences, std::string &error) noexcept {
  differences = 0;
  error.clear();
  try {
    if (physical.version != llvm_stack_map_version ||
        semantic.version != gcabi::stack_map_version) {
      differences = 1;
      return reject(error, MemoryStatus::VersionMismatch,
                    "stack-map correlation received an unknown version");
    }

    std::uint64_t declared_records = 0;
    for (const LLVMStackMapFunction &function : physical.functions) {
      if (!addWithin(declared_records, function.record_count, physical.records.size())) {
        differences = 1;
        return reject(error, MemoryStatus::InvalidStackMap,
                      "physical function record counts exceed record table");
      }
    }
    if (declared_records != physical.records.size()) {
      differences = 1;
      return reject(error, MemoryStatus::InvalidStackMap,
                    "physical function record counts do not match record table");
    }

    std::unordered_map<std::uint64_t, const LLVMStackMapRecord *> physical_by_id;
    physical_by_id.reserve(physical.records.size());
    std::size_t expected_function = 0;
    std::uint64_t expected_function_record = 0;
    for (const LLVMStackMapRecord &record : physical.records) {
      while (expected_function < physical.functions.size() &&
             expected_function_record == physical.functions[expected_function].record_count) {
        ++expected_function;
        expected_function_record = 0;
      }
      if (record.patchpoint_id == 0 ||
          record.patchpoint_id == std::numeric_limits<std::uint64_t>::max() ||
          expected_function >= physical.functions.size() ||
          record.function_index != expected_function ||
          !physical_by_id.emplace(record.patchpoint_id, &record).second) {
        differences = 1;
        return reject(error, MemoryStatus::InvalidStackMap,
                      "physical record identity, order, or function ownership is invalid");
      }
      for (const LLVMLocation &location : record.locations) {
        const std::uint8_t kind = static_cast<std::uint8_t>(location.kind);
        if (!validLocationKind(kind) || (location.kind == LLVMLocationKind::ConstantIndex &&
                                         (location.offset_or_constant < 0 ||
                                          static_cast<std::uint64_t>(location.offset_or_constant) >=
                                              physical.constants.size()))) {
          differences = 1;
          return reject(error, MemoryStatus::InvalidStackMap,
                        "physical record contains an invalid location");
        }
      }
      ++expected_function_record;
    }

    gcabi::StackMapHeader semantic_header;
    if (semantic.sites.size() > std::numeric_limits<std::uint32_t>::max() ||
        semantic.roots.size() > std::numeric_limits<std::uint32_t>::max()) {
      differences = 1;
      return reject(error, MemoryStatus::InvalidStackMap, "semantic table exceeds v0 count bounds");
    }
    semantic_header.site_count = static_cast<std::uint32_t>(semantic.sites.size());
    semantic_header.root_count = static_cast<std::uint32_t>(semantic.roots.size());
    std::unordered_map<std::uint64_t, const gcabi::StackMapSite *> semantic_by_id;
    semantic_by_id.reserve(semantic.sites.size());
    for (const gcabi::StackMapSite &site : semantic.sites) {
      if (!gcabi::validSite(semantic_header, site) ||
          !semantic_by_id.emplace(site.patchpoint_id, &site).second) {
        differences = 1;
        return reject(error, MemoryStatus::InvalidStackMap,
                      "semantic site identity, range, or uniqueness is invalid");
      }
      const auto physical_record = physical_by_id.find(site.patchpoint_id);
      if (physical_record == physical_by_id.end()) {
        ++differences;
        continue;
      }
      std::unordered_set<std::uint32_t> local_ids;
      local_ids.reserve(site.root_count);
      for (std::uint32_t index = 0; index < site.root_count; ++index) {
        const gcabi::StackMapRoot &root = semantic.roots[site.first_root + index];
        if (!gcabi::validRoot(root) || !local_ids.insert(root.local_id).second ||
            root.location_index >= physical_record->second->locations.size() ||
            (root.kind == gcabi::RootKind::Interior &&
             root.base_location_index >= physical_record->second->locations.size())) {
          ++differences;
        }
      }
    }
    for (const auto &[patchpoint_id, record] : physical_by_id) {
      static_cast<void>(record);
      if (semantic_by_id.find(patchpoint_id) == semantic_by_id.end()) {
        ++differences;
      }
    }
    if (differences != 0) {
      return reject(error, MemoryStatus::InvalidStackMap,
                    "physical and semantic stack maps do not join exactly");
    }
    error.clear();
    return MemoryStatus::Ok;
  } catch (const std::bad_alloc &) {
    differences = 1;
    return allocationFailure(error);
  } catch (const std::length_error &) {
    differences = 1;
    return reject(error, MemoryStatus::InvalidStackMap,
                  "stack-map correlation count exceeds native container bounds");
  }
}

namespace {

MemoryStatus frameFailure(std::string &error, std::string_view message) noexcept {
  return reject(error, MemoryStatus::InvalidStackMap, message);
}

MemoryStatus registerValue(const FrameContext &frame, std::uint16_t dwarf_register,
                           std::uintptr_t &value, std::string &error) noexcept {
  bool found = false;
  for (const RegisterValue &candidate : frame.registers) {
    if (candidate.dwarf_register != dwarf_register) {
      continue;
    }
    if (found) {
      return frameFailure(error, "frame contains a duplicate DWARF register");
    }
    found = true;
    value = candidate.value;
  }
  if (!found) {
    return frameFailure(error, "frame is missing a required DWARF register");
  }
  return MemoryStatus::Ok;
}

MemoryStatus addLocationOffset(std::uintptr_t base, std::int32_t offset, std::uintptr_t &address,
                               std::string &error) noexcept {
  if (offset >= 0) {
    const std::uintptr_t increment = static_cast<std::uint32_t>(offset);
    if (increment > std::numeric_limits<std::uintptr_t>::max() - base) {
      return frameFailure(error, "stack-map address addition overflows uintptr");
    }
    address = base + increment;
    return MemoryStatus::Ok;
  }
  const std::uintptr_t decrement = static_cast<std::uintptr_t>(-static_cast<std::int64_t>(offset));
  if (decrement > base) {
    return frameFailure(error, "stack-map address subtraction underflows uintptr");
  }
  address = base - decrement;
  return MemoryStatus::Ok;
}

MemoryStatus memoryWord(const FrameContext &frame, std::uintptr_t address, std::uintptr_t &value,
                        std::string &error) noexcept {
  bool found = false;
  for (const MemoryImage &image : frame.memory) {
    if (address < image.address) {
      continue;
    }
    const std::uintptr_t relative = address - image.address;
    if (relative > image.bytes.size() || sizeof(std::uintptr_t) > image.bytes.size() - relative) {
      continue;
    }
    if (found) {
      return frameFailure(error, "frame memory images ambiguously overlap a root word");
    }
    found = true;
    value = 0;
    for (std::size_t byte = 0; byte < sizeof(std::uintptr_t); ++byte) {
      value |= static_cast<std::uintptr_t>(std::to_integer<std::uint8_t>(
                   image.bytes[static_cast<std::size_t>(relative) + byte]))
               << (byte * 8U);
    }
  }
  if (!found) {
    return frameFailure(error, "frame memory image is missing a spilled root word");
  }
  return MemoryStatus::Ok;
}

MemoryStatus resolveLocation(const LLVMStackMap &physical, const LLVMLocation &location,
                             const FrameContext &frame, std::uintptr_t &value,
                             std::string &error) noexcept {
  if (location.size != sizeof(std::uintptr_t)) {
    return frameFailure(error, "GC root location is not pointer-sized");
  }
  std::uintptr_t base = 0;
  switch (location.kind) {
  case LLVMLocationKind::Register:
    return registerValue(frame, location.dwarf_register, value, error);
  case LLVMLocationKind::Direct:
    if (const MemoryStatus status = registerValue(frame, location.dwarf_register, base, error);
        status != MemoryStatus::Ok) {
      return status;
    }
    return addLocationOffset(base, location.offset_or_constant, value, error);
  case LLVMLocationKind::Indirect:
    if (const MemoryStatus status = registerValue(frame, location.dwarf_register, base, error);
        status != MemoryStatus::Ok) {
      return status;
    }
    if (const MemoryStatus status =
            addLocationOffset(base, location.offset_or_constant, base, error);
        status != MemoryStatus::Ok) {
      return status;
    }
    return memoryWord(frame, base, value, error);
  case LLVMLocationKind::Constant:
    value = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(location.offset_or_constant));
    return MemoryStatus::Ok;
  case LLVMLocationKind::ConstantIndex:
    if (location.offset_or_constant < 0 ||
        static_cast<std::uint64_t>(location.offset_or_constant) >= physical.constants.size() ||
        physical.constants[static_cast<std::size_t>(location.offset_or_constant)] >
            std::numeric_limits<std::uintptr_t>::max()) {
      return frameFailure(error, "root ConstantIndex lies outside pointer bounds");
    }
    value = static_cast<std::uintptr_t>(
        physical.constants[static_cast<std::size_t>(location.offset_or_constant)]);
    return MemoryStatus::Ok;
  }
  return frameFailure(error, "root location kind is unknown");
}

} // namespace

MemoryStatus StackWalker::roots(const LLVMStackMap &physical, const SemanticStackMap &semantic,
                                std::uint64_t patchpoint_id, const FrameContext &frame,
                                std::vector<ResolvedStackRoot> &roots,
                                std::string &error) noexcept {
  roots.clear();
  error.clear();
  std::uint64_t differences = 0;
  if (const MemoryStatus status = correlateStackMaps(physical, semantic, differences, error);
      status != MemoryStatus::Ok) {
    return status;
  }

  const LLVMStackMapRecord *record = nullptr;
  for (const LLVMStackMapRecord &candidate : physical.records) {
    if (candidate.patchpoint_id == patchpoint_id) {
      record = &candidate;
      break;
    }
  }
  const gcabi::StackMapSite *site = nullptr;
  for (const gcabi::StackMapSite &candidate : semantic.sites) {
    if (candidate.patchpoint_id == patchpoint_id) {
      site = &candidate;
      break;
    }
  }
  if (record == nullptr || site == nullptr) {
    return frameFailure(error, "requested patchpoint ID is absent from stack maps");
  }

  try {
    std::vector<ResolvedStackRoot> resolved;
    resolved.reserve(site->root_count);
    for (std::uint32_t index = 0; index < site->root_count; ++index) {
      const gcabi::StackMapRoot &root = semantic.roots[site->first_root + index];
      std::uintptr_t value = 0;
      if (const MemoryStatus status = resolveLocation(
              physical, record->locations[root.location_index], frame, value, error);
          status != MemoryStatus::Ok) {
        return status;
      }
      std::uintptr_t base = 0;
      if (root.kind == gcabi::RootKind::Interior) {
        if (const MemoryStatus status = resolveLocation(
                physical, record->locations[root.base_location_index], frame, base, error);
            status != MemoryStatus::Ok) {
          return status;
        }
      }
      resolved.push_back(ResolvedStackRoot{root.local_id, root.base_local_id,
                                           reinterpret_cast<void *>(value),
                                           reinterpret_cast<void *>(base), root.kind, root.flags});
    }
    roots = std::move(resolved);
    error.clear();
    return MemoryStatus::Ok;
  } catch (const std::bad_alloc &) {
    roots.clear();
    return allocationFailure(error);
  } catch (const std::length_error &) {
    roots.clear();
    return frameFailure(error, "resolved root count exceeds native container bounds");
  }
}

} // namespace lions::runtime
