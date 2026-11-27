// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using lions::runtime::LLVMStackMap;
using lions::runtime::MemoryStatus;
using lions::runtime::Runtime;
using lions::runtime::SemanticStackMap;
namespace abi = lions::runtime::abi;

struct Phases final {
  std::uint64_t runtime_init_ns = 0;
  std::uint64_t metadata_acquire_ns = 0;
  std::uint64_t metadata_parse_ns = 0;
  std::uint64_t metadata_correlate_ns = 0;
  std::uint64_t address_patch_ns = 0;
  std::uint64_t module_register_ns = 0;
  std::uint64_t workload_ns = 0;
  std::uint64_t cleanup_ns = 0;
};

std::uint64_t elapsed(Clock::time_point started) {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - started).count());
}

bool parseCount(const char *text, std::size_t &value) {
  char *end = nullptr;
  const unsigned long long parsed = std::strtoull(text, &end, 10);
  if (text == end || *end != '\0' || (parsed != 1 && parsed != 16 && parsed != 128))
    return false;
  value = static_cast<std::size_t>(parsed);
  return true;
}

std::vector<std::byte> readBytes(const char *path) {
  std::ifstream stream(path, std::ios::binary | std::ios::ate);
  if (!stream)
    return {};
  const std::streamsize size = stream.tellg();
  if (size <= 0)
    return {};
  std::vector<std::byte> result(static_cast<std::size_t>(size));
  stream.seekg(0);
  if (!stream.read(reinterpret_cast<char *>(result.data()), size))
    return {};
  return result;
}

void scalePatchTarget() noexcept {}

} // namespace

int main(int argc, char **argv) {
  const bool embedded = argc == 4 && std::string_view(argv[1]) == "startup-phases";
  const bool external = argc == 6 && std::string_view(argv[3]) == "startup-phases";
  if (!embedded && !external) {
    std::fprintf(stderr,
                 "usage: book12-startup-scale [<physical> <semantic>] "
                 "startup-phases <minimal|correctness> <1|16|128>\n");
    return 2;
  }
  const int workload_index = embedded ? 2 : 4;
  const int modules_index = embedded ? 3 : 5;
  const std::string_view workload(argv[workload_index]);
  std::size_t module_count = 0;
  if ((workload != "minimal" && workload != "correctness") ||
      !parseCount(argv[modules_index], module_count))
    return 2;

  Phases phases;
  const auto runtime_started = Clock::now();
  Runtime runtime;
  phases.runtime_init_ns = elapsed(runtime_started);

  const std::byte *physical_data = nullptr;
  const std::byte *semantic_data = nullptr;
  std::size_t physical_size = 0;
  std::size_t semantic_size = 0;
  std::vector<std::byte> physical_storage;
  std::vector<std::byte> semantic_storage;
  const auto acquire_started = Clock::now();
  if (embedded) {
    lions::runtime::EmbeddedStackMapBytes bytes;
    std::string error;
    if (lions::runtime::embeddedStackMapBytes(bytes, error) != MemoryStatus::Ok)
      return 3;
    physical_data = bytes.physical;
    physical_size = bytes.physical_size;
    semantic_data = bytes.semantic;
    semantic_size = bytes.semantic_size;
  } else {
    physical_storage = readBytes(argv[1]);
    semantic_storage = readBytes(argv[2]);
    physical_data = physical_storage.data();
    physical_size = physical_storage.size();
    semantic_data = semantic_storage.data();
    semantic_size = semantic_storage.size();
  }
  phases.metadata_acquire_ns = elapsed(acquire_started);

  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  const auto parse_started = Clock::now();
  if (lions::runtime::parseLLVMStackMap(physical_data, physical_size, physical, error) !=
          MemoryStatus::Ok ||
      lions::runtime::parseSemanticStackMap(semantic_data, semantic_size, semantic, error) !=
          MemoryStatus::Ok)
    return 4;
  phases.metadata_parse_ns = elapsed(parse_started);
  const auto correlate_started = Clock::now();
  std::uint64_t differences = 0;
  if (lions::runtime::correlateStackMaps(physical, semantic, differences, error) !=
          MemoryStatus::Ok ||
      differences != 0 || physical.functions.size() != 1 ||
      physical.records.size() != semantic.sites.size())
    return 5;
  phases.metadata_correlate_ns = elapsed(correlate_started);
  const auto patch_started = Clock::now();
  physical.functions[0].address = reinterpret_cast<std::uintptr_t>(&scalePatchTarget);
  phases.address_patch_ns = elapsed(patch_started);

  std::vector<std::array<void *, 1>> root_storage(module_count);
  std::vector<std::array<std::uint8_t, 1>> root_bitmaps(module_count);
  std::vector<abi::RootRange> roots(module_count);
  std::vector<std::string> names;
  names.reserve(module_count);
  for (std::size_t index = 0; index < module_count; ++index)
    names.push_back("book12.mx07.module." + std::to_string(index));
  std::vector<abi::ModuleDescriptor> modules(module_count);
  for (std::size_t index = 0; index < module_count; ++index) {
    root_storage[index][0] = nullptr;
    root_bitmaps[index][0] = 1;
    roots[index] = {root_storage[index].data(), sizeof(void *),
                    root_bitmaps[index].data(), 1};
    modules[index].module_name = names[index].c_str();
    modules[index].roots = &roots[index];
    modules[index].root_count = 1;
  }
  const auto register_started = Clock::now();
  if (runtime.registerLinkedModules(modules.data(), modules.size()) != abi::Status::Ok)
    return 6;
  phases.module_register_ns = elapsed(register_started);

  std::uint64_t checksum = static_cast<std::uint64_t>(physical.records.size()) * 131U +
                           static_cast<std::uint64_t>(module_count) * 17U + physical_size +
                           semantic_size;
  const auto workload_started = Clock::now();
  if (workload == "correctness") {
    for (std::uint64_t index = 0; index < 64; ++index) {
      void *allocation = nullptr;
      if (runtime.allocatePointerFree(8, 8, 64, allocation) != abi::Status::Ok ||
          allocation == nullptr)
        return 7;
      checksum += static_cast<const std::uint8_t *>(allocation)[index % 64U];
    }
  }
  phases.workload_ns = elapsed(workload_started);
  const auto cleanup_started = Clock::now();
  for (auto &storage : root_storage)
    storage[0] = nullptr;
  if (runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.runFinalizers() != abi::Status::Ok)
    return 8;
  phases.cleanup_ns = elapsed(cleanup_started);

  std::printf("MX07 checksum=%llu sites=%zu modules=%zu workload=%s mode=%s "
              "physical-bytes=%zu semantic-bytes=%zu\n",
              static_cast<unsigned long long>(checksum), physical.records.size(), module_count,
              workload.data(), embedded ? "embedded" : "external", physical_size, semantic_size);
  std::printf(
      "STARTUP_PHASE runtime-init-ns=%llu metadata-acquire-ns=%llu metadata-parse-ns=%llu "
      "metadata-correlate-ns=%llu address-patch-ns=%llu module-register-ns=%llu "
      "workload-ns=%llu cleanup-ns=%llu\n",
      static_cast<unsigned long long>(phases.runtime_init_ns),
      static_cast<unsigned long long>(phases.metadata_acquire_ns),
      static_cast<unsigned long long>(phases.metadata_parse_ns),
      static_cast<unsigned long long>(phases.metadata_correlate_ns),
      static_cast<unsigned long long>(phases.address_patch_ns),
      static_cast<unsigned long long>(phases.module_register_ns),
      static_cast<unsigned long long>(phases.workload_ns),
      static_cast<unsigned long long>(phases.cleanup_ns));
  return 0;
}
