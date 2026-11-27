// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::LLVMStackMap;
using lions::runtime::Runtime;
using lions::runtime::SemanticStackMap;

extern "C" std::int64_t sliceGrow64()
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESliceGrow64");
extern "C" std::int64_t sliceGrowSmall()
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESliceGrowSmall");
extern "C" std::int64_t sliceGrowThreshold()
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESliceGrowThreshold");
extern "C" std::int64_t sliceGrowSmooth()
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESliceGrowSmooth");

std::vector<std::byte> readBytes(const char *path) {
  std::ifstream stream(path, std::ios::binary | std::ios::ate);
  if (!stream)
    return {};
  const std::streamsize size = stream.tellg();
  if (size <= 0)
    return {};
  std::vector<std::byte> bytes(static_cast<std::size_t>(size));
  stream.seekg(0);
  if (!stream.read(reinterpret_cast<char *>(bytes.data()), size))
    return {};
  return bytes;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: book12-slice-growth <physical> <semantic>\n");
    return 2;
  }
  const std::vector<std::byte> physical_bytes = readBytes(argv[1]);
  const std::vector<std::byte> semantic_bytes = readBytes(argv[2]);
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  if (physical_bytes.empty() || semantic_bytes.empty() ||
      lions::runtime::parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical,
                                        error) != lions::runtime::MemoryStatus::Ok) {
    std::fprintf(stderr, "physical stack-map parse failed: %s\n", error.c_str());
    return 3;
  }
  if (lions::runtime::parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(), semantic,
                                            error) != lions::runtime::MemoryStatus::Ok) {
    std::fprintf(stderr, "semantic stack-map parse failed: %s\n", error.c_str());
    return 3;
  }
  const std::array<std::uintptr_t, 4> functions = {
      reinterpret_cast<std::uintptr_t>(&sliceGrow64),
      reinterpret_cast<std::uintptr_t>(&sliceGrowSmall),
      reinterpret_cast<std::uintptr_t>(&sliceGrowThreshold),
      reinterpret_cast<std::uintptr_t>(&sliceGrowSmooth),
  };
  if (physical.functions.size() != functions.size())
    return 4;
  for (std::size_t index = 0; index < functions.size(); ++index)
    physical.functions[index].address = functions[index];

  Runtime &runtime = abi::defaultRuntime();
  abi::ModuleDescriptor module;
  module.module_name = "book12.m04-slice-growth-production";
  if (runtime.registerModule(module) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 5;
  const auto before = runtime.allocationStats();
  const std::int64_t grow = sliceGrow64();
  const auto after_grow = runtime.allocationStats();
  const std::uint64_t allocations = after_grow.allocation_count - before.allocation_count;
  const std::int64_t small = sliceGrowSmall();
  const std::int64_t threshold = sliceGrowThreshold();
  const std::int64_t smooth = sliceGrowSmooth();
  if (grow != 64064065 || small != 5006006 || threshold != 257512001 ||
      smooth != 513832001 || allocations != 7 ||
      runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.runFinalizers() != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 6;
  const auto final = runtime.allocationStats();
  if (final.live_bytes != 0)
    return 7;
  std::printf("PASS Book 12 M04 slice growth production: grow=%lld small=%lld "
              "threshold=%lld smooth=%lld allocations=%llu live=%llu\n",
              static_cast<long long>(grow), static_cast<long long>(small),
              static_cast<long long>(threshold), static_cast<long long>(smooth),
              static_cast<unsigned long long>(allocations),
              static_cast<unsigned long long>(final.live_bytes));
  return 0;
}
