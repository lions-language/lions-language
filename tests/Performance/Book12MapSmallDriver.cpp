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
#include <string>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::LLVMStackMap;
using lions::runtime::Runtime;
using lions::runtime::SemanticStackMap;

extern "C" std::int64_t mapSmallZero()
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapSmallZero");
extern "C" std::int64_t mapSmallOne()
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapSmallOne");
extern "C" std::int64_t mapSmallEight()
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapSmallEight");
extern "C" std::int64_t mapSmallNine()
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapSmallNine");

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
  if (argc != 3)
    return 2;
  const std::vector<std::byte> physical_bytes = readBytes(argv[1]);
  const std::vector<std::byte> semantic_bytes = readBytes(argv[2]);
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  if (physical_bytes.empty() || semantic_bytes.empty() ||
      lions::runtime::parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical,
                                        error) != lions::runtime::MemoryStatus::Ok ||
      lions::runtime::parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(), semantic,
                                            error) != lions::runtime::MemoryStatus::Ok) {
    std::fprintf(stderr, "stack-map parse failed: %s\n", error.c_str());
    return 3;
  }
  const std::array<std::uintptr_t, 4> functions = {
      reinterpret_cast<std::uintptr_t>(&mapSmallZero),
      reinterpret_cast<std::uintptr_t>(&mapSmallOne),
      reinterpret_cast<std::uintptr_t>(&mapSmallEight),
      reinterpret_cast<std::uintptr_t>(&mapSmallNine),
  };
  if (physical.functions.size() != functions.size())
    return 4;
  for (std::size_t index = 0; index < functions.size(); ++index)
    physical.functions[index].address = functions[index];

  Runtime &runtime = abi::defaultRuntime();
  abi::ModuleDescriptor module;
  module.module_name = "book12.m02-small-map-production";
  if (runtime.registerModule(module) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.runFinalizers() != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok) {
    return 5;
  }
  const auto before = runtime.allocationStats();
  const std::int64_t zero = mapSmallZero();
  const std::int64_t one = mapSmallOne();
  const std::int64_t eight = mapSmallEight();
  const std::int64_t nine = mapSmallNine();
  const auto after = runtime.allocationStats();
  if (zero != 0 || one != 4123 || eight != 31624 || nine != 37854 ||
      after.allocation_count != before.allocation_count || after.live_bytes != before.live_bytes) {
    return 6;
  }
  std::printf("PASS Book 12 M02 small map production: zero=%lld one=%lld eight=%lld "
              "nine=%lld managed-allocations=0 live=%llu\n",
              static_cast<long long>(zero), static_cast<long long>(one),
              static_cast<long long>(eight), static_cast<long long>(nine),
              static_cast<unsigned long long>(after.live_bytes));
  return 0;
}
