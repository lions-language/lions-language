// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::LLVMStackMap;
using lions::runtime::Runtime;
using lions::runtime::SemanticStackMap;
using Kernel = std::int64_t (*)(std::int64_t);

extern "C" std::int64_t mapInt(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapInt");
extern "C" std::int64_t mapMiss(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapMiss");
extern "C" std::int64_t mapChurn(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapChurn");
extern "C" std::int64_t mapPair(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapPair");
extern "C" std::int64_t mapInterfaceInt(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapInterfaceInt");
extern "C" std::int64_t mapStringSmall(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2EMapStringSmall");
extern "C" std::int64_t slicePrealloc(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESlicePrealloc");
extern "C" std::int64_t sliceGrow(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESliceGrow");
extern "C" std::int64_t sliceCopy(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESliceCopy");
extern "C" std::int64_t sliceClear(std::int64_t)
    asm("lions$book12$2Fcoverage$2Dmatrix$2ESliceClear");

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

bool parseUnsigned(const char *text, std::uint64_t &value) {
  char *end = nullptr;
  const unsigned long long parsed = std::strtoull(text, &end, 10);
  if (end == text || *end != '\0')
    return false;
  value = parsed;
  return true;
}

Kernel kernelFor(std::string_view name) {
  if (name == "map-int")
    return mapInt;
  if (name == "map-miss")
    return mapMiss;
  if (name == "map-churn")
    return mapChurn;
  if (name == "map-pair")
    return mapPair;
  if (name == "map-interface-int")
    return mapInterfaceInt;
  if (name == "map-string-small")
    return mapStringSmall;
  if (name == "slice-prealloc")
    return slicePrealloc;
  if (name == "slice-grow")
    return sliceGrow;
  if (name == "slice-copy")
    return sliceCopy;
  if (name == "slice-clear")
    return sliceClear;
  return nullptr;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 6) {
    std::fprintf(stderr, "usage: book12-coverage <physical> <semantic> SCENARIO SIZE ITERATIONS\n");
    return 2;
  }
  std::uint64_t size = 0;
  std::uint64_t iterations = 0;
  const std::string_view scenario(argv[3]);
  Kernel kernel = kernelFor(scenario);
  if (kernel == nullptr || !parseUnsigned(argv[4], size) ||
      !parseUnsigned(argv[5], iterations) || iterations == 0 || size > 65536U ||
      iterations > 10000000U) {
    return 2;
  }
  const std::vector<std::byte> physical_bytes = readBytes(argv[1]);
  const std::vector<std::byte> semantic_bytes = readBytes(argv[2]);
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  if (physical_bytes.empty() || semantic_bytes.empty()) {
    std::fprintf(stderr, "empty stack-map input\n");
    return 3;
  }
  if (lions::runtime::parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical,
                                        error) != lions::runtime::MemoryStatus::Ok) {
    std::fprintf(stderr, "physical stack-map parse failed: %s\n", error.c_str());
    return 3;
  }
  if (lions::runtime::parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(), semantic,
                                            error) != lions::runtime::MemoryStatus::Ok) {
    std::fprintf(stderr, "semantic stack-map parse failed: %s\n", error.c_str());
    return 3;
  }
  const std::array<std::uintptr_t, 10> functions = {
      reinterpret_cast<std::uintptr_t>(&mapInt),
      reinterpret_cast<std::uintptr_t>(&mapMiss),
      reinterpret_cast<std::uintptr_t>(&mapChurn),
      reinterpret_cast<std::uintptr_t>(&mapPair),
      reinterpret_cast<std::uintptr_t>(&mapInterfaceInt),
      reinterpret_cast<std::uintptr_t>(&mapStringSmall),
      reinterpret_cast<std::uintptr_t>(&slicePrealloc),
      reinterpret_cast<std::uintptr_t>(&sliceGrow),
      reinterpret_cast<std::uintptr_t>(&sliceCopy),
      reinterpret_cast<std::uintptr_t>(&sliceClear),
  };
  if (physical.functions.size() != functions.size())
    return 4;
  for (std::size_t index = 0; index < functions.size(); ++index)
    physical.functions[index].address = functions[index];

  Runtime &runtime = abi::defaultRuntime();
  abi::ModuleDescriptor module;
  module.module_name = "book12.coverage-matrix-driver";
  if (runtime.registerModule(module) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.runFinalizers() != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok) {
    return 5;
  }
  const auto before = runtime.allocationStats();
  std::uint64_t checksum = 0;
  const auto started = std::chrono::steady_clock::now();
  for (std::uint64_t turn = 0; turn < iterations; ++turn)
    checksum = checksum * 131U + static_cast<std::uint64_t>(kernel(static_cast<std::int64_t>(size)));
  const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now() - started).count();
  const auto after = runtime.allocationStats();
  std::printf(
      "RESULT %.*s %llu %llu %llu %llu %lld %.9f\n",
      static_cast<int>(scenario.size()), scenario.data(),
      static_cast<unsigned long long>(size),
      static_cast<unsigned long long>(iterations),
      static_cast<unsigned long long>(checksum),
      static_cast<unsigned long long>(after.allocation_count - before.allocation_count),
      static_cast<long long>(elapsed), static_cast<double>(elapsed) / iterations);
  return 0;
}
