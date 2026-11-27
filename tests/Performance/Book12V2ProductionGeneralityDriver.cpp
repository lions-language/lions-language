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
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::LLVMStackMap;
using lions::runtime::Runtime;
using lions::runtime::SemanticStackMap;
using Kernel = std::int64_t (*)(std::int64_t);

extern "C" std::int64_t
mapUpdateExisting(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapUpdateExisting");
extern "C" std::int64_t
mapDelete(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapDelete");
extern "C" std::int64_t mapClear(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapClear");
extern "C" std::int64_t
mapIterDense(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapIterDense");
extern "C" std::int64_t
mapIterSparse(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapIterSparse");
extern "C" std::int64_t
sliceAppendInPlace(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2SliceAppendInPlace");
extern "C" std::int64_t
sliceGrowOnce(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2SliceGrowOnce");
extern "C" std::int64_t
sliceAppendVariadic(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2SliceAppendVariadic");
extern "C" std::int64_t
sliceSelfAppend(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2SliceSelfAppend");
extern "C" std::int64_t
slicePartialClear(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2SlicePartialClear");
extern "C" std::int64_t
sliceLenCap(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2SliceLenCap");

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
  if (name == "map-update-existing")
    return mapUpdateExisting;
  if (name == "map-delete")
    return mapDelete;
  if (name == "map-clear")
    return mapClear;
  if (name == "map-iter-dense")
    return mapIterDense;
  if (name == "map-iter-sparse")
    return mapIterSparse;
  if (name == "slice-append-in-place")
    return sliceAppendInPlace;
  if (name == "slice-grow-once")
    return sliceGrowOnce;
  if (name == "slice-append-variadic")
    return sliceAppendVariadic;
  if (name == "slice-self-append")
    return sliceSelfAppend;
  if (name == "slice-partial-clear")
    return slicePartialClear;
  if (name == "slice-len-cap")
    return sliceLenCap;
  return nullptr;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 6) {
    std::fprintf(stderr, "usage: book12-v2-production-generality <physical> <semantic> "
                         "SCENARIO SIZE ITERATIONS\n");
    return 2;
  }
  std::uint64_t size = 0;
  std::uint64_t iterations = 0;
  const std::string_view scenario(argv[3]);
  Kernel kernel = kernelFor(scenario);
  if (kernel == nullptr || !parseUnsigned(argv[4], size) || !parseUnsigned(argv[5], iterations) ||
      iterations == 0 || size > 65536U || iterations > 10000000U) {
    return 2;
  }

  const std::vector<std::byte> physicalBytes = readBytes(argv[1]);
  const std::vector<std::byte> semanticBytes = readBytes(argv[2]);
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  if (physicalBytes.empty() || semanticBytes.empty()) {
    std::fprintf(stderr, "empty stack-map input\n");
    return 3;
  }
  if (lions::runtime::parseLLVMStackMap(physicalBytes.data(), physicalBytes.size(), physical,
                                        error) != lions::runtime::MemoryStatus::Ok) {
    std::fprintf(stderr, "physical stack-map parse failed: %s\n", error.c_str());
    return 3;
  }
  if (lions::runtime::parseSemanticStackMap(semanticBytes.data(), semanticBytes.size(), semantic,
                                            error) != lions::runtime::MemoryStatus::Ok) {
    std::fprintf(stderr, "semantic stack-map parse failed: %s\n", error.c_str());
    return 3;
  }

  const std::array<std::uintptr_t, 11> functions = {
      reinterpret_cast<std::uintptr_t>(&mapUpdateExisting),
      reinterpret_cast<std::uintptr_t>(&mapDelete),
      reinterpret_cast<std::uintptr_t>(&mapClear),
      reinterpret_cast<std::uintptr_t>(&mapIterDense),
      reinterpret_cast<std::uintptr_t>(&mapIterSparse),
      reinterpret_cast<std::uintptr_t>(&sliceAppendInPlace),
      reinterpret_cast<std::uintptr_t>(&sliceGrowOnce),
      reinterpret_cast<std::uintptr_t>(&sliceAppendVariadic),
      reinterpret_cast<std::uintptr_t>(&sliceSelfAppend),
      reinterpret_cast<std::uintptr_t>(&slicePartialClear),
      reinterpret_cast<std::uintptr_t>(&sliceLenCap),
  };
  if (physical.functions.size() != functions.size()) {
    std::fprintf(stderr, "physical stack-map function count changed: %zu\n",
                 physical.functions.size());
    return 4;
  }
  for (std::size_t index = 0; index < functions.size(); ++index)
    physical.functions[index].address = functions[index];

  Runtime &runtime = abi::defaultRuntime();
  abi::ModuleDescriptor module;
  module.module_name = "book12.v2-production-generality-driver";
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
    checksum =
        checksum * 131U + static_cast<std::uint64_t>(kernel(static_cast<std::int64_t>(size)));
  const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                           std::chrono::steady_clock::now() - started)
                           .count();
  const auto after = runtime.allocationStats();
  std::printf("RESULT %.*s %llu %llu %llu %llu %lld %.9f\n", static_cast<int>(scenario.size()),
              scenario.data(), static_cast<unsigned long long>(size),
              static_cast<unsigned long long>(iterations),
              static_cast<unsigned long long>(checksum),
              static_cast<unsigned long long>(after.allocation_count - before.allocation_count),
              static_cast<long long>(elapsed), static_cast<double>(elapsed) / iterations);
  return 0;
}
