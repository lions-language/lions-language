// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"

#include <array>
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
mapStringMixed(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapStringMixed");
extern "C" std::int64_t
mapPairMixed(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapPairMixed");
extern "C" std::int64_t
mapInterfaceMixed(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapInterfaceMixed");
extern "C" std::int64_t
mapPointerLocal(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapPointerLocal");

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
  if (name == "map-string-mixed")
    return mapStringMixed;
  if (name == "map-pair-mixed")
    return mapPairMixed;
  if (name == "map-interface-mixed")
    return mapInterfaceMixed;
  if (name == "map-pointer-local")
    return mapPointerLocal;
  return nullptr;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 6)
    return 2;
  std::uint64_t size = 0;
  std::uint64_t iterations = 0;
  const std::string_view scenario(argv[3]);
  Kernel kernel = kernelFor(scenario);
  if (kernel == nullptr || !parseUnsigned(argv[4], size) || !parseUnsigned(argv[5], iterations) ||
      size > 65536U || iterations != 1U)
    return 2;

  const std::vector<std::byte> physicalBytes = readBytes(argv[1]);
  const std::vector<std::byte> semanticBytes = readBytes(argv[2]);
  LLVMStackMap physical;
  SemanticStackMap semantic;
  std::string error;
  if (physicalBytes.empty() || semanticBytes.empty() ||
      lions::runtime::parseLLVMStackMap(physicalBytes.data(), physicalBytes.size(), physical,
                                        error) != lions::runtime::MemoryStatus::Ok ||
      lions::runtime::parseSemanticStackMap(semanticBytes.data(), semanticBytes.size(), semantic,
                                            error) != lions::runtime::MemoryStatus::Ok)
    return 3;
  const std::array<std::uintptr_t, 4> functions = {
      reinterpret_cast<std::uintptr_t>(&mapStringMixed),
      reinterpret_cast<std::uintptr_t>(&mapPairMixed),
      reinterpret_cast<std::uintptr_t>(&mapInterfaceMixed),
      reinterpret_cast<std::uintptr_t>(&mapPointerLocal),
  };
  if (physical.functions.size() != functions.size())
    return 4;
  for (std::size_t index = 0; index < functions.size(); ++index)
    physical.functions[index].address = functions[index];

  Runtime &runtime = abi::defaultRuntime();
  abi::ModuleDescriptor module;
  module.module_name = "book12.v2-production-types-driver";
  if (runtime.registerModule(module) != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok ||
      runtime.runFinalizers() != abi::Status::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 5;
  const std::uint64_t observed =
      static_cast<std::uint64_t>(kernel(static_cast<std::int64_t>(size)));
  std::printf("RESULT %.*s %llu 1 %llu\n", static_cast<int>(scenario.size()), scenario.data(),
              static_cast<unsigned long long>(size), static_cast<unsigned long long>(observed));
  return 0;
}
