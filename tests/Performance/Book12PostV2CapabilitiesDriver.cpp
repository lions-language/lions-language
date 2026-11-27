// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/OperationABI.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string_view>

namespace {

namespace abi = lions::runtime::abi;

extern "C" std::int64_t mapHint(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2MapHint");
extern "C" std::int64_t pointerSliceMakeCheck(std::int64_t) asm(
    "lions$book12$2Fcoverage$2Dmatrix$2EV2PointerSliceMakeCheck");
extern "C" std::int64_t interfaceSliceMakeCheck(std::int64_t) asm(
    "lions$book12$2Fcoverage$2Dmatrix$2EV2InterfaceSliceMakeCheck");
extern "C" std::int64_t
nestedMap(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2NestedMap");
extern "C" std::int64_t
nestedSlice(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EV2NestedSlice");
extern "C" std::int64_t
placementBudget(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EMapPlacementBudget");
extern "C" std::int64_t placementNestedBudget(std::int64_t) asm(
    "lions$book12$2Fcoverage$2Dmatrix$2EMapPlacementNestedBudget");
extern "C" std::int64_t
placementRange(std::int64_t) asm("lions$book12$2Fcoverage$2Dmatrix$2EMapPlacementRange");

bool reap(lions::runtime::Runtime &runtime) {
  return runtime.collectStopTheWorld() == abi::Status::Ok &&
         runtime.runFinalizers() == abi::Status::Ok &&
         runtime.collectStopTheWorld() == abi::Status::Ok;
}

using Kernel = std::int64_t (*)(std::int64_t);

int runPlacementRegressions() {
  auto &runtime = abi::defaultRuntime();
  if (!reap(runtime))
    return 3;
  const auto baseline_live = runtime.allocationStats().live_bytes;
  const auto baseline_roots = runtime.memoryStats().root_slots;
  for (const std::int64_t n : {-1, 0, 8, 64, 513}) {
    const auto allocations = runtime.allocationStats().allocation_count;
    const auto budget = placementBudget(n);
    const auto nested = placementNestedBudget(n);
    const auto ranged = placementRange(n);
    // The managed fallback includes a finalizable map containing another
    // finalizable map. Drain both layers before checking retained roots.
    const bool collected = reap(runtime) && reap(runtime);
    if (budget != 18 * n + 171 || nested != 3 * n + 7 ||
        ranged != (n > 0 ? n * (n - 1) / 2 + 3 * n : 0) ||
        runtime.allocationStats().allocation_count <= allocations || !collected ||
        runtime.memoryStats().root_slots != baseline_roots ||
        runtime.allocationStats().live_bytes != baseline_live) {
      std::fprintf(stderr, "placement n=%lld budget=%lld nested=%lld range=%lld "
                           "roots=%llu/%llu live=%llu/%llu\n",
                   static_cast<long long>(n), static_cast<long long>(budget),
                   static_cast<long long>(nested), static_cast<long long>(ranged),
                   static_cast<unsigned long long>(runtime.memoryStats().root_slots),
                   static_cast<unsigned long long>(baseline_roots),
                   static_cast<unsigned long long>(runtime.allocationStats().live_bytes),
                   static_cast<unsigned long long>(baseline_live));
      return 4;
    }
  }
  std::puts("PASS Book 12 map placement: budget/containment/range, roots=0 live=0");
  return 0;
}

Kernel kernelFor(std::string_view name) {
  if (name == "map-hint")
    return mapHint;
  if (name == "pointer-slice-make")
    return pointerSliceMakeCheck;
  if (name == "interface-slice-make")
    return interfaceSliceMakeCheck;
  if (name == "nested-map-container")
    return nestedMap;
  if (name == "nested-slice-container")
    return nestedSlice;
  return nullptr;
}

bool parseUnsigned(const char *text, std::uint64_t &value) {
  char *end = nullptr;
  const unsigned long long parsed = std::strtoull(text, &end, 10);
  if (end == text || *end != '\0')
    return false;
  value = parsed;
  return true;
}

int runBenchmark(std::string_view name, std::uint64_t size, std::uint64_t iterations) {
  Kernel kernel = kernelFor(name);
  if (kernel == nullptr || size > 65536U || iterations == 0 || iterations > 1000000U)
    return 2;
  lions::runtime::Runtime &runtime = abi::defaultRuntime();
  if (!reap(runtime))
    return 3;
  const std::uint64_t baseline_live = runtime.allocationStats().live_bytes;
  const auto before = runtime.allocationStats();
  std::uint64_t checksum = 0;
  const auto started = std::chrono::steady_clock::now();
  for (std::uint64_t turn = 0; turn < iterations; ++turn)
    checksum = checksum * 131U +
               static_cast<std::uint64_t>(kernel(static_cast<std::int64_t>(size)));
  const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                           std::chrono::steady_clock::now() - started)
                           .count();
  const auto after = runtime.allocationStats();
  if (elapsed <= 0 || !reap(runtime) || runtime.allocationStats().live_bytes != baseline_live)
    return 4;
  std::printf("RESULT %.*s %llu %llu %llu %llu %lld %.9f\n",
              static_cast<int>(name.size()), name.data(),
              static_cast<unsigned long long>(size),
              static_cast<unsigned long long>(iterations),
              static_cast<unsigned long long>(checksum),
              static_cast<unsigned long long>(after.allocation_count - before.allocation_count),
              static_cast<long long>(elapsed),
              static_cast<double>(elapsed) / static_cast<double>(iterations));
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--placement-regressions")
    return runPlacementRegressions();
  if (argc == 4) {
    std::uint64_t size = 0;
    std::uint64_t iterations = 0;
    if (!parseUnsigned(argv[2], size) || !parseUnsigned(argv[3], iterations))
      return 2;
    return runBenchmark(argv[1], size, iterations);
  }
  if (argc != 1)
    return 2;
  lions::runtime::Runtime &runtime = abi::defaultRuntime();
  if (!reap(runtime))
    return 3;
  const std::uint64_t baseline_live = runtime.allocationStats().live_bytes;
  const std::uint64_t baseline_allocations = runtime.allocationStats().allocation_count;
  const std::int64_t map_hint = mapHint(64);
  const std::int64_t pointer_slice = pointerSliceMakeCheck(7);
  const std::int64_t interface_slice = interfaceSliceMakeCheck(9);
  const std::int64_t nested_map = nestedMap(5);
  const std::int64_t nested_slice = nestedSlice(6);
  const std::uint64_t capability_allocations =
      runtime.allocationStats().allocation_count - baseline_allocations;
  if (map_hint != 345344 || pointer_slice != 77 || interface_slice != 99 || nested_map != 161 ||
      nested_slice != 61 || capability_allocations != 0 || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline_live) {
    std::fprintf(stderr,
                 "R4 capability mismatch: map-hint=%lld pointer-slice=%lld "
                 "interface-slice=%lld nested-map=%lld nested-slice=%lld "
                 "allocations=%llu live=%llu/%llu\n",
                 static_cast<long long>(map_hint), static_cast<long long>(pointer_slice),
                 static_cast<long long>(interface_slice), static_cast<long long>(nested_map),
                 static_cast<long long>(nested_slice),
                 static_cast<unsigned long long>(capability_allocations),
                 static_cast<unsigned long long>(runtime.allocationStats().live_bytes),
                 static_cast<unsigned long long>(baseline_live));
    return 4;
  }
  std::printf("PASS Book 12 post-v2 R4 capabilities: map-hint=%lld pointer-slice=%lld "
              "interface-slice=%lld nested-map=%lld nested-slice=%lld gaps=0 allocations=%llu "
              "live=%llu\n",
              static_cast<long long>(map_hint), static_cast<long long>(pointer_slice),
              static_cast<long long>(interface_slice), static_cast<long long>(nested_map),
              static_cast<long long>(nested_slice),
              static_cast<unsigned long long>(capability_allocations),
              static_cast<unsigned long long>(runtime.allocationStats().live_bytes));
  return 0;
}
