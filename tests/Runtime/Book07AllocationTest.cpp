// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <thread>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::AddressClass;
using lions::runtime::Heap;
using lions::runtime::HeapConfig;
using lions::runtime::MemoryStatus;
using lions::runtime::PointerFreeAllocationCache;

int failures = 0;

void expect(bool condition, const char *message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

abi::TypeDescriptor bytesType(std::uint64_t size, std::uint8_t alignment, const char *name) {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Array;
  type.alignment = alignment;
  type.flags = abi::TypeRegularMemory;
  type.size = size;
  type.type_hash = size * 131U + alignment;
  type.name = name;
  return type;
}

bool zeroed(const void *pointer, std::size_t bytes) {
  const auto *data = static_cast<const std::byte *>(pointer);
  for (std::size_t index = 0; index < bytes; ++index) {
    if (data[index] != std::byte{0}) {
      return false;
    }
  }
  return true;
}

struct InitializationProbe final {
  std::uint64_t value = 0;
  std::uint32_t initialized = 0;
  std::uint32_t finalized = 0;
};

bool initializeObject(void *object, void *context) noexcept {
  if (object == nullptr || context == nullptr)
    return false;
  auto &probe = *static_cast<InitializationProbe *>(context);
  std::memcpy(object, &probe.value, sizeof(probe.value));
  ++probe.initialized;
  return true;
}

bool rejectInitialization(void *, void *) noexcept { return false; }

void finalizeObject(void *object, void *context) noexcept {
  if (object == nullptr || context == nullptr)
    return;
  auto &probe = *static_cast<InitializationProbe *>(context);
  std::uint64_t value = 0;
  std::memcpy(&value, object, sizeof(value));
  if (value == probe.value)
    ++probe.finalized;
}

} // namespace

int main() {
  HeapConfig config;
  config.reserve_bytes = 64U * 1024U;
  config.heap_limit_bytes = 64U * 1024U;
  config.automatic_collections = false;
  Heap heap(config);
  expect(heap.status() == MemoryStatus::Ok && heap.phase() == lions::runtime::GCPhase::Idle,
         "valid heap reserves an idle virtual arena");

  void *one = nullptr;
  void *seventeen = nullptr;
  void *thousand = nullptr;
  const abi::TypeDescriptor one_type = bytesType(1, 1, "one");
  const abi::TypeDescriptor seventeen_type = bytesType(17, 1, "seventeen");
  const abi::TypeDescriptor thousand_type = bytesType(1000, 8, "thousand");
  expect(heap.allocate(one_type, 1, one) == MemoryStatus::Ok && one != nullptr,
         "one-byte object allocates from the smallest class");
  expect(heap.allocate(seventeen_type, 1, seventeen) == MemoryStatus::Ok,
         "17-byte object rounds to the next class");
  expect(heap.allocate(thousand_type, 1, thousand) == MemoryStatus::Ok,
         "medium object allocates from a power-of-two class");
  expect(reinterpret_cast<std::uintptr_t>(seventeen) - reinterpret_cast<std::uintptr_t>(one) ==
                 16 &&
             reinterpret_cast<std::uintptr_t>(thousand) -
                     reinterpret_cast<std::uintptr_t>(seventeen) ==
                 32,
         "small allocation addresses expose exact 16/32-byte class spacing");
  expect(zeroed(one, 1) && zeroed(seventeen, 17) && zeroed(thousand, 1000),
         "all logical object bytes are zero initialized");
  expect(heap.classify(one) == AddressClass::ObjectStart &&
             heap.classify(static_cast<std::byte *>(thousand) + 999) ==
                 AddressClass::ObjectInterior &&
             heap.classify(static_cast<std::byte *>(thousand) + 1000) == AddressClass::Committed,
         "object classification distinguishes start/interior/size-class padding");

  const abi::TypeDescriptor aligned_type = bytesType(64, 64, "aligned");
  void *aligned = nullptr;
  expect(heap.allocate(aligned_type, 1, aligned) == MemoryStatus::Ok &&
             reinterpret_cast<std::uintptr_t>(aligned) % 64U == 0,
         "descriptor alignment is preserved inside size classes");

  const auto stats = heap.stats();
  expect(stats.allocation_count == 4 && stats.allocated_bytes == 1082 && stats.live_objects == 4 &&
             stats.live_bytes == 1082 && stats.committed_bytes == 4096,
         "allocation/live/commit accounting separates logical bytes from pages");

  Heap large_heap(config);
  const abi::TypeDescriptor large_type = bytesType(3000, 16, "large");
  void *large_a = nullptr;
  void *large_b = nullptr;
  expect(large_heap.allocate(large_type, 1, large_a) == MemoryStatus::Ok &&
             large_heap.stats().committed_bytes == 4096 &&
             large_heap.allocate(large_type, 1, large_b) == MemoryStatus::Ok &&
             reinterpret_cast<std::uintptr_t>(large_b) -
                     reinterpret_cast<std::uintptr_t>(large_a) ==
                 3072 &&
             large_heap.stats().committed_bytes == 8192,
         "large objects use dense small-object spans and independent page commit accounting");

  HeapConfig window_config = config;
  window_config.commit_granule_bytes = 16U * 1024U;
  Heap window_heap(window_config);
  void *window_object = nullptr;
  expect(window_heap.allocate(one_type, 1, window_object) == MemoryStatus::Ok &&
             window_heap.stats().committed_bytes == 16U * 1024U &&
             window_heap.scavenge() == MemoryStatus::Ok &&
             window_heap.stats().committed_bytes == 4096 &&
             window_heap.stats().scavenged_bytes == 12U * 1024U,
         "optional commit windows amortize VM protection and scavenge their unused tail");

  HeapConfig tiny_config = config;
  tiny_config.reserve_bytes = 4096;
  tiny_config.heap_limit_bytes = 64;
  Heap tiny(tiny_config);
  const abi::TypeDescriptor forty_eight = bytesType(48, 16, "forty-eight");
  void *limited = nullptr;
  expect(tiny.allocate(forty_eight, 1, limited) == MemoryStatus::Ok &&
             tiny.allocate(seventeen_type, 1, limited) == MemoryStatus::HeapLimit &&
             limited == nullptr,
         "logical heap limit rejects an allocation without publishing a pointer");

  std::uint8_t pointer_bitmap[] = {1};
  abi::TypeDescriptor pointer_type = bytesType(sizeof(void *), alignof(void *), "pointer");
  pointer_type.kind = abi::TypeKind::Pointer;
  pointer_type.pointer_bytes = sizeof(void *);
  pointer_type.pointer_bitmap = pointer_bitmap;
  pointer_type.pointer_bitmap_bytes = 1;
  void *pointer_object = nullptr;
  expect(heap.allocate(pointer_type, 2, pointer_object) == MemoryStatus::Ok &&
             zeroed(pointer_object, sizeof(void *) * 2U),
         "array allocation snapshots a complete pointer shape and zeros every element");

  Heap initialized_heap(config);
  const abi::TypeDescriptor initialized_type =
      bytesType(sizeof(std::uint64_t), alignof(std::uint64_t), "initialized-finalizable");
  InitializationProbe probe{UINT64_C(0x1020304050607080)};
  void *initialized = nullptr;
  expect(initialized_heap.allocateInitialized(initialized_type, 1, initializeObject, &probe,
                                              finalizeObject, &probe,
                                              initialized) == MemoryStatus::Ok &&
             initialized != nullptr && probe.initialized == 1,
         "initialized allocation publishes construction and finalizer metadata atomically");
  expect(initialized_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             initialized_heap.stats().finalizers_queued == 1 &&
             initialized_heap.runFinalizers() == MemoryStatus::Ok && probe.finalized == 1 &&
             initialized_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             initialized_heap.objectCount() == 0,
         "initialized allocation finalizer runs once before the object is reclaimed");

  Heap pointer_free_initialized_heap(config);
  InitializationProbe pointer_free_probe{UINT64_C(0x8877665544332211)};
  void *pointer_free_initialized = nullptr;
  expect(pointer_free_initialized_heap.allocatePointerFreeInitialized(
             sizeof(std::uint64_t), alignof(std::uint64_t), 1, initializeObject,
             &pointer_free_probe, finalizeObject, &pointer_free_probe,
             pointer_free_initialized) == MemoryStatus::Ok &&
             pointer_free_initialized != nullptr && pointer_free_probe.initialized == 1 &&
             pointer_free_initialized_heap.stats().allocation_count == 1 &&
             pointer_free_initialized_heap.stats().allocated_bytes == sizeof(std::uint64_t),
         "pointer-free initialized allocation preserves publication and accounting");
  expect(pointer_free_initialized_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             pointer_free_initialized_heap.runFinalizers() == MemoryStatus::Ok &&
             pointer_free_probe.finalized == 1 &&
             pointer_free_initialized_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             pointer_free_initialized_heap.objectCount() == 0,
         "pointer-free initialized allocation preserves finalization and reclaim");

  Heap pointer_free_run_heap(config);
  InitializationProbe run_probe{UINT64_C(0x3141592653589793)};
  InitializationProbe replacement_finalizer_probe{run_probe.value};
  void *run_first = nullptr;
  void *run_second = nullptr;
  void *run_third = nullptr;
  expect(pointer_free_run_heap.allocatePointerFreeInitialized(
             sizeof(std::uint64_t), alignof(std::uint64_t), 1, initializeObject, &run_probe,
             finalizeObject, &run_probe, run_first) == MemoryStatus::Ok &&
             pointer_free_run_heap.allocatePointerFreeInitialized(
                 sizeof(std::uint64_t), alignof(std::uint64_t), 1, initializeObject, &run_probe,
                 finalizeObject, &run_probe, run_second) == MemoryStatus::Ok &&
             pointer_free_run_heap.allocatePointerFreeInitialized(
                 sizeof(std::uint64_t), alignof(std::uint64_t), 1, initializeObject, &run_probe,
                 finalizeObject, &run_probe, run_third) == MemoryStatus::Ok &&
             run_probe.initialized == 3 && pointer_free_run_heap.objectCount() == 3 &&
             reinterpret_cast<std::uintptr_t>(run_second) -
                     reinterpret_cast<std::uintptr_t>(run_first) ==
                 16 &&
             reinterpret_cast<std::uintptr_t>(run_third) -
                     reinterpret_cast<std::uintptr_t>(run_second) ==
                 16,
         "same-shape pointer-free publication retains three exact object identities");
  expect(pointer_free_run_heap.classify(run_second) == AddressClass::ObjectStart &&
             pointer_free_run_heap.classify(static_cast<std::byte *>(run_second) + 7) ==
                 AddressClass::ObjectInterior &&
             pointer_free_run_heap.classify(static_cast<std::byte *>(run_second) + 8) ==
                 AddressClass::Committed,
         "compact object runs preserve logical start/interior/size-class padding boundaries");
  expect(pointer_free_run_heap.setFinalizer(run_second, finalizeObject,
                                            &replacement_finalizer_probe) == MemoryStatus::Ok &&
             pointer_free_run_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             pointer_free_run_heap.stats().finalizers_queued == 3 &&
             pointer_free_run_heap.runFinalizers() == MemoryStatus::Ok &&
             run_probe.finalized == 2 && replacement_finalizer_probe.finalized == 1 &&
             pointer_free_run_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             pointer_free_run_heap.objectCount() == 0,
         "object-run materialization preserves per-object finalizer replacement and reclaim");

  Heap cached_heap(config);
  PointerFreeAllocationCache allocation_cache;
  InitializationProbe cached_probe{UINT64_C(0x5a5b5c5d5e5f6061)};
  InitializationProbe cached_replacement_probe{cached_probe.value};
  void *cached_eight_first = nullptr;
  void *cached_eight_second_run = nullptr;
  void *cached_twenty_four_first = nullptr;
  void *cached_twenty_four_second = nullptr;
  expect(cached_heap.allocatePointerFreeInitialized(
             sizeof(std::uint64_t), alignof(std::uint64_t), 1, initializeObject, &cached_probe,
             finalizeObject, &cached_probe, cached_eight_first) == MemoryStatus::Ok &&
             cached_heap.allocatePointerFreeInitialized(
                 allocation_cache, 24, 8, 1, initializeObject, &cached_probe, finalizeObject,
                 &cached_probe, cached_twenty_four_first) == MemoryStatus::Ok,
         "per-P pointer-free cache attaches independent size-class spans");
  // Attach the first allocation to the same cache too. This deliberately uses
  // the cached overload after one uncached object so both paths coexist.
  void *cached_eight = nullptr;
  expect(cached_heap.allocatePointerFreeInitialized(
             allocation_cache, sizeof(std::uint64_t), alignof(std::uint64_t), 1,
             initializeObject, &cached_probe, finalizeObject, &cached_probe,
             cached_eight) == MemoryStatus::Ok,
         "per-P cache accepts a second independent size class after ordinary allocation");
  for (std::size_t index = 1; index < 257; ++index) {
    void *object = nullptr;
    const MemoryStatus status = cached_heap.allocatePointerFreeInitialized(
        allocation_cache, sizeof(std::uint64_t), alignof(std::uint64_t), 1, initializeObject,
        &cached_probe, finalizeObject, &cached_probe, object);
    expect(status == MemoryStatus::Ok && object != nullptr,
           "per-P cache refills a full small-object span");
    if (index == 256)
      cached_eight_second_run = object;
  }
  expect(cached_heap.allocatePointerFreeInitialized(
             allocation_cache, 24, 8, 1, initializeObject, &cached_probe, finalizeObject,
             &cached_probe, cached_twenty_four_second) == MemoryStatus::Ok &&
             reinterpret_cast<std::uintptr_t>(cached_twenty_four_second) -
                     reinterpret_cast<std::uintptr_t>(cached_twenty_four_first) ==
                 32,
         "refilling one size class preserves the P's other cached size classes");
  PointerFreeAllocationCache::Reservation direct_reservation;
  expect(allocation_cache.tryReserveInitialized(
             nullptr, sizeof(std::uint64_t), alignof(std::uint64_t), 1,
             finalizeObject, &cached_probe, direct_reservation) == MemoryStatus::Ok &&
             direct_reservation.storage() != nullptr &&
             initializeObject(direct_reservation.storage(), &cached_probe),
         "P-local cache can reserve storage for statically known construction");
  direct_reservation.publish();
  PointerFreeAllocationCache::Reservation cancelled_reservation;
  expect(allocation_cache.tryReserveInitialized(
             nullptr, sizeof(std::uint64_t), alignof(std::uint64_t), 1,
             finalizeObject, &cached_probe, cancelled_reservation) == MemoryStatus::Ok &&
             cancelled_reservation.storage() != nullptr,
         "P-local cache can reserve a second unpublished slot");
  cancelled_reservation.cancel();
  const auto cached_stats = cached_heap.stats();
  expect(cached_stats.allocation_count == 261 && cached_stats.allocated_bytes == 2120 &&
             cached_stats.live_objects == 261 && cached_probe.initialized == 261 &&
             cached_heap.classify(cached_eight_second_run) == AddressClass::ObjectStart,
         "cache observation publishes direct reservations and excludes cancellations");
  void *cached_rejected = nullptr;
  expect(cached_heap.allocatePointerFreeInitialized(
             allocation_cache, sizeof(std::uint64_t), alignof(std::uint64_t), 1,
             rejectInitialization, nullptr, finalizeObject, &cached_probe,
             cached_rejected) == MemoryStatus::AllocationFailure &&
             cached_rejected == nullptr && cached_heap.stats().allocation_count == 261,
         "cached initializer rejection does not publish or account a slot");
  expect(cached_heap.setFinalizer(cached_eight_second_run, finalizeObject,
                                  &cached_replacement_probe) == MemoryStatus::Ok &&
             cached_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             cached_heap.stats().finalizers_queued == 261 &&
             cached_heap.runFinalizers() == MemoryStatus::Ok &&
             cached_probe.finalized == 260 && cached_replacement_probe.finalized == 1 &&
             cached_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             cached_heap.objectCount() == 0,
         "multi-span cache materialization aggregates shared finalizer references exactly");

  Heap large_cached_heap(config);
  PointerFreeAllocationCache large_allocation_cache;
  InitializationProbe large_cached_probe{UINT64_C(0x8182838485868788)};
  void *large_cached_first = nullptr;
  void *large_cached_second = nullptr;
  expect(large_cached_heap.allocatePointerFreeInitialized(
             large_allocation_cache, 4104, 8, 1, initializeObject,
             &large_cached_probe, nullptr, nullptr, large_cached_first) == MemoryStatus::Ok &&
             large_cached_heap.allocatePointerFreeInitialized(
                 large_allocation_cache, 4104, 8, 1, initializeObject,
                 &large_cached_probe, nullptr, nullptr, large_cached_second) == MemoryStatus::Ok &&
             reinterpret_cast<std::uintptr_t>(large_cached_second) -
                     reinterpret_cast<std::uintptr_t>(large_cached_first) ==
                 4864,
         "page-rounded pointer-free objects above 4 KiB share a cached size-class span");
  const auto large_cached_stats = large_cached_heap.stats();
  expect(large_cached_stats.allocation_count == 2 &&
             large_cached_stats.allocated_bytes == 8208 &&
             large_cached_stats.live_objects == 2 && large_cached_probe.initialized == 2 &&
             large_cached_heap.classify(static_cast<std::byte *>(large_cached_second) + 4103) ==
                 AddressClass::ObjectInterior &&
             large_cached_heap.classify(static_cast<std::byte *>(large_cached_second) + 4104) ==
                 AddressClass::Committed,
         "large cached spans preserve logical accounting and padding classification");
  expect(large_cached_heap.collectStopTheWorld() == MemoryStatus::Ok &&
             large_cached_heap.objectCount() == 0,
         "large cached spans publish before collection and remain reclaimable");

  Heap concurrent_cache_heap(config);
  PointerFreeAllocationCache concurrent_cache;
  InitializationProbe concurrent_cache_probe{UINT64_C(0x7172737475767778)};
  std::atomic<bool> first_cached_allocation{false};
  std::atomic<bool> continue_cached_allocations{false};
  std::thread cached_mutator([&] {
    for (std::size_t index = 0; index < 256; ++index) {
      void *object = nullptr;
      const MemoryStatus status = concurrent_cache_heap.allocatePointerFreeInitialized(
          concurrent_cache, sizeof(std::uint64_t), alignof(std::uint64_t), 1,
          initializeObject, &concurrent_cache_probe, nullptr, nullptr, object);
      expect(status == MemoryStatus::Ok && object != nullptr,
             "concurrent cache mutator allocates from its owned span");
      if (index == 0) {
        first_cached_allocation.store(true, std::memory_order_release);
        while (!continue_cached_allocations.load(std::memory_order_acquire))
          std::this_thread::yield();
      }
    }
  });
  while (!first_cached_allocation.load(std::memory_order_acquire))
    std::this_thread::yield();
  continue_cached_allocations.store(true, std::memory_order_release);
  const auto concurrent_cache_stats = concurrent_cache_heap.stats();
  cached_mutator.join();
  expect(concurrent_cache_stats.allocation_count == 256 &&
             concurrent_cache_stats.allocated_bytes == 256 * sizeof(std::uint64_t) &&
             concurrent_cache_probe.initialized == 256,
         "Heap observation waits for another mutator's bounded cache lease and publishes it");

  expect(pointer_free_initialized_heap.allocatePointerFreeInitialized(
             sizeof(std::uint64_t), 3, 1, initializeObject, &pointer_free_probe,
             nullptr, nullptr, pointer_free_initialized) == MemoryStatus::InvalidArgument &&
             pointer_free_initialized == nullptr,
         "pointer-free initialized allocation rejects an invalid alignment");
  expect(pointer_free_initialized_heap.allocatePointerFreeInitialized(
             sizeof(std::uint64_t), alignof(std::uint64_t), 1, nullptr,
             &pointer_free_probe, nullptr, nullptr,
             pointer_free_initialized) == MemoryStatus::InvalidArgument &&
             pointer_free_initialized == nullptr,
         "pointer-free initialized allocation requires a complete initializer");

  Heap rejected_heap(config);
  void *rejected = nullptr;
  expect(rejected_heap.allocateInitialized(initialized_type, 1, rejectInitialization, nullptr,
                                           finalizeObject, &probe,
                                           rejected) == MemoryStatus::AllocationFailure &&
             rejected == nullptr && rejected_heap.objectCount() == 0 &&
             rejected_heap.stats().allocation_count == 0,
         "rejected initialization rolls metadata and publication back");

  abi::TypeDescriptor invalid = one_type;
  ++invalid.abi_version;
  expect(heap.allocate(invalid, 1, limited) == MemoryStatus::VersionMismatch,
         "unknown object ABI version fails before allocation");
  invalid = one_type;
  invalid.alignment = 3;
  expect(heap.allocate(invalid, 1, limited) == MemoryStatus::InvalidArgument,
         "non-power-of-two alignment is rejected");
  invalid = pointer_type;
  invalid.pointer_bitmap = nullptr;
  expect(heap.allocate(invalid, 1, limited) == MemoryStatus::InvalidArgument,
         "missing pointer bitmap is rejected");
  invalid = pointer_type;
  pointer_bitmap[0] = 2;
  expect(heap.allocate(invalid, 1, limited) == MemoryStatus::InvalidArgument,
         "non-binary pointer bitmap is rejected");
  pointer_bitmap[0] = 1;
  invalid = bytesType(std::numeric_limits<std::uint64_t>::max(), 8, "overflow");
  expect(heap.allocate(invalid, 2, limited) == MemoryStatus::AllocationFailure,
         "element-count multiplication overflow is rejected");

  Heap invalid_heap(HeapConfig{4096, 8192, 64, 100, false});
  expect(invalid_heap.status() == MemoryStatus::InvalidArgument &&
             !invalid_heap.lastError().empty(),
         "heap configuration rejects a logical limit beyond its reservation");
  HeapConfig invalid_window_config = config;
  invalid_window_config.commit_granule_bytes = 3;
  Heap invalid_window_heap(invalid_window_config);
  expect(invalid_window_heap.status() == MemoryStatus::InvalidArgument,
         "heap configuration rejects a non-page commit window");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 02B allocation: size classes, limits, zeroing exact\n";
  return 0;
}
