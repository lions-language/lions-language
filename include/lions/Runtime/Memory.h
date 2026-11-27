// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_MEMORY_H
#define LIONS_RUNTIME_MEMORY_H

#include "lions/Runtime/GCABI.h"
#include "lions/Runtime/ObjectABI.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace lions::runtime {

enum class MemoryStatus : std::uint8_t {
  Ok,
  InvalidArgument,
  VersionMismatch,
  InvalidStackMap,
  AllocationFailure,
  HeapLimit,
  UnknownObject,
  InvalidPointer,
  RootViolation,
  PhaseViolation,
  StackOverflow,
  SafepointRequired,
};

[[nodiscard]] const char *memoryStatusName(MemoryStatus status) noexcept;

enum class AddressClass : std::uint8_t {
  Outside,
  Reserved,
  Committed,
  ObjectStart,
  ObjectInterior,
};

enum class GCPhase : std::uint8_t {
  Idle,
  Marking,
  Sweeping,
};

enum class ObjectColor : std::uint8_t {
  White,
  Grey,
  Black,
};

class VirtualArena final {
public:
  VirtualArena();
  ~VirtualArena();
  VirtualArena(VirtualArena &&) noexcept;
  VirtualArena &operator=(VirtualArena &&) noexcept;

  VirtualArena(const VirtualArena &) = delete;
  VirtualArena &operator=(const VirtualArena &) = delete;

  [[nodiscard]] MemoryStatus reserve(std::uint64_t bytes) noexcept;
  [[nodiscard]] MemoryStatus commit(std::uint64_t offset, std::uint64_t bytes) noexcept;
  [[nodiscard]] MemoryStatus decommit(std::uint64_t offset, std::uint64_t bytes) noexcept;
  void release() noexcept;

  [[nodiscard]] void *data() const noexcept;
  [[nodiscard]] std::uint64_t reservedBytes() const noexcept;
  [[nodiscard]] std::uint64_t committedBytes() const noexcept;
  [[nodiscard]] std::uint64_t pageSize() const noexcept;
  [[nodiscard]] bool contains(const void *pointer) const noexcept;
  [[nodiscard]] bool committed(const void *pointer) const noexcept;

  class Impl;

private:
  std::unique_ptr<Impl> impl_;
};

struct HeapConfig final {
  std::uint64_t reserve_bytes = 64U * 1024U * 1024U;
  std::uint64_t heap_limit_bytes = 64U * 1024U * 1024U;
  std::uint64_t minimum_trigger_bytes = 64U * 1024U;
  std::uint32_t gc_percent = 100;
  bool automatic_collections = true;
  bool incremental_collections = false;
  // Zero commits exactly the pages required by each allocation. Production
  // runtimes may amortize VM protection changes with a page-aligned window.
  std::uint64_t commit_granule_bytes = 0;
  // Diagnostic-only timing adds a clock read around each allocation assist.
  // Keep it disabled on production heaps so observation cannot tax mutators.
  bool measure_assist_time = false;
};

struct GCStats final {
  std::uint64_t allocation_count = 0;
  std::uint64_t allocated_bytes = 0;
  std::uint64_t live_objects = 0;
  std::uint64_t live_bytes = 0;
  std::uint64_t peak_live_bytes = 0;
  std::uint64_t collections = 0;
  std::uint64_t concurrent_cycles = 0;
  std::uint64_t reclaimed_objects = 0;
  std::uint64_t reclaimed_bytes = 0;
  std::uint64_t scanned_objects = 0;
  std::uint64_t barrier_shades = 0;
  std::uint64_t assist_steps = 0;
  std::uint64_t assist_time_ns = 0;
  std::uint64_t finalizers_queued = 0;
  std::uint64_t finalizers_run = 0;
  std::uint64_t weak_slots_cleared = 0;
  std::uint64_t scavenged_bytes = 0;
  std::uint64_t committed_bytes = 0;
  std::uint64_t root_slots = 0;
  std::uint64_t frame_roots = 0;
  std::uint64_t trigger_bytes = 0;
};

using FinalizerFunction = void (*)(void *object, void *context) noexcept;
using AllocationInitializerFunction = bool (*)(void *object, void *context) noexcept;

class Heap;

// One small-object allocation cache owned by a Scheduler P. Its inline probe
// exposes the runtime-private state layout to providers, but only Heap may
// attach spans or coordinate a cache with collection. A cache must never be
// used concurrently by two mutators.
class PointerFreeAllocationCache final {
public:
  PointerFreeAllocationCache();
  ~PointerFreeAllocationCache();
  PointerFreeAllocationCache(PointerFreeAllocationCache &&) noexcept;
  PointerFreeAllocationCache &operator=(PointerFreeAllocationCache &&) noexcept;

  PointerFreeAllocationCache(const PointerFreeAllocationCache &) = delete;
  PointerFreeAllocationCache &operator=(const PointerFreeAllocationCache &) = delete;

  class Impl final {
  public:
    // Preserve Lions' existing power-of-two classes through 2 KiB, then use
    // the same dense 2-32 KiB class boundaries as Go 1.24.6. This avoids
    // page-rounding a just-over-4-KiB object to 8 KiB while keeping the cache
    // policy derived from allocation shape rather than a language operation.
    static constexpr std::array<std::uint64_t, 37> kSizeClasses = {
        16,    32,    64,    128,   256,   512,   1024,  2048,  2304,  2688,  3072,  3200,  3456,
        4096,  4864,  5376,  6144,  6528,  6784,  6912,  8192,  9472,  9728,  10240, 10880, 12288,
        13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264, 28672, 32768,
    };
    static constexpr std::size_t kSizeClassCount = kSizeClasses.size();

    struct Entry final {
      std::uintptr_t begin = 0;
      std::uint64_t logical_bytes = 0;
      std::uint64_t physical_bytes = 0;
      std::uint64_t element_alignment = 0;
      std::uint64_t capacity = 0;
      std::uint64_t used = 0;
      std::uint64_t published = 0;
      std::size_t run_index = 0;
      FinalizerFunction finalizer = nullptr;
      void *finalizer_context = nullptr;
      // Fresh monotonic spans come from zero-filled virtual memory. A failed
      // initializer may dirty the current unpublished slot; successful
      // publication advances to another untouched slot.
      bool next_slot_zeroed = false;
    };

    std::atomic<Heap *> owner{nullptr};
    std::atomic<const void *> runtime_identity{nullptr};
    std::atomic<bool> active{false};
    std::atomic<bool> *pause_flag = nullptr;
    std::uint32_t lease_remaining = 0;
    std::array<Entry, kSizeClassCount> entries;
  };

  // A P-local slot remains invisible to Heap observers until publish(). A
  // dropped reservation releases the current mutator lease and leaves the
  // slot available for a later construction attempt. As with an allocation
  // initializer, code between reserve and publish must not re-enter this
  // cache and must release any partially constructed resources on failure.
  class Reservation final {
  public:
    Reservation() = default;
    ~Reservation() { cancel(); }

    Reservation(const Reservation &) = delete;
    Reservation &operator=(const Reservation &) = delete;

    [[nodiscard]] void *storage() const noexcept { return storage_; }

    __attribute__((always_inline)) void publish() noexcept {
      if (cache_ == nullptr)
        return;
      entry_->next_slot_zeroed = true;
      ++entry_->used;
      if (--impl_->lease_remaining == 0) {
        impl_->active.store(false, std::memory_order_seq_cst);
        PointerFreeAllocationCache::active_impl_ = nullptr;
      }
      cache_ = nullptr;
      impl_ = nullptr;
      entry_ = nullptr;
      storage_ = nullptr;
    }

    __attribute__((always_inline)) void cancel() noexcept {
      if (cache_ == nullptr)
        return;
      entry_->next_slot_zeroed = false;
      cache_->releaseMutatorLease();
      cache_ = nullptr;
      impl_ = nullptr;
      entry_ = nullptr;
      storage_ = nullptr;
    }

  private:
    friend class PointerFreeAllocationCache;
    PointerFreeAllocationCache *cache_ = nullptr;
    Impl *impl_ = nullptr;
    Impl::Entry *entry_ = nullptr;
    void *storage_ = nullptr;
  };

  // Reserves one matching slot without imposing an indirect initializer call
  // on callers whose object construction is already statically known. The
  // reservation provides the same publish-or-rollback boundary as
  // tryAllocateInitialized().
  [[nodiscard]] __attribute__((always_inline)) MemoryStatus tryReserveInitialized(
      const void *runtime_identity, std::uintptr_t element_size, std::uintptr_t element_alignment,
      std::uintptr_t count, FinalizerFunction finalizer, void *finalizer_context,
      Reservation &reservation) noexcept {
    reservation.cancel();
    if (impl_ == nullptr)
      return MemoryStatus::SafepointRequired;
    if (element_size == 0 || count == 0 || element_alignment == 0 ||
        impl_->runtime_identity.load(std::memory_order_acquire) != runtime_identity ||
        impl_->pause_flag == nullptr) {
      releaseMutatorLease();
      return MemoryStatus::SafepointRequired;
    }
    if (count > UINTPTR_MAX / element_size) {
      releaseMutatorLease();
      return MemoryStatus::SafepointRequired;
    }
    const std::uint64_t logical_bytes = element_size * count;
    std::size_t size_class = 0;
    while (size_class < Impl::kSizeClasses.size() &&
           Impl::kSizeClasses[size_class] < logical_bytes) {
      ++size_class;
    }
    if (size_class == Impl::kSizeClasses.size()) {
      releaseMutatorLease();
      return MemoryStatus::SafepointRequired;
    }
    const std::uint64_t physical_bytes = Impl::kSizeClasses[size_class];
    if (element_alignment > physical_bytes) {
      releaseMutatorLease();
      return MemoryStatus::SafepointRequired;
    }

    if (impl_->lease_remaining == 0) {
      if (active_impl_ != nullptr && active_impl_ != impl_.get()) {
        active_impl_->lease_remaining = 0;
        active_impl_->active.store(false, std::memory_order_seq_cst);
        active_impl_ = nullptr;
      }
      if (impl_->pause_flag->load(std::memory_order_seq_cst))
        return MemoryStatus::SafepointRequired;
      impl_->active.store(true, std::memory_order_seq_cst);
      if (impl_->pause_flag->load(std::memory_order_seq_cst)) {
        impl_->active.store(false, std::memory_order_seq_cst);
        return MemoryStatus::SafepointRequired;
      }
      impl_->lease_remaining = 256;
      active_impl_ = impl_.get();
    }
    Impl::Entry &entry = impl_->entries[size_class];
    if (entry.logical_bytes != logical_bytes || entry.physical_bytes != physical_bytes ||
        entry.element_alignment != element_alignment || entry.finalizer != finalizer ||
        entry.finalizer_context != finalizer_context || entry.used >= entry.capacity) {
      releaseMutatorLease();
      return MemoryStatus::SafepointRequired;
    }
    reservation.cache_ = this;
    reservation.impl_ = impl_.get();
    reservation.entry_ = &entry;
    reservation.storage_ =
        reinterpret_cast<void *>(entry.begin + entry.used * entry.physical_bytes);
    return MemoryStatus::Ok;
  }

  // Allocation-free cache probe intended to inline into narrow Runtime ABI
  // providers. SafepointRequired is a cache miss, not a language failure.
  [[nodiscard]] __attribute__((always_inline)) MemoryStatus tryAllocateInitialized(
      const void *runtime_identity, std::uintptr_t element_size, std::uintptr_t element_alignment,
      std::uintptr_t count, AllocationInitializerFunction initializer, void *initializer_context,
      FinalizerFunction finalizer, void *finalizer_context, void *&result) noexcept {
    result = nullptr;
    if (initializer == nullptr)
      return MemoryStatus::SafepointRequired;
    Reservation reservation;
    const MemoryStatus reserved =
        tryReserveInitialized(runtime_identity, element_size, element_alignment, count, finalizer,
                              finalizer_context, reservation);
    if (reserved != MemoryStatus::Ok)
      return reserved;
    void *storage = reservation.storage();
    if (!initializer(storage, initializer_context))
      return MemoryStatus::AllocationFailure;
    result = storage;
    reservation.publish();
    return MemoryStatus::Ok;
  }

  // Publishes a zero-valued object directly from an untouched monotonic span.
  // Only a slot dirtied by a cancelled initializer needs clearing; the usual
  // path avoids a redundant memset over VM-provided zero pages.
  [[nodiscard]] __attribute__((always_inline)) MemoryStatus tryAllocateZeroed(
      const void *runtime_identity, std::uintptr_t element_size, std::uintptr_t element_alignment,
      std::uintptr_t count, void *&result) noexcept {
    result = nullptr;
    Reservation reservation;
    const MemoryStatus reserved = tryReserveInitialized(
        runtime_identity, element_size, element_alignment, count, nullptr, nullptr, reservation);
    if (reserved != MemoryStatus::Ok)
      return reserved;
    if (!reservation.entry_->next_slot_zeroed)
      std::memset(reservation.storage_, 0, element_size * count);
    result = reservation.storage_;
    reservation.publish();
    return MemoryStatus::Ok;
  }

private:
  friend class Heap;
  friend class Runtime;
  friend class Scheduler;
  void releaseMutatorLease() noexcept;
  static void releaseCurrentThreadLease() noexcept;
  inline static thread_local Impl *active_impl_ = nullptr;
  std::shared_ptr<Impl> impl_;
};

class Heap final {
public:
  explicit Heap(HeapConfig config = {});
  ~Heap();

  Heap(const Heap &) = delete;
  Heap &operator=(const Heap &) = delete;

  [[nodiscard]] MemoryStatus status() const noexcept;
  [[nodiscard]] std::string lastError() const;
  [[nodiscard]] GCStats stats() const noexcept;
  [[nodiscard]] GCPhase phase() const noexcept;
  [[nodiscard]] std::uint64_t objectCount() const noexcept;
  // The arena reservation is fixed for the lifetime of a Heap. This cheap,
  // lock-free containment test lets external native metadata avoid publishing
  // roots for image/stack pointers while retaining the precise root path for
  // every pointer that can designate managed storage.
  [[nodiscard]] bool containsReservedAddress(const void *pointer) const noexcept;
  [[nodiscard]] AddressClass classify(const void *pointer) const noexcept;
  [[nodiscard]] ObjectColor color(const void *pointer) const noexcept;

  void setHeapLimit(std::uint64_t bytes) noexcept;
  void setGCPercent(std::uint32_t percent) noexcept;
  [[nodiscard]] MemoryStatus allocate(const abi::TypeDescriptor &type, std::uintptr_t count,
                                      void *&result) noexcept;
  // Publishes a fully initialized finalizable object in one heap transaction.
  // The initializer runs while the heap lock is held, must not re-enter this
  // heap, and must leave no live resources behind when it returns false.
  [[nodiscard]] MemoryStatus
  allocateInitialized(const abi::TypeDescriptor &type, std::uintptr_t count,
                      AllocationInitializerFunction initializer, void *initializer_context,
                      FinalizerFunction finalizer, void *finalizer_context, void *&result) noexcept;
  // Narrow entry for a statically proven pointer-free shape whose initializer
  // writes every language-visible byte before publication. This keeps normal
  // heap accounting, collection, finalization, and rollback semantics while
  // avoiding descriptor/bitmap validation and redundant zero initialization.
  [[nodiscard]] MemoryStatus
  allocatePointerFreeInitialized(std::uintptr_t element_size, std::uintptr_t element_alignment,
                                 std::uintptr_t count, AllocationInitializerFunction initializer,
                                 void *initializer_context, FinalizerFunction finalizer,
                                 void *finalizer_context, void *&result) noexcept;
  // Per-P counterpart. Refill reserves and publishes a bounded size-class
  // span under Heap ownership; the owning P initializes subsequent slots
  // without central lock traffic. Heap observation/collection drains every
  // attached cache before inspecting object metadata.
  [[nodiscard]] MemoryStatus
  allocatePointerFreeInitialized(PointerFreeAllocationCache &cache, std::uintptr_t element_size,
                                 std::uintptr_t element_alignment, std::uintptr_t count,
                                 AllocationInitializerFunction initializer,
                                 void *initializer_context, FinalizerFunction finalizer,
                                 void *finalizer_context, void *&result) noexcept;
  [[nodiscard]] MemoryStatus storePointer(void *owner, std::uintptr_t word_index,
                                          void *value) noexcept;
  [[nodiscard]] MemoryStatus typedCopy(const abi::TypeDescriptor &type, void *destination,
                                       const void *source) noexcept;
  // Copies a contiguous sequence with one heap transaction. During concurrent
  // marking every old/new pointer pair is shaded before the potentially
  // overlapping move, matching the scalar typed-copy barrier without taking
  // the heap lock once per element.
  [[nodiscard]] MemoryStatus typedCopyRange(const abi::TypeDescriptor &type, void *destination,
                                            const void *source, std::uintptr_t count) noexcept;
  [[nodiscard]] MemoryStatus zeroObject(const abi::TypeDescriptor &type,
                                        void *destination) noexcept;
  // Clears a contiguous typed sequence with one heap transaction and one
  // pre-write barrier scan.
  [[nodiscard]] MemoryStatus zeroRange(const abi::TypeDescriptor &type, void *destination,
                                       std::uintptr_t count) noexcept;

  [[nodiscard]] MemoryStatus collectStopTheWorld() noexcept;
  [[nodiscard]] MemoryStatus beginConcurrentMark() noexcept;
  [[nodiscard]] MemoryStatus markStep(std::uint64_t budget, std::uint64_t &processed) noexcept;
  [[nodiscard]] MemoryStatus finishConcurrentMark() noexcept;
  [[nodiscard]] MemoryStatus scavenge() noexcept;

  [[nodiscard]] MemoryStatus setFinalizer(void *object, FinalizerFunction function,
                                          void *context) noexcept;
  [[nodiscard]] MemoryStatus runFinalizers() noexcept;

  [[nodiscard]] MemoryStatus registerRootSlot(void **slot, std::uint64_t &token) noexcept;
  [[nodiscard]] MemoryStatus storeRootPointer(void **slot, void *value) noexcept;
  void unregisterRootSlot(std::uint64_t token) noexcept;
  [[nodiscard]] MemoryStatus registerWeakSlot(void **slot, std::uint64_t &token) noexcept;
  void unregisterWeakSlot(std::uint64_t token) noexcept;
  [[nodiscard]] MemoryStatus registerGlobalRoots(const abi::RootRange &range,
                                                 std::uint64_t &token) noexcept;
  void unregisterGlobalRoots(std::uint64_t token) noexcept;
  [[nodiscard]] MemoryStatus registerFrameRoots(const std::vector<void *> &roots,
                                                std::uint64_t &token) noexcept;
  void unregisterFrameRoots(std::uint64_t token) noexcept;

  [[nodiscard]] MemoryStatus registerStackRange(void *begin, std::uint64_t bytes,
                                                std::uint64_t &token) noexcept;
  [[nodiscard]] MemoryStatus updateStackRange(std::uint64_t token, void *begin,
                                              std::uint64_t bytes) noexcept;
  void unregisterStackRange(std::uint64_t token) noexcept;
  [[nodiscard]] MemoryStatus verifyNoHeapToStackPointers() const noexcept;

  [[nodiscard]] std::uint64_t safepointEpoch() const noexcept;
  // Publishes one safepoint and returns its epoch under the same heap lock.
  // Callers that need to store the epoch must not perform a second locked
  // query, since another mutator may publish an intervening safepoint.
  std::uint64_t noteSafepoint() noexcept;
  [[nodiscard]] MemoryStatus validateNativePointer(const void *pointer,
                                                   std::uint64_t observed_epoch) const noexcept;

  class Impl;

private:
  friend class Runtime;
  // A channel's delivery destination is live for the duration of this
  // transaction. Shade its pointer words without publishing temporary slots
  // to the heap root registry.
  [[nodiscard]] MemoryStatus writeChannelPayload(const abi::TypeDescriptor &type,
                                                 void *destination,
                                                 const void *source) noexcept;
  [[nodiscard]] MemoryStatus typedCopyRangeImpl(const abi::TypeDescriptor &type,
                                                void *destination, const void *source,
                                                std::uintptr_t count,
                                                bool channel_destination) noexcept;
  [[nodiscard]] MemoryStatus zeroRangeImpl(const abi::TypeDescriptor &type, void *destination,
                                           std::uintptr_t count,
                                           bool channel_destination) noexcept;
  [[nodiscard]] MemoryStatus
  allocateInitializedImpl(const abi::TypeDescriptor &type, std::uintptr_t count,
                          AllocationInitializerFunction initializer, void *initializer_context,
                          FinalizerFunction finalizer, void *finalizer_context,
                          bool validate_descriptor, bool zero_storage, void *&result) noexcept;
  std::unique_ptr<Impl> impl_;
};

class RootRegistration final {
public:
  RootRegistration(Heap &heap, void **slot) noexcept;
  ~RootRegistration();
  RootRegistration(const RootRegistration &) = delete;
  RootRegistration &operator=(const RootRegistration &) = delete;

  [[nodiscard]] MemoryStatus status() const noexcept { return status_; }

private:
  Heap *heap_ = nullptr;
  std::uint64_t token_ = 0;
  MemoryStatus status_ = MemoryStatus::InvalidArgument;
};

template <typename Value> class Root final {
public:
  explicit Root(Heap &heap, Value *value = nullptr) noexcept
      : value_(value), heap_(&heap), registration_(heap, reinterpret_cast<void **>(&value_)) {}

  Root(const Root &) = delete;
  Root &operator=(const Root &) = delete;

  [[nodiscard]] MemoryStatus status() const noexcept { return registration_.status(); }
  [[nodiscard]] Value *get() const noexcept { return value_; }
  [[nodiscard]] Value *operator->() const noexcept { return value_; }
  explicit operator bool() const noexcept { return value_ != nullptr; }
  [[nodiscard]] MemoryStatus reset(Value *value = nullptr) noexcept {
    if (registration_.status() != MemoryStatus::Ok) {
      return registration_.status();
    }
    return heap_->storeRootPointer(reinterpret_cast<void **>(&value_), value);
  }

private:
  Value *value_ = nullptr;
  Heap *heap_ = nullptr;
  RootRegistration registration_;
};

class WeakRegistration final {
public:
  WeakRegistration(Heap &heap, void **slot) noexcept;
  ~WeakRegistration();
  WeakRegistration(const WeakRegistration &) = delete;
  WeakRegistration &operator=(const WeakRegistration &) = delete;
  [[nodiscard]] MemoryStatus status() const noexcept { return status_; }

private:
  Heap *heap_ = nullptr;
  std::uint64_t token_ = 0;
  MemoryStatus status_ = MemoryStatus::InvalidArgument;
};

class HandleScope final {
public:
  explicit HandleScope(Heap &heap) noexcept;
  ~HandleScope();
  HandleScope(const HandleScope &) = delete;
  HandleScope &operator=(const HandleScope &) = delete;

  [[nodiscard]] std::uint64_t entryEpoch() const noexcept { return entry_epoch_; }

private:
  std::uint64_t entry_epoch_ = 0;
};

enum class LLVMLocationKind : std::uint8_t {
  Register = 1,
  Direct = 2,
  Indirect = 3,
  Constant = 4,
  ConstantIndex = 5,
};

struct LLVMLocation final {
  LLVMLocationKind kind = LLVMLocationKind::Constant;
  std::uint16_t size = 0;
  std::uint16_t dwarf_register = 0;
  std::int32_t offset_or_constant = 0;
};

struct LLVMLiveOut final {
  std::uint16_t dwarf_register = 0;
  std::uint8_t size = 0;
};

struct LLVMStackMapRecord final {
  std::uint64_t patchpoint_id = 0;
  std::uint32_t instruction_offset = 0;
  std::vector<LLVMLocation> locations;
  std::vector<LLVMLiveOut> live_outs;
  std::uint32_t function_index = 0;
};

struct LLVMStackMapFunction final {
  std::uint64_t address = 0;
  std::uint64_t stack_size = 0;
  std::uint64_t record_count = 0;
};

struct LLVMStackMap final {
  std::uint8_t version = 0;
  std::vector<LLVMStackMapFunction> functions;
  std::vector<std::uint64_t> constants;
  std::vector<LLVMStackMapRecord> records;
};

struct SemanticStackMap final {
  std::uint32_t version = 0;
  std::vector<gcabi::StackMapSite> sites;
  std::vector<gcabi::StackMapRoot> roots;
};

// Identifier-safe section names let ELF linkers publish these byte ranges as
// __start/__stop symbols.  The view owns no storage: its lifetime is the
// lifetime of the loaded executable image.
struct EmbeddedStackMapBytes final {
  const std::byte *physical = nullptr;
  std::size_t physical_size = 0;
  const std::byte *semantic = nullptr;
  std::size_t semantic_size = 0;
};

[[nodiscard]] MemoryStatus embeddedStackMapBytes(EmbeddedStackMapBytes &result,
                                                 std::string &error) noexcept;

[[nodiscard]] MemoryStatus parseLLVMStackMap(const std::byte *bytes, std::size_t size,
                                             LLVMStackMap &result, std::string &error) noexcept;
[[nodiscard]] MemoryStatus parseSemanticStackMap(const std::byte *bytes, std::size_t size,
                                                 SemanticStackMap &result,
                                                 std::string &error) noexcept;
[[nodiscard]] MemoryStatus correlateStackMaps(const LLVMStackMap &physical,
                                              const SemanticStackMap &semantic,
                                              std::uint64_t &differences,
                                              std::string &error) noexcept;

struct RegisterValue final {
  std::uint16_t dwarf_register = 0;
  std::uintptr_t value = 0;
};

struct MemoryImage final {
  std::uintptr_t address = 0;
  std::vector<std::byte> bytes;
};

struct FrameContext final {
  std::vector<RegisterValue> registers;
  std::vector<MemoryImage> memory;
};

struct ResolvedStackRoot final {
  std::uint32_t local_id = 0;
  std::uint32_t base_local_id = 0;
  void *value = nullptr;
  void *base = nullptr;
  gcabi::RootKind kind = gcabi::RootKind::Direct;
  std::uint8_t flags = gcabi::RootNone;
};

class StackWalker final {
public:
  [[nodiscard]] static MemoryStatus roots(const LLVMStackMap &physical,
                                          const SemanticStackMap &semantic,
                                          std::uint64_t patchpoint_id, const FrameContext &frame,
                                          std::vector<ResolvedStackRoot> &roots,
                                          std::string &error) noexcept;
};

enum class StackStrategy : std::uint8_t {
  Fixed,
  Reserved,
  Copying,
};

struct StackMetrics final {
  StackStrategy strategy = StackStrategy::Copying;
  std::uint64_t capacity = 0;
  std::uint64_t used = 0;
  std::uint64_t growth_count = 0;
  std::uint64_t copied_bytes = 0;
  std::uint64_t adjusted_stack_pointers = 0;
  std::uint64_t adjusted_external_pointers = 0;
};

class GrowingStack final {
public:
  using StorageReleaseFunction = void (*)(void *storage, void *context) noexcept;
  GrowingStack(Heap &heap, std::uint64_t initial_bytes, std::uint64_t maximum_bytes,
               StackStrategy strategy = StackStrategy::Copying);
  // Scheduler-owned initial blocks amortize native allocation while retaining
  // the same copying-growth semantics. The callback is invoked exactly once
  // when growth or destruction releases the external block.
  GrowingStack(Heap &heap, void *initial_storage, std::uint64_t initial_bytes,
               std::uint64_t maximum_bytes, StorageReleaseFunction release, void *release_context);
  ~GrowingStack();
  GrowingStack(const GrowingStack &) = delete;
  GrowingStack &operator=(const GrowingStack &) = delete;

  [[nodiscard]] MemoryStatus status() const noexcept;
  [[nodiscard]] MemoryStatus setUsed(std::uint64_t bytes) noexcept;
  [[nodiscard]] MemoryStatus grow(std::uint64_t required_bytes,
                                  const std::vector<std::uint64_t> &pointer_slot_offsets) noexcept;
  // Relocates the live suffix of a downward-growing native stack. Pointer-slot
  // offsets are relative to the old base; displacement receives new_top-old_top.
  [[nodiscard]] MemoryStatus growDownward(std::uint64_t required_bytes,
                                          const std::vector<std::uint64_t> &pointer_slot_offsets,
                                          std::intptr_t &displacement) noexcept;
  [[nodiscard]] MemoryStatus registerExternalPointer(void **slot, std::uint64_t &token) noexcept;
  void unregisterExternalPointer(std::uint64_t token) noexcept;
  // A finished goroutine may return an initial-size copying stack to its
  // Scheduler. Reuse is rejected while external stack addresses remain
  // registered, so ownership cannot move underneath a waiter or runtime root.
  [[nodiscard]] MemoryStatus prepareForReuse(std::uint64_t initial_bytes) noexcept;
  [[nodiscard]] void *at(std::uint64_t offset) const noexcept;
  [[nodiscard]] void *base() const noexcept;
  [[nodiscard]] StackMetrics metrics() const noexcept;

  class Impl;

private:
  std::unique_ptr<Impl> impl_;
};

enum class MutatorState : std::uint8_t {
  Running,
  Parked,
  Native,
  Dead,
};

enum class SafepointReason : std::uint8_t {
  Collection,
  StackGrowth,
  Preemption,
};

class SafepointCoordinator final {
public:
  SafepointCoordinator();
  ~SafepointCoordinator();
  SafepointCoordinator(const SafepointCoordinator &) = delete;
  SafepointCoordinator &operator=(const SafepointCoordinator &) = delete;

  [[nodiscard]] MemoryStatus registerMutator(std::uint64_t &token) noexcept;
  void unregisterMutator(std::uint64_t token) noexcept;
  [[nodiscard]] MemoryStatus request(SafepointReason reason) noexcept;
  [[nodiscard]] MemoryStatus poll(std::uint64_t token) noexcept;
  [[nodiscard]] MemoryStatus enterNative(std::uint64_t token, bool roots_published) noexcept;
  [[nodiscard]] MemoryStatus leaveNative(std::uint64_t token) noexcept;
  void resume() noexcept;
  [[nodiscard]] bool requested() const noexcept;
  [[nodiscard]] bool allStopped() const noexcept;
  [[nodiscard]] std::uint64_t epoch() const noexcept;

  class Impl;

private:
  std::unique_ptr<Impl> impl_;
};

} // namespace lions::runtime

#endif
