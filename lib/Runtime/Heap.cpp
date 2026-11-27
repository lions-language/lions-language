// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include "SliceMemory.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <exception>
#include <limits>
#include <linux/futex.h>
#include <map>
#include <mutex>
#include <new>
#include <optional>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace lions::runtime {
namespace {

// Heap operations are typically uncontended mutator-local transactions. Keep
// that common path in user space while preserving futex-backed blocking for
// concurrent allocators and collectors.
class HeapMutex final {
public:
  void lock() noexcept {
    std::uint32_t expected = 0;
    if (state_.compare_exchange_strong(expected, 1, std::memory_order_acquire,
                                       std::memory_order_relaxed))
      return;
    for (;;) {
      if (expected != 2)
        expected = state_.exchange(2, std::memory_order_acquire);
      if (expected == 0)
        return;
      static_cast<void>(::syscall(SYS_futex, &state_, FUTEX_WAIT_PRIVATE, 2, nullptr, nullptr, 0));
      expected = 0;
    }
  }

  void unlock() noexcept {
    if (state_.fetch_sub(1, std::memory_order_release) == 1)
      return;
    state_.store(0, std::memory_order_release);
    static_cast<void>(::syscall(SYS_futex, &state_, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0));
  }

  HeapMutex() = default;
  HeapMutex(const HeapMutex &) = delete;
  HeapMutex &operator=(const HeapMutex &) = delete;

private:
  std::atomic<std::uint32_t> state_{0};
};

std::uint64_t heapAlignUp(std::uint64_t value, std::uint64_t alignment) noexcept {
  // Every caller supplies a validated type alignment, VM page size, or commit
  // granule, all of which are powers of two. Use the mask form so the small
  // allocation path does not emit a hardware divide for a runtime alignment.
  const std::uint64_t remainder = value & (alignment - 1U);
  return remainder == 0 ? value : value + alignment - remainder;
}

bool heapMultiplyOverflows(std::uint64_t left, std::uint64_t right,
                           std::uint64_t &result) noexcept {
  if (left != 0 && right > std::numeric_limits<std::uint64_t>::max() / left) {
    return true;
  }
  result = left * right;
  return false;
}

bool heapPowerOfTwo(std::uint64_t value) noexcept {
  return value != 0 && (value & (value - 1U)) == 0;
}

std::uint64_t heapSizeClass(std::uint64_t logical, std::uint64_t page_size) noexcept {
  const std::uint64_t requested = std::max<std::uint64_t>(logical, 1);
  const auto &classes = PointerFreeAllocationCache::Impl::kSizeClasses;
  if (requested <= classes.back())
    return *std::lower_bound(classes.begin(), classes.end(), requested);
  return heapAlignUp(requested, page_size);
}

} // namespace

PointerFreeAllocationCache::PointerFreeAllocationCache() : impl_(std::make_shared<Impl>()) {}
PointerFreeAllocationCache::~PointerFreeAllocationCache() { releaseMutatorLease(); }
PointerFreeAllocationCache::PointerFreeAllocationCache(PointerFreeAllocationCache &&other) noexcept
    : impl_(std::move(other.impl_)) {}
PointerFreeAllocationCache &
PointerFreeAllocationCache::operator=(PointerFreeAllocationCache &&other) noexcept {
  if (this == &other)
    return *this;
  releaseMutatorLease();
  impl_ = std::move(other.impl_);
  return *this;
}
void PointerFreeAllocationCache::releaseMutatorLease() noexcept {
  if (impl_ == nullptr)
    return;
  impl_->lease_remaining = 0;
  impl_->active.store(false, std::memory_order_seq_cst);
  if (active_impl_ == impl_.get())
    active_impl_ = nullptr;
}
void PointerFreeAllocationCache::releaseCurrentThreadLease() noexcept {
  if (active_impl_ == nullptr)
    return;
  active_impl_->lease_remaining = 0;
  active_impl_->active.store(false, std::memory_order_seq_cst);
  active_impl_ = nullptr;
}

class Heap::Impl final {
public:
  struct PointerLayout final {
    static constexpr std::uint64_t kInlineWords = 64;

    std::uint64_t element_size = 0;
    std::uint64_t pointer_words = 0;
    std::uint64_t inline_bitmap = 0;
    std::unique_ptr<std::uint8_t[]> overflow_bitmap;

    [[nodiscard]] bool points(std::uint64_t word) const noexcept {
      if (word >= pointer_words)
        return false;
      if (pointer_words <= kInlineWords)
        return (inline_bitmap & (std::uint64_t{1} << word)) != 0;
      return overflow_bitmap[word] != 0;
    }
  };

  struct Object final {
    std::uint64_t logical_bytes = 0;
    // Pointer-free objects need no per-object type-layout payload. Pointer
    // shapes retain an owned snapshot, with up to 64 pointer words packed into
    // the layout itself instead of a second bitmap allocation.
    PointerLayout *pointer_layout = nullptr;
    // Finalizer callbacks are normally shared by every instance of a runtime
    // type. Keep the callback/context pair once in the heap and retain a small
    // descriptor ID here instead of repeating two native pointers per object.
    std::uint32_t finalizer_id = 0;
    ObjectColor color = ObjectColor::White;
    std::uint8_t finalizer_state = 0;

    static constexpr std::uint8_t kFinalizerQueued = 1U << 0U;
    static constexpr std::uint8_t kFinalizerRan = 1U << 1U;

    [[nodiscard]] bool finalizerQueued() const noexcept {
      return (finalizer_state & kFinalizerQueued) != 0;
    }

    [[nodiscard]] bool finalizerRan() const noexcept {
      return (finalizer_state & kFinalizerRan) != 0;
    }

    void resetFinalizerState() noexcept { finalizer_state = 0; }
    void setFinalizerQueued(bool queued) noexcept {
      if (queued)
        finalizer_state |= kFinalizerQueued;
      else
        finalizer_state &= static_cast<std::uint8_t>(~kFinalizerQueued);
    }
    void setFinalizerRan() noexcept { finalizer_state |= kFinalizerRan; }
  };

  struct FinalizerDescriptor final {
    FinalizerFunction function = nullptr;
    void *context = nullptr;
    std::uint32_t references = 0;
    std::uint32_t next_free = 0;
  };

  struct FreeSpan final {
    std::uint64_t offset = 0;
    std::uint64_t bytes = 0;
  };

  // Consecutive pointer-free objects with the same allocation shape need no
  // individual pointer-layout or mark metadata while the collector is idle.
  // Keep their exact identities as an arithmetic run and materialize normal
  // Object records before any operation needs per-object state.
  struct ObjectRun final {
    std::uintptr_t begin = 0;
    std::uint64_t logical_bytes = 0;
    std::uint64_t physical_bytes = 0;
    std::uint64_t count = 0;
    std::uint32_t finalizer_id = 0;
  };

  struct Slot final {
    std::uint64_t token = 0;
    void **slot = nullptr;
  };

  struct GlobalRoots final {
    std::uint64_t token = 0;
    abi::RootRange range;
  };

  struct FrameRoots final {
    std::uint64_t token = 0;
    std::vector<void *> roots;
  };

  struct StackRange final {
    std::uint64_t token = 0;
    std::uintptr_t begin = 0;
    std::uint64_t bytes = 0;
  };

  struct PendingFinalizer final {
    std::uintptr_t object = 0;
    FinalizerFunction function = nullptr;
    void *context = nullptr;
  };

  explicit Impl(HeapConfig value) : config(value) {
    // The flat object index is append-heavy between collections.  Reserve a
    // bounded amount derived from the first GC trigger so common small-object
    // bursts do not repeatedly move the complete metadata table.
    const std::uint64_t trigger_capacity = value.minimum_trigger_bytes / 64U;
    const std::uint64_t initial_capacity =
        std::min<std::uint64_t>(1024U, std::max<std::uint64_t>(16U, trigger_capacity));
    objects.reserve(static_cast<std::size_t>(initial_capacity));
    object_runs.reserve(16U);
  }

  ~Impl() {
    for (auto &record : objects)
      delete record.second.pointer_layout;
  }

  using ObjectRecord = std::pair<std::uintptr_t, Object>;
  using ObjectIterator = std::vector<ObjectRecord>::iterator;
  using ConstObjectIterator = std::vector<ObjectRecord>::const_iterator;

  [[nodiscard]] const FinalizerDescriptor *finalizer(std::uint32_t id) const noexcept {
    if (id == 0 || id > finalizers.size())
      return nullptr;
    const FinalizerDescriptor &descriptor = finalizers[id - 1U];
    return descriptor.references == 0 ? nullptr : &descriptor;
  }

  [[nodiscard]] bool finalizerMatches(std::uint32_t id, FinalizerFunction function,
                                      void *context) const noexcept {
    if (id == 0)
      return function == nullptr;
    const FinalizerDescriptor *descriptor = finalizer(id);
    return descriptor != nullptr && descriptor->function == function &&
           descriptor->context == context;
  }

  std::uint32_t retainFinalizer(FinalizerFunction function, void *context) {
    if (function == nullptr)
      return 0;
    if (finalizerMatches(last_finalizer_id, function, context)) {
      FinalizerDescriptor &descriptor = finalizers[last_finalizer_id - 1U];
      if (descriptor.references != std::numeric_limits<std::uint32_t>::max()) {
        ++descriptor.references;
        return last_finalizer_id;
      }
    }

    std::uint32_t id = 0;
    if (free_finalizer_head != 0) {
      id = free_finalizer_head;
      FinalizerDescriptor &descriptor = finalizers[id - 1U];
      free_finalizer_head = descriptor.next_free;
      descriptor = FinalizerDescriptor{function, context, 1U, 0U};
    } else {
      if (finalizers.size() >= std::numeric_limits<std::uint32_t>::max())
        throw std::bad_alloc();
      finalizers.push_back(FinalizerDescriptor{function, context, 1U, 0U});
      id = static_cast<std::uint32_t>(finalizers.size());
    }
    last_finalizer_id = id;
    return id;
  }

  void releaseFinalizer(std::uint32_t id) noexcept {
    if (id == 0 || id > finalizers.size())
      return;
    FinalizerDescriptor &descriptor = finalizers[id - 1U];
    if (descriptor.references == 0 || --descriptor.references != 0)
      return;
    descriptor.function = nullptr;
    descriptor.context = nullptr;
    descriptor.next_free = free_finalizer_head;
    free_finalizer_head = id;
    if (last_finalizer_id == id)
      last_finalizer_id = 0;
  }

  void flushAllocationCacheEntry(PointerFreeAllocationCache::Impl::Entry &entry,
                                 bool release_unused) noexcept {
    if (entry.capacity == 0)
      return;
    if (entry.run_index >= object_runs.size() || entry.used < entry.published ||
        entry.used > entry.capacity) {
      // This is runtime-private metadata. Continuing would let collection miss
      // published objects, so fail closed on an impossible invariant breach.
      std::terminate();
    }
    ObjectRun &run = object_runs[entry.run_index];
    if (run.begin != entry.begin || run.logical_bytes != entry.logical_bytes ||
        run.physical_bytes != entry.physical_bytes || run.count != entry.published ||
        !finalizerMatches(run.finalizer_id, entry.finalizer, entry.finalizer_context)) {
      std::terminate();
    }
    const std::uint64_t newly_published = entry.used - entry.published;
    run.count = entry.used;
    if (newly_published != 0) {
      const std::uint64_t bytes = newly_published * entry.logical_bytes;
      if (bytes > cached_reserved_bytes)
        std::terminate();
      cached_reserved_bytes -= bytes;
      stats.allocation_count += newly_published;
      stats.allocated_bytes += bytes;
      stats.live_objects += newly_published;
      stats.live_bytes += bytes;
      stats.peak_live_bytes = std::max(stats.peak_live_bytes, stats.live_bytes);
      entry.published = entry.used;
    }
    if (!release_unused)
      return;
    const std::uint64_t unused = entry.capacity - entry.used;
    const std::uint64_t unused_bytes = unused * entry.logical_bytes;
    if (unused_bytes > cached_reserved_bytes)
      std::terminate();
    cached_reserved_bytes -= unused_bytes;
    if (entry.used == 0) {
      releaseFinalizer(run.finalizer_id);
      run.finalizer_id = 0;
    }
    entry = {};
  }

  void flushAllocationCache(PointerFreeAllocationCache::Impl &cache, bool release_unused) noexcept {
    for (auto &entry : cache.entries)
      flushAllocationCacheEntry(entry, release_unused);
  }

  void pauseAllocationCaches(bool release_unused) noexcept {
    // The pause/active handshake is a two-party store-load protocol. Sequential
    // consistency guarantees that either the allocator observes the pause or
    // the observer sees and waits for the active allocation.
    PointerFreeAllocationCache::releaseCurrentThreadLease();
    allocation_caches_paused.store(true, std::memory_order_seq_cst);
    std::size_t retained = 0;
    for (std::size_t index = 0; index < allocation_caches.size(); ++index) {
      std::shared_ptr<PointerFreeAllocationCache::Impl> cache = allocation_caches[index].lock();
      if (cache == nullptr)
        continue;
      allocation_caches[retained++] = allocation_caches[index];
      if (cache->owner.load(std::memory_order_acquire) != heap_owner)
        continue;
      while (cache->active.load(std::memory_order_seq_cst))
        std::this_thread::yield();
      flushAllocationCache(*cache, release_unused);
    }
    allocation_caches.resize(retained);
  }

  void resumeAllocationCaches() noexcept {
    allocation_caches_paused.store(false, std::memory_order_seq_cst);
  }

  struct AllocationCachePause final {
    Impl &heap;
    bool active = true;
    explicit AllocationCachePause(Impl &owner, bool release_unused) noexcept : heap(owner) {
      heap.pauseAllocationCaches(release_unused);
    }
    void resume() noexcept {
      if (!active)
        return;
      heap.resumeAllocationCaches();
      active = false;
    }
    ~AllocationCachePause() { resume(); }
  };

  void materializeObjectRuns() {
    if (object_runs.empty())
      return;
    std::uint64_t run_objects = 0;
    for (const ObjectRun &run : object_runs) {
      if (run.count > std::numeric_limits<std::uint64_t>::max() - run_objects)
        throw std::bad_alloc();
      run_objects += run.count;
    }
    if (run_objects > std::numeric_limits<std::size_t>::max() - objects.size())
      throw std::bad_alloc();
    objects.reserve(objects.size() + static_cast<std::size_t>(run_objects));
    // Each compact run owns one descriptor reference. Aggregate every run for
    // a descriptor before changing any refcount so materialization remains one
    // transaction even when several spans share the same finalizer.
    for (const ObjectRun &run : object_runs) {
      if (run.finalizer_id == 0)
        continue;
      if (run.finalizer_id > finalizers.size())
        throw std::bad_alloc();
      if (finalizers[run.finalizer_id - 1U].references == 0)
        throw std::bad_alloc();
    }
    for (std::size_t index = 0; index < finalizers.size(); ++index) {
      FinalizerDescriptor &descriptor = finalizers[index];
      if (descriptor.references == 0)
        continue;
      std::uint64_t additional = 0;
      for (const ObjectRun &run : object_runs) {
        if (run.finalizer_id != index + 1U || run.count <= 1)
          continue;
        const std::uint64_t run_additional = run.count - 1U;
        if (run_additional > std::numeric_limits<std::uint32_t>::max() - additional)
          throw std::bad_alloc();
        additional += run_additional;
      }
      if (additional > std::numeric_limits<std::uint32_t>::max() - descriptor.references)
        throw std::bad_alloc();
      descriptor.references += static_cast<std::uint32_t>(additional);
    }
    for (const ObjectRun &run : object_runs) {
      for (std::uint64_t index = 0; index < run.count; ++index) {
        Object object;
        object.logical_bytes = run.logical_bytes;
        object.finalizer_id = run.finalizer_id;
        objects.emplace_back(run.begin + index * run.physical_bytes, std::move(object));
      }
    }
    object_runs.clear();
  }

  [[nodiscard]] MemoryStatus requireObjectRecords() noexcept {
    try {
      materializeObjectRuns();
      return MemoryStatus::Ok;
    } catch (const std::bad_alloc &) {
      return fail(MemoryStatus::AllocationFailure,
                  "native object-run materialization exhausted memory");
    }
  }

  [[nodiscard]] const ObjectRun *findObjectRun(std::uintptr_t address,
                                               std::uintptr_t &object_start) const noexcept {
    auto run = std::upper_bound(
        object_runs.begin(), object_runs.end(), address,
        [](std::uintptr_t candidate, const ObjectRun &entry) { return candidate < entry.begin; });
    if (run == object_runs.begin())
      return nullptr;
    --run;
    const std::uint64_t distance = address - run->begin;
    const std::uint64_t index = distance / run->physical_bytes;
    if (index >= run->count)
      return nullptr;
    const std::uint64_t within = distance - index * run->physical_bytes;
    if (within >= std::max<std::uint64_t>(1, run->logical_bytes))
      return nullptr;
    object_start = run->begin + index * run->physical_bytes;
    return &*run;
  }

  [[nodiscard]] bool objectIdentity(std::uintptr_t address,
                                    std::uintptr_t &object_start) const noexcept {
    const auto object = findObject(address);
    if (object != objects.end()) {
      object_start = object->first;
      return true;
    }
    return findObjectRun(address, object_start) != nullptr;
  }

  MemoryStatus fail(MemoryStatus value, std::string message) noexcept {
    status = value;
    try {
      error = std::move(message);
    } catch (...) {
      error.clear();
    }
    return value;
  }

  void succeed() noexcept {
    status = MemoryStatus::Ok;
    error.clear();
  }

  ObjectIterator lowerBoundObject(std::uintptr_t address) noexcept {
    return std::lower_bound(objects.begin(), objects.end(), address,
                            [](const ObjectRecord &object, std::uintptr_t candidate) {
                              return object.first < candidate;
                            });
  }

  ConstObjectIterator lowerBoundObject(std::uintptr_t address) const noexcept {
    return std::lower_bound(objects.begin(), objects.end(), address,
                            [](const ObjectRecord &object, std::uintptr_t candidate) {
                              return object.first < candidate;
                            });
  }

  ObjectIterator findObjectStart(std::uintptr_t address) noexcept {
    auto object = lowerBoundObject(address);
    return object != objects.end() && object->first == address ? object : objects.end();
  }

  ObjectIterator findObject(std::uintptr_t address) noexcept {
    auto object = std::upper_bound(objects.begin(), objects.end(), address,
                                   [](std::uintptr_t candidate, const ObjectRecord &entry) {
                                     return candidate < entry.first;
                                   });
    if (object == objects.begin()) {
      return objects.end();
    }
    --object;
    const std::uint64_t extent = std::max<std::uint64_t>(1, object->second.logical_bytes);
    return address >= object->first && address - object->first < extent ? object : objects.end();
  }

  ConstObjectIterator findObject(std::uintptr_t address) const noexcept {
    auto object = std::upper_bound(objects.begin(), objects.end(), address,
                                   [](std::uintptr_t candidate, const ObjectRecord &entry) {
                                     return candidate < entry.first;
                                   });
    if (object == objects.begin()) {
      return objects.end();
    }
    --object;
    const std::uint64_t extent = std::max<std::uint64_t>(1, object->second.logical_bytes);
    return address >= object->first && address - object->first < extent ? object : objects.end();
  }

  bool markPointer(std::uintptr_t address) {
    auto object = findObject(address);
    if (object == objects.end() || object->second.color != ObjectColor::White) {
      return false;
    }
    mark_queue.push_back(object->first);
    object->second.color = ObjectColor::Grey;
    return true;
  }

  void barrier(std::uintptr_t old_value, std::uintptr_t new_value) {
    if (phase != GCPhase::Marking) {
      return;
    }
    stats.barrier_shades += markPointer(old_value) ? 1U : 0U;
    stats.barrier_shades += markPointer(new_value) ? 1U : 0U;
  }

  bool registeredStrongSlot(void **slot) const noexcept {
    for (const Slot &root : root_slots) {
      if (root.slot == slot) {
        return true;
      }
    }
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(slot);
    for (const GlobalRoots &global : global_roots) {
      const std::uintptr_t begin = reinterpret_cast<std::uintptr_t>(global.range.begin);
      if (address < begin || address - begin >= global.range.bytes) {
        continue;
      }
      const std::uint64_t offset = address - begin;
      const std::uint64_t word = offset / sizeof(void *);
      if (offset % sizeof(void *) == 0 && word < global.range.pointer_bitmap_bytes &&
          global.range.pointer_bitmap[word] != 0) {
        return true;
      }
    }
    return false;
  }

  bool objectPointerSlot(const Object &object, std::uint64_t offset) const noexcept {
    const PointerLayout *layout = object.pointer_layout;
    if (offset > object.logical_bytes || sizeof(void *) > object.logical_bytes - offset ||
        layout == nullptr || layout->element_size == 0) {
      return false;
    }
    const std::uint64_t within_element = offset % layout->element_size;
    const std::uint64_t field_word = within_element / sizeof(void *);
    return within_element % sizeof(void *) == 0 && layout->points(field_word);
  }

  static bool rangesOverlap(std::uintptr_t left, std::uint64_t left_bytes, std::uintptr_t right,
                            std::uint64_t right_bytes) noexcept {
    return left <= right ? right - left < left_bytes : left - right < right_bytes;
  }

  bool inStackRange(std::uintptr_t address) const noexcept {
    const auto upper = stack_ranges.upper_bound(address);
    if (upper == stack_ranges.begin())
      return false;
    const StackRange &range = std::prev(upper)->second;
    return address >= range.begin && address - range.begin < range.bytes;
  }

  void markRoots() {
    for (const Slot &root : root_slots) {
      if (root.slot != nullptr && *root.slot != nullptr) {
        markPointer(reinterpret_cast<std::uintptr_t>(*root.slot));
      }
    }
    for (const GlobalRoots &global : global_roots) {
      const std::uint64_t words = global.range.bytes / sizeof(void *);
      auto *begin = static_cast<const std::byte *>(global.range.begin);
      for (std::uint64_t word = 0; word < words; ++word) {
        if (global.range.pointer_bitmap[word] == 0) {
          continue;
        }
        void *pointer = nullptr;
        std::memcpy(&pointer, begin + word * sizeof(void *), sizeof(pointer));
        markPointer(reinterpret_cast<std::uintptr_t>(pointer));
      }
    }
    for (const FrameRoots &frame : frame_roots) {
      for (void *root : frame.roots) {
        markPointer(reinterpret_cast<std::uintptr_t>(root));
      }
    }
  }

  void scan(std::uintptr_t address, Object &object) {
    const PointerLayout *layout = object.pointer_layout;
    if (layout != nullptr) {
      const auto *begin = reinterpret_cast<const std::byte *>(address);
      const std::uint64_t element_count = object.logical_bytes / layout->element_size;
      for (std::uint64_t element = 0; element < element_count; ++element) {
        for (std::uint64_t word = 0; word < layout->pointer_words; ++word) {
          if (!layout->points(word)) {
            continue;
          }
          const std::uint64_t offset = element * layout->element_size + word * sizeof(void *);
          if (offset > object.logical_bytes || sizeof(void *) > object.logical_bytes - offset) {
            continue;
          }
          void *pointer = nullptr;
          std::memcpy(&pointer, begin + offset, sizeof(pointer));
          markPointer(reinterpret_cast<std::uintptr_t>(pointer));
        }
      }
    }
    object.color = ObjectColor::Black;
    ++stats.scanned_objects;
  }

  std::uint64_t drainMarkQueue(std::uint64_t budget) {
    std::uint64_t processed = 0;
    while (!mark_queue.empty() && processed < budget) {
      const std::uintptr_t address = mark_queue.back();
      mark_queue.pop_back();
      auto object = findObjectStart(address);
      if (object != objects.end() && object->second.color == ObjectColor::Grey) {
        scan(object->first, object->second);
        ++processed;
      }
    }
    return processed;
  }

  void clearWeakSlots(std::uintptr_t begin, std::uint64_t bytes) noexcept {
    const std::uint64_t extent = std::max<std::uint64_t>(1, bytes);
    for (const Slot &weak : weak_slots) {
      if (weak.slot == nullptr || *weak.slot == nullptr) {
        continue;
      }
      const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(*weak.slot);
      if (address >= begin && address - begin < extent) {
        *weak.slot = nullptr;
        ++stats.weak_slots_cleared;
      }
    }
  }

  void coalesceFreeSpans() {
    std::sort(
        free_spans.begin(), free_spans.end(),
        [](const FreeSpan &left, const FreeSpan &right) { return left.offset < right.offset; });
    std::vector<FreeSpan> merged;
    for (const FreeSpan &span : free_spans) {
      if (!merged.empty() && merged.back().offset + merged.back().bytes == span.offset) {
        merged.back().bytes += span.bytes;
      } else {
        merged.push_back(span);
      }
    }
    free_spans = std::move(merged);
  }

  void prepareMark() {
    mark_queue.clear();
    for (auto &[address, object] : objects) {
      static_cast<void>(address);
      object.color = ObjectColor::White;
    }
    markRoots();
  }

  void abortMark() noexcept {
    mark_queue.clear();
    for (auto &[address, object] : objects) {
      static_cast<void>(address);
      object.color = ObjectColor::White;
    }
    phase = GCPhase::Idle;
  }

  void sweepMarked() {
    phase = GCPhase::Sweeping;
    // Reserve all worst-case bookkeeping before moving any record.  This keeps
    // a native allocation failure from leaving the sorted object index partly
    // compacted.
    free_spans.reserve(free_spans.size() + objects.size());
    pending_finalizers.reserve(pending_finalizers.size() + objects.size());
    std::size_t retained = 0;
    for (std::size_t index = 0; index < objects.size(); ++index) {
      ObjectRecord &record = objects[index];
      Object &metadata = record.second;
      bool keep = false;
      if (metadata.color != ObjectColor::White) {
        metadata.color = ObjectColor::White;
        keep = true;
      } else if (metadata.finalizerQueued()) {
        keep = true;
      } else if (metadata.finalizer_id != 0 && !metadata.finalizerRan()) {
        const FinalizerDescriptor *descriptor = finalizer(metadata.finalizer_id);
        if (descriptor == nullptr)
          throw std::bad_alloc();
        metadata.setFinalizerQueued(true);
        pending_finalizers.push_back(
            PendingFinalizer{record.first, descriptor->function, descriptor->context});
        ++stats.finalizers_queued;
        keep = true;
      } else {
        clearWeakSlots(record.first, metadata.logical_bytes);
        delete metadata.pointer_layout;
        metadata.pointer_layout = nullptr;
        releaseFinalizer(metadata.finalizer_id);
        metadata.finalizer_id = 0;
        const std::uint64_t offset = record.first - reinterpret_cast<std::uintptr_t>(arena.data());
        free_spans.push_back(
            FreeSpan{offset, heapSizeClass(metadata.logical_bytes, arena.pageSize())});
        ++stats.reclaimed_objects;
        stats.reclaimed_bytes += metadata.logical_bytes;
        stats.live_bytes -= metadata.logical_bytes;
      }
      if (keep) {
        if (retained != index)
          objects[retained] = std::move(record);
        ++retained;
      }
    }
    objects.resize(retained);
    coalesceFreeSpans();
    stats.live_objects = objects.size();
    ++stats.collections;
    const std::uint64_t proportional =
        stats.live_bytes + (stats.live_bytes * config.gc_percent) / 100U;
    stats.trigger_bytes = std::max(config.minimum_trigger_bytes, proportional);
    phase = GCPhase::Idle;
  }

  MemoryStatus collect() noexcept {
    if (phase != GCPhase::Idle) {
      return fail(MemoryStatus::PhaseViolation, "STW collection requires idle phase");
    }
    try {
      phase = GCPhase::Marking;
      prepareMark();
      static_cast<void>(drainMarkQueue(std::numeric_limits<std::uint64_t>::max()));
      sweepMarked();
      succeed();
      return MemoryStatus::Ok;
    } catch (const std::bad_alloc &) {
      abortMark();
      return fail(MemoryStatus::AllocationFailure,
                  "native metadata allocation failed during STW collection");
    }
  }

  HeapConfig config;
  VirtualArena arena;
  // reserve() fixes these arena properties for the lifetime of the Heap.
  // Cache them beside allocation state so the monotonic small-object path
  // does not repeatedly cross VirtualArena's pimpl getter boundary.
  std::byte *arena_base = nullptr;
  std::uint64_t arena_reserved_bytes = 0;
  std::uint64_t arena_page_size = 0;
  mutable HeapMutex mutex;
  MemoryStatus status = MemoryStatus::Ok;
  std::string error;
  GCPhase phase = GCPhase::Idle;
  GCStats stats;
  std::uint64_t bump = 0;
  std::uint64_t committed_bump = 0;
  std::uint64_t next_token = 1;
  std::uint64_t safepoint_epoch = 0;
  Heap *heap_owner = nullptr;
  std::atomic<bool> allocation_caches_paused{false};
  std::vector<std::weak_ptr<PointerFreeAllocationCache::Impl>> allocation_caches;
  // Logical bytes promised to unused per-P span slots. Heap-limit checks use
  // live + reserved, while public stats expose only initialized objects.
  std::uint64_t cached_reserved_bytes = 0;
  // Managed allocations normally advance monotonically through the arena.
  // A sorted flat index makes that path an amortized append and avoids one
  // native tree-node allocation per managed object. Reused free spans retain
  // address order through lower_bound insertion, so interior-pointer lookup
  // and deterministic sweep order keep their existing semantics.
  std::vector<ObjectRecord> objects;
  std::vector<ObjectRun> object_runs;
  // Descriptor slot zero means no finalizer. Freed nonzero slots form an
  // intrusive free list, so arbitrary per-object contexts remain bounded by
  // peak live demand without adding a second allocation to the sweep path.
  std::vector<FinalizerDescriptor> finalizers;
  std::uint32_t free_finalizer_head = 0;
  std::uint32_t last_finalizer_id = 0;
  std::vector<FreeSpan> free_spans;
  std::vector<std::uintptr_t> mark_queue;
  std::vector<Slot> root_slots;
  std::vector<Slot> weak_slots;
  std::vector<GlobalRoots> global_roots;
  std::vector<FrameRoots> frame_roots;
  // Native G stacks are disjoint intervals. Ordering by start makes both
  // overlap validation and teardown logarithmic; the old flat registry made
  // spawn/destruction quadratic in the number of live goroutines.
  std::map<std::uintptr_t, StackRange> stack_ranges;
  // Token IDs index this flat table. It avoids one additional hash node per
  // G stack while preserving stable opaque tokens across stack relocation.
  std::vector<std::uintptr_t> stack_range_addresses{0};
  std::vector<PendingFinalizer> pending_finalizers;
};

Heap::Heap(HeapConfig config) : impl_(std::make_unique<Impl>(config)) {
  impl_->heap_owner = this;
  if (config.reserve_bytes == 0 || config.heap_limit_bytes == 0 ||
      config.heap_limit_bytes > config.reserve_bytes || config.gc_percent > 100000U ||
      (config.commit_granule_bytes != 0 &&
       (!heapPowerOfTwo(config.commit_granule_bytes) ||
        config.commit_granule_bytes % impl_->arena.pageSize() != 0))) {
    static_cast<void>(impl_->fail(MemoryStatus::InvalidArgument,
                                  "heap reservation/limit/GC/commit configuration is invalid"));
    return;
  }
  const MemoryStatus reserved = impl_->arena.reserve(config.reserve_bytes);
  if (reserved != MemoryStatus::Ok) {
    static_cast<void>(impl_->fail(reserved, "virtual heap reservation failed"));
    return;
  }
  impl_->arena_base = static_cast<std::byte *>(impl_->arena.data());
  impl_->arena_reserved_bytes = impl_->arena.reservedBytes();
  impl_->arena_page_size = impl_->arena.pageSize();
  impl_->stats.trigger_bytes = config.minimum_trigger_bytes;
  impl_->succeed();
}

Heap::~Heap() {
  if (impl_ == nullptr)
    return;
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  impl_->pauseAllocationCaches(true);
  for (auto &weak : impl_->allocation_caches) {
    if (std::shared_ptr<PointerFreeAllocationCache::Impl> cache = weak.lock()) {
      cache->runtime_identity.store(nullptr, std::memory_order_release);
      cache->pause_flag = nullptr;
      cache->owner.store(nullptr, std::memory_order_release);
    }
  }
  impl_->allocation_caches.clear();
}

MemoryStatus Heap::status() const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  return impl_->status;
}

std::string Heap::lastError() const {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  return impl_->error;
}

GCStats Heap::stats() const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, false);
  GCStats result = impl_->stats;
  result.committed_bytes = impl_->arena.committedBytes();
  result.root_slots = impl_->root_slots.size() + impl_->global_roots.size();
  result.frame_roots = 0;
  for (const Impl::FrameRoots &frame : impl_->frame_roots) {
    result.frame_roots += frame.roots.size();
  }
  return result;
}

GCPhase Heap::phase() const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  return impl_->phase;
}

std::uint64_t Heap::objectCount() const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, false);
  return impl_->stats.live_objects;
}

bool Heap::containsReservedAddress(const void *pointer) const noexcept {
  // arena_base/reservation are initialized once by Heap::Impl construction
  // and remain immutable until destruction, so readers need no heap lock.
  if (pointer == nullptr || impl_->arena_base == nullptr)
    return false;
  const auto address = reinterpret_cast<std::uintptr_t>(pointer);
  const auto begin = reinterpret_cast<std::uintptr_t>(impl_->arena_base);
  return address >= begin && address - begin < impl_->arena_reserved_bytes;
}

AddressClass Heap::classify(const void *pointer) const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, false);
  if (!impl_->arena.contains(pointer)) {
    return AddressClass::Outside;
  }
  const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(pointer);
  const auto object = impl_->findObject(address);
  if (object != impl_->objects.end()) {
    return object->first == address ? AddressClass::ObjectStart : AddressClass::ObjectInterior;
  }
  std::uintptr_t object_start = 0;
  if (impl_->findObjectRun(address, object_start) != nullptr)
    return object_start == address ? AddressClass::ObjectStart : AddressClass::ObjectInterior;
  return impl_->arena.committed(pointer) ? AddressClass::Committed : AddressClass::Reserved;
}

ObjectColor Heap::color(const void *pointer) const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, false);
  const auto object = impl_->findObject(reinterpret_cast<std::uintptr_t>(pointer));
  if (object != impl_->objects.end())
    return object->second.color;
  std::uintptr_t object_start = 0;
  static_cast<void>(impl_->findObjectRun(reinterpret_cast<std::uintptr_t>(pointer), object_start));
  return ObjectColor::White;
}

void Heap::setHeapLimit(std::uint64_t bytes) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  impl_->config.heap_limit_bytes = std::min(bytes, impl_->arena.reservedBytes());
}

void Heap::setGCPercent(std::uint32_t percent) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  impl_->config.gc_percent = percent;
  const std::uint64_t proportional =
      impl_->stats.live_bytes + (impl_->stats.live_bytes * percent) / 100U;
  impl_->stats.trigger_bytes = std::max(impl_->config.minimum_trigger_bytes, proportional);
}

MemoryStatus Heap::allocate(const abi::TypeDescriptor &type, std::uintptr_t count,
                            void *&result) noexcept {
  return allocateInitialized(type, count, nullptr, nullptr, nullptr, nullptr, result);
}

MemoryStatus Heap::allocateInitialized(const abi::TypeDescriptor &type, std::uintptr_t count,
                                       AllocationInitializerFunction initializer,
                                       void *initializer_context, FinalizerFunction finalizer,
                                       void *finalizer_context, void *&result) noexcept {
  return allocateInitializedImpl(type, count, initializer, initializer_context, finalizer,
                                 finalizer_context, true, true, result);
}

MemoryStatus Heap::allocatePointerFreeInitialized(
    std::uintptr_t element_size, std::uintptr_t element_alignment, std::uintptr_t count,
    AllocationInitializerFunction initializer, void *initializer_context,
    FinalizerFunction finalizer, void *finalizer_context, void *&result) noexcept {
  result = nullptr;
  if (element_size == 0 || element_alignment == 0 || !heapPowerOfTwo(element_alignment) ||
      element_alignment > std::numeric_limits<std::uint8_t>::max() || initializer == nullptr) {
    std::lock_guard<HeapMutex> lock(impl_->mutex);
    return impl_->fail(MemoryStatus::InvalidArgument,
                       "pointer-free initialized allocation has an invalid shape/initializer");
  }
  std::uint64_t logical_bytes = 0;
  if (heapMultiplyOverflows(element_size, static_cast<std::uint64_t>(count), logical_bytes)) {
    std::lock_guard<HeapMutex> lock(impl_->mutex);
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "pointer-free initialized allocation size overflows uint64");
  }
  // The monotonic idle path needs neither descriptor work, recycled-span
  // search, nor collection bookkeeping. It remains a normal published Heap
  // object; any active collector, automatic trigger, or recycled span falls
  // back to the complete transaction below.
  std::unique_lock<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  if (impl_->arena_base != nullptr && impl_->phase == GCPhase::Idle &&
      !impl_->config.automatic_collections && impl_->free_spans.empty()) {
    if (logical_bytes > impl_->config.heap_limit_bytes ||
        logical_bytes > impl_->config.heap_limit_bytes -
                            std::min(impl_->config.heap_limit_bytes, impl_->stats.live_bytes)) {
      return impl_->fail(MemoryStatus::HeapLimit,
                         "managed allocation exceeds the logical heap limit");
    }
    const std::uint64_t physical_bytes = heapSizeClass(logical_bytes, impl_->arena_page_size);
    const std::uint64_t alignment = std::max<std::uint64_t>(16, element_alignment);
    const std::uint64_t offset = heapAlignUp(impl_->bump, alignment);
    if (offset > impl_->arena_reserved_bytes ||
        physical_bytes > impl_->arena_reserved_bytes - offset) {
      return impl_->fail(MemoryStatus::HeapLimit, "managed allocation has no physical arena span");
    }
    const std::uint64_t next_bump = offset + physical_bytes;
    std::uint64_t committed_bump = impl_->committed_bump;
    if (next_bump > committed_bump) {
      const std::uint64_t granule = impl_->config.commit_granule_bytes == 0
                                        ? impl_->arena_page_size
                                        : impl_->config.commit_granule_bytes;
      const std::uint64_t available = impl_->arena_reserved_bytes - next_bump;
      committed_bump =
          available < granule - 1U ? impl_->arena_reserved_bytes : heapAlignUp(next_bump, granule);
      const MemoryStatus committed =
          impl_->arena.commit(impl_->committed_bump, committed_bump - impl_->committed_bump);
      if (committed != MemoryStatus::Ok)
        return impl_->fail(committed, "managed span commit failed");
    }
    auto *storage = impl_->arena_base + offset;
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(storage);
    std::uint32_t finalizer_id = 0;
    bool extended_run = false;
    try {
      if (!impl_->object_runs.empty()) {
        Impl::ObjectRun &last = impl_->object_runs.back();
        const bool contiguous = last.count != std::numeric_limits<std::uint64_t>::max() &&
                                last.begin + last.count * last.physical_bytes == address;
        if (contiguous && last.logical_bytes == logical_bytes &&
            last.physical_bytes == physical_bytes &&
            impl_->finalizerMatches(last.finalizer_id, finalizer, finalizer_context)) {
          finalizer_id = last.finalizer_id;
          ++last.count;
          extended_run = true;
        }
      }
      if (!extended_run) {
        finalizer_id = impl_->retainFinalizer(finalizer, finalizer_context);
        impl_->object_runs.push_back(
            Impl::ObjectRun{address, logical_bytes, physical_bytes, 1U, finalizer_id});
      }
    } catch (const std::bad_alloc &) {
      if (!extended_run)
        impl_->releaseFinalizer(finalizer_id);
      return impl_->fail(MemoryStatus::AllocationFailure,
                         "native allocation metadata exhausted memory");
    }
    impl_->committed_bump = committed_bump;
    if (!initializer(storage, initializer_context)) {
      if (extended_run) {
        --impl_->object_runs.back().count;
      } else {
        impl_->object_runs.pop_back();
      }
      if (!extended_run)
        impl_->releaseFinalizer(finalizer_id);
      return impl_->fail(MemoryStatus::AllocationFailure,
                         "managed allocation initializer rejected storage");
    }
    impl_->bump = next_bump;
    ++impl_->stats.allocation_count;
    impl_->stats.allocated_bytes += logical_bytes;
    impl_->stats.live_bytes += logical_bytes;
    ++impl_->stats.live_objects;
    impl_->stats.peak_live_bytes = std::max(impl_->stats.peak_live_bytes, impl_->stats.live_bytes);
    result = storage;
    impl_->succeed();
    return MemoryStatus::Ok;
  }
  cache_pause.resume();
  lock.unlock();
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Uint;
  type.alignment = static_cast<std::uint8_t>(element_alignment);
  type.flags = abi::TypeRegularMemory;
  type.size = element_size;
  return allocateInitializedImpl(type, count, initializer, initializer_context, finalizer,
                                 finalizer_context, false, false, result);
}

MemoryStatus
Heap::allocatePointerFreeInitialized(PointerFreeAllocationCache &cache, std::uintptr_t element_size,
                                     std::uintptr_t element_alignment, std::uintptr_t count,
                                     AllocationInitializerFunction initializer,
                                     void *initializer_context, FinalizerFunction finalizer,
                                     void *finalizer_context, void *&result) noexcept {
  result = nullptr;
  if (cache.impl_ == nullptr || element_size == 0 || element_alignment == 0 ||
      !heapPowerOfTwo(element_alignment) ||
      element_alignment > std::numeric_limits<std::uint8_t>::max() || initializer == nullptr) {
    return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                          initializer_context, finalizer, finalizer_context,
                                          result);
  }
  std::uint64_t logical_bytes = 0;
  if (heapMultiplyOverflows(element_size, static_cast<std::uint64_t>(count), logical_bytes)) {
    return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                          initializer_context, finalizer, finalizer_context,
                                          result);
  }
  if (logical_bytes == 0 || impl_->arena_page_size == 0) {
    return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                          initializer_context, finalizer, finalizer_context,
                                          result);
  }
  const std::uint64_t physical_bytes = heapSizeClass(logical_bytes, impl_->arena_page_size);
  constexpr std::uint64_t kMaximumCachedPhysicalBytes =
      PointerFreeAllocationCache::Impl::kSizeClasses.back();
  if (physical_bytes > kMaximumCachedPhysicalBytes || element_alignment > physical_bytes) {
    return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                          initializer_context, finalizer, finalizer_context,
                                          result);
  }
  const auto &classes = PointerFreeAllocationCache::Impl::kSizeClasses;
  const auto selected_class = std::lower_bound(classes.begin(), classes.end(), physical_bytes);
  if (selected_class == classes.end() || *selected_class != physical_bytes) {
    return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                          initializer_context, finalizer, finalizer_context,
                                          result);
  }
  const std::size_t size_class = static_cast<std::size_t>(selected_class - classes.begin());

  auto try_allocate = [&]() noexcept -> MemoryStatus {
    PointerFreeAllocationCache::Impl &state = *cache.impl_;
    if (state.lease_remaining == 0) {
      PointerFreeAllocationCache::releaseCurrentThreadLease();
      if (impl_->allocation_caches_paused.load(std::memory_order_seq_cst))
        return MemoryStatus::SafepointRequired;
      state.active.store(true, std::memory_order_seq_cst);
      if (impl_->allocation_caches_paused.load(std::memory_order_seq_cst)) {
        state.active.store(false, std::memory_order_seq_cst);
        return MemoryStatus::SafepointRequired;
      }
      state.lease_remaining = 256;
      PointerFreeAllocationCache::active_impl_ = &state;
    }
    if (state.owner.load(std::memory_order_acquire) != this) {
      cache.releaseMutatorLease();
      return MemoryStatus::SafepointRequired;
    }
    PointerFreeAllocationCache::Impl::Entry &entry = state.entries[size_class];
    if (entry.logical_bytes != logical_bytes || entry.physical_bytes != physical_bytes ||
        entry.finalizer != finalizer || entry.finalizer_context != finalizer_context ||
        entry.used >= entry.capacity) {
      cache.releaseMutatorLease();
      return MemoryStatus::SafepointRequired;
    }
    auto *storage = reinterpret_cast<void *>(entry.begin + entry.used * entry.physical_bytes);
    if (!initializer(storage, initializer_context)) {
      entry.next_slot_zeroed = false;
      cache.releaseMutatorLease();
      return MemoryStatus::AllocationFailure;
    }
    entry.next_slot_zeroed = true;
    ++entry.used;
    result = storage;
    if (--state.lease_remaining == 0) {
      state.active.store(false, std::memory_order_seq_cst);
      PointerFreeAllocationCache::active_impl_ = nullptr;
    }
    return MemoryStatus::Ok;
  };

  if (const MemoryStatus cached = try_allocate(); cached == MemoryStatus::Ok)
    return MemoryStatus::Ok;
  else if (cached == MemoryStatus::AllocationFailure) {
    std::lock_guard<HeapMutex> lock(impl_->mutex);
    return impl_->fail(cached, "managed allocation initializer rejected cached storage");
  }

  std::unique_lock<HeapMutex> lock(impl_->mutex);
  PointerFreeAllocationCache::Impl &state = *cache.impl_;
  Heap *owner = state.owner.load(std::memory_order_acquire);
  if (owner != nullptr && owner != this) {
    lock.unlock();
    return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                          initializer_context, finalizer, finalizer_context,
                                          result);
  }
  if (impl_->arena_base == nullptr || impl_->phase != GCPhase::Idle ||
      impl_->config.automatic_collections || !impl_->free_spans.empty() ||
      impl_->allocation_caches_paused.load(std::memory_order_seq_cst)) {
    lock.unlock();
    return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                          initializer_context, finalizer, finalizer_context,
                                          result);
  }
  if (owner == nullptr) {
    try {
      impl_->allocation_caches.push_back(cache.impl_);
    } catch (const std::bad_alloc &) {
      return impl_->fail(MemoryStatus::AllocationFailure,
                         "per-P allocation cache registry exhausted native memory");
    }
    state.owner.store(this, std::memory_order_release);
    state.pause_flag = &impl_->allocation_caches_paused;
  }

  // The P no longer needs its previous span for this class. Preserve its
  // other size classes, publish this span's used slots, and return its unused
  // logical/finalizer reservation. The physical gap stays arena address space.
  impl_->flushAllocationCacheEntry(state.entries[size_class], true);
  const std::uint64_t accounted = impl_->stats.live_bytes + impl_->cached_reserved_bytes;
  if (logical_bytes > impl_->config.heap_limit_bytes ||
      accounted >= impl_->config.heap_limit_bytes ||
      logical_bytes > impl_->config.heap_limit_bytes - accounted) {
    return impl_->fail(MemoryStatus::HeapLimit,
                       "managed allocation exceeds the logical heap limit");
  }
  const std::uint64_t logical_slots = (impl_->config.heap_limit_bytes - accounted) / logical_bytes;
  const std::uint64_t offset =
      heapAlignUp(impl_->bump, std::max<std::uint64_t>(16U, element_alignment));
  if (offset > impl_->arena_reserved_bytes ||
      physical_bytes > impl_->arena_reserved_bytes - offset) {
    return impl_->fail(MemoryStatus::HeapLimit,
                       "managed allocation cache has no physical arena span");
  }
  const std::uint64_t physical_slots = (impl_->arena_reserved_bytes - offset) / physical_bytes;
  // Bound a size-class refill by both object count and physical footprint.
  // This is the same general shape as a page-span allocator: small objects
  // amortize the Heap transaction, while larger classes do not reserve an
  // excessive per-P window. The mutator lease remains independently bounded
  // at 256 allocations.
  constexpr std::uint64_t kRefillSlots = 256;
  constexpr std::uint64_t kRefillBytes = 64U * 1024U;
  const std::uint64_t footprint_slots = std::max<std::uint64_t>(1U, kRefillBytes / physical_bytes);
  const std::uint64_t slots =
      std::min({kRefillSlots, footprint_slots, logical_slots, physical_slots});
  if (slots == 0) {
    return impl_->fail(MemoryStatus::HeapLimit, "managed allocation cache has no available slot");
  }
  const std::uint64_t next_bump = offset + slots * physical_bytes;
  std::uint64_t committed_bump = impl_->committed_bump;
  if (next_bump > committed_bump) {
    const std::uint64_t granule = impl_->config.commit_granule_bytes == 0
                                      ? impl_->arena_page_size
                                      : impl_->config.commit_granule_bytes;
    const std::uint64_t available = impl_->arena_reserved_bytes - next_bump;
    committed_bump =
        available < granule - 1U ? impl_->arena_reserved_bytes : heapAlignUp(next_bump, granule);
    const MemoryStatus committed =
        impl_->arena.commit(impl_->committed_bump, committed_bump - impl_->committed_bump);
    if (committed != MemoryStatus::Ok)
      return impl_->fail(committed, "managed allocation cache span commit failed");
  }

  // VirtualArena::commit changes page protection but intentionally leaves
  // physical population lazy. Touch one byte per page before publishing the
  // span so later P-local allocations do not each inherit a minor-fault tail.
  // The initializer still owns every language-visible object byte.
  auto *const arena_bytes = reinterpret_cast<volatile std::uint8_t *>(impl_->arena_base);
  for (std::uint64_t touch = offset; touch < next_bump;) {
    arena_bytes[touch] = 0;
    if (next_bump - touch <= impl_->arena_page_size)
      break;
    touch += impl_->arena_page_size;
  }

  std::uint32_t finalizer_id = 0;
  try {
    finalizer_id = impl_->retainFinalizer(finalizer, finalizer_context);
    impl_->object_runs.push_back(
        Impl::ObjectRun{reinterpret_cast<std::uintptr_t>(impl_->arena_base + offset), logical_bytes,
                        physical_bytes, 0, finalizer_id});
  } catch (const std::bad_alloc &) {
    impl_->releaseFinalizer(finalizer_id);
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "per-P allocation span metadata exhausted native memory");
  }
  PointerFreeAllocationCache::Impl::Entry &entry = state.entries[size_class];
  entry.begin = reinterpret_cast<std::uintptr_t>(impl_->arena_base + offset);
  entry.logical_bytes = logical_bytes;
  entry.physical_bytes = physical_bytes;
  entry.element_alignment = element_alignment;
  entry.capacity = slots;
  entry.run_index = impl_->object_runs.size() - 1U;
  entry.finalizer = finalizer;
  entry.finalizer_context = finalizer_context;
  entry.next_slot_zeroed = true;
  impl_->bump = next_bump;
  impl_->committed_bump = committed_bump;
  impl_->cached_reserved_bytes += slots * logical_bytes;
  impl_->succeed();
  lock.unlock();

  const MemoryStatus cached = try_allocate();
  if (cached == MemoryStatus::Ok)
    return MemoryStatus::Ok;
  if (cached == MemoryStatus::AllocationFailure) {
    std::lock_guard<HeapMutex> failure_lock(impl_->mutex);
    return impl_->fail(cached, "managed allocation initializer rejected cached storage");
  }
  return allocatePointerFreeInitialized(element_size, element_alignment, count, initializer,
                                        initializer_context, finalizer, finalizer_context, result);
}

MemoryStatus Heap::allocateInitializedImpl(const abi::TypeDescriptor &type, std::uintptr_t count,
                                           AllocationInitializerFunction initializer,
                                           void *initializer_context, FinalizerFunction finalizer,
                                           void *finalizer_context, bool validate_descriptor,
                                           bool zero_storage, void *&result) noexcept {
  result = nullptr;
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  if (impl_->arena.data() == nullptr) {
    return impl_->status;
  }
  if (impl_->phase == GCPhase::Sweeping) {
    return impl_->fail(MemoryStatus::PhaseViolation, "allocation cannot race with sweeping");
  }
  if (const MemoryStatus materialized = impl_->requireObjectRecords();
      materialized != MemoryStatus::Ok) {
    return materialized;
  }
  bool concurrent_allocation = impl_->phase == GCPhase::Marking;
  if (validate_descriptor && type.abi_version != abi::object_abi_version) {
    return impl_->fail(MemoryStatus::VersionMismatch, "allocation descriptor is not object ABI v0");
  }
  if (validate_descriptor && (type.kind == abi::TypeKind::Invalid || type.alignment == 0 ||
                              !heapPowerOfTwo(type.alignment) || type.pointer_bytes > type.size)) {
    return impl_->fail(MemoryStatus::InvalidArgument,
                       "allocation descriptor has an invalid kind/alignment/shape");
  }
  const std::uint64_t pointer_words = (type.pointer_bytes + sizeof(void *) - 1U) / sizeof(void *);
  if (validate_descriptor && ((pointer_words != 0 && type.pointer_bitmap == nullptr) ||
                              type.pointer_bitmap_bytes < pointer_words)) {
    return impl_->fail(MemoryStatus::InvalidArgument,
                       "allocation descriptor has an incomplete pointer bitmap");
  }
  for (std::uint64_t word = 0; validate_descriptor && word < pointer_words; ++word) {
    if (type.pointer_bitmap[word] > 1U) {
      return impl_->fail(MemoryStatus::InvalidArgument,
                         "allocation descriptor pointer bitmap is not binary");
    }
  }
  std::uint64_t logical_bytes = 0;
  if (heapMultiplyOverflows(type.size, static_cast<std::uint64_t>(count), logical_bytes)) {
    return impl_->fail(MemoryStatus::AllocationFailure, "managed allocation size overflows uint64");
  }
  const bool trigger_reached =
      impl_->stats.live_bytes >= impl_->stats.trigger_bytes ||
      logical_bytes > impl_->stats.trigger_bytes -
                          std::min(impl_->stats.trigger_bytes, impl_->stats.live_bytes);
  if (!concurrent_allocation && impl_->config.automatic_collections && trigger_reached) {
    if (!impl_->config.incremental_collections) {
      if (const MemoryStatus collected = impl_->collect(); collected != MemoryStatus::Ok) {
        return collected;
      }
    } else {
      try {
        impl_->phase = GCPhase::Marking;
        impl_->prepareMark();
        ++impl_->stats.concurrent_cycles;
        concurrent_allocation = true;
      } catch (const std::bad_alloc &) {
        impl_->abortMark();
        return impl_->fail(MemoryStatus::AllocationFailure,
                           "automatic concurrent cycle could not snapshot roots");
      }
    }
  }
  if (concurrent_allocation) {
    try {
      if (impl_->config.measure_assist_time) {
        const auto assist_started = std::chrono::steady_clock::now();
        impl_->stats.assist_steps += impl_->drainMarkQueue(1);
        const auto assist_stopped = std::chrono::steady_clock::now();
        impl_->stats.assist_time_ns += static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(assist_stopped - assist_started)
                .count());
      } else {
        impl_->stats.assist_steps += impl_->drainMarkQueue(1);
      }
      if (impl_->config.automatic_collections && impl_->config.incremental_collections &&
          impl_->mark_queue.empty()) {
        impl_->sweepMarked();
        concurrent_allocation = false;
      }
    } catch (const std::bad_alloc &) {
      impl_->abortMark();
      return impl_->fail(MemoryStatus::AllocationFailure,
                         "allocation assist could not enqueue transitive mark work");
    }
  }
  if (logical_bytes > impl_->config.heap_limit_bytes ||
      logical_bytes > impl_->config.heap_limit_bytes -
                          std::min(impl_->config.heap_limit_bytes, impl_->stats.live_bytes)) {
    return impl_->fail(MemoryStatus::HeapLimit,
                       "managed allocation exceeds the logical heap limit");
  }

  const std::uint64_t physical_bytes = heapSizeClass(logical_bytes, impl_->arena.pageSize());
  const std::uint64_t alignment = std::max<std::uint64_t>(16, type.alignment);
  std::optional<std::uint64_t> selected_offset;
  std::size_t selected_span = impl_->free_spans.size();
  for (std::size_t index = 0; index < impl_->free_spans.size(); ++index) {
    const Impl::FreeSpan &span = impl_->free_spans[index];
    const std::uint64_t aligned = heapAlignUp(span.offset, alignment);
    if (aligned >= span.offset && aligned - span.offset <= span.bytes &&
        physical_bytes <= span.bytes - (aligned - span.offset)) {
      selected_offset = aligned;
      selected_span = index;
      break;
    }
  }
  const bool reuses_free_span = selected_offset.has_value();
  if (reuses_free_span) {
    const Impl::FreeSpan span = impl_->free_spans[selected_span];
    impl_->free_spans.erase(impl_->free_spans.begin() + static_cast<std::ptrdiff_t>(selected_span));
    if (*selected_offset != span.offset) {
      impl_->free_spans.push_back(Impl::FreeSpan{span.offset, *selected_offset - span.offset});
    }
    const std::uint64_t end = *selected_offset + physical_bytes;
    if (end != span.offset + span.bytes) {
      impl_->free_spans.push_back(Impl::FreeSpan{end, span.offset + span.bytes - end});
    }
  } else {
    const std::uint64_t aligned = heapAlignUp(impl_->bump, alignment);
    if (aligned > impl_->arena.reservedBytes() ||
        physical_bytes > impl_->arena.reservedBytes() - aligned) {
      return impl_->fail(MemoryStatus::HeapLimit, "managed allocation has no physical arena span");
    }
    selected_offset = aligned;
    impl_->bump = aligned + physical_bytes;
  }

  MemoryStatus committed = MemoryStatus::Ok;
  std::uint64_t committed_bump = impl_->committed_bump;
  if (reuses_free_span) {
    committed = impl_->arena.commit(*selected_offset, physical_bytes);
  } else if (impl_->bump > impl_->committed_bump) {
    const std::uint64_t granule = impl_->config.commit_granule_bytes == 0
                                      ? impl_->arena.pageSize()
                                      : impl_->config.commit_granule_bytes;
    const std::uint64_t available = impl_->arena.reservedBytes() - impl_->bump;
    committed_bump =
        available < granule - 1U ? impl_->arena.reservedBytes() : heapAlignUp(impl_->bump, granule);
    committed = impl_->arena.commit(impl_->committed_bump, committed_bump - impl_->committed_bump);
  }
  if (committed != MemoryStatus::Ok) {
    impl_->free_spans.push_back(Impl::FreeSpan{*selected_offset, physical_bytes});
    return impl_->fail(committed, "managed span commit failed");
  }
  impl_->committed_bump = committed_bump;
  auto *storage = static_cast<std::byte *>(impl_->arena.data()) + *selected_offset;
  if (zero_storage)
    std::memset(storage, 0, static_cast<std::size_t>(physical_bytes));

  Impl::Object object;
  object.logical_bytes = logical_bytes;
  object.color = concurrent_allocation ? ObjectColor::Black : ObjectColor::White;
  Impl::ObjectIterator inserted = impl_->objects.end();
  try {
    std::unique_ptr<Impl::PointerLayout> pointer_layout;
    if (pointer_words != 0) {
      pointer_layout = std::make_unique<Impl::PointerLayout>();
      pointer_layout->element_size = type.size;
      pointer_layout->pointer_words = pointer_words;
      if (pointer_words <= Impl::PointerLayout::kInlineWords) {
        for (std::uint64_t word = 0; word < pointer_words; ++word) {
          if (type.pointer_bitmap[word] != 0)
            pointer_layout->inline_bitmap |= std::uint64_t{1} << word;
        }
      } else {
        pointer_layout->overflow_bitmap =
            std::make_unique<std::uint8_t[]>(static_cast<std::size_t>(pointer_words));
        std::memcpy(pointer_layout->overflow_bitmap.get(), type.pointer_bitmap,
                    static_cast<std::size_t>(pointer_words));
      }
      object.pointer_layout = pointer_layout.get();
    }
    object.finalizer_id = impl_->retainFinalizer(finalizer, finalizer_context);
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(storage);
    // Bump allocations are strictly monotonic and dominate the mutator fast
    // path. Avoid a logarithmic search through all live-object metadata for
    // the usual append; only recycled spans can need an interior insertion.
    auto insertion = impl_->objects.end();
    if (!impl_->objects.empty() && address <= impl_->objects.back().first)
      insertion = impl_->lowerBoundObject(address);
    inserted = impl_->objects.emplace(insertion, address, std::move(object));
    static_cast<void>(pointer_layout.release());
  } catch (const std::bad_alloc &) {
    impl_->releaseFinalizer(object.finalizer_id);
    impl_->free_spans.push_back(Impl::FreeSpan{*selected_offset, physical_bytes});
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "native allocation metadata exhausted memory");
  }
  if (initializer != nullptr && !initializer(storage, initializer_context)) {
    delete inserted->second.pointer_layout;
    inserted->second.pointer_layout = nullptr;
    impl_->releaseFinalizer(inserted->second.finalizer_id);
    inserted->second.finalizer_id = 0;
    impl_->objects.erase(inserted);
    impl_->free_spans.push_back(Impl::FreeSpan{*selected_offset, physical_bytes});
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "managed allocation initializer rejected storage");
  }

  ++impl_->stats.allocation_count;
  impl_->stats.allocated_bytes += logical_bytes;
  impl_->stats.live_bytes += logical_bytes;
  ++impl_->stats.live_objects;
  impl_->stats.peak_live_bytes = std::max(impl_->stats.peak_live_bytes, impl_->stats.live_bytes);
  result = storage;
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::storePointer(void *owner, std::uintptr_t word_index, void *value) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  if (impl_->phase == GCPhase::Sweeping) {
    return impl_->fail(MemoryStatus::PhaseViolation, "pointer stores cannot race with sweeping");
  }
  if (owner == nullptr) {
    return impl_->fail(MemoryStatus::InvalidArgument, "pointer store owner is null");
  }
  if (const MemoryStatus materialized = impl_->requireObjectRecords();
      materialized != MemoryStatus::Ok) {
    return materialized;
  }
  auto object = impl_->findObject(reinterpret_cast<std::uintptr_t>(owner));
  if (object == impl_->objects.end()) {
    return impl_->fail(MemoryStatus::UnknownObject, "pointer store owner is not a managed object");
  }
  Impl::Object &metadata = object->second;
  const std::uint64_t owner_offset = reinterpret_cast<std::uintptr_t>(owner) - object->first;
  if (word_index > std::numeric_limits<std::uint64_t>::max() / sizeof(void *)) {
    return impl_->fail(MemoryStatus::InvalidPointer, "pointer store word offset overflows");
  }
  const std::uint64_t relative = word_index * sizeof(void *);
  if (relative > std::numeric_limits<std::uint64_t>::max() - owner_offset) {
    return impl_->fail(MemoryStatus::InvalidPointer, "pointer store byte offset overflows");
  }
  const std::uint64_t offset = owner_offset + relative;
  if (offset > metadata.logical_bytes || sizeof(void *) > metadata.logical_bytes - offset ||
      metadata.pointer_layout == nullptr) {
    return impl_->fail(MemoryStatus::InvalidPointer,
                       "pointer store lies outside the managed object");
  }
  if (!impl_->objectPointerSlot(metadata, offset)) {
    return impl_->fail(MemoryStatus::InvalidPointer,
                       "pointer store does not target a descriptor pointer word");
  }
  auto *slot = reinterpret_cast<std::byte *>(object->first) + offset;
  void *old_value = nullptr;
  std::memcpy(&old_value, slot, sizeof(old_value));
  try {
    impl_->barrier(reinterpret_cast<std::uintptr_t>(old_value),
                   reinterpret_cast<std::uintptr_t>(value));
  } catch (const std::bad_alloc &) {
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "write barrier could not enqueue a pointer target");
  }
  std::memcpy(slot, &value, sizeof(value));
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::typedCopy(const abi::TypeDescriptor &type, void *destination,
                             const void *source) noexcept {
  return typedCopyRange(type, destination, source, 1);
}

MemoryStatus Heap::typedCopyRange(const abi::TypeDescriptor &type, void *destination,
                                  const void *source, std::uintptr_t count) noexcept {
  return typedCopyRangeImpl(type, destination, source, count, false);
}

MemoryStatus Heap::writeChannelPayload(const abi::TypeDescriptor &type, void *destination,
                                       const void *source) noexcept {
  if (source == nullptr)
    return zeroRangeImpl(type, destination, 1, true);
  return typedCopyRangeImpl(type, destination, source, 1, true);
}

MemoryStatus Heap::typedCopyRangeImpl(const abi::TypeDescriptor &type, void *destination,
                                      const void *source, std::uintptr_t count,
                                      bool channel_destination) noexcept {
  if ((destination == nullptr || source == nullptr) && type.size != 0 && count != 0) {
    return MemoryStatus::InvalidArgument;
  }
  if (type.size != 0 && count > std::numeric_limits<std::uint64_t>::max() / type.size)
    return MemoryStatus::InvalidArgument;
  const std::uint64_t bytes = type.size * count;
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase == GCPhase::Sweeping) {
    return impl_->fail(MemoryStatus::PhaseViolation, "typed range copy cannot race with sweeping");
  }
  const std::uint64_t words = (type.pointer_bytes + sizeof(void *) - 1U) / sizeof(void *);
  if (type.pointer_bytes > type.size ||
      (words != 0 && (type.pointer_bitmap == nullptr || type.pointer_bitmap_bytes < words))) {
    return impl_->fail(MemoryStatus::InvalidArgument,
                       "typed range copy descriptor has an invalid pointer shape");
  }
  bool contains_pointers = false;
  for (std::uint64_t word = 0; word < words; ++word) {
    if (type.pointer_bitmap[word] > 1U) {
      return impl_->fail(MemoryStatus::InvalidArgument,
                         "typed range copy descriptor pointer bitmap is not binary");
    }
    contains_pointers |= type.pointer_bitmap[word] != 0;
  }
  if (bytes == 0 || (destination == source && !channel_destination)) {
    impl_->succeed();
    return MemoryStatus::Ok;
  }
  if (impl_->phase == GCPhase::Marking && contains_pointers) {
    const std::uintptr_t destination_address = reinterpret_cast<std::uintptr_t>(destination);
    auto object = impl_->findObject(destination_address);
    const bool managed_destination = object != impl_->objects.end();
    const std::uint64_t destination_offset =
        managed_destination ? destination_address - object->first : 0;
    if (managed_destination && (destination_offset > object->second.logical_bytes ||
                                bytes > object->second.logical_bytes - destination_offset)) {
      return impl_->fail(MemoryStatus::InvalidPointer,
                         "typed range copy destination exceeds its managed object");
    }
    try {
      for (std::uintptr_t index = 0; index < count; ++index) {
        const std::uint64_t element_offset = index * type.size;
        for (std::uint64_t word = 0; word < words; ++word) {
          if (type.pointer_bitmap[word] == 0)
            continue;
          const std::uint64_t field_offset = element_offset + word * sizeof(void *);
          if (managed_destination) {
            const std::uint64_t object_offset = destination_offset + field_offset;
            if (!impl_->objectPointerSlot(object->second, object_offset)) {
              return impl_->fail(
                  MemoryStatus::InvalidPointer,
                  "typed range copy pointer shape disagrees with managed destination");
            }
          } else if (!channel_destination) {
            auto **root_slot =
                reinterpret_cast<void **>(static_cast<std::byte *>(destination) + field_offset);
            if (!impl_->registeredStrongSlot(root_slot)) {
              return impl_->fail(
                  MemoryStatus::PhaseViolation,
                  "pointer-bearing typed range copy requires managed or registered root "
                  "destination while marking");
            }
          }
          void *old_value = nullptr;
          void *new_value = nullptr;
          std::memcpy(&old_value, static_cast<const std::byte *>(destination) + field_offset,
                      sizeof(old_value));
          std::memcpy(&new_value, static_cast<const std::byte *>(source) + field_offset,
                      sizeof(new_value));
          impl_->barrier(reinterpret_cast<std::uintptr_t>(old_value),
                         reinterpret_cast<std::uintptr_t>(new_value));
        }
      }
    } catch (const std::bad_alloc &) {
      return impl_->fail(MemoryStatus::AllocationFailure,
                         "bulk write barrier could not enqueue a pointer target");
    }
  }
  detail::moveSliceBytes(destination, source, static_cast<std::size_t>(bytes));
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::zeroObject(const abi::TypeDescriptor &type, void *destination) noexcept {
  return zeroRange(type, destination, 1);
}

MemoryStatus Heap::zeroRange(const abi::TypeDescriptor &type, void *destination,
                             std::uintptr_t count) noexcept {
  return zeroRangeImpl(type, destination, count, false);
}

MemoryStatus Heap::zeroRangeImpl(const abi::TypeDescriptor &type, void *destination,
                                 std::uintptr_t count, bool channel_destination) noexcept {
  if (destination == nullptr && type.size != 0 && count != 0) {
    return MemoryStatus::InvalidArgument;
  }
  if (type.size != 0 && count > std::numeric_limits<std::uint64_t>::max() / type.size)
    return MemoryStatus::InvalidArgument;
  const std::uint64_t bytes = type.size * count;
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase == GCPhase::Sweeping) {
    return impl_->fail(MemoryStatus::PhaseViolation, "typed range zero cannot race with sweeping");
  }
  const std::uint64_t words = (type.pointer_bytes + sizeof(void *) - 1U) / sizeof(void *);
  if (type.pointer_bytes > type.size ||
      (words != 0 && (type.pointer_bitmap == nullptr || type.pointer_bitmap_bytes < words))) {
    return impl_->fail(MemoryStatus::InvalidArgument,
                       "typed range zero descriptor has an invalid pointer shape");
  }
  bool contains_pointers = false;
  for (std::uint64_t word = 0; word < words; ++word) {
    if (type.pointer_bitmap[word] > 1U) {
      return impl_->fail(MemoryStatus::InvalidArgument,
                         "typed range zero descriptor pointer bitmap is not binary");
    }
    contains_pointers |= type.pointer_bitmap[word] != 0;
  }
  if (bytes == 0) {
    impl_->succeed();
    return MemoryStatus::Ok;
  }
  if (impl_->phase == GCPhase::Marking && contains_pointers) {
    const std::uintptr_t destination_address = reinterpret_cast<std::uintptr_t>(destination);
    auto object = impl_->findObject(destination_address);
    const bool managed_destination = object != impl_->objects.end();
    const std::uint64_t destination_offset =
        managed_destination ? destination_address - object->first : 0;
    if (managed_destination && (destination_offset > object->second.logical_bytes ||
                                bytes > object->second.logical_bytes - destination_offset)) {
      return impl_->fail(MemoryStatus::InvalidPointer,
                         "typed range zero destination exceeds its managed object");
    }
    try {
      for (std::uintptr_t index = 0; index < count; ++index) {
        const std::uint64_t element_offset = index * type.size;
        for (std::uint64_t word = 0; word < words; ++word) {
          if (type.pointer_bitmap[word] == 0)
            continue;
          const std::uint64_t field_offset = element_offset + word * sizeof(void *);
          if (managed_destination) {
            const std::uint64_t object_offset = destination_offset + field_offset;
            if (!impl_->objectPointerSlot(object->second, object_offset)) {
              return impl_->fail(
                  MemoryStatus::InvalidPointer,
                  "typed range zero pointer shape disagrees with managed destination");
            }
          } else if (!channel_destination) {
            auto **root_slot =
                reinterpret_cast<void **>(static_cast<std::byte *>(destination) + field_offset);
            if (!impl_->registeredStrongSlot(root_slot)) {
              return impl_->fail(
                  MemoryStatus::PhaseViolation,
                  "pointer-bearing typed range zero requires managed or registered root "
                  "destination while marking");
            }
          }
          void *old_value = nullptr;
          std::memcpy(&old_value, static_cast<const std::byte *>(destination) + field_offset,
                      sizeof(old_value));
          impl_->barrier(reinterpret_cast<std::uintptr_t>(old_value), 0);
        }
      }
    } catch (const std::bad_alloc &) {
      return impl_->fail(MemoryStatus::AllocationFailure,
                         "zeroing write barrier could not enqueue a pointer target");
    }
  }
  std::memset(destination, 0, static_cast<std::size_t>(bytes));
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::collectStopTheWorld() noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  if (const MemoryStatus materialized = impl_->requireObjectRecords();
      materialized != MemoryStatus::Ok) {
    return materialized;
  }
  return impl_->collect();
}

MemoryStatus Heap::beginConcurrentMark() noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  if (impl_->phase != GCPhase::Idle) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "concurrent mark can only begin from idle phase");
  }
  if (const MemoryStatus materialized = impl_->requireObjectRecords();
      materialized != MemoryStatus::Ok) {
    return materialized;
  }
  try {
    impl_->phase = GCPhase::Marking;
    impl_->prepareMark();
    ++impl_->stats.concurrent_cycles;
    impl_->succeed();
    return MemoryStatus::Ok;
  } catch (const std::bad_alloc &) {
    impl_->abortMark();
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "native metadata allocation failed while snapshotting concurrent roots");
  }
}

MemoryStatus Heap::markStep(std::uint64_t budget, std::uint64_t &processed) noexcept {
  processed = 0;
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase != GCPhase::Marking) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "incremental mark step requires marking phase");
  }
  if (budget == 0) {
    return impl_->fail(MemoryStatus::InvalidArgument,
                       "incremental mark step requires a positive object budget");
  }
  try {
    processed = impl_->drainMarkQueue(budget);
    impl_->succeed();
    return MemoryStatus::Ok;
  } catch (const std::bad_alloc &) {
    processed = 0;
    impl_->abortMark();
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "native metadata allocation failed during incremental mark");
  }
}

MemoryStatus Heap::finishConcurrentMark() noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase != GCPhase::Marking) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "concurrent mark completion requires marking phase");
  }
  if (!impl_->mark_queue.empty()) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "concurrent mark completion requires an empty grey queue");
  }
  try {
    impl_->sweepMarked();
    impl_->succeed();
    return MemoryStatus::Ok;
  } catch (const std::bad_alloc &) {
    impl_->abortMark();
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "native metadata allocation failed during concurrent sweep");
  }
}

MemoryStatus Heap::scavenge() noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  if (impl_->phase != GCPhase::Idle) {
    return impl_->fail(MemoryStatus::PhaseViolation, "page scavenging requires an idle collector");
  }
  const std::uint64_t page_size = impl_->arena.pageSize();
  auto *arena_begin = static_cast<std::byte *>(impl_->arena.data());
  for (const Impl::FreeSpan &span : impl_->free_spans) {
    const std::uint64_t first = heapAlignUp(span.offset, page_size);
    const std::uint64_t end = ((span.offset + span.bytes) / page_size) * page_size;
    std::uint64_t run_begin = 0;
    std::uint64_t run_bytes = 0;
    const auto flush = [&]() -> MemoryStatus {
      if (run_bytes == 0) {
        return MemoryStatus::Ok;
      }
      const MemoryStatus status = impl_->arena.decommit(run_begin, run_bytes);
      if (status != MemoryStatus::Ok) {
        return status;
      }
      impl_->stats.scavenged_bytes += run_bytes;
      run_bytes = 0;
      return MemoryStatus::Ok;
    };
    for (std::uint64_t offset = first; offset < end; offset += page_size) {
      if (impl_->arena.committed(arena_begin + offset)) {
        if (run_bytes == 0) {
          run_begin = offset;
        }
        run_bytes += page_size;
      } else if (const MemoryStatus status = flush(); status != MemoryStatus::Ok) {
        return impl_->fail(status, "page scavenger failed to decommit an empty span");
      }
    }
    if (const MemoryStatus status = flush(); status != MemoryStatus::Ok) {
      return impl_->fail(status, "page scavenger failed to decommit an empty span");
    }
  }
  const std::uint64_t unused_bump_begin = heapAlignUp(impl_->bump, page_size);
  if (unused_bump_begin < impl_->committed_bump) {
    const std::uint64_t unused_bump_bytes = impl_->committed_bump - unused_bump_begin;
    const MemoryStatus status = impl_->arena.decommit(unused_bump_begin, unused_bump_bytes);
    if (status != MemoryStatus::Ok)
      return impl_->fail(status, "page scavenger failed to decommit the unused bump window");
    impl_->stats.scavenged_bytes += unused_bump_bytes;
    impl_->committed_bump = unused_bump_begin;
  }
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::setFinalizer(void *object, FinalizerFunction function, void *context) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, true);
  if (impl_->phase == GCPhase::Sweeping) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "finalizer mutation cannot race with sweeping");
  }
  if (const MemoryStatus materialized = impl_->requireObjectRecords();
      materialized != MemoryStatus::Ok) {
    return materialized;
  }
  auto found = impl_->findObject(reinterpret_cast<std::uintptr_t>(object));
  if (found == impl_->objects.end() || found->first != reinterpret_cast<std::uintptr_t>(object)) {
    return impl_->fail(MemoryStatus::UnknownObject,
                       "finalizer target must be a managed object start");
  }
  // Allocations made during concurrent mark are born black.  Registering their
  // finalizer before publishing the object is safe because the current sweep
  // cannot reclaim them.  A white/grey object may still be selected by the
  // active cycle, so changing its finalization contract remains fail-closed.
  if (impl_->phase == GCPhase::Marking && found->second.color != ObjectColor::Black) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "finalizer mutation during marking requires a black object");
  }
  if (!impl_->finalizerMatches(found->second.finalizer_id, function, context)) {
    std::uint32_t finalizer_id = 0;
    try {
      finalizer_id = impl_->retainFinalizer(function, context);
    } catch (const std::bad_alloc &) {
      return impl_->fail(MemoryStatus::AllocationFailure,
                         "native finalizer metadata exhausted memory");
    }
    impl_->releaseFinalizer(found->second.finalizer_id);
    found->second.finalizer_id = finalizer_id;
  }
  found->second.resetFinalizerState();
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::runFinalizers() noexcept {
  std::vector<Impl::PendingFinalizer> pending;
  {
    std::lock_guard<HeapMutex> lock(impl_->mutex);
    if (impl_->phase != GCPhase::Idle) {
      return impl_->fail(MemoryStatus::PhaseViolation,
                         "finalizers can only run while the collector is idle");
    }
    pending.swap(impl_->pending_finalizers);
  }
  for (const Impl::PendingFinalizer &finalizer : pending) {
    if (finalizer.function != nullptr) {
      finalizer.function(reinterpret_cast<void *>(finalizer.object), finalizer.context);
    }
    std::lock_guard<HeapMutex> lock(impl_->mutex);
    auto object = impl_->findObjectStart(finalizer.object);
    if (object != impl_->objects.end()) {
      object->second.setFinalizerRan();
      object->second.setFinalizerQueued(false);
    }
    ++impl_->stats.finalizers_run;
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::registerRootSlot(void **slot, std::uint64_t &token) noexcept {
  token = 0;
  if (slot == nullptr) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase == GCPhase::Sweeping) {
    return impl_->fail(MemoryStatus::PhaseViolation, "root registration cannot race with sweeping");
  }
  try {
    token = impl_->next_token++;
    impl_->root_slots.push_back(Impl::Slot{token, slot});
    if (impl_->phase == GCPhase::Marking && *slot != nullptr) {
      impl_->stats.barrier_shades +=
          impl_->markPointer(reinterpret_cast<std::uintptr_t>(*slot)) ? 1U : 0U;
    }
  } catch (const std::bad_alloc &) {
    if (token != 0) {
      impl_->root_slots.erase(
          std::remove_if(impl_->root_slots.begin(), impl_->root_slots.end(),
                         [&](const Impl::Slot &root) { return root.token == token; }),
          impl_->root_slots.end());
    }
    token = 0;
    return impl_->fail(MemoryStatus::AllocationFailure, "native root registry exhausted memory");
  }
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::storeRootPointer(void **slot, void *value) noexcept {
  if (slot == nullptr) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase == GCPhase::Sweeping) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "strong root pointer store cannot race with sweeping");
  }
  if (!impl_->registeredStrongSlot(slot)) {
    return impl_->fail(MemoryStatus::RootViolation,
                       "strong root pointer store requires a registered root slot");
  }
  void *old_value = nullptr;
  std::memcpy(&old_value, slot, sizeof(old_value));
  try {
    impl_->barrier(reinterpret_cast<std::uintptr_t>(old_value),
                   reinterpret_cast<std::uintptr_t>(value));
  } catch (const std::bad_alloc &) {
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "root write barrier could not enqueue a pointer target");
  }
  std::memcpy(slot, &value, sizeof(value));
  impl_->succeed();
  return MemoryStatus::Ok;
}

void Heap::unregisterRootSlot(std::uint64_t token) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  impl_->root_slots.erase(
      std::remove_if(impl_->root_slots.begin(), impl_->root_slots.end(),
                     [&](const Impl::Slot &root) { return root.token == token; }),
      impl_->root_slots.end());
}

MemoryStatus Heap::registerWeakSlot(void **slot, std::uint64_t &token) noexcept {
  token = 0;
  if (slot == nullptr) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase != GCPhase::Idle) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "weak slot registration requires an idle collector");
  }
  try {
    token = impl_->next_token++;
    impl_->weak_slots.push_back(Impl::Slot{token, slot});
  } catch (const std::bad_alloc &) {
    token = 0;
    return impl_->fail(MemoryStatus::AllocationFailure, "weak root registry exhausted memory");
  }
  impl_->succeed();
  return MemoryStatus::Ok;
}

void Heap::unregisterWeakSlot(std::uint64_t token) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  impl_->weak_slots.erase(
      std::remove_if(impl_->weak_slots.begin(), impl_->weak_slots.end(),
                     [&](const Impl::Slot &weak) { return weak.token == token; }),
      impl_->weak_slots.end());
}

MemoryStatus Heap::registerGlobalRoots(const abi::RootRange &range, std::uint64_t &token) noexcept {
  token = 0;
  if (range.bytes % sizeof(void *) != 0 || (range.bytes != 0 && range.begin == nullptr)) {
    return MemoryStatus::InvalidArgument;
  }
  const std::uint64_t words = range.bytes / sizeof(void *);
  if (words != 0 && (range.pointer_bitmap == nullptr || range.pointer_bitmap_bytes < words)) {
    return MemoryStatus::InvalidArgument;
  }
  for (std::uint64_t word = 0; word < words; ++word) {
    if (range.pointer_bitmap[word] > 1U) {
      return MemoryStatus::InvalidArgument;
    }
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase != GCPhase::Idle) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "global root registration requires an idle collector");
  }
  try {
    token = impl_->next_token++;
    impl_->global_roots.push_back(Impl::GlobalRoots{token, range});
  } catch (const std::bad_alloc &) {
    token = 0;
    return impl_->fail(MemoryStatus::AllocationFailure, "global root registry exhausted memory");
  }
  impl_->succeed();
  return MemoryStatus::Ok;
}

void Heap::unregisterGlobalRoots(std::uint64_t token) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  impl_->global_roots.erase(
      std::remove_if(impl_->global_roots.begin(), impl_->global_roots.end(),
                     [&](const Impl::GlobalRoots &roots) { return roots.token == token; }),
      impl_->global_roots.end());
}

MemoryStatus Heap::registerFrameRoots(const std::vector<void *> &roots,
                                      std::uint64_t &token) noexcept {
  token = 0;
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase != GCPhase::Idle) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "frame root registration requires an idle collector");
  }
  try {
    token = impl_->next_token++;
    impl_->frame_roots.push_back(Impl::FrameRoots{token, roots});
  } catch (const std::bad_alloc &) {
    token = 0;
    return impl_->fail(MemoryStatus::AllocationFailure, "frame root registry exhausted memory");
  }
  impl_->succeed();
  return MemoryStatus::Ok;
}

void Heap::unregisterFrameRoots(std::uint64_t token) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  impl_->frame_roots.erase(
      std::remove_if(impl_->frame_roots.begin(), impl_->frame_roots.end(),
                     [&](const Impl::FrameRoots &roots) { return roots.token == token; }),
      impl_->frame_roots.end());
}

MemoryStatus Heap::registerStackRange(void *begin, std::uint64_t bytes,
                                      std::uint64_t &token) noexcept {
  token = 0;
  const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(begin);
  if (begin == nullptr || bytes == 0 ||
      bytes > std::numeric_limits<std::uintptr_t>::max() - address) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase != GCPhase::Idle) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "stack range registration requires an idle collector");
  }
  const auto next = impl_->stack_ranges.lower_bound(address);
  if ((next != impl_->stack_ranges.end() &&
       Impl::rangesOverlap(address, bytes, next->second.begin, next->second.bytes)) ||
      (next != impl_->stack_ranges.begin() &&
       Impl::rangesOverlap(address, bytes, std::prev(next)->second.begin,
                           std::prev(next)->second.bytes))) {
    return impl_->fail(MemoryStatus::RootViolation,
                       "stack range registration overlaps an existing range");
  }
  try {
    token = impl_->next_token++;
    const auto inserted =
        impl_->stack_ranges.emplace(address, Impl::StackRange{token, address, bytes});
    try {
      if (impl_->stack_range_addresses.size() <= token)
        impl_->stack_range_addresses.resize(static_cast<std::size_t>(token + 1U), 0);
      impl_->stack_range_addresses[static_cast<std::size_t>(token)] = address;
    } catch (...) {
      impl_->stack_ranges.erase(inserted.first);
      throw;
    }
  } catch (const std::bad_alloc &) {
    token = 0;
    return impl_->fail(MemoryStatus::AllocationFailure,
                       "native stack range registry exhausted memory");
  }
  impl_->succeed();
  return MemoryStatus::Ok;
}

MemoryStatus Heap::updateStackRange(std::uint64_t token, void *begin,
                                    std::uint64_t bytes) noexcept {
  const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(begin);
  if (token == 0 || begin == nullptr || bytes == 0 ||
      bytes > std::numeric_limits<std::uintptr_t>::max() - address) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (impl_->phase != GCPhase::Idle) {
    return impl_->fail(MemoryStatus::PhaseViolation,
                       "stack range update requires an idle collector");
  }
  if (token >= impl_->stack_range_addresses.size() ||
      impl_->stack_range_addresses[static_cast<std::size_t>(token)] == 0) {
    return impl_->fail(MemoryStatus::InvalidArgument, "stack range token is unknown");
  }
  auto selected =
      impl_->stack_ranges.find(impl_->stack_range_addresses[static_cast<std::size_t>(token)]);
  if (selected == impl_->stack_ranges.end())
    return impl_->fail(MemoryStatus::RootViolation, "stack range index is inconsistent");
  for (const auto &[range_begin, range] : impl_->stack_ranges) {
    static_cast<void>(range_begin);
    if (range.token != token && Impl::rangesOverlap(address, bytes, range.begin, range.bytes)) {
      return impl_->fail(MemoryStatus::RootViolation,
                         "stack range update overlaps an existing range");
    }
  }
  auto node = impl_->stack_ranges.extract(selected);
  node.key() = address;
  node.mapped().begin = address;
  node.mapped().bytes = bytes;
  impl_->stack_ranges.insert(std::move(node));
  impl_->stack_range_addresses[static_cast<std::size_t>(token)] = address;
  impl_->succeed();
  return MemoryStatus::Ok;
}

void Heap::unregisterStackRange(std::uint64_t token) noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  if (token >= impl_->stack_range_addresses.size())
    return;
  const std::uintptr_t address = impl_->stack_range_addresses[static_cast<std::size_t>(token)];
  if (address == 0)
    return;
  impl_->stack_ranges.erase(address);
  impl_->stack_range_addresses[static_cast<std::size_t>(token)] = 0;
}

MemoryStatus Heap::verifyNoHeapToStackPointers() const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, false);
  for (const auto &[address, object] : impl_->objects) {
    const Impl::PointerLayout *layout = object.pointer_layout;
    if (layout == nullptr)
      continue;
    const auto *begin = reinterpret_cast<const std::byte *>(address);
    const std::uint64_t element_count = object.logical_bytes / layout->element_size;
    for (std::uint64_t element = 0; element < element_count; ++element) {
      for (std::uint64_t word = 0; word < layout->pointer_words; ++word) {
        if (!layout->points(word)) {
          continue;
        }
        const std::uint64_t offset = element * layout->element_size + word * sizeof(void *);
        if (offset > object.logical_bytes || sizeof(void *) > object.logical_bytes - offset) {
          continue;
        }
        void *pointer = nullptr;
        std::memcpy(&pointer, begin + offset, sizeof(pointer));
        if (impl_->inStackRange(reinterpret_cast<std::uintptr_t>(pointer))) {
          return MemoryStatus::RootViolation;
        }
      }
    }
  }
  return MemoryStatus::Ok;
}

std::uint64_t Heap::safepointEpoch() const noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  return impl_->safepoint_epoch;
}

std::uint64_t Heap::noteSafepoint() noexcept {
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  return ++impl_->safepoint_epoch;
}

MemoryStatus Heap::validateNativePointer(const void *pointer,
                                         std::uint64_t observed_epoch) const noexcept {
  if (pointer == nullptr) {
    return MemoryStatus::Ok;
  }
  std::lock_guard<HeapMutex> lock(impl_->mutex);
  Impl::AllocationCachePause cache_pause(*impl_, false);
  if (observed_epoch == impl_->safepoint_epoch) {
    return MemoryStatus::Ok;
  }
  std::uintptr_t target_start = 0;
  if (!impl_->objectIdentity(reinterpret_cast<std::uintptr_t>(pointer), target_start)) {
    return MemoryStatus::InvalidPointer;
  }
  for (const Impl::Slot &root : impl_->root_slots) {
    if (root.slot == nullptr || *root.slot == nullptr) {
      continue;
    }
    std::uintptr_t rooted_start = 0;
    if (impl_->objectIdentity(reinterpret_cast<std::uintptr_t>(*root.slot), rooted_start) &&
        rooted_start == target_start) {
      return MemoryStatus::Ok;
    }
  }
  return MemoryStatus::RootViolation;
}

RootRegistration::RootRegistration(Heap &heap, void **slot) noexcept : heap_(&heap) {
  status_ = heap.registerRootSlot(slot, token_);
  if (status_ != MemoryStatus::Ok) {
    heap_ = nullptr;
  }
}

RootRegistration::~RootRegistration() {
  if (heap_ != nullptr) {
    heap_->unregisterRootSlot(token_);
  }
}

WeakRegistration::WeakRegistration(Heap &heap, void **slot) noexcept : heap_(&heap) {
  status_ = heap.registerWeakSlot(slot, token_);
  if (status_ != MemoryStatus::Ok) {
    heap_ = nullptr;
  }
}

WeakRegistration::~WeakRegistration() {
  if (heap_ != nullptr) {
    heap_->unregisterWeakSlot(token_);
  }
}

HandleScope::HandleScope(Heap &heap) noexcept : entry_epoch_(heap.safepointEpoch()) {}

HandleScope::~HandleScope() = default;

} // namespace lions::runtime
