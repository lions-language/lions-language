// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/Scheduler.h"

#include "SliceMemory.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace lions::runtime {
namespace {

bool isPowerOfTwo(std::uint64_t value) noexcept {
  return value != 0 && (value & (value - 1U)) == 0;
}

bool multiplyOverflows(std::uint64_t left, std::uint64_t right, std::uint64_t &result) noexcept {
  if (left != 0 && right > std::numeric_limits<std::uint64_t>::max() / left) {
    return true;
  }
  result = left * right;
  return false;
}

bool addOverflows(std::uint64_t left, std::uint64_t right, std::uint64_t &result) noexcept {
  if (right > std::numeric_limits<std::uint64_t>::max() - left) {
    return true;
  }
  result = left + right;
  return false;
}

struct ZeroPointerFreeAllocation final {
  std::size_t bytes = 0;
};

bool initializeZeroPointerFreeAllocation(void *object, void *context) noexcept {
  if (object == nullptr || context == nullptr)
    return false;
  const auto &initialization = *static_cast<const ZeroPointerFreeAllocation *>(context);
  std::memset(object, 0, initialization.bytes);
  return true;
}

std::string_view safeView(const char *text) noexcept {
  return text == nullptr ? std::string_view{} : std::string_view(text);
}

std::uint64_t mixHash(std::uint64_t value) noexcept {
  value ^= value >> 30U;
  value *= 0xbf58476d1ce4e5b9ULL;
  value ^= value >> 27U;
  value *= 0x94d049bb133111ebULL;
  value ^= value >> 31U;
  return value;
}

std::uint32_t decodeRune(const std::uint8_t *data, std::uintptr_t length,
                         std::uintptr_t &width) noexcept {
  constexpr std::uint32_t replacement = 0xfffdU;
  if (length == 0) {
    width = 0;
    return replacement;
  }
  const std::uint8_t first = data[0];
  if (first < 0x80U) {
    width = 1;
    return first;
  }
  std::uintptr_t expected = 0;
  std::uint32_t rune = 0;
  std::uint32_t minimum = 0;
  if ((first & 0xe0U) == 0xc0U) {
    expected = 2;
    rune = first & 0x1fU;
    minimum = 0x80U;
  } else if ((first & 0xf0U) == 0xe0U) {
    expected = 3;
    rune = first & 0x0fU;
    minimum = 0x800U;
  } else if ((first & 0xf8U) == 0xf0U) {
    expected = 4;
    rune = first & 0x07U;
    minimum = 0x10000U;
  } else {
    width = 1;
    return replacement;
  }
  if (expected > length) {
    width = 1;
    return replacement;
  }
  for (std::uintptr_t index = 1; index < expected; ++index) {
    if ((data[index] & 0xc0U) != 0x80U) {
      width = 1;
      return replacement;
    }
    rune = (rune << 6U) | (data[index] & 0x3fU);
  }
  if (rune < minimum || rune > 0x10ffffU || (rune >= 0xd800U && rune <= 0xdfffU)) {
    width = 1;
    return replacement;
  }
  width = expected;
  return rune;
}

void appendRune(std::vector<std::uint8_t> &bytes, std::uint32_t rune) {
  if (rune > 0x10ffffU || (rune >= 0xd800U && rune <= 0xdfffU)) {
    rune = 0xfffdU;
  }
  if (rune <= 0x7fU) {
    bytes.push_back(static_cast<std::uint8_t>(rune));
  } else if (rune <= 0x7ffU) {
    bytes.push_back(static_cast<std::uint8_t>(0xc0U | (rune >> 6U)));
    bytes.push_back(static_cast<std::uint8_t>(0x80U | (rune & 0x3fU)));
  } else if (rune <= 0xffffU) {
    bytes.push_back(static_cast<std::uint8_t>(0xe0U | (rune >> 12U)));
    bytes.push_back(static_cast<std::uint8_t>(0x80U | ((rune >> 6U) & 0x3fU)));
    bytes.push_back(static_cast<std::uint8_t>(0x80U | (rune & 0x3fU)));
  } else {
    bytes.push_back(static_cast<std::uint8_t>(0xf0U | (rune >> 18U)));
    bytes.push_back(static_cast<std::uint8_t>(0x80U | ((rune >> 12U) & 0x3fU)));
    bytes.push_back(static_cast<std::uint8_t>(0x80U | ((rune >> 6U) & 0x3fU)));
    bytes.push_back(static_cast<std::uint8_t>(0x80U | (rune & 0x3fU)));
  }
}

HeapConfig runtimeHeapConfig() noexcept {
  HeapConfig config;
  config.automatic_collections = false;
  config.commit_granule_bytes = 64U * 1024U;
  return config;
}

abi::Status memoryStatusToABI(MemoryStatus status, abi::Status invalid_status) noexcept {
  switch (status) {
  case MemoryStatus::Ok:
    return abi::Status::Ok;
  case MemoryStatus::VersionMismatch:
    return abi::Status::VersionMismatch;
  case MemoryStatus::AllocationFailure:
  case MemoryStatus::HeapLimit:
    return abi::Status::AllocationFailure;
  case MemoryStatus::InvalidArgument:
  case MemoryStatus::InvalidStackMap:
  case MemoryStatus::UnknownObject:
  case MemoryStatus::InvalidPointer:
  case MemoryStatus::RootViolation:
  case MemoryStatus::PhaseViolation:
  case MemoryStatus::StackOverflow:
  case MemoryStatus::SafepointRequired:
    return invalid_status;
  }
  return invalid_status;
}

} // namespace

class Runtime::Impl final {
public:
  enum class BootstrapState : std::uint8_t {
    AcceptingModules,
    Running,
    Succeeded,
    Failed,
  };

  struct ItabRecord final {
    abi::Itab itab;
    std::vector<abi::MethodFunction> methods;
  };

  abi::Status fail(abi::Status status, std::string message) const noexcept {
    try {
      error = std::move(message);
    } catch (...) {
      error.clear();
    }
    return status;
  }

  abi::Status failMemory(MemoryStatus status, abi::Status invalid_status,
                         const char *operation) const noexcept {
    const abi::Status mapped = memoryStatusToABI(status, invalid_status);
    try {
      std::string message(operation);
      const std::string detail = heap.lastError();
      if (!detail.empty()) {
        message += ": ";
        message += detail;
      }
      return fail(mapped, std::move(message));
    } catch (...) {
      error.clear();
      return mapped;
    }
  }

  void clearError() const noexcept { error.clear(); }

  mutable std::string error;
  Heap heap{runtimeHeapConfig()};
  std::vector<const abi::TypeDescriptor *> types;
  std::vector<std::unique_ptr<ItabRecord>> itabs;
  std::vector<std::unique_ptr<Map>> maps;
  std::vector<const abi::ModuleDescriptor *> modules;
  std::vector<std::uint64_t> global_root_tokens;
  std::uintptr_t root_count = 0;
  const abi::Closure *user_main = nullptr;
  BootstrapState bootstrap_state = BootstrapState::AcceptingModules;
  abi::Status bootstrap_failure = abi::Status::Ok;
};

abi::Status Runtime::mapMakeOwned(const abi::TypeDescriptor &key, const abi::TypeDescriptor &value,
                                  Map *&result) noexcept {
  result = nullptr;
  std::unique_ptr<Map> map;
  const abi::Status status = mapMake(key, value, map);
  if (status != abi::Status::Ok)
    return status;
  try {
    result = map.get();
    impl_->maps.push_back(std::move(map));
  } catch (const std::bad_alloc &) {
    result = nullptr;
    return abi::Status::AllocationFailure;
  }
  return abi::Status::Ok;
}

const char *abi::statusName(Status status) noexcept {
  switch (status) {
  case Status::Ok:
    return "ok";
  case Status::InvalidArgument:
    return "invalid-argument";
  case Status::VersionMismatch:
    return "version-mismatch";
  case Status::InvalidDescriptor:
    return "invalid-descriptor";
  case Status::AllocationFailure:
    return "allocation-failure";
  case Status::Overflow:
    return "overflow";
  case Status::Bounds:
    return "bounds";
  case Status::NilMapAssignment:
    return "nil-map-assignment";
  case Status::Unhashable:
    return "unhashable";
  case Status::ConcurrentMapUse:
    return "concurrent-map-use";
  case Status::TypeAssertion:
    return "type-assertion";
  case Status::MissingMethod:
    return "missing-method";
  case Status::Panic:
    return "panic";
  case Status::Recovered:
    return "recovered";
  case Status::InvalidOperationFrame:
    return "invalid-operation-frame";
  }
  return "unknown";
}

Runtime::Runtime() : impl_(std::make_unique<Impl>()) {}
Runtime::~Runtime() = default;

void Runtime::setAllocationLimit(std::uint64_t bytes) noexcept { impl_->heap.setHeapLimit(bytes); }

AllocationStats Runtime::allocationStats() const noexcept {
  const GCStats stats = impl_->heap.stats();
  return AllocationStats{stats.allocation_count, stats.allocated_bytes, stats.live_bytes,
                         stats.peak_live_bytes};
}

RuntimeMemoryStats Runtime::memoryStats() const noexcept {
  const GCStats stats = impl_->heap.stats();
  return RuntimeMemoryStats{
      stats.allocation_count,  stats.allocated_bytes,   stats.live_objects,
      stats.live_bytes,        stats.peak_live_bytes,   stats.collections,
      stats.concurrent_cycles, stats.reclaimed_objects, stats.reclaimed_bytes,
      stats.scanned_objects,   stats.barrier_shades,    stats.assist_steps,
      stats.assist_time_ns,    stats.committed_bytes,   stats.root_slots,
      stats.frame_roots,       stats.trigger_bytes,
  };
}

std::string_view Runtime::lastError() const noexcept { return impl_->error; }

abi::Status Runtime::validateType(const abi::TypeDescriptor &type) const noexcept {
  if (type.abi_version != abi::object_abi_version) {
    return impl_->fail(abi::Status::VersionMismatch, "type descriptor ABI version is not v0");
  }
  if (type.kind == abi::TypeKind::Invalid || type.name == nullptr || type.alignment == 0 ||
      !isPowerOfTwo(type.alignment)) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "type descriptor has invalid kind, name, or alignment");
  }
  if (type.pointer_bytes > type.size) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "type descriptor pointer prefix exceeds object size");
  }
  const std::uint64_t pointer_words = (type.pointer_bytes + sizeof(void *) - 1U) / sizeof(void *);
  if ((pointer_words != 0 && type.pointer_bitmap == nullptr) ||
      type.pointer_bitmap_bytes < pointer_words) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "type descriptor does not carry its complete pointer bitmap");
  }
  for (std::uint64_t word = 0; word < pointer_words; ++word) {
    if (type.pointer_bitmap[word] > 1U) {
      return impl_->fail(abi::Status::InvalidDescriptor,
                         "type descriptor pointer bitmap contains a non-binary value");
    }
  }
  if ((type.flags & abi::TypeDirectInterface) != 0 && type.size > sizeof(void *)) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "direct interface value is wider than one pointer word");
  }
  if ((type.flags & abi::TypeComparable) != 0 && (type.equal == nullptr || type.hash == nullptr) &&
      (type.flags & abi::TypeRegularMemory) == 0) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "comparable non-regular type needs hash and equality functions");
  }
  for (std::uint32_t index = 0; index < type.field_count; ++index) {
    if (type.fields == nullptr || type.fields[index].name == nullptr ||
        type.fields[index].type == nullptr || type.fields[index].offset > type.size ||
        type.fields[index].type->size > type.size - type.fields[index].offset) {
      return impl_->fail(abi::Status::InvalidDescriptor,
                         "field metadata lies outside the containing type");
    }
  }
  for (std::uint32_t index = 0; index < type.method_count; ++index) {
    if (type.methods == nullptr || type.methods[index].identity == 0 ||
        type.methods[index].name == nullptr) {
      return impl_->fail(abi::Status::InvalidDescriptor,
                         "method metadata has no stable identity or name");
    }
    for (std::uint32_t prior = 0; prior < index; ++prior) {
      if (type.methods[prior].identity == type.methods[index].identity) {
        return impl_->fail(abi::Status::InvalidDescriptor,
                           "method metadata contains a duplicate identity");
      }
    }
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::registerType(const abi::TypeDescriptor &type) noexcept {
  const abi::Status valid = validateType(type);
  if (valid != abi::Status::Ok) {
    return valid;
  }
  for (const abi::TypeDescriptor *registered : impl_->types) {
    if (registered == &type) {
      return abi::Status::Ok;
    }
    if (sameType(*registered, type)) {
      if (registered->size != type.size || registered->alignment != type.alignment ||
          registered->pointer_bytes != type.pointer_bytes) {
        return impl_->fail(abi::Status::InvalidDescriptor,
                           "duplicate type identity has a different object layout");
      }
      return abi::Status::Ok;
    }
  }
  try {
    impl_->types.push_back(&type);
  } catch (const std::bad_alloc &) {
    return impl_->fail(abi::Status::AllocationFailure, "native type registry allocation failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

bool Runtime::sameType(const abi::TypeDescriptor &left,
                       const abi::TypeDescriptor &right) const noexcept {
  if (&left == &right) {
    return true;
  }
  return left.type_hash == right.type_hash && left.kind == right.kind &&
         safeView(left.name) == safeView(right.name) &&
         safeView(left.package_path) == safeView(right.package_path);
}

abi::Status Runtime::allocate(const abi::TypeDescriptor &type, std::uintptr_t count,
                              void *&result) noexcept {
  return allocateInitialized(type, count, nullptr, nullptr, nullptr, nullptr, result);
}

abi::Status Runtime::allocatePointerFree(std::uintptr_t element_size,
                                         std::uintptr_t element_alignment, std::uintptr_t count,
                                         void *&result) noexcept {
  result = nullptr;
  if (element_size == 0 || element_alignment == 0 || !isPowerOfTwo(element_alignment) ||
      element_alignment > std::numeric_limits<std::uint8_t>::max()) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "pointer-free allocation has an invalid size/alignment");
  }
  std::uint64_t bytes = 0;
  if (multiplyOverflows(element_size, count, bytes) ||
      bytes > std::numeric_limits<std::size_t>::max()) {
    return impl_->fail(abi::Status::Overflow, "pointer-free allocation size overflows uintptr");
  }

  MemoryStatus status = MemoryStatus::Ok;
  if (bytes == 0) {
    // Preserve the established non-null zero-capacity allocation identity.
    // Allocation caches deliberately do not reserve zero-logical-byte slots.
    abi::TypeDescriptor element;
    element.kind = abi::TypeKind::Uint;
    element.alignment = static_cast<std::uint8_t>(element_alignment);
    element.flags = abi::TypeRegularMemory;
    element.size = element_size;
    status = impl_->heap.allocate(element, count, result);
  } else if (bytes > 2048U) {
    PointerFreeAllocationCache *cache = nullptr;
    Runtime *execution_runtime = nullptr;
    static_cast<void>(Scheduler::currentRuntimeContext(execution_runtime, cache));
    if (execution_runtime != this || cache == nullptr) {
      // Native/bootstrap callers have no P. A thread-local mutator cache gives
      // them the same size-class refill path without sharing mutable cache
      // state between threads. A cache remains attached to its first live Heap;
      // cross-Runtime calls safely take Heap's ordinary fallback.
      static thread_local PointerFreeAllocationCache native_thread_cache;
      cache = &native_thread_cache;
    }
    if (cache->tryAllocateZeroed(this, element_size, element_alignment, count, result) ==
        MemoryStatus::Ok) {
      impl_->clearError();
      return abi::Status::Ok;
    }
    ZeroPointerFreeAllocation initialization{static_cast<std::size_t>(bytes)};
    status = impl_->heap.allocatePointerFreeInitialized(*cache, element_size, element_alignment,
                                                        count, initializeZeroPointerFreeAllocation,
                                                        &initialization, nullptr, nullptr, result);
    if (cache->impl_->owner.load(std::memory_order_acquire) == &impl_->heap)
      cache->impl_->runtime_identity.store(this, std::memory_order_release);
  } else {
    // Alternating tiny logical shapes can share a physical class. The
    // monotonic Heap fast path is cheaper than repeatedly replacing such a
    // cache entry and is already lock-local in the uncontended case.
    ZeroPointerFreeAllocation initialization{static_cast<std::size_t>(bytes)};
    status = impl_->heap.allocatePointerFreeInitialized(element_size, element_alignment, count,
                                                        initializeZeroPointerFreeAllocation,
                                                        &initialization, nullptr, nullptr, result);
  }
  if (status != MemoryStatus::Ok) {
    result = nullptr;
    return impl_->failMemory(status, abi::Status::InvalidArgument,
                             "pointer-free managed allocation failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::allocatePointerFreeInitialized(
    std::uintptr_t element_size, std::uintptr_t element_alignment, std::uintptr_t count,
    RuntimeAllocationInitializerFunction initializer, void *initializer_context,
    RuntimeFinalizerFunction finalizer, void *finalizer_context, void *&result) noexcept {
  result = nullptr;
  if (element_size == 0 || element_alignment == 0 || !isPowerOfTwo(element_alignment) ||
      element_alignment > std::numeric_limits<std::uint8_t>::max() || initializer == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "pointer-free initialized allocation has an invalid shape/initializer");
  }
  std::uint64_t bytes = 0;
  if (multiplyOverflows(element_size, count, bytes) ||
      bytes > std::numeric_limits<std::size_t>::max()) {
    return impl_->fail(abi::Status::Overflow,
                       "pointer-free initialized allocation size overflows uintptr");
  }
  const MemoryStatus status = impl_->heap.allocatePointerFreeInitialized(
      element_size, element_alignment, count, initializer, initializer_context, finalizer,
      finalizer_context, result);
  if (status != MemoryStatus::Ok) {
    result = nullptr;
    return impl_->failMemory(status, abi::Status::InvalidArgument,
                             "pointer-free initialized managed allocation failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::allocatePointerFreeInitialized(
    PointerFreeAllocationCache &cache, std::uintptr_t element_size,
    std::uintptr_t element_alignment, std::uintptr_t count,
    RuntimeAllocationInitializerFunction initializer, void *initializer_context,
    RuntimeFinalizerFunction finalizer, void *finalizer_context, void *&result) noexcept {
  result = nullptr;
  if (element_size == 0 || element_alignment == 0 || !isPowerOfTwo(element_alignment) ||
      element_alignment > std::numeric_limits<std::uint8_t>::max() || initializer == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "cached pointer-free allocation has an invalid shape/initializer");
  }
  std::uint64_t bytes = 0;
  if (multiplyOverflows(element_size, count, bytes) ||
      bytes > std::numeric_limits<std::size_t>::max()) {
    return impl_->fail(abi::Status::Overflow,
                       "cached pointer-free allocation size overflows uintptr");
  }
  const MemoryStatus status = impl_->heap.allocatePointerFreeInitialized(
      cache, element_size, element_alignment, count, initializer, initializer_context, finalizer,
      finalizer_context, result);
  if (status != MemoryStatus::Ok) {
    result = nullptr;
    return impl_->failMemory(status, abi::Status::InvalidArgument,
                             "cached pointer-free managed allocation failed");
  }
  // A Scheduler P cache is permanently attached to the first Heap that fills
  // it. Cross-Runtime use takes the uncached fallback and must not retag spans
  // that still belong to the original Heap.
  if (cache.impl_->owner.load(std::memory_order_acquire) == &impl_->heap)
    cache.impl_->runtime_identity.store(this, std::memory_order_release);
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::allocateInitialized(const abi::TypeDescriptor &type, std::uintptr_t count,
                                         RuntimeAllocationInitializerFunction initializer,
                                         void *initializer_context,
                                         RuntimeFinalizerFunction finalizer,
                                         void *finalizer_context, void *&result) noexcept {
  result = nullptr;
  const abi::Status valid = validateType(type);
  if (valid != abi::Status::Ok) {
    return valid;
  }
  std::uint64_t bytes = 0;
  if (multiplyOverflows(type.size, count, bytes) ||
      bytes > std::numeric_limits<std::size_t>::max()) {
    return impl_->fail(abi::Status::Overflow, "managed allocation size overflows uintptr");
  }
  const MemoryStatus status = impl_->heap.allocateInitialized(
      type, count, initializer, initializer_context, finalizer, finalizer_context, result);
  if (status != MemoryStatus::Ok) {
    result = nullptr;
    return impl_->failMemory(status, abi::Status::InvalidDescriptor, "managed allocation failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::zero(const abi::TypeDescriptor &type, void *destination) noexcept {
  if (destination == nullptr && type.size != 0) {
    return impl_->fail(abi::Status::InvalidArgument, "zero destination is null");
  }
  if (validateType(type) != abi::Status::Ok) {
    return abi::Status::InvalidDescriptor;
  }
  const MemoryStatus status = impl_->heap.zeroObject(type, destination);
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument, "typed zero failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::typedCopy(const abi::TypeDescriptor &type, void *destination,
                               const void *source) noexcept {
  if ((destination == nullptr || source == nullptr) && type.size != 0) {
    return impl_->fail(abi::Status::InvalidArgument, "typed copy received a null operand");
  }
  if (validateType(type) != abi::Status::Ok) {
    return abi::Status::InvalidDescriptor;
  }
  const MemoryStatus status = impl_->heap.typedCopy(type, destination, source);
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument, "typed copy failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::writeChannelPayload(const abi::TypeDescriptor &type, void *destination,
                                         const void *source) noexcept {
  if (validateType(type) != abi::Status::Ok)
    return abi::Status::InvalidDescriptor;
  const MemoryStatus status = impl_->heap.writeChannelPayload(type, destination, source);
  if (status != MemoryStatus::Ok)
    return impl_->failMemory(status, abi::Status::InvalidArgument, "channel payload write failed");
  return abi::Status::Ok;
}

abi::Status Runtime::setFinalizer(void *object, RuntimeFinalizerFunction function,
                                  void *context) noexcept {
  const MemoryStatus status = impl_->heap.setFinalizer(object, function, context);
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument,
                             "managed finalizer registration failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::runFinalizers() noexcept {
  const MemoryStatus status = impl_->heap.runFinalizers();
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument,
                             "managed finalizer execution failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::collectStopTheWorld() noexcept {
  const MemoryStatus status = impl_->heap.collectStopTheWorld();
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument,
                             "stop-the-world collection failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::collectStopTheWorld(Scheduler &scheduler) noexcept {
  ParkedRootSnapshot snapshot;
  const SchedulerStatus snapshot_status = scheduler.snapshotParkedRoots(snapshot);
  if (snapshot_status != SchedulerStatus::Ok) {
    try {
      std::string message("parked-root snapshot failed");
      const std::string detail = scheduler.lastError();
      if (!detail.empty()) {
        message += ": ";
        message += detail;
      }
      return impl_->fail(abi::Status::InvalidArgument, std::move(message));
    } catch (...) {
      impl_->error.clear();
      return abi::Status::InvalidArgument;
    }
  }
  for (void *root : snapshot.roots) {
    if (root == nullptr) {
      continue;
    }
    const AddressClass root_class = impl_->heap.classify(root);
    if (root_class != AddressClass::ObjectStart && root_class != AddressClass::ObjectInterior) {
      return impl_->fail(abi::Status::InvalidArgument,
                         "parked root does not belong to this Runtime heap");
    }
  }
  for (void *root : snapshot.dynamic_roots) {
    if (root == nullptr)
      continue;
    const AddressClass root_class = impl_->heap.classify(root);
    if (root_class == AddressClass::ObjectStart || root_class == AddressClass::ObjectInterior)
      snapshot.roots.push_back(root);
  }
  std::uint64_t frame_token = 0;
  const MemoryStatus registered = impl_->heap.registerFrameRoots(snapshot.roots, frame_token);
  if (registered != MemoryStatus::Ok) {
    return impl_->failMemory(registered, abi::Status::InvalidArgument,
                             "parked root publication failed");
  }
  const MemoryStatus collected = impl_->heap.collectStopTheWorld();
  impl_->heap.unregisterFrameRoots(frame_token);
  if (collected != MemoryStatus::Ok) {
    return impl_->failMemory(collected, abi::Status::InvalidArgument,
                             "parked-root stop-the-world collection failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::beginConcurrentMark() noexcept {
  const MemoryStatus status = impl_->heap.beginConcurrentMark();
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument, "concurrent mark begin failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::markConcurrent(std::uint64_t budget, std::uint64_t &processed) noexcept {
  const MemoryStatus status = impl_->heap.markStep(budget, processed);
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument, "concurrent mark step failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::finishConcurrentMark() noexcept {
  const MemoryStatus status = impl_->heap.finishConcurrentMark();
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument, "concurrent mark finish failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::registerOwnedRoot(void **slot, std::uint64_t &token) noexcept {
  const MemoryStatus status = impl_->heap.registerRootSlot(slot, token);
  if (status != MemoryStatus::Ok) {
    return impl_->failMemory(status, abi::Status::InvalidArgument,
                             "Runtime-owned root registration failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

bool Runtime::containsManagedArenaAddress(const void *pointer) const noexcept {
  return impl_->heap.containsReservedAddress(pointer);
}

void Runtime::unregisterOwnedRoot(std::uint64_t token) noexcept {
  if (token != 0)
    impl_->heap.unregisterRootSlot(token);
}

abi::Status Runtime::equal(const abi::TypeDescriptor &type, const void *left, const void *right,
                           bool &result) noexcept {
  result = false;
  if ((type.flags & abi::TypeComparable) == 0) {
    return impl_->fail(abi::Status::Unhashable, "equality requested for an uncomparable type");
  }
  if ((left == nullptr || right == nullptr) && type.size != 0) {
    return impl_->fail(abi::Status::InvalidArgument, "equality received a null operand");
  }
  const abi::EqualFunction function =
      type.equal != nullptr ? type.equal
                            : ((type.flags & abi::TypeRegularMemory) != 0 ? equalBytes : nullptr);
  if (function == nullptr) {
    return impl_->fail(abi::Status::Unhashable, "type has no equality implementation");
  }
  const abi::Status status = function(type, left, right, result);
  if (status == abi::Status::Ok) {
    impl_->clearError();
  }
  return status;
}

abi::Status Runtime::hash(const abi::TypeDescriptor &type, const void *value, std::uint64_t seed,
                          std::uint64_t &result) noexcept {
  result = 0;
  if ((type.flags & abi::TypeComparable) == 0) {
    return impl_->fail(abi::Status::Unhashable, "hash requested for an unhashable type");
  }
  if (value == nullptr && type.size != 0) {
    return impl_->fail(abi::Status::InvalidArgument, "hash received a null value");
  }
  const abi::HashFunction function =
      type.hash != nullptr ? type.hash
                           : ((type.flags & abi::TypeRegularMemory) != 0 ? hashBytes : nullptr);
  if (function == nullptr) {
    return impl_->fail(abi::Status::Unhashable, "type has no hash implementation");
  }
  const abi::Status status = function(type, value, seed, result);
  if (status == abi::Status::Ok) {
    impl_->clearError();
  }
  return status;
}

abi::Status Runtime::stringFromBytes(const void *bytes, std::uintptr_t length,
                                     abi::String &result) noexcept {
  result = {};
  if (length == 0) {
    return abi::Status::Ok;
  }
  if (bytes == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument, "non-empty string has null bytes");
  }
  const abi::TypeDescriptor byte_array{abi::object_abi_version,
                                       abi::TypeKind::Array,
                                       1,
                                       0,
                                       abi::TypeRegularMemory,
                                       1,
                                       0,
                                       nullptr,
                                       0,
                                       0x535452494e474259ULL,
                                       "runtime.string.bytes"};
  void *storage = nullptr;
  abi::Status status = allocate(byte_array, length, storage);
  if (status != abi::Status::Ok) {
    return status;
  }
  std::memcpy(storage, bytes, length);
  result = {static_cast<const std::uint8_t *>(storage), length};
  return abi::Status::Ok;
}

abi::Status Runtime::stringConcat(const abi::String &left, const abi::String &right,
                                  abi::String &result) noexcept {
  std::uint64_t length = 0;
  if (addOverflows(left.length, right.length, length)) {
    return impl_->fail(abi::Status::Overflow, "string concatenation length overflows uintptr");
  }
  if ((left.length != 0 && left.data == nullptr) || (right.length != 0 && right.data == nullptr)) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "string concatenation received an invalid shell");
  }
  result = {};
  if (length == 0) {
    return abi::Status::Ok;
  }
  const abi::TypeDescriptor byte_array{abi::object_abi_version,
                                       abi::TypeKind::Array,
                                       1,
                                       0,
                                       abi::TypeRegularMemory,
                                       1,
                                       0,
                                       nullptr,
                                       0,
                                       0x535452494e474259ULL,
                                       "runtime.string.bytes"};
  void *storage = nullptr;
  const abi::Status status = allocate(byte_array, length, storage);
  if (status != abi::Status::Ok) {
    return status;
  }
  std::memcpy(storage, left.data, left.length);
  std::memcpy(static_cast<std::uint8_t *>(storage) + left.length, right.data, right.length);
  result = {static_cast<const std::uint8_t *>(storage), static_cast<std::uintptr_t>(length)};
  return abi::Status::Ok;
}

abi::Status Runtime::stringCompare(const abi::String &left, const abi::String &right,
                                   int &result) const noexcept {
  result = 0;
  if ((left.length != 0 && left.data == nullptr) || (right.length != 0 && right.data == nullptr)) {
    return impl_->fail(abi::Status::InvalidArgument, "string comparison received an invalid shell");
  }
  const std::uintptr_t common = std::min(left.length, right.length);
  const int compared = common == 0 ? 0 : std::memcmp(left.data, right.data, common);
  if (compared < 0) {
    result = -1;
  } else if (compared > 0) {
    result = 1;
  } else {
    result = left.length < right.length ? -1 : (left.length > right.length ? 1 : 0);
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::stringSlice(const abi::String &value, std::uintptr_t low, std::uintptr_t high,
                                 abi::String &result) noexcept {
  result = {};
  if (value.length != 0 && value.data == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument, "string slice received an invalid shell");
  }
  if (low > high || high > value.length) {
    return impl_->fail(abi::Status::Bounds, "string slice bounds are invalid");
  }
  result.data = value.data == nullptr ? nullptr : value.data + low;
  result.length = high - low;
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::stringToBytes(const abi::String &value, const abi::TypeDescriptor &byte_type,
                                   abi::Slice &result) noexcept {
  result = {};
  if (byte_type.size != 1) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "string-to-bytes requires a one-byte element type");
  }
  if (value.length != 0 && value.data == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "string-to-bytes received an invalid string shell");
  }
  abi::Status status = sliceMake(byte_type, value.length, value.length, result);
  if (status == abi::Status::Ok && value.length != 0) {
    std::memcpy(result.data, value.data, value.length);
  }
  return status;
}

abi::Status Runtime::stringToRunes(const abi::String &value, const abi::TypeDescriptor &rune_type,
                                   abi::Slice &result) noexcept {
  result = {};
  if (rune_type.size != sizeof(std::uint32_t)) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "string-to-runes requires a four-byte rune type");
  }
  if (value.length != 0 && value.data == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "string-to-runes received an invalid string shell");
  }
  std::uintptr_t rune_count = 0;
  for (std::uintptr_t offset = 0; offset < value.length;) {
    std::uintptr_t width = 0;
    static_cast<void>(decodeRune(value.data + offset, value.length - offset, width));
    offset += width;
    ++rune_count;
  }
  abi::Status status = sliceMake(rune_type, rune_count, rune_count, result);
  if (status != abi::Status::Ok) {
    return status;
  }
  auto *runes = static_cast<std::uint32_t *>(result.data);
  std::uintptr_t rune_index = 0;
  for (std::uintptr_t offset = 0; offset < value.length;) {
    std::uintptr_t width = 0;
    runes[rune_index++] = decodeRune(value.data + offset, value.length - offset, width);
    offset += width;
  }
  return abi::Status::Ok;
}

abi::Status Runtime::runesToString(const abi::Slice &value, abi::String &result) noexcept {
  result = {};
  if (value.length != 0 && value.data == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument, "rune slice has null storage");
  }
  try {
    std::vector<std::uint8_t> bytes;
    if (value.length <= std::numeric_limits<std::size_t>::max() / 4U) {
      bytes.reserve(static_cast<std::size_t>(value.length * 4U));
    }
    const auto *runes = static_cast<const std::uint32_t *>(value.data);
    for (std::uintptr_t index = 0; index < value.length; ++index) {
      appendRune(bytes, runes[index]);
    }
    return stringFromBytes(bytes.data(), bytes.size(), result);
  } catch (const std::bad_alloc &) {
    return impl_->fail(abi::Status::AllocationFailure,
                       "rune conversion exhausted native temporary storage");
  }
}

abi::Status Runtime::sliceMake(const abi::TypeDescriptor &element, std::uintptr_t length,
                               std::uintptr_t capacity, abi::Slice &result) noexcept {
  result = {};
  if (length > capacity) {
    return impl_->fail(abi::Status::Bounds, "slice length exceeds capacity");
  }
  if (validateType(element) != abi::Status::Ok) {
    return abi::Status::InvalidDescriptor;
  }
  static std::uint8_t zero_base = 0;
  if (element.size == 0) {
    result = {capacity == 0 ? nullptr : &zero_base, length, capacity};
    return abi::Status::Ok;
  }
  void *storage = nullptr;
  const abi::Status status = allocate(element, capacity, storage);
  if (status != abi::Status::Ok) {
    return status;
  }
  result = {capacity == 0 ? nullptr : storage, length, capacity};
  return abi::Status::Ok;
}

abi::Status Runtime::sliceAppend(const abi::TypeDescriptor &element, abi::Slice source,
                                 const void *values, std::uintptr_t count,
                                 abi::Slice &result) noexcept {
  result = {};
  std::uint64_t new_length = 0;
  if (addOverflows(source.length, count, new_length) || (count > 0 && values == nullptr)) {
    return impl_->fail(abi::Status::Overflow, "slice append length or source is invalid");
  }
  if (source.length > source.capacity ||
      (source.capacity != 0 && source.data == nullptr && element.size != 0)) {
    return impl_->fail(abi::Status::InvalidArgument, "slice append received an invalid shell");
  }
  std::uintptr_t new_capacity = source.capacity;
  if (new_length > source.capacity) {
    new_capacity = source.capacity == 0 ? 1 : source.capacity;
    while (new_capacity < new_length) {
      const std::uintptr_t growth =
          new_capacity < 256 ? new_capacity : (new_capacity + 3U * 256U) / 4U;
      if (growth == 0 || new_capacity > std::numeric_limits<std::uintptr_t>::max() - growth) {
        new_capacity = static_cast<std::uintptr_t>(new_length);
        break;
      }
      new_capacity += growth;
    }
  }
  if (new_capacity == source.capacity) {
    result = source;
    result.length = static_cast<std::uintptr_t>(new_length);
  } else {
    abi::Status status =
        sliceMake(element, static_cast<std::uintptr_t>(new_length), new_capacity, result);
    if (status != abi::Status::Ok) {
      return status;
    }
    std::uintptr_t copied = 0;
    abi::Slice destination{result.data, source.length, result.capacity};
    status = sliceCopy(element, destination, source, copied);
    if (status != abi::Status::Ok || copied != source.length)
      return status == abi::Status::Ok
                 ? impl_->fail(abi::Status::InvalidArgument,
                               "slice append did not preserve the complete prefix")
                 : status;
  }
  std::uint64_t append_offset = 0;
  std::uint64_t append_bytes = 0;
  if (multiplyOverflows(source.length, element.size, append_offset) ||
      multiplyOverflows(count, element.size, append_bytes)) {
    return impl_->fail(abi::Status::Overflow, "slice append byte size overflows uintptr");
  }
  if (append_bytes != 0) {
    abi::Slice destination{static_cast<std::uint8_t *>(result.data) + append_offset, count,
                           result.capacity - source.length};
    abi::Slice appended{const_cast<void *>(values), count, count};
    std::uintptr_t copied = 0;
    const abi::Status status = sliceCopy(element, destination, appended, copied);
    if (status != abi::Status::Ok || copied != count)
      return status == abi::Status::Ok ? impl_->fail(abi::Status::InvalidArgument,
                                                     "slice append did not copy the complete tail")
                                       : status;
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::sliceCopy(const abi::TypeDescriptor &element, abi::Slice destination,
                               abi::Slice source, std::uintptr_t &copied) noexcept {
  copied = 0;
  if (validateType(element) != abi::Status::Ok)
    return abi::Status::InvalidDescriptor;
  copied = std::min(destination.length, source.length);
  if ((copied != 0 && (destination.data == nullptr || source.data == nullptr)) ||
      destination.length > destination.capacity || source.length > source.capacity) {
    copied = 0;
    return impl_->fail(abi::Status::InvalidArgument, "slice copy received an invalid shell");
  }
  std::uint64_t bytes = 0;
  if (multiplyOverflows(copied, element.size, bytes)) {
    copied = 0;
    return impl_->fail(abi::Status::Overflow, "slice copy byte size overflows uintptr");
  }
  if (bytes == 0 || destination.data == source.data) {
    impl_->clearError();
    return abi::Status::Ok;
  }
  if (element.pointer_bytes == 0) {
    detail::moveSliceBytes(destination.data, source.data, static_cast<std::size_t>(bytes));
    impl_->clearError();
    return abi::Status::Ok;
  }
  const MemoryStatus status =
      impl_->heap.typedCopyRange(element, destination.data, source.data, copied);
  if (status != MemoryStatus::Ok) {
    copied = 0;
    return impl_->failMemory(status, abi::Status::InvalidArgument, "typed slice copy failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::sliceClear(const abi::TypeDescriptor &element, void *data,
                                std::uintptr_t length) noexcept {
  if (validateType(element) != abi::Status::Ok)
    return abi::Status::InvalidDescriptor;
  std::uint64_t bytes = 0;
  if (multiplyOverflows(length, element.size, bytes))
    return impl_->fail(abi::Status::Overflow, "slice clear byte size overflows uintptr");
  if (bytes == 0) {
    impl_->clearError();
    return abi::Status::Ok;
  }
  if (data == nullptr)
    return impl_->fail(abi::Status::InvalidArgument, "slice clear destination is null");
  if (element.pointer_bytes == 0) {
    std::memset(data, 0, static_cast<std::size_t>(bytes));
    impl_->clearError();
    return abi::Status::Ok;
  }
  const MemoryStatus status = impl_->heap.zeroRange(element, data, length);
  if (status != MemoryStatus::Ok)
    return impl_->failMemory(status, abi::Status::InvalidArgument, "typed slice clear failed");
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::sliceReslice(abi::Slice source, std::uintptr_t low, std::uintptr_t high,
                                  std::uintptr_t maximum, std::uint64_t element_size,
                                  abi::Slice &result) noexcept {
  result = {};
  if (low > high || high > maximum || maximum > source.capacity ||
      (source.capacity != 0 && source.data == nullptr && element_size != 0)) {
    return impl_->fail(abi::Status::Bounds, "three-index slice bounds are invalid");
  }
  std::uint64_t offset = 0;
  if (multiplyOverflows(low, element_size, offset)) {
    return impl_->fail(abi::Status::Overflow, "slice offset overflows uintptr");
  }
  result.data = element_size == 0 || source.data == nullptr
                    ? source.data
                    : static_cast<std::uint8_t *>(source.data) + offset;
  result.length = high - low;
  result.capacity = maximum - low;
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::interfaceBox(const abi::TypeDescriptor &type, const void *source,
                                  abi::EmptyInterface &result) noexcept {
  result = {};
  if (validateType(type) != abi::Status::Ok || (source == nullptr && type.size != 0)) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "interface boxing received an invalid type or source");
  }
  result.type = &type;
  if ((type.flags & abi::TypeDirectInterface) != 0) {
    std::uintptr_t bits = 0;
    if (type.size != 0) {
      std::memcpy(&bits, source, static_cast<std::size_t>(type.size));
    }
    result.data = reinterpret_cast<void *>(bits);
    impl_->clearError();
    return abi::Status::Ok;
  }
  void *storage = nullptr;
  const abi::Status status = allocate(type, 1, storage);
  if (status != abi::Status::Ok) {
    result = {};
    return status;
  }
  if (type.size != 0) {
    std::memmove(storage, source, static_cast<std::size_t>(type.size));
  }
  result.data = storage;
  return abi::Status::Ok;
}

abi::Status Runtime::interfaceUnbox(const abi::EmptyInterface &source,
                                    const abi::TypeDescriptor &target, void *result,
                                    bool *ok) noexcept {
  if (ok != nullptr) {
    *ok = false;
  }
  const abi::Status target_status = validateType(target);
  if (target_status != abi::Status::Ok) {
    return target_status;
  }
  if (result == nullptr && target.size != 0) {
    return impl_->fail(abi::Status::InvalidArgument, "interface assertion result is null");
  }
  if (target.size != 0) {
    std::memset(result, 0, static_cast<std::size_t>(target.size));
  }
  if (source.type == nullptr) {
    if (ok == nullptr) {
      return impl_->fail(abi::Status::TypeAssertion, "nil interface has no dynamic type");
    }
    impl_->clearError();
    return abi::Status::Ok;
  }
  const abi::Status source_status = validateType(*source.type);
  if (source_status != abi::Status::Ok) {
    return source_status;
  }
  if (!sameType(*source.type, target)) {
    if (ok != nullptr) {
      impl_->clearError();
      return abi::Status::Ok;
    }
    return impl_->fail(abi::Status::TypeAssertion, "interface dynamic type does not match");
  }
  if ((target.flags & abi::TypeDirectInterface) == 0 && target.size != 0 &&
      source.data == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument, "indirect interface payload is null");
  }
  if ((target.flags & abi::TypeDirectInterface) != 0) {
    const std::uintptr_t bits = reinterpret_cast<std::uintptr_t>(source.data);
    if (target.size != 0) {
      std::memcpy(result, &bits, static_cast<std::size_t>(target.size));
    }
  } else if (target.size != 0) {
    std::memmove(result, source.data, static_cast<std::size_t>(target.size));
  }
  if (ok != nullptr) {
    *ok = true;
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::interfaceEqual(const abi::EmptyInterface &left,
                                    const abi::EmptyInterface &right, bool &result) noexcept {
  result = false;
  if (left.type == nullptr || right.type == nullptr) {
    result = left.type == nullptr && right.type == nullptr;
    return abi::Status::Ok;
  }
  if (!sameType(*left.type, *right.type)) {
    return abi::Status::Ok;
  }
  const bool direct = (left.type->flags & abi::TypeDirectInterface) != 0;
  const std::uintptr_t left_bits = reinterpret_cast<std::uintptr_t>(left.data);
  const std::uintptr_t right_bits = reinterpret_cast<std::uintptr_t>(right.data);
  return equal(*left.type, direct ? static_cast<const void *>(&left_bits) : left.data,
               direct ? static_cast<const void *>(&right_bits) : right.data, result);
}

abi::Status Runtime::interfaceConvert(const abi::EmptyInterface &source,
                                      const abi::TypeDescriptor &interface_type,
                                      abi::Interface &result) noexcept {
  result = {};
  if (source.type == nullptr) {
    return impl_->fail(abi::Status::TypeAssertion,
                       "nil empty interface cannot satisfy a non-empty interface");
  }
  if (interface_type.kind != abi::TypeKind::Interface ||
      validateType(interface_type) != abi::Status::Ok) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "interface conversion target is not a valid interface descriptor");
  }
  for (const std::unique_ptr<Impl::ItabRecord> &record : impl_->itabs) {
    if (sameType(*record->itab.interface_type, interface_type) &&
        sameType(*record->itab.concrete_type, *source.type)) {
      result = {&record->itab, source.data};
      return abi::Status::Ok;
    }
  }
  try {
    auto record = std::make_unique<Impl::ItabRecord>();
    record->methods.reserve(interface_type.method_count);
    for (std::uint32_t required_index = 0; required_index < interface_type.method_count;
         ++required_index) {
      const abi::MethodDescriptor &required = interface_type.methods[required_index];
      const abi::MethodDescriptor *match = nullptr;
      for (std::uint32_t concrete_index = 0; concrete_index < source.type->method_count;
           ++concrete_index) {
        const abi::MethodDescriptor &candidate = source.type->methods[concrete_index];
        if (candidate.identity == required.identity &&
            safeView(candidate.name) == safeView(required.name) &&
            safeView(candidate.package_path) == safeView(required.package_path)) {
          match = &candidate;
          break;
        }
      }
      if (match == nullptr || match->function == nullptr) {
        return impl_->fail(abi::Status::MissingMethod,
                           "concrete type does not implement the requested interface");
      }
      record->methods.push_back(match->function);
    }
    record->itab.interface_type = &interface_type;
    record->itab.concrete_type = source.type;
    record->itab.method_count = static_cast<std::uint32_t>(record->methods.size());
    record->itab.methods = record->methods.data();
    const abi::Itab *itab = &record->itab;
    impl_->itabs.push_back(std::move(record));
    result = {itab, source.data};
  } catch (const std::bad_alloc &) {
    return impl_->fail(abi::Status::AllocationFailure, "itab cache allocation failed");
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::interfaceInvoke(const abi::Interface &source, std::uint32_t method_index,
                                     const void *arguments, void *result) noexcept {
  if (source.itab == nullptr || source.itab->abi_version != abi::object_abi_version ||
      method_index >= source.itab->method_count || source.itab->methods == nullptr ||
      source.itab->methods[method_index] == nullptr) {
    return impl_->fail(abi::Status::MissingMethod, "interface call has no valid itab method entry");
  }
  void *receiver = source.data;
  std::uintptr_t direct_bits = reinterpret_cast<std::uintptr_t>(source.data);
  if ((source.itab->concrete_type->flags & abi::TypeDirectInterface) != 0) {
    receiver = &direct_bits;
  }
  const abi::Status status = source.itab->methods[method_index](*this, receiver, arguments, result);
  if (status == abi::Status::Ok) {
    impl_->clearError();
  }
  return status;
}

abi::Status Runtime::makeClosure(abi::ClosureFunction code,
                                 const abi::TypeDescriptor *environment_type,
                                 const void *environment, abi::Closure &result) noexcept {
  result = {};
  if (code == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument, "closure code pointer is null");
  }
  void *copied_environment = nullptr;
  if (environment_type != nullptr) {
    const abi::Status status = allocate(*environment_type, 1, copied_environment);
    if (status != abi::Status::Ok) {
      return status;
    }
    if (environment_type->size != 0) {
      if (environment == nullptr) {
        return impl_->fail(abi::Status::InvalidArgument, "non-empty closure environment is null");
      }
      std::memmove(copied_environment, environment,
                   static_cast<std::size_t>(environment_type->size));
    }
  }
  result = {code, copied_environment};
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::invokeClosure(const abi::Closure &closure, const void *arguments,
                                   void *result) noexcept {
  if (closure.code == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument, "indirect call has a nil function value");
  }
  const abi::Status status = closure.code(*this, closure.environment, arguments, result);
  if (status == abi::Status::Ok) {
    impl_->clearError();
  }
  return status;
}

ReflectionType Runtime::reflectType(const abi::TypeDescriptor &type) const noexcept {
  return ReflectionType{&type};
}

abi::Status Runtime::reflectCall(const abi::Closure &function, const void *arguments,
                                 void *result) noexcept {
  return invokeClosure(function, arguments, result);
}

abi::Status Runtime::registerModule(const abi::ModuleDescriptor &module) noexcept {
  if (module.magic != abi::module_magic || module.object_version != abi::object_abi_version ||
      module.helper_version != abi::helper_abi_version) {
    return impl_->fail(abi::Status::VersionMismatch,
                       "module metadata version does not match runtime ABI v0");
  }
  if (module.module_name == nullptr || (module.type_count != 0 && module.types == nullptr) ||
      (module.root_count != 0 && module.roots == nullptr) ||
      (module.init_count != 0 && module.init_functions == nullptr)) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "module descriptor has an invalid table pointer");
  }
  if (impl_->bootstrap_state != Impl::BootstrapState::AcceptingModules) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "module registration is closed after bootstrap starts");
  }
  for (const abi::ModuleDescriptor *registered : impl_->modules) {
    if (safeView(registered->module_name) == safeView(module.module_name)) {
      return impl_->fail(abi::Status::InvalidDescriptor, "duplicate module identity");
    }
  }
  if (module.root_count > std::numeric_limits<std::uintptr_t>::max() - impl_->root_count) {
    return impl_->fail(abi::Status::Overflow, "module root count overflows uintptr");
  }
  for (std::uintptr_t index = 0; index < module.type_count; ++index) {
    if (module.types[index] == nullptr) {
      return impl_->fail(abi::Status::InvalidDescriptor,
                         "module type table contains a null descriptor");
    }
    const abi::Status status = validateType(*module.types[index]);
    if (status != abi::Status::Ok) {
      return status;
    }
    for (const abi::TypeDescriptor *registered : impl_->types) {
      if (sameType(*registered, *module.types[index]) &&
          (registered->size != module.types[index]->size ||
           registered->alignment != module.types[index]->alignment ||
           registered->pointer_bytes != module.types[index]->pointer_bytes)) {
        return impl_->fail(abi::Status::InvalidDescriptor,
                           "module type conflicts with a registered layout");
      }
    }
    for (std::uintptr_t prior = 0; prior < index; ++prior) {
      if (sameType(*module.types[prior], *module.types[index]) &&
          (module.types[prior]->size != module.types[index]->size ||
           module.types[prior]->alignment != module.types[index]->alignment ||
           module.types[prior]->pointer_bytes != module.types[index]->pointer_bytes)) {
        return impl_->fail(abi::Status::InvalidDescriptor,
                           "module type table contains conflicting layouts");
      }
    }
  }
  for (std::uintptr_t index = 0; index < module.root_count; ++index) {
    const abi::RootRange &root = module.roots[index];
    const std::uintptr_t words = root.bytes / sizeof(void *);
    if (root.bytes % sizeof(void *) != 0 || (root.bytes != 0 && root.begin == nullptr) ||
        root.pointer_bitmap_bytes != words || (words != 0 && root.pointer_bitmap == nullptr)) {
      return impl_->fail(abi::Status::InvalidDescriptor,
                         "module root range has invalid storage or bitmap bounds");
    }
    for (std::uintptr_t word = 0; word < words; ++word) {
      if (root.pointer_bitmap[word] > 1U) {
        return impl_->fail(abi::Status::InvalidDescriptor,
                           "module root bitmap contains a value other than zero or one");
      }
    }
  }
  for (std::uintptr_t index = 0; index < module.init_count; ++index) {
    if (module.init_functions[index] == nullptr) {
      return impl_->fail(abi::Status::InvalidDescriptor,
                         "module init table contains a null function");
    }
  }
  if (module.user_main.code != nullptr && impl_->user_main != nullptr) {
    return impl_->fail(abi::Status::InvalidDescriptor,
                       "more than one module exports a user main closure");
  }
  if (module.type_count > std::numeric_limits<std::size_t>::max() - impl_->types.size()) {
    return impl_->fail(abi::Status::Overflow, "module type count overflows native registry");
  }
  if (module.root_count >
      std::numeric_limits<std::size_t>::max() - impl_->global_root_tokens.size()) {
    return impl_->fail(abi::Status::Overflow, "module root count overflows native registry");
  }
  try {
    impl_->types.reserve(impl_->types.size() + static_cast<std::size_t>(module.type_count));
    impl_->modules.reserve(impl_->modules.size() + 1U);
    impl_->global_root_tokens.reserve(impl_->global_root_tokens.size() +
                                      static_cast<std::size_t>(module.root_count));
  } catch (const std::bad_alloc &) {
    return impl_->fail(abi::Status::AllocationFailure, "module registry allocation failed");
  }
  for (std::uintptr_t index = 0; index < module.type_count; ++index) {
    const abi::Status status = registerType(*module.types[index]);
    if (status != abi::Status::Ok) {
      return status;
    }
  }
  std::vector<std::uint64_t> root_tokens;
  try {
    root_tokens.reserve(static_cast<std::size_t>(module.root_count));
  } catch (const std::bad_alloc &) {
    return impl_->fail(abi::Status::AllocationFailure,
                       "module root token registry allocation failed");
  }
  for (std::uintptr_t index = 0; index < module.root_count; ++index) {
    std::uint64_t token = 0;
    const MemoryStatus status = impl_->heap.registerGlobalRoots(module.roots[index], token);
    if (status != MemoryStatus::Ok) {
      for (const std::uint64_t registered : root_tokens) {
        impl_->heap.unregisterGlobalRoots(registered);
      }
      return impl_->failMemory(status, abi::Status::InvalidDescriptor,
                               "module global-root registration failed");
    }
    root_tokens.push_back(token);
  }
  try {
    impl_->modules.push_back(&module);
  } catch (const std::bad_alloc &) {
    for (const std::uint64_t registered : root_tokens) {
      impl_->heap.unregisterGlobalRoots(registered);
    }
    return impl_->fail(abi::Status::AllocationFailure, "module registry allocation failed");
  }
  impl_->global_root_tokens.insert(impl_->global_root_tokens.end(), root_tokens.begin(),
                                   root_tokens.end());
  impl_->root_count += module.root_count;
  if (module.user_main.code != nullptr) {
    impl_->user_main = &module.user_main;
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::registerLinkedModules(const abi::ModuleDescriptor *modules,
                                           std::uintptr_t count) noexcept {
  if (count != 0 && modules == nullptr) {
    return impl_->fail(abi::Status::InvalidArgument,
                       "linked module descriptor range has a null beginning");
  }
  for (std::uintptr_t index = 0; index < count; ++index) {
    const abi::Status status = registerModule(modules[index]);
    if (status != abi::Status::Ok)
      return status;
  }
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::bootstrap() noexcept {
  if (impl_->bootstrap_state == Impl::BootstrapState::Succeeded) {
    return abi::Status::Ok;
  }
  if (impl_->bootstrap_state == Impl::BootstrapState::Failed) {
    return impl_->bootstrap_failure;
  }
  if (impl_->bootstrap_state == Impl::BootstrapState::Running) {
    return impl_->fail(abi::Status::InvalidArgument, "bootstrap cannot be entered recursively");
  }
  impl_->bootstrap_state = Impl::BootstrapState::Running;
  for (const abi::ModuleDescriptor *module : impl_->modules) {
    for (std::uintptr_t index = 0; index < module->init_count; ++index) {
      const abi::Status status = module->init_functions[index](*this);
      if (status != abi::Status::Ok) {
        impl_->bootstrap_failure = status;
        impl_->bootstrap_state = Impl::BootstrapState::Failed;
        return status;
      }
    }
  }
  impl_->bootstrap_state = Impl::BootstrapState::Succeeded;
  impl_->clearError();
  return abi::Status::Ok;
}

abi::Status Runtime::runUserMain() noexcept {
  const abi::Status started = bootstrap();
  if (started != abi::Status::Ok) {
    return started;
  }
  if (impl_->user_main == nullptr) {
    return impl_->fail(abi::Status::InvalidDescriptor, "no module registered user main");
  }
  return invokeClosure(*impl_->user_main, nullptr, nullptr);
}

std::uintptr_t Runtime::moduleCount() const noexcept { return impl_->modules.size(); }
std::uintptr_t Runtime::globalRootCount() const noexcept { return impl_->root_count; }

std::string_view ReflectionType::name() const noexcept {
  return descriptor == nullptr ? std::string_view{} : safeView(descriptor->name);
}
std::string_view ReflectionType::packagePath() const noexcept {
  return descriptor == nullptr ? std::string_view{} : safeView(descriptor->package_path);
}
abi::TypeKind ReflectionType::kind() const noexcept {
  return descriptor == nullptr ? abi::TypeKind::Invalid : descriptor->kind;
}
std::uint64_t ReflectionType::size() const noexcept {
  return descriptor == nullptr ? 0 : descriptor->size;
}
std::uint8_t ReflectionType::alignment() const noexcept {
  return descriptor == nullptr ? 0 : descriptor->alignment;
}
std::uint32_t ReflectionType::fieldCount() const noexcept {
  return descriptor == nullptr ? 0 : descriptor->field_count;
}
std::uint32_t ReflectionType::methodCount() const noexcept {
  return descriptor == nullptr ? 0 : descriptor->method_count;
}
const abi::FieldDescriptor *ReflectionType::field(std::uint32_t index) const noexcept {
  return descriptor == nullptr || index >= descriptor->field_count ? nullptr
                                                                   : &descriptor->fields[index];
}
const abi::MethodDescriptor *ReflectionType::method(std::uint32_t index) const noexcept {
  return descriptor == nullptr || index >= descriptor->method_count ? nullptr
                                                                    : &descriptor->methods[index];
}

abi::Status hashBytes(const abi::TypeDescriptor &type, const void *value, std::uint64_t seed,
                      std::uint64_t &result) noexcept {
  if (value == nullptr && type.size != 0) {
    return abi::Status::InvalidArgument;
  }
  const auto *bytes = static_cast<const std::uint8_t *>(value);
  std::uint64_t hash = 1469598103934665603ULL ^ seed;
  for (std::uint64_t index = 0; index < type.size; ++index) {
    hash ^= bytes[index];
    hash *= 1099511628211ULL;
  }
  result = mixHash(hash);
  return abi::Status::Ok;
}

abi::Status equalBytes(const abi::TypeDescriptor &type, const void *left, const void *right,
                       bool &result) noexcept {
  if ((left == nullptr || right == nullptr) && type.size != 0) {
    return abi::Status::InvalidArgument;
  }
  result = type.size == 0 || std::memcmp(left, right, static_cast<std::size_t>(type.size)) == 0;
  return abi::Status::Ok;
}

abi::Status hashFloat64(const abi::TypeDescriptor &type, const void *value, std::uint64_t seed,
                        std::uint64_t &result) noexcept {
  if (type.size != sizeof(double) || value == nullptr) {
    return abi::Status::InvalidArgument;
  }
  const double number = *static_cast<const double *>(value);
  std::uint64_t bits = 0;
  if (number == 0.0) {
    bits = 0;
  } else if (std::isnan(number)) {
    bits = 0x7ff8000000000000ULL ^ seed;
  } else {
    std::memcpy(&bits, &number, sizeof(bits));
  }
  result = mixHash(bits ^ seed);
  return abi::Status::Ok;
}

abi::Status equalFloat64(const abi::TypeDescriptor &type, const void *left, const void *right,
                         bool &result) noexcept {
  if (type.size != sizeof(double) || left == nullptr || right == nullptr) {
    return abi::Status::InvalidArgument;
  }
  result = *static_cast<const double *>(left) == *static_cast<const double *>(right);
  return abi::Status::Ok;
}

abi::Status hashString(const abi::TypeDescriptor &type, const void *value, std::uint64_t seed,
                       std::uint64_t &result) noexcept {
  if (type.size != sizeof(abi::String) || value == nullptr) {
    return abi::Status::InvalidArgument;
  }
  const abi::String &string = *static_cast<const abi::String *>(value);
  if (string.length != 0 && string.data == nullptr) {
    return abi::Status::InvalidArgument;
  }
  abi::TypeDescriptor bytes = type;
  bytes.size = string.length;
  return hashBytes(bytes, string.data, seed, result);
}

abi::Status equalString(const abi::TypeDescriptor &type, const void *left, const void *right,
                        bool &result) noexcept {
  result = false;
  if (type.size != sizeof(abi::String) || left == nullptr || right == nullptr) {
    return abi::Status::InvalidArgument;
  }
  const abi::String &left_string = *static_cast<const abi::String *>(left);
  const abi::String &right_string = *static_cast<const abi::String *>(right);
  if ((left_string.length != 0 && left_string.data == nullptr) ||
      (right_string.length != 0 && right_string.data == nullptr)) {
    return abi::Status::InvalidArgument;
  }
  result = left_string.length == right_string.length &&
           (left_string.length == 0 ||
            std::memcmp(left_string.data, right_string.data, left_string.length) == 0);
  return abi::Status::Ok;
}

namespace {

abi::HashFunction descriptorHash(const abi::TypeDescriptor &type) noexcept {
  return type.hash != nullptr ? type.hash
                              : ((type.flags & abi::TypeRegularMemory) != 0 ? hashBytes : nullptr);
}

abi::EqualFunction descriptorEqual(const abi::TypeDescriptor &type) noexcept {
  return type.equal != nullptr
             ? type.equal
             : ((type.flags & abi::TypeRegularMemory) != 0 ? equalBytes : nullptr);
}

bool sameDescriptorIdentity(const abi::TypeDescriptor &left,
                            const abi::TypeDescriptor &right) noexcept {
  return &left == &right ||
         (left.abi_version == right.abi_version && left.kind == right.kind &&
          left.type_hash == right.type_hash && safeView(left.name) == safeView(right.name) &&
          safeView(left.package_path) == safeView(right.package_path));
}

const void *interfaceValue(const abi::EmptyInterface &value, std::uintptr_t &direct_bits) noexcept {
  if (value.type == nullptr)
    return nullptr;
  if ((value.type->flags & abi::TypeDirectInterface) == 0)
    return value.data;
  direct_bits = reinterpret_cast<std::uintptr_t>(value.data);
  return &direct_bits;
}

} // namespace

abi::Status hashAggregate(const abi::TypeDescriptor &type, const void *value, std::uint64_t seed,
                          std::uint64_t &result) noexcept {
  result = 0;
  if (type.kind != abi::TypeKind::Struct || value == nullptr || type.field_count == 0U ||
      type.fields == nullptr)
    return abi::Status::InvalidDescriptor;
  std::uint64_t hash = mixHash(seed ^ type.type_hash);
  const auto *bytes = static_cast<const std::uint8_t *>(value);
  for (std::uint32_t index = 0; index < type.field_count; ++index) {
    const abi::FieldDescriptor &field = type.fields[index];
    if (field.type == nullptr || field.offset > type.size ||
        field.type->size > type.size - field.offset ||
        (field.type->flags & abi::TypeComparable) == 0)
      return abi::Status::InvalidDescriptor;
    const abi::HashFunction function = descriptorHash(*field.type);
    if (function == nullptr)
      return abi::Status::Unhashable;
    std::uint64_t field_hash = 0;
    const abi::Status status =
        function(*field.type, bytes + field.offset, hash ^ (static_cast<std::uint64_t>(index) + 1U),
                 field_hash);
    if (status != abi::Status::Ok)
      return status;
    hash = mixHash(hash ^ field_hash);
  }
  result = hash;
  return abi::Status::Ok;
}

abi::Status equalAggregate(const abi::TypeDescriptor &type, const void *left, const void *right,
                           bool &result) noexcept {
  result = false;
  if (type.kind != abi::TypeKind::Struct || left == nullptr || right == nullptr ||
      type.field_count == 0U || type.fields == nullptr)
    return abi::Status::InvalidDescriptor;
  const auto *left_bytes = static_cast<const std::uint8_t *>(left);
  const auto *right_bytes = static_cast<const std::uint8_t *>(right);
  for (std::uint32_t index = 0; index < type.field_count; ++index) {
    const abi::FieldDescriptor &field = type.fields[index];
    if (field.type == nullptr || field.offset > type.size ||
        field.type->size > type.size - field.offset ||
        (field.type->flags & abi::TypeComparable) == 0)
      return abi::Status::InvalidDescriptor;
    const abi::EqualFunction function = descriptorEqual(*field.type);
    if (function == nullptr)
      return abi::Status::Unhashable;
    bool field_equal = false;
    const abi::Status status =
        function(*field.type, left_bytes + field.offset, right_bytes + field.offset, field_equal);
    if (status != abi::Status::Ok)
      return status;
    if (!field_equal)
      return abi::Status::Ok;
  }
  result = true;
  return abi::Status::Ok;
}

abi::Status hashEmptyInterface(const abi::TypeDescriptor &type, const void *value,
                               std::uint64_t seed, std::uint64_t &result) noexcept {
  result = 0;
  if (type.kind != abi::TypeKind::Interface || type.size != sizeof(abi::EmptyInterface) ||
      value == nullptr)
    return abi::Status::InvalidDescriptor;
  const abi::EmptyInterface &shell = *static_cast<const abi::EmptyInterface *>(value);
  if (shell.type == nullptr) {
    result = mixHash(seed ^ UINT64_C(0x6e696c6966616365));
    return abi::Status::Ok;
  }
  if ((shell.type->flags & abi::TypeComparable) == 0)
    return abi::Status::Unhashable;
  const abi::HashFunction function = descriptorHash(*shell.type);
  if (function == nullptr)
    return abi::Status::Unhashable;
  std::uintptr_t direct_bits = 0;
  const void *dynamic_value = interfaceValue(shell, direct_bits);
  if (dynamic_value == nullptr && shell.type->size != 0)
    return abi::Status::InvalidArgument;
  return function(*shell.type, dynamic_value, mixHash(seed ^ shell.type->type_hash), result);
}

abi::Status equalEmptyInterface(const abi::TypeDescriptor &type, const void *left,
                                const void *right, bool &result) noexcept {
  result = false;
  if (type.kind != abi::TypeKind::Interface || type.size != sizeof(abi::EmptyInterface) ||
      left == nullptr || right == nullptr)
    return abi::Status::InvalidDescriptor;
  const abi::EmptyInterface &left_shell = *static_cast<const abi::EmptyInterface *>(left);
  const abi::EmptyInterface &right_shell = *static_cast<const abi::EmptyInterface *>(right);
  if (left_shell.type == nullptr || right_shell.type == nullptr) {
    result = left_shell.type == nullptr && right_shell.type == nullptr;
    return abi::Status::Ok;
  }
  if (!sameDescriptorIdentity(*left_shell.type, *right_shell.type))
    return abi::Status::Ok;
  if ((left_shell.type->flags & abi::TypeComparable) == 0)
    return abi::Status::Unhashable;
  const abi::EqualFunction function = descriptorEqual(*left_shell.type);
  if (function == nullptr)
    return abi::Status::Unhashable;
  std::uintptr_t left_bits = 0;
  std::uintptr_t right_bits = 0;
  const void *left_value = interfaceValue(left_shell, left_bits);
  const void *right_value = interfaceValue(right_shell, right_bits);
  if ((left_value == nullptr || right_value == nullptr) && left_shell.type->size != 0)
    return abi::Status::InvalidArgument;
  return function(*left_shell.type, left_value, right_value, result);
}

extern "C" abi::Status lions_rt_v0_hash_string(const abi::TypeDescriptor &type, const void *value,
                                               std::uint64_t seed, std::uint64_t &result) noexcept {
  return hashString(type, value, seed, result);
}
extern "C" abi::Status lions_rt_v0_equal_string(const abi::TypeDescriptor &type, const void *left,
                                                const void *right, bool &result) noexcept {
  return equalString(type, left, right, result);
}
extern "C" abi::Status lions_rt_v0_hash_aggregate(const abi::TypeDescriptor &type,
                                                  const void *value, std::uint64_t seed,
                                                  std::uint64_t &result) noexcept {
  return hashAggregate(type, value, seed, result);
}
extern "C" abi::Status lions_rt_v0_equal_aggregate(const abi::TypeDescriptor &type,
                                                   const void *left, const void *right,
                                                   bool &result) noexcept {
  return equalAggregate(type, left, right, result);
}
extern "C" abi::Status lions_rt_v0_hash_interface(const abi::TypeDescriptor &type,
                                                  const void *value, std::uint64_t seed,
                                                  std::uint64_t &result) noexcept {
  return hashEmptyInterface(type, value, seed, result);
}
extern "C" abi::Status lions_rt_v0_equal_interface(const abi::TypeDescriptor &type,
                                                   const void *left, const void *right,
                                                   bool &result) noexcept {
  return equalEmptyInterface(type, left, right, result);
}

} // namespace lions::runtime
