// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_CORE_H
#define LIONS_RUNTIME_CORE_H

#include "lions/Runtime/ObjectABI.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

namespace lions::runtime {

class Map;
class MapIterator;
class Channel;
class Scheduler;
class ExecutionContext;
class DeferInvocation;
class PointerFreeAllocationCache;

enum class LanguageFrameDisposition : std::uint32_t {
  Continue = 0,
  Unwind = 1,
  RecoveryOwner = 2,
};

struct AllocationStats final {
  std::uint64_t allocation_count = 0;
  std::uint64_t allocated_bytes = 0;
  std::uint64_t live_bytes = 0;
  std::uint64_t peak_live_bytes = 0;
};

// Provider-native memory/collector counters exposed for diagnostics and
// performance evidence.  These are monotonic counters or instantaneous byte
// gauges; pause duration remains a caller-side observation because the v1
// collector is stop-the-world and does not own a timing source.
struct RuntimeMemoryStats final {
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
  std::uint64_t committed_bytes = 0;
  std::uint64_t root_slots = 0;
  std::uint64_t frame_roots = 0;
  std::uint64_t trigger_bytes = 0;
};

// On-demand structural map diagnostics. Computing probe lengths scans the
// current table only when explicitly requested; ordinary map operations do
// not pay per-lookup instrumentation overhead.
struct MapDiagnostics final {
  std::uint64_t capacity = 0;
  std::uint64_t grow_count = 0;
  std::uint64_t occupied_probe_count = 0;
  std::uint64_t maximum_probe_length = 0;
};

using RuntimeFinalizerFunction = void (*)(void *object, void *context) noexcept;
using RuntimeAllocationInitializerFunction = bool (*)(void *object, void *context) noexcept;

struct ReflectionType final {
  const abi::TypeDescriptor *descriptor = nullptr;

  [[nodiscard]] std::string_view name() const noexcept;
  [[nodiscard]] std::string_view packagePath() const noexcept;
  [[nodiscard]] abi::TypeKind kind() const noexcept;
  [[nodiscard]] std::uint64_t size() const noexcept;
  [[nodiscard]] std::uint8_t alignment() const noexcept;
  [[nodiscard]] std::uint32_t fieldCount() const noexcept;
  [[nodiscard]] std::uint32_t methodCount() const noexcept;
  [[nodiscard]] const abi::FieldDescriptor *field(std::uint32_t index) const noexcept;
  [[nodiscard]] const abi::MethodDescriptor *method(std::uint32_t index) const noexcept;
};

class Runtime final {
public:
  Runtime();
  ~Runtime();

  Runtime(const Runtime &) = delete;
  Runtime &operator=(const Runtime &) = delete;

  void setAllocationLimit(std::uint64_t bytes) noexcept;
  [[nodiscard]] AllocationStats allocationStats() const noexcept;
  [[nodiscard]] RuntimeMemoryStats memoryStats() const noexcept;
  [[nodiscard]] std::string_view lastError() const noexcept;

  [[nodiscard]] abi::Status validateType(const abi::TypeDescriptor &type) const noexcept;
  [[nodiscard]] abi::Status registerType(const abi::TypeDescriptor &type) noexcept;
  [[nodiscard]] bool sameType(const abi::TypeDescriptor &left,
                              const abi::TypeDescriptor &right) const noexcept;

  [[nodiscard]] abi::Status allocate(const abi::TypeDescriptor &type, std::uintptr_t count,
                                     void *&result) noexcept;
  // Narrow compiler entry for a statically proven pointer-free backing array.
  // Unlike allocate(), this does not receive or revalidate a general-purpose
  // descriptor, but it still publishes the allocation through Heap.
  [[nodiscard]] abi::Status allocatePointerFree(std::uintptr_t element_size,
                                                std::uintptr_t element_alignment,
                                                std::uintptr_t count, void *&result) noexcept;
  // Generic pointer-free counterpart of allocateInitialized(). The caller
  // proves the shape and fully initializes all language-visible bytes before
  // the object is published.
  [[nodiscard]] abi::Status allocatePointerFreeInitialized(
      std::uintptr_t element_size, std::uintptr_t element_alignment, std::uintptr_t count,
      RuntimeAllocationInitializerFunction initializer, void *initializer_context,
      RuntimeFinalizerFunction finalizer, void *finalizer_context, void *&result) noexcept;
  [[nodiscard]] abi::Status
  allocatePointerFreeInitialized(PointerFreeAllocationCache &cache, std::uintptr_t element_size,
                                 std::uintptr_t element_alignment, std::uintptr_t count,
                                 RuntimeAllocationInitializerFunction initializer,
                                 void *initializer_context, RuntimeFinalizerFunction finalizer,
                                 void *finalizer_context, void *&result) noexcept;
  [[nodiscard]] abi::Status allocateInitialized(const abi::TypeDescriptor &type,
                                                std::uintptr_t count,
                                                RuntimeAllocationInitializerFunction initializer,
                                                void *initializer_context,
                                                RuntimeFinalizerFunction finalizer,
                                                void *finalizer_context, void *&result) noexcept;
  [[nodiscard]] abi::Status zero(const abi::TypeDescriptor &type, void *destination) noexcept;
  [[nodiscard]] abi::Status typedCopy(const abi::TypeDescriptor &type, void *destination,
                                      const void *source) noexcept;
  [[nodiscard]] abi::Status setFinalizer(void *object, RuntimeFinalizerFunction function,
                                         void *context) noexcept;
  [[nodiscard]] abi::Status runFinalizers() noexcept;
  [[nodiscard]] abi::Status collectStopTheWorld() noexcept;
  // Performs one bounded collection with roots resolved from committed
  // production goroutine statepoints.  Snapshot roots are registered only for
  // the duration of this call.
  [[nodiscard]] abi::Status collectStopTheWorld(Scheduler &scheduler) noexcept;
  [[nodiscard]] abi::Status beginConcurrentMark() noexcept;
  [[nodiscard]] abi::Status markConcurrent(std::uint64_t budget, std::uint64_t &processed) noexcept;
  [[nodiscard]] abi::Status finishConcurrentMark() noexcept;
  [[nodiscard]] abi::Status equal(const abi::TypeDescriptor &type, const void *left,
                                  const void *right, bool &result) noexcept;
  [[nodiscard]] abi::Status hash(const abi::TypeDescriptor &type, const void *value,
                                 std::uint64_t seed, std::uint64_t &result) noexcept;

  [[nodiscard]] abi::Status stringFromBytes(const void *bytes, std::uintptr_t length,
                                            abi::String &result) noexcept;
  [[nodiscard]] abi::Status stringConcat(const abi::String &left, const abi::String &right,
                                         abi::String &result) noexcept;
  [[nodiscard]] abi::Status stringCompare(const abi::String &left, const abi::String &right,
                                          int &result) const noexcept;
  [[nodiscard]] abi::Status stringSlice(const abi::String &value, std::uintptr_t low,
                                        std::uintptr_t high, abi::String &result) noexcept;
  [[nodiscard]] abi::Status stringToBytes(const abi::String &value,
                                          const abi::TypeDescriptor &byte_type,
                                          abi::Slice &result) noexcept;
  [[nodiscard]] abi::Status stringToRunes(const abi::String &value,
                                          const abi::TypeDescriptor &rune_type,
                                          abi::Slice &result) noexcept;
  [[nodiscard]] abi::Status runesToString(const abi::Slice &value, abi::String &result) noexcept;

  [[nodiscard]] abi::Status sliceMake(const abi::TypeDescriptor &element, std::uintptr_t length,
                                      std::uintptr_t capacity, abi::Slice &result) noexcept;
  [[nodiscard]] abi::Status sliceAppend(const abi::TypeDescriptor &element, abi::Slice source,
                                        const void *values, std::uintptr_t count,
                                        abi::Slice &result) noexcept;
  [[nodiscard]] abi::Status sliceCopy(const abi::TypeDescriptor &element, abi::Slice destination,
                                      abi::Slice source, std::uintptr_t &copied) noexcept;
  [[nodiscard]] abi::Status sliceClear(const abi::TypeDescriptor &element, void *data,
                                       std::uintptr_t length) noexcept;
  [[nodiscard]] abi::Status sliceReslice(abi::Slice source, std::uintptr_t low, std::uintptr_t high,
                                         std::uintptr_t maximum, std::uint64_t element_size,
                                         abi::Slice &result) noexcept;

  [[nodiscard]] abi::Status mapMake(const abi::TypeDescriptor &key,
                                    const abi::TypeDescriptor &value,
                                    std::unique_ptr<Map> &result) noexcept;
  [[nodiscard]] abi::Status mapMakeOwned(const abi::TypeDescriptor &key,
                                         const abi::TypeDescriptor &value, Map *&result) noexcept;
  [[nodiscard]] abi::Status mapMakeManaged(const abi::TypeDescriptor &key,
                                           const abi::TypeDescriptor &value, Map *&result) noexcept;
  [[nodiscard]] abi::Status mapMakeManagedHint(const abi::TypeDescriptor &key,
                                               const abi::TypeDescriptor &value,
                                               std::uintptr_t hint, Map *&result) noexcept;
  // Compiler-only placement path for a proven non-escaping map handle. The
  // caller owns the opaque, ABI-sized handle storage and must destroy it on
  // every normal or panic exit; pointer-bearing entries remain rooted by Map.
  [[nodiscard]] abi::Status mapMakeStack(const abi::TypeDescriptor &key,
                                         const abi::TypeDescriptor &value, void *storage,
                                         Map *&result) noexcept;
  [[nodiscard]] abi::Status mapMakeStackTrusted(const abi::TypeDescriptor &key,
                                                const abi::TypeDescriptor &value, void *storage,
                                                Map *&result) noexcept;
  [[nodiscard]] abi::Status mapMakeStackTrustedHint(const abi::TypeDescriptor &key,
                                                    const abi::TypeDescriptor &value,
                                                    std::uintptr_t hint, void *storage,
                                                    Map *&result) noexcept;
  [[nodiscard]] abi::Status mapMakeStackTrustedHintSized(const abi::TypeDescriptor &key,
                                                         const abi::TypeDescriptor &value,
                                                         std::uintptr_t hint, void *storage,
                                                         std::uintptr_t storage_bytes,
                                                         Map *&result) noexcept;
  static void mapDestroyStack(Map *map) noexcept;
  [[nodiscard]] abi::Status mapLookup(Map *map, const void *key, void *value, bool &found) noexcept;
  [[nodiscard]] abi::Status mapAssign(Map *map, const void *key, const void *value) noexcept;
  [[nodiscard]] static std::uintptr_t mapLength(const Map *map) noexcept;
  [[nodiscard]] static abi::Status mapDiagnostics(const Map *map, MapDiagnostics &result) noexcept;
  // Narrow compiler entries for statically addressable regular-memory keys.
  // The runtime verifies the actual map layout and falls back to the generic
  // descriptor path when the proof does not match the dynamic map object.
  [[nodiscard]] static abi::Status mapLookupRegular(Map *map, const void *key, void *value,
                                                    bool &found, std::uintptr_t key_size,
                                                    std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapAssignRegular(Map *map, const void *key, const void *value,
                                                    std::uintptr_t key_size,
                                                    std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapLookupFast64(Map *map, std::uint64_t key, void *value,
                                                   bool &found, std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapAssignFast64(Map *map, std::uint64_t key, const void *value,
                                                   std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapLookupFast64Trusted(Map *map, std::uint64_t key, void *value,
                                                          bool &found,
                                                          std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapAssignFast64Trusted(Map *map, std::uint64_t key,
                                                          const void *value,
                                                          std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapAssignFast64TrustedNativePointer(
      Map *map, std::uint64_t key, void *value) noexcept;
  [[nodiscard]] static abi::Status mapAssignFast64TrustedPointerFree(
      Map *map, std::uint64_t key, std::uint64_t value) noexcept;
  [[nodiscard]] static abi::Status mapLookupFast64Word(Map *map, std::uint64_t key,
                                                       std::uint64_t &value,
                                                       bool &found) noexcept;
  [[nodiscard]] static abi::Status mapLookupFast64WordTrusted(Map *map, std::uint64_t key,
                                                              std::uint64_t &value,
                                                              bool &found) noexcept;
  [[nodiscard]] static abi::Status mapDeleteFast64Trusted(Map *map, std::uint64_t key) noexcept;
  [[nodiscard]] static abi::Status mapLookupFastString(Map *map, const abi::String *key,
                                                       void *value, bool &found,
                                                       std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapAssignFastString(Map *map, const abi::String *key,
                                                       const void *value,
                                                       std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapLookupFastStringTrusted(Map *map, const abi::String *key,
                                                              void *value, bool &found,
                                                              std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapAssignFastStringTrusted(Map *map, const abi::String *key,
                                                              const void *value,
                                                              std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapLookupInterface(Map *map, const void *key, void *value,
                                                      bool &found, std::uintptr_t key_size,
                                                      std::uintptr_t value_size) noexcept;
  [[nodiscard]] static abi::Status mapAssignInterface(Map *map, const void *key, const void *value,
                                                      std::uintptr_t key_size,
                                                      std::uintptr_t value_size) noexcept;
  [[nodiscard]] abi::Status mapDelete(Map *map, const void *key) noexcept;
  [[nodiscard]] abi::Status mapClear(Map *map) noexcept;
  [[nodiscard]] abi::Status mapRangeNext(Map *map, std::uintptr_t &cursor, void *key, void *value,
                                         bool &valid) noexcept;
  [[nodiscard]] abi::Status mapRangeNextV2(Map *map, std::uintptr_t &cursor, void *key, void *value,
                                           bool &valid) noexcept;
  [[nodiscard]] abi::Status mapIter(Map *map, std::unique_ptr<MapIterator> &iterator) noexcept;
  [[nodiscard]] abi::Status mapIterNext(MapIterator &iterator, void *key, void *value,
                                        bool &valid) noexcept;

  [[nodiscard]] abi::Status interfaceBox(const abi::TypeDescriptor &type, const void *source,
                                         abi::EmptyInterface &result) noexcept;
  [[nodiscard]] abi::Status interfaceUnbox(const abi::EmptyInterface &source,
                                           const abi::TypeDescriptor &target, void *result,
                                           bool *ok) noexcept;
  [[nodiscard]] abi::Status interfaceEqual(const abi::EmptyInterface &left,
                                           const abi::EmptyInterface &right, bool &result) noexcept;
  [[nodiscard]] abi::Status interfaceConvert(const abi::EmptyInterface &source,
                                             const abi::TypeDescriptor &interface_type,
                                             abi::Interface &result) noexcept;
  [[nodiscard]] abi::Status interfaceInvoke(const abi::Interface &source,
                                            std::uint32_t method_index, const void *arguments,
                                            void *result) noexcept;

  [[nodiscard]] abi::Status makeClosure(abi::ClosureFunction code,
                                        const abi::TypeDescriptor *environment_type,
                                        const void *environment, abi::Closure &result) noexcept;
  [[nodiscard]] abi::Status invokeClosure(const abi::Closure &closure, const void *arguments,
                                          void *result) noexcept;

  [[nodiscard]] std::unique_ptr<ExecutionContext> makeExecutionContext();
  [[nodiscard]] abi::Status currentExecutionContext(ExecutionContext *&context,
                                                    std::uint64_t &goroutine_id) noexcept;
  [[nodiscard]] abi::Status activateExecutionContext(ExecutionContext &context,
                                                     std::uint64_t goroutine_id) noexcept;
  [[nodiscard]] abi::Status deactivateExecutionContext(ExecutionContext &context,
                                                       std::uint64_t goroutine_id) noexcept;
  [[nodiscard]] abi::Status enterLanguageFrame(ExecutionContext &context,
                                               std::uint64_t &token) noexcept;
  [[nodiscard]] abi::Status leaveLanguageFrame(ExecutionContext &context,
                                               std::uint64_t token) noexcept;
  [[nodiscard]] abi::Status registerFrameDefer(ExecutionContext &context, std::uint64_t token,
                                               abi::Closure closure) noexcept;
  [[nodiscard]] abi::Status runFrameDefers(ExecutionContext &context, std::uint64_t token) noexcept;
  [[nodiscard]] abi::Status beginFramePanic(ExecutionContext &context, std::uint64_t token,
                                            abi::EmptyInterface payload,
                                            std::uint64_t &recovery_owner) noexcept;
  [[nodiscard]] abi::Status languageFrameCheckpoint(ExecutionContext &context, std::uint64_t token,
                                                    LanguageFrameDisposition &disposition) noexcept;
  [[nodiscard]] abi::Status registerDefer(ExecutionContext &context, abi::Closure closure) noexcept;
  [[nodiscard]] abi::Status runDefers(ExecutionContext &context) noexcept;
  [[nodiscard]] abi::Status beginPanic(ExecutionContext &context,
                                       abi::EmptyInterface payload) noexcept;
  [[nodiscard]] abi::Status recover(const DeferInvocation &invocation,
                                    abi::EmptyInterface &payload) noexcept;
  [[nodiscard]] abi::Status runOpenDefers(ExecutionContext &context, std::uint64_t &bits,
                                          const abi::Closure *slots,
                                          std::uint32_t slot_count) noexcept;

  [[nodiscard]] ReflectionType reflectType(const abi::TypeDescriptor &type) const noexcept;
  [[nodiscard]] abi::Status reflectCall(const abi::Closure &function, const void *arguments,
                                        void *result) noexcept;

  [[nodiscard]] abi::Status registerModule(const abi::ModuleDescriptor &module) noexcept;
  // Register the compiler-emitted descriptors found by the linker startup
  // adapter.  Descriptor storage remains owned by the linked image and must
  // therefore outlive this Runtime, just like registerModule's input.
  [[nodiscard]] abi::Status registerLinkedModules(const abi::ModuleDescriptor *modules,
                                                  std::uintptr_t count) noexcept;
  [[nodiscard]] abi::Status bootstrap() noexcept;
  [[nodiscard]] abi::Status runUserMain() noexcept;
  [[nodiscard]] std::uintptr_t moduleCount() const noexcept;
  [[nodiscard]] std::uintptr_t globalRootCount() const noexcept;

  class Impl;

private:
  friend class Map;
  friend class MapIterator;
  friend class Channel;
  friend class ExecutionContext;
  [[nodiscard]] abi::Status writeChannelPayload(const abi::TypeDescriptor &type,
                                                void *destination, const void *source) noexcept;
  [[nodiscard]] bool containsManagedArenaAddress(const void *pointer) const noexcept;
  [[nodiscard]] abi::Status registerOwnedRoot(void **slot, std::uint64_t &token) noexcept;
  void unregisterOwnedRoot(std::uint64_t token) noexcept;
  [[nodiscard]] abi::Status invokeDeferred(ExecutionContext &context, std::uint64_t owner_token,
                                           abi::Closure closure) noexcept;
  std::unique_ptr<Impl> impl_;
};

class Map final {
public:
  ~Map();
  Map(const Map &) = delete;
  Map &operator=(const Map &) = delete;

  class Impl;

private:
  friend class Runtime;
  friend class MapIterator;
  explicit Map(std::unique_ptr<Impl> impl) noexcept;
  explicit Map(Impl *impl) noexcept;
  Impl *impl_ = nullptr;
};

class MapIterator final {
public:
  ~MapIterator();
  MapIterator(const MapIterator &) = delete;
  MapIterator &operator=(const MapIterator &) = delete;

  class Impl;

private:
  friend class Runtime;
  explicit MapIterator(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

class ExecutionContext final {
public:
  ~ExecutionContext();
  ExecutionContext(const ExecutionContext &) = delete;
  ExecutionContext &operator=(const ExecutionContext &) = delete;

  class Impl;

private:
  friend class Runtime;
  explicit ExecutionContext(Runtime &owner, std::unique_ptr<Impl> impl) noexcept;
  Runtime *owner_ = nullptr;
  std::unique_ptr<Impl> impl_;
};

// Capability passed only to the top-level closure invocation created for a defer.
// Lowering recover through this value prevents ordinary callees from recovering a
// caller's panic merely because they execute while a deferred call is on the stack.
class DeferInvocation final {
public:
  DeferInvocation(const DeferInvocation &) = delete;
  DeferInvocation &operator=(const DeferInvocation &) = delete;

private:
  friend class Runtime;
  DeferInvocation(ExecutionContext &context, std::uint64_t token,
                  std::uint64_t owner_token) noexcept
      : context_(&context), token_(token), owner_token_(owner_token) {}

  ExecutionContext *context_ = nullptr;
  std::uint64_t token_ = 0;
  std::uint64_t owner_token_ = 0;
};

[[nodiscard]] abi::Status hashBytes(const abi::TypeDescriptor &type, const void *value,
                                    std::uint64_t seed, std::uint64_t &result) noexcept;
[[nodiscard]] abi::Status equalBytes(const abi::TypeDescriptor &type, const void *left,
                                     const void *right, bool &result) noexcept;
[[nodiscard]] abi::Status hashFloat64(const abi::TypeDescriptor &type, const void *value,
                                      std::uint64_t seed, std::uint64_t &result) noexcept;
[[nodiscard]] abi::Status equalFloat64(const abi::TypeDescriptor &type, const void *left,
                                       const void *right, bool &result) noexcept;
[[nodiscard]] abi::Status hashString(const abi::TypeDescriptor &type, const void *value,
                                     std::uint64_t seed, std::uint64_t &result) noexcept;
[[nodiscard]] abi::Status equalString(const abi::TypeDescriptor &type, const void *left,
                                      const void *right, bool &result) noexcept;
[[nodiscard]] abi::Status hashAggregate(const abi::TypeDescriptor &type, const void *value,
                                        std::uint64_t seed, std::uint64_t &result) noexcept;
[[nodiscard]] abi::Status equalAggregate(const abi::TypeDescriptor &type, const void *left,
                                         const void *right, bool &result) noexcept;
[[nodiscard]] abi::Status hashEmptyInterface(const abi::TypeDescriptor &type, const void *value,
                                             std::uint64_t seed, std::uint64_t &result) noexcept;
[[nodiscard]] abi::Status equalEmptyInterface(const abi::TypeDescriptor &type, const void *left,
                                              const void *right, bool &result) noexcept;

// Stable callback symbols embedded by the production backend in TypeDescriptor
// records.  Their function signatures are exactly abi::HashFunction/EqualFunction.
extern "C" abi::Status lions_rt_v0_hash_string(const abi::TypeDescriptor &, const void *,
                                               std::uint64_t, std::uint64_t &) noexcept
    __asm__("lions.rt.v0.hash_string");
extern "C" abi::Status lions_rt_v0_equal_string(const abi::TypeDescriptor &, const void *,
                                                const void *, bool &) noexcept
    __asm__("lions.rt.v0.equal_string");
extern "C" abi::Status lions_rt_v0_hash_aggregate(const abi::TypeDescriptor &, const void *,
                                                  std::uint64_t, std::uint64_t &) noexcept
    __asm__("lions.rt.v0.hash_aggregate");
extern "C" abi::Status lions_rt_v0_equal_aggregate(const abi::TypeDescriptor &, const void *,
                                                   const void *, bool &) noexcept
    __asm__("lions.rt.v0.equal_aggregate");
extern "C" abi::Status lions_rt_v0_hash_interface(const abi::TypeDescriptor &, const void *,
                                                  std::uint64_t, std::uint64_t &) noexcept
    __asm__("lions.rt.v0.hash_interface");
extern "C" abi::Status lions_rt_v0_equal_interface(const abi::TypeDescriptor &, const void *,
                                                   const void *, bool &) noexcept
    __asm__("lions.rt.v0.equal_interface");

} // namespace lions::runtime

#endif
