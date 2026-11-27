// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <new>
#include <utility>
#include <vector>

namespace lions::runtime {
namespace {

bool validStrategy(StackStrategy strategy) noexcept {
  return strategy == StackStrategy::Fixed || strategy == StackStrategy::Reserved ||
         strategy == StackStrategy::Copying;
}

bool addressInRange(std::uintptr_t address, std::uintptr_t begin, std::uint64_t bytes) noexcept {
  return address >= begin && address - begin < bytes;
}

} // namespace

class GrowingStack::Impl final {
public:
  struct ExternalPointer final {
    std::uint64_t token = 0;
    void **slot = nullptr;
  };

  Impl(Heap &owner, std::uint64_t initial, std::uint64_t maximum, StackStrategy selected) noexcept
      : heap(&owner), maximum_bytes(maximum) {
    metrics.strategy = selected;
    if (!validStrategy(selected) || initial == 0 || maximum < initial ||
        maximum > std::numeric_limits<std::size_t>::max()) {
      status = MemoryStatus::InvalidArgument;
      return;
    }
    if (selected == StackStrategy::Reserved) {
      status = arena.reserve(maximum);
      if (status == MemoryStatus::Ok) {
        status = arena.commit(0, initial);
      }
      if (status != MemoryStatus::Ok) {
        return;
      }
      metrics.capacity = initial;
    } else {
      // Stack bytes have no language-level zero-value contract. Reused stacks
      // are already intentionally left uncleared, so avoid eagerly touching
      // every page of a fresh stack as well.
      storage.reset(new (std::nothrow) std::byte[static_cast<std::size_t>(initial)]);
      if (storage == nullptr) {
        status = MemoryStatus::AllocationFailure;
        return;
      }
      metrics.capacity = initial;
    }
    status = heap->registerStackRange(base(), metrics.capacity, range_token);
    if (status != MemoryStatus::Ok) {
      storage.reset();
      arena.release();
      metrics.capacity = 0;
    }
  }

  Impl(Heap &owner, void *initial_storage, std::uint64_t initial,
       std::uint64_t maximum, GrowingStack::StorageReleaseFunction release,
       void *release_context) noexcept
      : heap(&owner), maximum_bytes(maximum), external_storage(initial_storage),
        external_release(release), external_release_context(release_context) {
    metrics.strategy = StackStrategy::Copying;
    if (initial_storage == nullptr || initial == 0 || maximum < initial ||
        maximum > std::numeric_limits<std::size_t>::max() || release == nullptr) {
      status = MemoryStatus::InvalidArgument;
      return;
    }
    metrics.capacity = initial;
    status = heap->registerStackRange(base(), metrics.capacity, range_token);
    if (status != MemoryStatus::Ok) {
      releaseExternalStorage();
      metrics.capacity = 0;
    }
  }

  ~Impl() {
    if (heap != nullptr && range_token != 0) {
      heap->unregisterStackRange(range_token);
    }
    releaseExternalStorage();
  }

  void *base() const noexcept {
    if (metrics.strategy == StackStrategy::Reserved)
      return arena.data();
    return external_storage != nullptr ? external_storage : storage.get();
  }

  void releaseExternalStorage() noexcept {
    if (external_storage == nullptr)
      return;
    if (external_release != nullptr)
      external_release(external_storage, external_release_context);
    external_storage = nullptr;
  }

  bool inUsed(const void *pointer) const noexcept {
    if (pointer == nullptr || base() == nullptr) {
      return false;
    }
    return addressInRange(reinterpret_cast<std::uintptr_t>(pointer),
                          reinterpret_cast<std::uintptr_t>(base()), metrics.used);
  }

  bool inCapacity(const void *pointer) const noexcept {
    if (pointer == nullptr || base() == nullptr) {
      return false;
    }
    return addressInRange(reinterpret_cast<std::uintptr_t>(pointer),
                          reinterpret_cast<std::uintptr_t>(base()), metrics.capacity);
  }

  MemoryStatus
  validatePointerSlots(const std::vector<std::uint64_t> &pointer_slot_offsets) noexcept {
    for (std::size_t index = 0; index < pointer_slot_offsets.size(); ++index) {
      const std::uint64_t offset = pointer_slot_offsets[index];
      if (offset % alignof(void *) != 0 || offset > metrics.used ||
          sizeof(void *) > metrics.used - offset) {
        return MemoryStatus::InvalidStackMap;
      }
      for (std::size_t previous = 0; previous < index; ++previous) {
        if (pointer_slot_offsets[previous] == offset) {
          return MemoryStatus::InvalidStackMap;
        }
      }
      void *value = nullptr;
      std::memcpy(&value, static_cast<const std::byte *>(base()) + offset, sizeof(value));
      if (inCapacity(value) && !inUsed(value)) {
        return MemoryStatus::RootViolation;
      }
    }
    for (const ExternalPointer &external : external_pointers) {
      if (external.slot == nullptr || *external.slot == nullptr) {
        continue;
      }
      if (!inUsed(*external.slot)) {
        return MemoryStatus::RootViolation;
      }
    }
    return MemoryStatus::Ok;
  }

  std::uint64_t growthCapacity(std::uint64_t required) const noexcept {
    std::uint64_t target = metrics.capacity;
    while (target < required) {
      if (target >= maximum_bytes || target > maximum_bytes - target) {
        target = maximum_bytes;
      } else {
        target *= 2U;
      }
    }
    return target;
  }

  Heap *heap = nullptr;
  MemoryStatus status = MemoryStatus::Ok;
  std::uint64_t maximum_bytes = 0;
  std::uint64_t range_token = 0;
  std::uint64_t next_external_token = 1;
  StackMetrics metrics;
  VirtualArena arena;
  std::unique_ptr<std::byte[]> storage;
  void *external_storage = nullptr;
  GrowingStack::StorageReleaseFunction external_release = nullptr;
  void *external_release_context = nullptr;
  std::vector<ExternalPointer> external_pointers;
};

GrowingStack::GrowingStack(Heap &heap, std::uint64_t initial_bytes, std::uint64_t maximum_bytes,
                           StackStrategy strategy)
    : impl_(std::make_unique<Impl>(heap, initial_bytes, maximum_bytes, strategy)) {}

GrowingStack::GrowingStack(Heap &heap, void *initial_storage,
                           std::uint64_t initial_bytes,
                           std::uint64_t maximum_bytes,
                           StorageReleaseFunction release,
                           void *release_context)
    : impl_(std::make_unique<Impl>(heap, initial_storage, initial_bytes,
                                  maximum_bytes, release, release_context)) {}

GrowingStack::~GrowingStack() = default;

MemoryStatus GrowingStack::status() const noexcept {
  return impl_ == nullptr ? MemoryStatus::AllocationFailure : impl_->status;
}

MemoryStatus GrowingStack::setUsed(std::uint64_t bytes) noexcept {
  if (impl_ == nullptr) {
    return MemoryStatus::AllocationFailure;
  }
  if (bytes > impl_->metrics.capacity) {
    impl_->status = MemoryStatus::InvalidArgument;
    return impl_->status;
  }
  impl_->metrics.used = bytes;
  impl_->status = MemoryStatus::Ok;
  return impl_->status;
}

MemoryStatus GrowingStack::grow(std::uint64_t required_bytes,
                                const std::vector<std::uint64_t> &pointer_slot_offsets) noexcept {
  if (impl_ == nullptr || impl_->heap == nullptr || impl_->base() == nullptr) {
    return MemoryStatus::AllocationFailure;
  }
  if (required_bytes == 0) {
    impl_->status = MemoryStatus::InvalidArgument;
    return impl_->status;
  }
  if (impl_->heap->phase() != GCPhase::Idle) {
    impl_->status = MemoryStatus::SafepointRequired;
    return impl_->status;
  }
  if (const MemoryStatus validation = impl_->validatePointerSlots(pointer_slot_offsets);
      validation != MemoryStatus::Ok) {
    impl_->status = validation;
    return impl_->status;
  }
  if (required_bytes <= impl_->metrics.capacity) {
    impl_->status = MemoryStatus::Ok;
    return impl_->status;
  }
  if (required_bytes > impl_->maximum_bytes || impl_->metrics.strategy == StackStrategy::Fixed) {
    impl_->status = MemoryStatus::StackOverflow;
    return impl_->status;
  }
  if (const MemoryStatus prohibition = impl_->heap->verifyNoHeapToStackPointers();
      prohibition != MemoryStatus::Ok) {
    impl_->status = prohibition;
    return impl_->status;
  }
  const std::uint64_t target = impl_->growthCapacity(required_bytes);
  if (impl_->metrics.strategy == StackStrategy::Reserved) {
    const MemoryStatus committed =
        impl_->arena.commit(impl_->metrics.capacity, target - impl_->metrics.capacity);
    if (committed != MemoryStatus::Ok) {
      impl_->status = committed;
      return impl_->status;
    }
    impl_->status = impl_->heap->updateStackRange(impl_->range_token, impl_->base(), target);
    if (impl_->status != MemoryStatus::Ok) {
      return impl_->status;
    }
    impl_->metrics.capacity = target;
    ++impl_->metrics.growth_count;
    impl_->heap->noteSafepoint();
    return impl_->status;
  }

  std::unique_ptr<std::byte[]> replacement(new (std::nothrow)
                                               std::byte[static_cast<std::size_t>(target)]{});
  if (replacement == nullptr) {
    impl_->status = MemoryStatus::AllocationFailure;
    return impl_->status;
  }
  if (impl_->metrics.used != 0) {
    std::memcpy(replacement.get(), impl_->base(), static_cast<std::size_t>(impl_->metrics.used));
  }
  const std::uintptr_t old_base = reinterpret_cast<std::uintptr_t>(impl_->base());
  const std::uintptr_t new_base = reinterpret_cast<std::uintptr_t>(replacement.get());
  std::uint64_t adjusted_stack = 0;
  for (std::uint64_t offset : pointer_slot_offsets) {
    void *value = nullptr;
    std::memcpy(&value, replacement.get() + offset, sizeof(value));
    if (impl_->inUsed(value)) {
      value =
          reinterpret_cast<void *>(new_base + (reinterpret_cast<std::uintptr_t>(value) - old_base));
      std::memcpy(replacement.get() + offset, &value, sizeof(value));
      ++adjusted_stack;
    }
  }
  impl_->status = impl_->heap->updateStackRange(impl_->range_token, replacement.get(), target);
  if (impl_->status != MemoryStatus::Ok) {
    return impl_->status;
  }
  std::uint64_t adjusted_external = 0;
  for (const Impl::ExternalPointer &external : impl_->external_pointers) {
    if (external.slot == nullptr || *external.slot == nullptr) {
      continue;
    }
    *external.slot = reinterpret_cast<void *>(
        new_base + (reinterpret_cast<std::uintptr_t>(*external.slot) - old_base));
    ++adjusted_external;
  }
  impl_->releaseExternalStorage();
  impl_->storage = std::move(replacement);
  impl_->metrics.capacity = target;
  ++impl_->metrics.growth_count;
  impl_->metrics.copied_bytes += impl_->metrics.used;
  impl_->metrics.adjusted_stack_pointers += adjusted_stack;
  impl_->metrics.adjusted_external_pointers += adjusted_external;
  impl_->heap->noteSafepoint();
  impl_->status = MemoryStatus::Ok;
  return impl_->status;
}

MemoryStatus GrowingStack::growDownward(
    std::uint64_t required_bytes,
    const std::vector<std::uint64_t> &pointer_slot_offsets,
    std::intptr_t &displacement) noexcept {
  displacement = 0;
  if (impl_ == nullptr || impl_->heap == nullptr || impl_->base() == nullptr) {
    return MemoryStatus::AllocationFailure;
  }
  if (required_bytes == 0 || impl_->metrics.used > impl_->metrics.capacity) {
    impl_->status = MemoryStatus::InvalidArgument;
    return impl_->status;
  }
  if (impl_->heap->phase() != GCPhase::Idle) {
    impl_->status = MemoryStatus::SafepointRequired;
    return impl_->status;
  }
  if (required_bytes <= impl_->metrics.capacity) {
    impl_->status = MemoryStatus::Ok;
    return impl_->status;
  }
  if (required_bytes > impl_->maximum_bytes ||
      impl_->metrics.strategy == StackStrategy::Fixed) {
    impl_->status = MemoryStatus::StackOverflow;
    return impl_->status;
  }
  if (const MemoryStatus prohibition = impl_->heap->verifyNoHeapToStackPointers();
      prohibition != MemoryStatus::Ok) {
    impl_->status = prohibition;
    return impl_->status;
  }

  const std::uintptr_t old_base = reinterpret_cast<std::uintptr_t>(impl_->base());
  const std::uintptr_t old_top = old_base + impl_->metrics.capacity;
  const std::uintptr_t old_live = old_top - impl_->metrics.used;
  for (std::size_t index = 0; index < pointer_slot_offsets.size(); ++index) {
    const std::uint64_t offset = pointer_slot_offsets[index];
    if (offset % alignof(void *) != 0 || offset > impl_->metrics.capacity ||
        sizeof(void *) > impl_->metrics.capacity - offset || old_base + offset < old_live) {
      impl_->status = MemoryStatus::InvalidStackMap;
      return impl_->status;
    }
    for (std::size_t previous = 0; previous < index; ++previous) {
      if (pointer_slot_offsets[previous] == offset) {
        impl_->status = MemoryStatus::InvalidStackMap;
        return impl_->status;
      }
    }
    void *value = nullptr;
    std::memcpy(&value, reinterpret_cast<const void *>(old_base + offset), sizeof(value));
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(value);
    if (value != nullptr && address >= old_base && address < old_top && address < old_live) {
      impl_->status = MemoryStatus::RootViolation;
      return impl_->status;
    }
  }
  for (const Impl::ExternalPointer &external : impl_->external_pointers) {
    if (external.slot == nullptr || *external.slot == nullptr) {
      continue;
    }
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(*external.slot);
    if (address < old_live || address >= old_top) {
      impl_->status = MemoryStatus::RootViolation;
      return impl_->status;
    }
  }

  const std::uint64_t target = impl_->growthCapacity(required_bytes);
  if (impl_->metrics.strategy == StackStrategy::Reserved) {
    const MemoryStatus committed =
        impl_->arena.commit(impl_->metrics.capacity, target - impl_->metrics.capacity);
    if (committed != MemoryStatus::Ok) {
      impl_->status = committed;
      return impl_->status;
    }
    impl_->status = impl_->heap->updateStackRange(impl_->range_token, impl_->base(), target);
    if (impl_->status != MemoryStatus::Ok) {
      return impl_->status;
    }
    impl_->metrics.capacity = target;
    ++impl_->metrics.growth_count;
    impl_->heap->noteSafepoint();
    return impl_->status;
  }

  std::unique_ptr<std::byte[]> replacement(
      new (std::nothrow) std::byte[static_cast<std::size_t>(target)]{});
  if (replacement == nullptr) {
    impl_->status = MemoryStatus::AllocationFailure;
    return impl_->status;
  }
  const std::uintptr_t new_base = reinterpret_cast<std::uintptr_t>(replacement.get());
  const std::uintptr_t new_top = new_base + target;
  const std::uintptr_t new_live = new_top - impl_->metrics.used;
  if (impl_->metrics.used != 0) {
    std::memcpy(reinterpret_cast<void *>(new_live), reinterpret_cast<const void *>(old_live),
                static_cast<std::size_t>(impl_->metrics.used));
  }
  const auto delta = static_cast<std::intptr_t>(new_top) -
                     static_cast<std::intptr_t>(old_top);
  std::uint64_t adjusted_stack = 0;
  for (const std::uint64_t offset : pointer_slot_offsets) {
    const std::uintptr_t new_slot = new_base + offset + (target - impl_->metrics.capacity);
    void *value = nullptr;
    std::memcpy(&value, reinterpret_cast<const void *>(new_slot), sizeof(value));
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(value);
    if (value != nullptr && address >= old_live && address < old_top) {
      value = reinterpret_cast<void *>(static_cast<std::intptr_t>(address) + delta);
      std::memcpy(reinterpret_cast<void *>(new_slot), &value, sizeof(value));
      ++adjusted_stack;
    }
  }
  impl_->status = impl_->heap->updateStackRange(impl_->range_token, replacement.get(), target);
  if (impl_->status != MemoryStatus::Ok) {
    return impl_->status;
  }
  std::uint64_t adjusted_external = 0;
  for (const Impl::ExternalPointer &external : impl_->external_pointers) {
    if (external.slot == nullptr || *external.slot == nullptr) {
      continue;
    }
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(*external.slot);
    *external.slot = reinterpret_cast<void *>(static_cast<std::intptr_t>(address) + delta);
    ++adjusted_external;
  }
  impl_->releaseExternalStorage();
  impl_->storage = std::move(replacement);
  impl_->metrics.capacity = target;
  ++impl_->metrics.growth_count;
  impl_->metrics.copied_bytes += impl_->metrics.used;
  impl_->metrics.adjusted_stack_pointers += adjusted_stack;
  impl_->metrics.adjusted_external_pointers += adjusted_external;
  impl_->heap->noteSafepoint();
  displacement = delta;
  impl_->status = MemoryStatus::Ok;
  return impl_->status;
}

MemoryStatus GrowingStack::registerExternalPointer(void **slot, std::uint64_t &token) noexcept {
  token = 0;
  if (impl_ == nullptr || impl_->heap == nullptr || slot == nullptr) {
    return MemoryStatus::InvalidArgument;
  }
  if (impl_->heap->phase() != GCPhase::Idle) {
    impl_->status = MemoryStatus::SafepointRequired;
    return impl_->status;
  }
  // A stackful scheduler may register a wait payload while the goroutine is
  // still running, before its exact used extent is published by the context
  // switch. Capacity membership is the stable ownership check at prepare
  // time; grow() revalidates the tighter live extent at relocation time.
  if (*slot != nullptr && !impl_->inCapacity(*slot)) {
    impl_->status = MemoryStatus::RootViolation;
    return impl_->status;
  }
  for (const Impl::ExternalPointer &external : impl_->external_pointers) {
    if (external.slot == slot) {
      impl_->status = MemoryStatus::RootViolation;
      return impl_->status;
    }
  }
  try {
    token = impl_->next_external_token++;
    impl_->external_pointers.push_back(Impl::ExternalPointer{token, slot});
  } catch (const std::bad_alloc &) {
    token = 0;
    impl_->status = MemoryStatus::AllocationFailure;
    return impl_->status;
  }
  impl_->status = MemoryStatus::Ok;
  return impl_->status;
}

void GrowingStack::unregisterExternalPointer(std::uint64_t token) noexcept {
  if (impl_ == nullptr) {
    return;
  }
  impl_->external_pointers.erase(std::remove_if(impl_->external_pointers.begin(),
                                                impl_->external_pointers.end(),
                                                [&](const Impl::ExternalPointer &external) {
                                                  return external.token == token;
                                                }),
                                 impl_->external_pointers.end());
}

MemoryStatus GrowingStack::prepareForReuse(std::uint64_t initial_bytes) noexcept {
  if (impl_ == nullptr || impl_->base() == nullptr || initial_bytes == 0)
    return MemoryStatus::InvalidArgument;
  if (impl_->metrics.strategy != StackStrategy::Copying ||
      impl_->metrics.capacity != initial_bytes || !impl_->external_pointers.empty())
    return MemoryStatus::RootViolation;
  impl_->metrics.used = 0;
  impl_->status = MemoryStatus::Ok;
  return MemoryStatus::Ok;
}

void *GrowingStack::at(std::uint64_t offset) const noexcept {
  if (impl_ == nullptr || impl_->base() == nullptr || offset >= impl_->metrics.capacity) {
    return nullptr;
  }
  return static_cast<std::byte *>(impl_->base()) + offset;
}

void *GrowingStack::base() const noexcept { return impl_ == nullptr ? nullptr : impl_->base(); }

StackMetrics GrowingStack::metrics() const noexcept {
  return impl_ == nullptr ? StackMetrics{} : impl_->metrics;
}

} // namespace lions::runtime
