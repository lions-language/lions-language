// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <algorithm>
#include <mutex>
#include <new>
#include <vector>

namespace lions::runtime {
namespace {

bool validReason(SafepointReason reason) noexcept {
  return reason == SafepointReason::Collection || reason == SafepointReason::StackGrowth ||
         reason == SafepointReason::Preemption;
}

} // namespace

class SafepointCoordinator::Impl final {
public:
  struct Mutator final {
    std::uint64_t token = 0;
    MutatorState state = MutatorState::Running;
  };

  auto find(std::uint64_t token) noexcept {
    return std::find_if(mutators.begin(), mutators.end(),
                        [&](const Mutator &mutator) { return mutator.token == token; });
  }

  auto find(std::uint64_t token) const noexcept {
    return std::find_if(mutators.begin(), mutators.end(),
                        [&](const Mutator &mutator) { return mutator.token == token; });
  }

  mutable std::mutex mutex;
  std::vector<Mutator> mutators;
  std::uint64_t next_token = 1;
  std::uint64_t epoch = 0;
  bool stop_requested = false;
  SafepointReason reason = SafepointReason::Collection;
};

SafepointCoordinator::SafepointCoordinator() : impl_(std::make_unique<Impl>()) {}
SafepointCoordinator::~SafepointCoordinator() = default;

MemoryStatus SafepointCoordinator::registerMutator(std::uint64_t &token) noexcept {
  token = 0;
  if (impl_ == nullptr) {
    return MemoryStatus::AllocationFailure;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->stop_requested) {
    return MemoryStatus::PhaseViolation;
  }
  try {
    token = impl_->next_token++;
    impl_->mutators.push_back(Impl::Mutator{token, MutatorState::Running});
  } catch (const std::bad_alloc &) {
    token = 0;
    return MemoryStatus::AllocationFailure;
  }
  return MemoryStatus::Ok;
}

void SafepointCoordinator::unregisterMutator(std::uint64_t token) noexcept {
  if (impl_ == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto mutator = impl_->find(token);
  if (mutator != impl_->mutators.end()) {
    mutator->state = MutatorState::Dead;
    impl_->mutators.erase(mutator);
  }
}

MemoryStatus SafepointCoordinator::request(SafepointReason reason) noexcept {
  if (impl_ == nullptr) {
    return MemoryStatus::AllocationFailure;
  }
  if (!validReason(reason)) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->stop_requested) {
    return MemoryStatus::PhaseViolation;
  }
  impl_->reason = reason;
  impl_->stop_requested = true;
  ++impl_->epoch;
  return MemoryStatus::Ok;
}

MemoryStatus SafepointCoordinator::poll(std::uint64_t token) noexcept {
  if (impl_ == nullptr || token == 0) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto mutator = impl_->find(token);
  if (mutator == impl_->mutators.end()) {
    return MemoryStatus::InvalidArgument;
  }
  if (mutator->state == MutatorState::Native || mutator->state == MutatorState::Dead) {
    return MemoryStatus::PhaseViolation;
  }
  if (!impl_->stop_requested) {
    if (mutator->state == MutatorState::Parked) {
      mutator->state = MutatorState::Running;
    }
    return MemoryStatus::Ok;
  }
  mutator->state = MutatorState::Parked;
  return MemoryStatus::SafepointRequired;
}

MemoryStatus SafepointCoordinator::enterNative(std::uint64_t token, bool roots_published) noexcept {
  if (impl_ == nullptr || token == 0) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto mutator = impl_->find(token);
  if (mutator == impl_->mutators.end()) {
    return MemoryStatus::InvalidArgument;
  }
  if (mutator->state != MutatorState::Running) {
    return MemoryStatus::PhaseViolation;
  }
  if (!roots_published) {
    return MemoryStatus::RootViolation;
  }
  mutator->state = MutatorState::Native;
  return MemoryStatus::Ok;
}

MemoryStatus SafepointCoordinator::leaveNative(std::uint64_t token) noexcept {
  if (impl_ == nullptr || token == 0) {
    return MemoryStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto mutator = impl_->find(token);
  if (mutator == impl_->mutators.end()) {
    return MemoryStatus::InvalidArgument;
  }
  if (mutator->state != MutatorState::Native) {
    return MemoryStatus::PhaseViolation;
  }
  if (impl_->stop_requested) {
    mutator->state = MutatorState::Parked;
    return MemoryStatus::SafepointRequired;
  }
  mutator->state = MutatorState::Running;
  return MemoryStatus::Ok;
}

void SafepointCoordinator::resume() noexcept {
  if (impl_ == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (!impl_->stop_requested) {
    return;
  }
  impl_->stop_requested = false;
  for (Impl::Mutator &mutator : impl_->mutators) {
    if (mutator.state == MutatorState::Parked) {
      mutator.state = MutatorState::Running;
    }
  }
}

bool SafepointCoordinator::requested() const noexcept {
  if (impl_ == nullptr) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->stop_requested;
}

bool SafepointCoordinator::allStopped() const noexcept {
  if (impl_ == nullptr) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (!impl_->stop_requested) {
    return false;
  }
  return std::all_of(
      impl_->mutators.begin(), impl_->mutators.end(), [](const Impl::Mutator &mutator) {
        return mutator.state == MutatorState::Parked || mutator.state == MutatorState::Native ||
               mutator.state == MutatorState::Dead;
      });
}

std::uint64_t SafepointCoordinator::epoch() const noexcept {
  if (impl_ == nullptr) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->epoch;
}

} // namespace lions::runtime
