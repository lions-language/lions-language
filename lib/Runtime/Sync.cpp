// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Sync.h"

#include <linux/futex.h>
#include <limits>
#include <sys/syscall.h>
#include <unistd.h>

namespace lions::runtime {
namespace {

void unlockMutex(void *raw) noexcept {
  static_cast<RuntimeInternalMutex *>(raw)->unlock();
}

} // namespace

void RuntimeInternalMutex::lock() noexcept {
  std::uint32_t expected = 0;
  if (state_.compare_exchange_strong(expected, 1, std::memory_order_acquire,
                                     std::memory_order_relaxed))
    return;
  while (state_.exchange(2, std::memory_order_acquire) != 0)
    static_cast<void>(
        ::syscall(SYS_futex, &state_, FUTEX_WAIT_PRIVATE, 2, nullptr, nullptr, 0));
}

void RuntimeInternalMutex::unlock() noexcept {
  if (state_.fetch_sub(1, std::memory_order_release) == 1)
    return;
  state_.store(0, std::memory_order_release);
  static_cast<void>(
      ::syscall(SYS_futex, &state_, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0));
}

RuntimeSemaphore::RuntimeSemaphore(Scheduler &scheduler, std::uint64_t initial) noexcept
    : scheduler_(&scheduler), available_(initial) {}

SchedulerStatus RuntimeSemaphore::acquire() noexcept {
  if (scheduler_ == nullptr || scheduler_->currentGoroutineId() == 0) {
    return SchedulerStatus::StateViolation;
  }
  mutex_.lock();
  if (available_ != 0) {
    --available_;
    mutex_.unlock();
    return SchedulerStatus::Ok;
  }
  std::uint64_t wait_node = 0;
  const SchedulerStatus prepared = scheduler_->prepareWaitCurrent(
      schedabi::WaitReason::Semaphore, schedabi::WaitKind::Semaphore, nullptr, 0, false,
      wait_node);
  if (prepared != SchedulerStatus::Ok) {
    mutex_.unlock();
    return prepared;
  }
  try {
    waiters_.push_back(wait_node);
  } catch (...) {
    (void)scheduler_->cancelWait(wait_node);
    mutex_.unlock();
    return SchedulerStatus::AllocationFailure;
  }
  return scheduler_->commitParkCurrent(wait_node, unlockMutex, &mutex_);
}

SchedulerStatus RuntimeSemaphore::release(std::uint64_t count) noexcept {
  if (scheduler_ == nullptr || count == 0) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  while (count != 0 && !waiters_.empty()) {
    const std::uint64_t wait_node = waiters_.front();
    waiters_.pop_front();
    const SchedulerStatus status = scheduler_->wake(wait_node);
    if (status != SchedulerStatus::Ok) {
      return status;
    }
    --count;
  }
  if (count > std::numeric_limits<std::uint64_t>::max() - available_) {
    return SchedulerStatus::InvalidArgument;
  }
  available_ += count;
  return SchedulerStatus::Ok;
}

std::uint64_t RuntimeSemaphore::available() const noexcept {
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  return available_;
}

std::uint64_t RuntimeSemaphore::waiting() const noexcept {
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  return waiters_.size();
}

SchedulerStatus RuntimeMutex::lock() noexcept {
  if (scheduler_ == nullptr || scheduler_->currentGoroutineId() == 0) {
    return SchedulerStatus::StateViolation;
  }
  mutex_.lock();
  if (!locked_) {
    locked_ = true;
    mutex_.unlock();
    return SchedulerStatus::Ok;
  }
  std::uint64_t wait_node = 0;
  const SchedulerStatus prepared = scheduler_->prepareWaitCurrent(
      schedabi::WaitReason::Mutex, schedabi::WaitKind::Mutex, nullptr, 0, false,
      wait_node);
  if (prepared != SchedulerStatus::Ok) {
    mutex_.unlock();
    return prepared;
  }
  try {
    waiters_.push_back(Waiter{wait_node});
  } catch (...) {
    (void)scheduler_->cancelWait(wait_node);
    mutex_.unlock();
    return SchedulerStatus::AllocationFailure;
  }
  return scheduler_->commitParkCurrent(wait_node, unlockMutex, &mutex_);
}

SchedulerStatus RuntimeMutex::unlock() noexcept {
  if (scheduler_ == nullptr || scheduler_->currentGoroutineId() == 0) {
    return SchedulerStatus::StateViolation;
  }
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  if (!locked_) {
    return SchedulerStatus::StateViolation;
  }
  if (waiters_.empty()) {
    locked_ = false;
    return SchedulerStatus::Ok;
  }
  const Waiter waiter = waiters_.front();
  waiters_.pop_front();
  const SchedulerStatus status = scheduler_->wake(waiter.node);
  if (status != SchedulerStatus::Ok) {
    waiters_.push_front(waiter);
  }
  return status;
}

std::uint64_t RuntimeMutex::waiting() const noexcept {
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  return waiters_.size();
}

SchedulerStatus RuntimeNote::wait() noexcept {
  if (scheduler_ == nullptr || scheduler_->currentGoroutineId() == 0) {
    return SchedulerStatus::StateViolation;
  }
  mutex_.lock();
  if (notified_) {
    mutex_.unlock();
    return SchedulerStatus::Ok;
  }
  std::uint64_t wait_node = 0;
  const SchedulerStatus prepared = scheduler_->prepareWaitCurrent(
      schedabi::WaitReason::Notify, schedabi::WaitKind::Notify, nullptr, 0, false,
      wait_node);
  if (prepared != SchedulerStatus::Ok) {
    mutex_.unlock();
    return prepared;
  }
  try {
    waiters_.push_back(wait_node);
  } catch (...) {
    (void)scheduler_->cancelWait(wait_node);
    mutex_.unlock();
    return SchedulerStatus::AllocationFailure;
  }
  return scheduler_->commitParkCurrent(wait_node, unlockMutex, &mutex_);
}

SchedulerStatus RuntimeNote::notify() noexcept {
  if (scheduler_ == nullptr) {
    return SchedulerStatus::InvalidArgument;
  }
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  notified_ = true;
  while (!waiters_.empty()) {
    const std::uint64_t wait_node = waiters_.front();
    waiters_.pop_front();
    const SchedulerStatus status = scheduler_->wake(wait_node);
    if (status != SchedulerStatus::Ok) {
      return status;
    }
  }
  return SchedulerStatus::Ok;
}

void RuntimeNote::clear() noexcept {
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  notified_ = false;
}

bool RuntimeNote::notified() const noexcept {
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  return notified_;
}

std::uint64_t RuntimeNote::waiting() const noexcept {
  std::lock_guard<RuntimeInternalMutex> lock(mutex_);
  return waiters_.size();
}

} // namespace lions::runtime
