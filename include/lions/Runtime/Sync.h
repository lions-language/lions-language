// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_SYNC_H
#define LIONS_RUNTIME_SYNC_H

#include "lions/Runtime/Scheduler.h"

#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>

namespace lions::runtime {

class RuntimeInternalMutex final {
public:
  void lock() noexcept;
  void unlock() noexcept;

private:
  std::atomic<std::uint32_t> state_{0};
};

class RuntimeSemaphore final {
public:
  explicit RuntimeSemaphore(Scheduler &scheduler, std::uint64_t initial = 0) noexcept;

  [[nodiscard]] SchedulerStatus acquire() noexcept;
  [[nodiscard]] SchedulerStatus release(std::uint64_t count = 1) noexcept;
  [[nodiscard]] std::uint64_t available() const noexcept;
  [[nodiscard]] std::uint64_t waiting() const noexcept;

private:
  Scheduler *scheduler_ = nullptr;
  mutable RuntimeInternalMutex mutex_;
  std::uint64_t available_ = 0;
  std::deque<std::uint64_t> waiters_;
};

class RuntimeMutex final {
public:
  explicit RuntimeMutex(Scheduler &scheduler) noexcept : scheduler_(&scheduler) {}

  [[nodiscard]] SchedulerStatus lock() noexcept;
  [[nodiscard]] SchedulerStatus unlock() noexcept;
  [[nodiscard]] std::uint64_t waiting() const noexcept;

private:
  struct Waiter final {
    std::uint64_t node = 0;
  };

  Scheduler *scheduler_ = nullptr;
  mutable RuntimeInternalMutex mutex_;
  bool locked_ = false;
  std::deque<Waiter> waiters_;
};

class RuntimeNote final {
public:
  explicit RuntimeNote(Scheduler &scheduler) noexcept : scheduler_(&scheduler) {}

  [[nodiscard]] SchedulerStatus wait() noexcept;
  [[nodiscard]] SchedulerStatus notify() noexcept;
  void clear() noexcept;
  [[nodiscard]] bool notified() const noexcept;
  [[nodiscard]] std::uint64_t waiting() const noexcept;

private:
  Scheduler *scheduler_ = nullptr;
  mutable RuntimeInternalMutex mutex_;
  bool notified_ = false;
  std::deque<std::uint64_t> waiters_;
};

} // namespace lions::runtime

#endif
