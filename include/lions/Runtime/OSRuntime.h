// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_OS_RUNTIME_H
#define LIONS_RUNTIME_OS_RUNTIME_H

#include "lions/Runtime/Scheduler.h"

#include <chrono>
#include <cstdint>
#include <memory>

namespace lions::runtime {

enum class OSRuntimeStatus : std::uint8_t {
  Ok,
  Timeout,
  InvalidArgument,
  NotFound,
  StateViolation,
  AllocationFailure,
  SystemError,
  Unsupported,
};

[[nodiscard]] const char *osRuntimeStatusName(OSRuntimeStatus status) noexcept;

class TimerQueue final {
public:
  explicit TimerQueue(Scheduler &scheduler);
  ~TimerQueue();
  TimerQueue(const TimerQueue &) = delete;
  TimerQueue &operator=(const TimerQueue &) = delete;

  using Clock = std::chrono::steady_clock;
  using TimePoint = Clock::time_point;

  [[nodiscard]] OSRuntimeStatus waitUntil(TimePoint deadline,
                                          std::uint64_t &timer_id) noexcept;
  [[nodiscard]] OSRuntimeStatus waitFor(std::chrono::nanoseconds duration,
                                        std::uint64_t &timer_id) noexcept;
  [[nodiscard]] OSRuntimeStatus cancel(std::uint64_t timer_id) noexcept;
  [[nodiscard]] OSRuntimeStatus poll(TimePoint now, std::uint64_t &fired) noexcept;
  [[nodiscard]] std::uint64_t pending() const noexcept;

  class Impl;

private:
  std::unique_ptr<Impl> impl_;
};

enum PollInterest : std::uint32_t {
  PollReadable = 1U << 0U,
  PollWritable = 1U << 1U,
};

class LinuxNetPoller final {
public:
  explicit LinuxNetPoller(Scheduler &scheduler);
  ~LinuxNetPoller();
  LinuxNetPoller(const LinuxNetPoller &) = delete;
  LinuxNetPoller &operator=(const LinuxNetPoller &) = delete;

  [[nodiscard]] OSRuntimeStatus status() const noexcept;
  [[nodiscard]] OSRuntimeStatus waitCurrent(int fd, std::uint32_t interests,
                                            std::uint64_t &generation) noexcept;
  [[nodiscard]] OSRuntimeStatus cancel(std::uint64_t generation) noexcept;
  [[nodiscard]] OSRuntimeStatus poll(int timeout_milliseconds,
                                     std::uint64_t &woken) noexcept;
  [[nodiscard]] std::uint64_t pending() const noexcept;
  [[nodiscard]] std::uint64_t staleEvents() const noexcept;

  class Impl;

private:
  std::unique_ptr<Impl> impl_;
};

} // namespace lions::runtime

#endif
