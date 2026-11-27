// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/OSRuntime.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <mutex>
#include <new>
#include <vector>

#if defined(__linux__)
#include <sys/epoll.h>
#include <unistd.h>
#endif

namespace lions::runtime {
namespace {

void unlockMutex(void *raw) noexcept { static_cast<std::mutex *>(raw)->unlock(); }

OSRuntimeStatus fromScheduler(SchedulerStatus status) noexcept {
  switch (status) {
  case SchedulerStatus::Ok:
    return OSRuntimeStatus::Ok;
  case SchedulerStatus::InvalidArgument:
    return OSRuntimeStatus::InvalidArgument;
  case SchedulerStatus::AllocationFailure:
    return OSRuntimeStatus::AllocationFailure;
  case SchedulerStatus::NotFound:
    return OSRuntimeStatus::NotFound;
  default:
    return OSRuntimeStatus::StateViolation;
  }
}

} // namespace

const char *osRuntimeStatusName(OSRuntimeStatus status) noexcept {
  switch (status) {
  case OSRuntimeStatus::Ok:
    return "ok";
  case OSRuntimeStatus::Timeout:
    return "timeout";
  case OSRuntimeStatus::InvalidArgument:
    return "invalid-argument";
  case OSRuntimeStatus::NotFound:
    return "not-found";
  case OSRuntimeStatus::StateViolation:
    return "state-violation";
  case OSRuntimeStatus::AllocationFailure:
    return "allocation-failure";
  case OSRuntimeStatus::SystemError:
    return "system-error";
  case OSRuntimeStatus::Unsupported:
    return "unsupported";
  }
  return "unknown";
}

class TimerQueue::Impl final {
public:
  struct Timer final {
    std::uint64_t id = 0;
    std::uint64_t wait_node = 0;
    TimePoint deadline;
  };

  explicit Impl(Scheduler &owner) : scheduler(&owner) {}

  Scheduler *scheduler = nullptr;
  mutable std::mutex mutex;
  std::vector<Timer> timers;
  std::uint64_t next_id = 1;
};

TimerQueue::TimerQueue(Scheduler &scheduler) : impl_(std::make_unique<Impl>(scheduler)) {}
TimerQueue::~TimerQueue() = default;

OSRuntimeStatus TimerQueue::waitUntil(TimePoint deadline,
                                      std::uint64_t &timer_id) noexcept {
  timer_id = 0;
  if (impl_ == nullptr || impl_->scheduler == nullptr ||
      impl_->scheduler->currentGoroutineId() == 0) {
    return OSRuntimeStatus::StateViolation;
  }
  if (deadline <= Clock::now()) {
    return OSRuntimeStatus::Ok;
  }
  impl_->mutex.lock();
  std::uint64_t wait_node = 0;
  const SchedulerStatus prepared = impl_->scheduler->prepareWaitCurrent(
      schedabi::WaitReason::Timer, schedabi::WaitKind::Timer, nullptr, 0, false,
      wait_node);
  if (prepared != SchedulerStatus::Ok) {
    impl_->mutex.unlock();
    return fromScheduler(prepared);
  }
  timer_id = impl_->next_id++;
  try {
    impl_->timers.push_back(Impl::Timer{timer_id, wait_node, deadline});
  } catch (const std::bad_alloc &) {
    (void)impl_->scheduler->cancelWait(wait_node);
    timer_id = 0;
    impl_->mutex.unlock();
    return OSRuntimeStatus::AllocationFailure;
  }
  const SchedulerStatus parked =
      impl_->scheduler->commitParkCurrent(wait_node, unlockMutex, &impl_->mutex);
  return fromScheduler(parked);
}

OSRuntimeStatus TimerQueue::waitFor(std::chrono::nanoseconds duration,
                                    std::uint64_t &timer_id) noexcept {
  if (duration.count() < 0) {
    timer_id = 0;
    return OSRuntimeStatus::InvalidArgument;
  }
  return waitUntil(Clock::now() + duration, timer_id);
}

OSRuntimeStatus TimerQueue::cancel(std::uint64_t timer_id) noexcept {
  if (impl_ == nullptr || timer_id == 0) {
    return OSRuntimeStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto timer = std::find_if(impl_->timers.begin(), impl_->timers.end(),
                                  [&](const Impl::Timer &value) {
                                    return value.id == timer_id;
                                  });
  if (timer == impl_->timers.end()) {
    return OSRuntimeStatus::NotFound;
  }
  const std::uint64_t wait_node = timer->wait_node;
  impl_->timers.erase(timer);
  return fromScheduler(impl_->scheduler->cancelWait(wait_node));
}

OSRuntimeStatus TimerQueue::poll(TimePoint now, std::uint64_t &fired) noexcept {
  fired = 0;
  if (impl_ == nullptr || impl_->scheduler == nullptr) {
    return OSRuntimeStatus::InvalidArgument;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  // Expiration order is deliberately unspecified. Remove fired timers with
  // swap-pop so polling a batch is linear instead of repeatedly shifting the
  // remaining vector (quadratic when many timers become ready together).
  for (std::size_t index = 0; index < impl_->timers.size();) {
    if (impl_->timers[index].deadline > now) {
      ++index;
      continue;
    }
    const std::uint64_t wait_node = impl_->timers[index].wait_node;
    impl_->timers[index] = impl_->timers.back();
    impl_->timers.pop_back();
    const SchedulerStatus status = impl_->scheduler->wake(wait_node);
    if (status != SchedulerStatus::Ok) {
      return fromScheduler(status);
    }
    ++fired;
  }
  return fired == 0 ? OSRuntimeStatus::Timeout : OSRuntimeStatus::Ok;
}

std::uint64_t TimerQueue::pending() const noexcept {
  if (impl_ == nullptr) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->timers.size();
}

class LinuxNetPoller::Impl final {
public:
  struct Registration final {
    std::uint64_t generation = 0;
    std::uint64_t wait_node = 0;
    int fd = -1;
    std::uint32_t interests = 0;
  };

  explicit Impl(Scheduler &owner) : scheduler(&owner) {
#if defined(__linux__)
    epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    current_status = epoll_fd >= 0 ? OSRuntimeStatus::Ok : OSRuntimeStatus::SystemError;
#else
    current_status = OSRuntimeStatus::Unsupported;
#endif
  }

  ~Impl() {
#if defined(__linux__)
    if (epoll_fd >= 0) {
      close(epoll_fd);
    }
#endif
  }

  Scheduler *scheduler = nullptr;
  mutable std::mutex mutex;
  OSRuntimeStatus current_status = OSRuntimeStatus::Ok;
  int epoll_fd = -1;
  std::uint64_t next_generation = 1;
  std::uint64_t stale_events = 0;
  std::vector<Registration> registrations;
};

LinuxNetPoller::LinuxNetPoller(Scheduler &scheduler)
    : impl_(std::make_unique<Impl>(scheduler)) {}
LinuxNetPoller::~LinuxNetPoller() = default;

OSRuntimeStatus LinuxNetPoller::status() const noexcept {
  return impl_ == nullptr ? OSRuntimeStatus::AllocationFailure : impl_->current_status;
}

OSRuntimeStatus LinuxNetPoller::waitCurrent(int fd, std::uint32_t interests,
                                            std::uint64_t &generation) noexcept {
  generation = 0;
  if (impl_ == nullptr || impl_->scheduler == nullptr || fd < 0 || interests == 0 ||
      (interests & ~(PollReadable | PollWritable)) != 0 ||
      impl_->scheduler->currentGoroutineId() == 0) {
    return OSRuntimeStatus::InvalidArgument;
  }
#if !defined(__linux__)
  return OSRuntimeStatus::Unsupported;
#else
  impl_->mutex.lock();
  if (impl_->current_status != OSRuntimeStatus::Ok ||
      std::any_of(impl_->registrations.begin(), impl_->registrations.end(),
                  [&](const Impl::Registration &value) { return value.fd == fd; })) {
    impl_->mutex.unlock();
    return OSRuntimeStatus::StateViolation;
  }
  std::uint64_t wait_node = 0;
  const SchedulerStatus prepared = impl_->scheduler->prepareWaitCurrent(
      schedabi::WaitReason::Network, schedabi::WaitKind::Network, nullptr, 0, false,
      wait_node);
  if (prepared != SchedulerStatus::Ok) {
    impl_->mutex.unlock();
    return fromScheduler(prepared);
  }
  generation = impl_->next_generation++;
  epoll_event event{};
  event.events = EPOLLONESHOT;
  if ((interests & PollReadable) != 0) {
    event.events |= EPOLLIN;
  }
  if ((interests & PollWritable) != 0) {
    event.events |= EPOLLOUT;
  }
  event.data.u64 = generation;
  if (epoll_ctl(impl_->epoll_fd, EPOLL_CTL_ADD, fd, &event) != 0) {
    (void)impl_->scheduler->cancelWait(wait_node);
    impl_->mutex.unlock();
    generation = 0;
    return OSRuntimeStatus::SystemError;
  }
  try {
    impl_->registrations.push_back(
        Impl::Registration{generation, wait_node, fd, interests});
  } catch (const std::bad_alloc &) {
    (void)epoll_ctl(impl_->epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
    (void)impl_->scheduler->cancelWait(wait_node);
    impl_->mutex.unlock();
    generation = 0;
    return OSRuntimeStatus::AllocationFailure;
  }
  const SchedulerStatus parked =
      impl_->scheduler->commitParkCurrent(wait_node, unlockMutex, &impl_->mutex);
  return fromScheduler(parked);
#endif
}

OSRuntimeStatus LinuxNetPoller::cancel(std::uint64_t generation) noexcept {
  if (impl_ == nullptr || generation == 0) {
    return OSRuntimeStatus::InvalidArgument;
  }
#if !defined(__linux__)
  return OSRuntimeStatus::Unsupported;
#else
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto registration = std::find_if(
      impl_->registrations.begin(), impl_->registrations.end(),
      [&](const Impl::Registration &value) { return value.generation == generation; });
  if (registration == impl_->registrations.end()) {
    return OSRuntimeStatus::NotFound;
  }
  const int fd = registration->fd;
  const std::uint64_t wait_node = registration->wait_node;
  impl_->registrations.erase(registration);
  (void)epoll_ctl(impl_->epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
  return fromScheduler(impl_->scheduler->cancelWait(wait_node));
#endif
}

OSRuntimeStatus LinuxNetPoller::poll(int timeout_milliseconds,
                                     std::uint64_t &woken) noexcept {
  woken = 0;
  if (impl_ == nullptr || timeout_milliseconds < -1) {
    return OSRuntimeStatus::InvalidArgument;
  }
#if !defined(__linux__)
  return OSRuntimeStatus::Unsupported;
#else
  std::array<epoll_event, 64> events{};
  const int count = epoll_wait(impl_->epoll_fd, events.data(), events.size(),
                               timeout_milliseconds);
  if (count < 0) {
    return errno == EINTR ? OSRuntimeStatus::Ok : OSRuntimeStatus::SystemError;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  for (int index = 0; index < count; ++index) {
    const std::uint64_t generation = events[static_cast<std::size_t>(index)].data.u64;
    const auto registration = std::find_if(
        impl_->registrations.begin(), impl_->registrations.end(),
        [&](const Impl::Registration &value) { return value.generation == generation; });
    if (registration == impl_->registrations.end()) {
      ++impl_->stale_events;
      continue;
    }
    const int fd = registration->fd;
    const std::uint64_t wait_node = registration->wait_node;
    impl_->registrations.erase(registration);
    (void)epoll_ctl(impl_->epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
    const SchedulerStatus status = impl_->scheduler->wake(wait_node);
    if (status != SchedulerStatus::Ok) {
      return fromScheduler(status);
    }
    ++woken;
  }
  return count == 0 ? OSRuntimeStatus::Timeout : OSRuntimeStatus::Ok;
#endif
}

std::uint64_t LinuxNetPoller::pending() const noexcept {
  if (impl_ == nullptr) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->registrations.size();
}

std::uint64_t LinuxNetPoller::staleEvents() const noexcept {
  if (impl_ == nullptr) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->stale_events;
}

} // namespace lions::runtime
