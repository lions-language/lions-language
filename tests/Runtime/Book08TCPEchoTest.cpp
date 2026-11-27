// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/OSRuntime.h"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string_view>
#include <vector>

#if defined(__linux__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::LinuxNetPoller;
using lions::runtime::OSRuntimeStatus;
using lions::runtime::PollReadable;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;

int failures = 0;
void expect(bool condition, std::string_view message) {
  if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}

#if defined(__linux__)
constexpr std::size_t client_count = 256;
constexpr std::size_t payload_size = 1024;

struct EchoTask final {
  LinuxNetPoller *poller = nullptr;
  int fd = -1;
  std::uint64_t generation = 0;
  std::uint64_t checksum = 0;
  bool exact = false;
};

void echoEntry(void *raw) noexcept {
  auto *task = static_cast<EchoTask *>(raw);
  if (task->poller->waitCurrent(task->fd, PollReadable, task->generation) !=
      OSRuntimeStatus::Ok) return;
  std::array<std::byte, payload_size> payload{};
  if (recv(task->fd, payload.data(), payload.size(), MSG_WAITALL) !=
      static_cast<ssize_t>(payload.size())) return;
  for (const std::byte value : payload) task->checksum += std::to_integer<unsigned>(value);
  if (send(task->fd, payload.data(), payload.size(), MSG_NOSIGNAL) !=
      static_cast<ssize_t>(payload.size())) return;
  task->exact = true;
}

bool runOne(Scheduler &scheduler, std::uint64_t machine, GoroutineStopReason expected) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == expected;
}
#endif

} // namespace

int main() {
#if !defined(__linux__)
  std::cout << "PASS Book 8 slice 05B TCP echo: unsupported target skipped explicitly\n";
  return 0;
#else
  SchedulerConfig config; config.local_queue_capacity = 512;
  Scheduler scheduler(config); std::uint64_t machine = 0;
  expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "TCP echo owns one scheduler P");
  LinuxNetPoller poller(scheduler);
  const int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  int reuse = 1;
  sockaddr_in address{}; address.sin_family = AF_INET; address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = 0; socklen_t address_size = sizeof(address);
  bool listener_ready = listener >= 0;
  std::string_view failed_call = "socket";
  int setup_error = listener_ready ? 0 : errno;
  const auto record = [&](const int status, const std::string_view call) {
    if (listener_ready && status != 0) {
      listener_ready = false;
      failed_call = call;
      setup_error = errno;
    }
  };
  if (listener_ready) record(setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)), "setsockopt");
  if (listener_ready) record(bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)), "bind");
  if (listener_ready) record(listen(listener, static_cast<int>(client_count)), "listen");
  if (listener_ready) record(getsockname(listener, reinterpret_cast<sockaddr *>(&address), &address_size), "getsockname");
  expect(listener_ready, "loopback listener binds an ephemeral port");
  if (!listener_ready) {
    std::cerr << "TCP setup: " << failed_call << ": " << std::strerror(setup_error) << '\n';
    if (listener >= 0) close(listener);
    return 1;
  }

  std::vector<int> clients; std::vector<int> servers;
  clients.reserve(client_count); servers.reserve(client_count);
  bool connected = true;
  for (std::size_t index = 0; index < client_count; ++index) {
    const int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    connected &= client >= 0 && connect(client, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0;
    const int server = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    connected &= server >= 0; clients.push_back(client); servers.push_back(server);
  }
  expect(connected, "256 loopback clients connect and are accepted exactly");

  std::vector<EchoTask> tasks(client_count); bool parked = true;
  for (std::size_t index = 0; index < client_count; ++index) {
    tasks[index].poller = &poller; tasks[index].fd = servers[index];
    std::uint64_t goroutine = 0;
    parked &= scheduler.spawn(echoEntry, &tasks[index], goroutine, 1) == SchedulerStatus::Ok;
  }
  for (std::size_t index = 0; index < client_count; ++index)
    parked &= runOne(scheduler, machine, GoroutineStopReason::Parked);
  expect(parked && poller.pending() == client_count, "every server fd parks one generation-tagged G");

  std::array<std::byte, payload_size> payload{};
  std::uint64_t expected_checksum = 0;
  for (std::size_t index = 0; index < payload.size(); ++index) {
    payload[index] = static_cast<std::byte>((index * 17U + 3U) & 0xffU);
    expected_checksum += std::to_integer<unsigned>(payload[index]);
  }
  bool written = true;
  for (const int client : clients)
    written &= send(client, payload.data(), payload.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(payload.size());
  std::uint64_t total_woken = 0;
  while (total_woken < client_count) {
    std::uint64_t woken = 0;
    const OSRuntimeStatus status = poller.poll(1000, woken);
    if (status != OSRuntimeStatus::Ok || woken == 0) { written = false; break; }
    total_woken += woken;
    for (std::uint64_t index = 0; index < woken; ++index)
      written &= runOne(scheduler, machine, GoroutineStopReason::Finished);
  }
  expect(written && total_woken == client_count && poller.pending() == 0,
         "epoll batches wake and finish all 256 echo goroutines");

  bool echoed = true;
  std::array<std::byte, payload_size> response{};
  for (std::size_t index = 0; index < client_count; ++index) {
    echoed &= recv(clients[index], response.data(), response.size(), MSG_WAITALL) ==
              static_cast<ssize_t>(response.size()) && response == payload && tasks[index].exact &&
              tasks[index].checksum == expected_checksum;
  }
  expect(echoed, "every client receives its exact 1 KiB checksum payload");
  for (const int fd : clients) close(fd);
  for (const int fd : servers) close(fd);
  close(listener);
  expect(scheduler.validate() == SchedulerStatus::Ok && scheduler.releaseProcessor(machine) == SchedulerStatus::Ok,
         "TCP echo shutdown closes all scheduler and fd ownership");
  if (failures) return 1;
  std::cout << "PASS Book 8 slice 05B TCP echo: 256 clients, 1 KiB checksum, graceful stop\n";
  return 0;
#endif
}
