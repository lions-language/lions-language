// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string_view>
#include <thread>
#include <type_traits>

namespace {

namespace abi = lions::runtime::schedabi;
using lions::runtime::Channel;
using lions::runtime::ChannelOperation;
using lions::runtime::ChannelSelectCase;
using lions::runtime::ChannelStatus;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerConfig;
using lions::runtime::SchedulerStatus;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

bool runOne(Scheduler &scheduler, std::uint64_t machine, GoroutineStopReason reason) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == reason;
}

bool drain(Scheduler &scheduler, std::uint64_t machine) {
  for (std::uint64_t iteration = 0; iteration < 100000; ++iteration) {
    GoroutineRunResult result;
    const SchedulerStatus status = scheduler.run(machine, result);
    if (status == SchedulerStatus::Empty) {
      return true;
    }
    if (status != SchedulerStatus::Ok) {
      return false;
    }
  }
  return false;
}

struct ReceiveTask final {
  Channel *channel = nullptr;
  std::uint64_t value = 0xaaaaaaaaaaaaaaaaULL;
  bool received = false;
  ChannelStatus status = ChannelStatus::StateViolation;
};

void receiveEntry(void *raw) noexcept {
  auto *task = static_cast<ReceiveTask *>(raw);
  std::uint64_t local = task->value;
  task->status = task->channel->receive(&local, task->received, true);
  task->value = local;
}

struct SendTask final {
  Channel *channel = nullptr;
  std::uint64_t value = 0;
  ChannelStatus status = ChannelStatus::StateViolation;
};

void sendEntry(void *raw) noexcept {
  auto *task = static_cast<SendTask *>(raw);
  // Force the payload itself onto the G stack so the channel wait node must
  // use scheduler-owned external-pointer registration.
  std::uint64_t local = task->value;
  task->status = task->channel->send(&local, true);
}

struct SelectTask final {
  Scheduler *scheduler = nullptr;
  Channel *first = nullptr;
  Channel *second = nullptr;
  bool has_default = false;
  std::size_t chosen = std::numeric_limits<std::size_t>::max();
  std::uint64_t first_value = 0;
  std::uint64_t second_value = 0;
  bool first_ok = false;
  bool second_ok = false;
  ChannelStatus status = ChannelStatus::StateViolation;
};

void selectEntry(void *raw) noexcept {
  auto *task = static_cast<SelectTask *>(raw);
  ChannelSelectCase cases[] = {
      {task->first, ChannelOperation::Receive, nullptr, &task->first_value, &task->first_ok},
      {task->second, ChannelOperation::Receive, nullptr, &task->second_value, &task->second_ok},
  };
  task->status = Channel::select(*task->scheduler, cases, 2, task->has_default, task->chosen);
}

struct ReadySelectTask final {
  Scheduler *scheduler = nullptr;
  Channel *first = nullptr;
  Channel *second = nullptr;
  std::uint32_t iterations = 0;
  std::array<std::uint32_t, 2> selected{};
  bool exact = true;
};

void readySelectEntry(void *raw) noexcept {
  auto *task = static_cast<ReadySelectTask *>(raw);
  for (std::uint32_t iteration = 0; iteration < task->iterations; ++iteration) {
    std::uint64_t values[2] = {};
    bool received[2] = {};
    ChannelSelectCase cases[] = {
        {task->first, ChannelOperation::Receive, nullptr, &values[0], &received[0]},
        {task->second, ChannelOperation::Receive, nullptr, &values[1], &received[1]},
    };
    std::size_t chosen = std::numeric_limits<std::size_t>::max();
    if (Channel::select(*task->scheduler, cases, 2, false, chosen) != ChannelStatus::Ok ||
        chosen >= 2 || !received[chosen] || received[1U - chosen]) {
      task->exact = false;
      return;
    }
    ++task->selected[chosen];
    std::uint64_t replacement = static_cast<std::uint64_t>(iteration) + 3U;
    Channel *selected_channel = chosen == 0 ? task->first : task->second;
    if (selected_channel->send(&replacement, false) != ChannelStatus::Ok) {
      task->exact = false;
      return;
    }
  }
}

struct Pipeline final {
  Channel *channel = nullptr;
  std::uint64_t count = 0;
  std::uint64_t sum = 0;
  bool exact = true;
};

void producerEntry(void *raw) noexcept {
  auto *pipeline = static_cast<Pipeline *>(raw);
  for (std::uint64_t value = 1; value <= pipeline->count; ++value) {
    std::uint64_t local = value;
    if (pipeline->channel->send(&local, true) != ChannelStatus::Ok) {
      pipeline->exact = false;
      return;
    }
  }
  if (pipeline->channel->close() != ChannelStatus::Ok) {
    pipeline->exact = false;
  }
}

void consumerEntry(void *raw) noexcept {
  auto *pipeline = static_cast<Pipeline *>(raw);
  for (;;) {
    std::uint64_t value = 0;
    bool received = false;
    if (pipeline->channel->receive(&value, received, true) != ChannelStatus::Ok) {
      pipeline->exact = false;
      return;
    }
    if (!received) {
      return;
    }
    pipeline->sum += value;
  }
}

} // namespace

int main() {
  static_assert(!std::is_move_constructible_v<Channel>,
                "managed channels must not be detached from their coallocated implementation");
  SchedulerConfig config;
  config.local_queue_capacity = 16;
  config.selection_seed = 0x0123456789abcdefULL;
  Scheduler scheduler(config);
  std::uint64_t machine = 0;
  expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "channel/select fixture owns one M/P pair");

  Channel unbuffered(scheduler, sizeof(std::uint64_t));
  ReceiveTask receiver{&unbuffered};
  std::uint64_t receiver_g = 0;
  expect(scheduler.spawn(receiveEntry, &receiver, receiver_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             unbuffered.waitingReceivers() == 1,
         "unbuffered receive commits one channel wait");
  abi::GoroutineRecord receiver_record;
  abi::WaitNodeRecord receiver_wait;
  lions::runtime::GoroutineExecutionSnapshot receiver_execution;
  const bool receiver_wait_recorded =
      scheduler.goroutine(receiver_g, receiver_record) &&
      scheduler.waitNode(receiver_record.wait_node, receiver_wait) &&
      scheduler.execution(receiver_g, receiver_execution) &&
      receiver_wait.state == abi::WaitNodeState::Committed;
#if defined(__has_feature) && __has_feature(address_sanitizer)
  expect(receiver_wait_recorded && (receiver_wait.flags & abi::WaitNodeHasStackPointer) == 0 &&
             receiver_wait.payload_address == 0,
         "ASan fake-stack payload uses heap staging rather than a false native-stack identity");
#else
  expect(receiver_wait_recorded && (receiver_wait.flags & abi::WaitNodeHasStackPointer) != 0 &&
             receiver_wait.payload_address >= receiver_execution.stack_base &&
             receiver_wait.payload_address - receiver_execution.stack_base <
                 receiver_execution.stack_capacity,
         "waiting receive payload is registered as an owned G-stack external pointer");
#endif
  const std::uintptr_t old_stack_base = receiver_execution.stack_base;
  [[maybe_unused]] const std::uint64_t old_payload_address = receiver_wait.payload_address;
  const bool relocated =
      scheduler.growParkedStack(receiver_g, 128U * 1024U) == SchedulerStatus::Ok &&
      scheduler.execution(receiver_g, receiver_execution) &&
      scheduler.waitNode(receiver_record.wait_node, receiver_wait) &&
      receiver_execution.stack_base != old_stack_base &&
      receiver_execution.stack_capacity == 128U * 1024U;
#if defined(__has_feature) && __has_feature(address_sanitizer)
  expect(relocated && receiver_wait.payload_address == 0,
         "forced native stack copy preserves an ASan fake-stack staged channel wait");
#else
  expect(relocated && receiver_wait.payload_address != old_payload_address &&
             receiver_wait.payload_address >= receiver_execution.stack_base &&
             receiver_wait.payload_address - receiver_execution.stack_base <
                 receiver_execution.stack_capacity,
         "forced copy of a channel-waiting stack adjusts context and external payload together");
#endif
  std::uint64_t sent = 0x1122334455667788ULL;
  expect(unbuffered.send(&sent, false) == ChannelStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             receiver.status == ChannelStatus::Ok && receiver.received && receiver.value == sent &&
             unbuffered.waitingReceivers() == 0,
         "unbuffered rendezvous copies exactly and resumes the receiver once");

  Channel buffered(scheduler, sizeof(std::uint64_t), 2);
  std::uint64_t first = 7;
  std::uint64_t second = 11;
  std::uint64_t third = 13;
  std::uint64_t observed = 0;
  bool received = false;
  expect(buffered.send(&first, false) == ChannelStatus::Ok &&
             buffered.send(&second, false) == ChannelStatus::Ok &&
             buffered.send(&third, false) == ChannelStatus::WouldBlock && buffered.size() == 2 &&
             buffered.receive(&observed, received, false) == ChannelStatus::Ok && received &&
             observed == first && buffered.size() == 1,
         "buffered channel preserves FIFO order and nonblocking full behavior");
  SendTask blocked_sender{&buffered, third};
  std::uint64_t sender_g = 0;
  // Refill the second slot, then block a stack-backed sender.
  expect(buffered.send(&third, false) == ChannelStatus::Ok &&
             scheduler.spawn(sendEntry, &blocked_sender, sender_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             buffered.waitingSenders() == 1 &&
             buffered.receive(&observed, received, false) == ChannelStatus::Ok && received &&
             observed == second && runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             blocked_sender.status == ChannelStatus::Ok && buffered.size() == 2,
         "buffer space is handed directly to the oldest blocked stack-backed sender");

  Channel close_receive(scheduler, sizeof(std::uint64_t));
  ReceiveTask closed_receiver{&close_receive};
  std::uint64_t closed_receiver_g = 0;
  expect(scheduler.spawn(receiveEntry, &closed_receiver, closed_receiver_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             close_receive.close() == ChannelStatus::Ok &&
             close_receive.close() == ChannelStatus::Closed &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             closed_receiver.status == ChannelStatus::Ok && !closed_receiver.received &&
             closed_receiver.value == 0,
         "close wakes receivers with zero value/comma-ok false and double close is rejected");

  Channel close_send(scheduler, sizeof(std::uint64_t));
  SendTask closed_sender{&close_send, 99};
  std::uint64_t closed_sender_g = 0;
  expect(scheduler.spawn(sendEntry, &closed_sender, closed_sender_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             close_send.close() == ChannelStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             closed_sender.status == ChannelStatus::Closed &&
             close_send.send(&sent, false) == ChannelStatus::Closed,
         "close wakes blocked senders with the send-on-closed failure path");

  Channel select_first(scheduler, sizeof(std::uint64_t), 1);
  Channel select_second(scheduler, sizeof(std::uint64_t), 1);
  SelectTask default_select{&scheduler, &select_first, &select_second, true};
  std::uint64_t default_g = 0;
  expect(scheduler.spawn(selectEntry, &default_select, default_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             default_select.status == ChannelStatus::WouldBlock &&
             default_select.chosen == std::numeric_limits<std::size_t>::max(),
         "select default returns immediately when no communication can proceed");

  SelectTask blocking_select{&scheduler, &select_first, &select_second, false};
  std::uint64_t select_g = 0;
  expect(scheduler.spawn(selectEntry, &blocking_select, select_g, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             select_first.waitingReceivers() == 1 && select_second.waitingReceivers() == 1,
         "blocking select registers one shared wait identity under ordered channel locks");
  std::uint64_t selected_value = 0xabcdef0123456789ULL;
  expect(select_second.send(&selected_value, false) == ChannelStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             blocking_select.status == ChannelStatus::Ok && blocking_select.chosen == 1 &&
             blocking_select.second_ok && blocking_select.second_value == selected_value &&
             select_first.waitingReceivers() == 0 && select_second.waitingReceivers() == 0,
         "one select case wins, copies through heap staging, and cleans every losing queue node");

  Channel ready_first(scheduler, sizeof(std::uint64_t), 1);
  Channel ready_second(scheduler, sizeof(std::uint64_t), 1);
  std::uint64_t ready_first_value = 1;
  std::uint64_t ready_second_value = 2;
  ReadySelectTask ready_select{&scheduler, &ready_first, &ready_second, 512};
  std::uint64_t ready_select_g = 0;
  expect(ready_first.send(&ready_first_value, false) == ChannelStatus::Ok &&
             ready_second.send(&ready_second_value, false) == ChannelStatus::Ok &&
             scheduler.spawn(readySelectEntry, &ready_select, ready_select_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) && ready_select.exact &&
             ready_select.selected[0] + ready_select.selected[1] == ready_select.iterations &&
             ready_select.selected[0] > ready_select.iterations / 4U &&
             ready_select.selected[1] > ready_select.iterations / 4U,
         "one goroutine repeatedly chooses both always-ready cases with a fixed-seed uniform "
         "pseudo-random poll order");

  Channel pipeline_channel(scheduler, sizeof(std::uint64_t), 3);
  Pipeline pipeline{&pipeline_channel, 200, 0, true};
  std::uint64_t producer = 0;
  std::uint64_t consumer = 0;
  expect(scheduler.spawn(producerEntry, &pipeline, producer, 1) == SchedulerStatus::Ok &&
             scheduler.spawn(consumerEntry, &pipeline, consumer, 1) == SchedulerStatus::Ok &&
             drain(scheduler, machine) && pipeline.exact &&
             pipeline.sum == pipeline.count * (pipeline.count + 1U) / 2U &&
             pipeline_channel.closed() && pipeline_channel.size() == 0 &&
             pipeline_channel.waitingSenders() == 0 && pipeline_channel.waitingReceivers() == 0,
         "buffered producer/consumer stress drains 200 checksummed values without lost wakeup");

  Channel contended_channel(scheduler, sizeof(std::uint64_t), 1);
  constexpr std::uint64_t contended_count = 5000;
  std::atomic<bool> contended_start{false};
  bool native_producer_exact = true;
  bool native_consumer_exact = true;
  std::uint64_t native_sum = 0;
  std::thread native_producer([&] {
    while (!contended_start.load(std::memory_order_acquire))
      std::this_thread::yield();
    for (std::uint64_t value = 1; value <= contended_count; ++value) {
      std::uint64_t attempts = 0;
      ChannelStatus status = ChannelStatus::WouldBlock;
      while (status == ChannelStatus::WouldBlock && attempts++ < 1000000) {
        status = contended_channel.send(&value, false);
        if (status == ChannelStatus::WouldBlock)
          std::this_thread::yield();
      }
      if (status != ChannelStatus::Ok) {
        native_producer_exact = false;
        return;
      }
    }
  });
  std::thread native_consumer([&] {
    contended_start.store(true, std::memory_order_release);
    for (std::uint64_t expected = 1; expected <= contended_count; ++expected) {
      std::uint64_t value = 0;
      bool value_received = false;
      std::uint64_t attempts = 0;
      ChannelStatus status = ChannelStatus::WouldBlock;
      while (status == ChannelStatus::WouldBlock && attempts++ < 1000000) {
        status = contended_channel.receive(&value, value_received, false);
        if (status == ChannelStatus::WouldBlock)
          std::this_thread::yield();
      }
      if (status != ChannelStatus::Ok || !value_received || value != expected) {
        native_consumer_exact = false;
        return;
      }
      native_sum += value;
    }
  });
  native_producer.join();
  native_consumer.join();
  expect(native_producer_exact && native_consumer_exact && contended_channel.size() == 0 &&
             native_sum == contended_count * (contended_count + 1U) / 2U,
         "native-thread channel contention preserves FIFO payloads without a lost futex wake");

  expect(scheduler.runnableCount() == 0 && scheduler.validate() == SchedulerStatus::Ok &&
             scheduler.stats().parked_stack_relocations == 1 &&
             scheduler.releaseProcessor(machine) == SchedulerStatus::Ok,
         "channel/select shutdown leaves no runnable or wait ownership behind");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 8 slice 04 channel/select: buffer, close, stack wait, select exact\n";
  return 0;
}
