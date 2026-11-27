// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/ChannelABI.h"
#include "lions/Runtime/Core.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string_view>

namespace {

namespace abi = lions::runtime::abi;
namespace channelabi = lions::runtime::channelabi;
using lions::runtime::Channel;
using lions::runtime::ChannelStatus;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerStatus;

int failures = 0;
int rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expectRejected(std::int32_t status, std::string_view message) {
  const bool did_reject = status != static_cast<std::int32_t>(channelabi::StatusV1::Ok);
  expect(did_reject, message);
  if (did_reject)
    ++rejected;
}

abi::TypeDescriptor intType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Int;
  type.alignment = alignof(std::int64_t);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(std::int64_t);
  type.type_hash = 0x10c101;
  type.name = "int";
  return type;
}

struct PointerValue final {
  void *pointer = nullptr;
  std::int64_t tag = 0;
};

abi::TypeDescriptor pointerValueType() {
  static constexpr std::uint8_t bitmap[] = {1};
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(PointerValue);
  type.size = sizeof(PointerValue);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = std::size(bitmap);
  type.type_hash = 0x10c102;
  type.name = "PointerValue";
  return type;
}

bool runOne(Scheduler &scheduler, std::uint64_t machine, GoroutineStopReason reason) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == reason;
}

bool finishConcurrent(lions::runtime::Runtime &runtime) {
  for (std::uint64_t step = 0; step < 4096; ++step) {
    std::uint64_t processed = 0;
    if (runtime.markConcurrent(8, processed) != abi::Status::Ok)
      return false;
    if (processed == 0)
      return runtime.finishConcurrentMark() == abi::Status::Ok;
  }
  return false;
}

struct ReceiveTask final {
  Channel *channel = nullptr;
  std::int64_t value = 99;
  bool received = true;
  std::int32_t status = -1;
};

void receiveEntry(void *raw) noexcept {
  auto *task = static_cast<ReceiveTask *>(raw);
  channelabi::ReceiveFrameV1 frame;
  frame.channel = task->channel;
  frame.value = &task->value;
  frame.received = &task->received;
  task->status = lions_rt_v1_channel_receive(&frame);
}

struct SendTask final {
  Channel *channel = nullptr;
  std::int64_t value = 41;
  std::int32_t status = -1;
};

void sendEntry(void *raw) noexcept {
  auto *task = static_cast<SendTask *>(raw);
  channelabi::SendFrameV1 frame;
  frame.channel = task->channel;
  frame.value = &task->value;
  task->status = lions_rt_v1_channel_send(&frame);
}

struct PointerReceiveTask final {
  Channel *channel = nullptr;
  PointerValue value;
  bool received = false;
  std::int32_t status = -1;
};

void pointerReceiveEntry(void *raw) noexcept {
  auto *task = static_cast<PointerReceiveTask *>(raw);
  PointerValue local;
  bool local_received = false;
  channelabi::ReceiveFrameV1 frame;
  frame.channel = task->channel;
  frame.value = &local;
  frame.received = &local_received;
  task->status = lions_rt_v1_channel_receive(&frame);
  task->value = local;
  task->received = local_received;
}

struct PointerSendTask final {
  Channel *channel = nullptr;
  PointerValue value;
  std::int32_t status = -1;
};

void pointerSendEntry(void *raw) noexcept {
  auto *task = static_cast<PointerSendTask *>(raw);
  PointerValue local = task->value;
  channelabi::SendFrameV1 frame;
  frame.channel = task->channel;
  frame.value = &local;
  task->status = lions_rt_v1_channel_send(&frame);
}

struct PointerSelectReceiveTask final {
  Scheduler *scheduler = nullptr;
  Channel *first = nullptr;
  Channel *second = nullptr;
  PointerValue values[2];
  bool received[2] = {};
  std::uintptr_t chosen = std::numeric_limits<std::uintptr_t>::max();
  bool has_default = false;
  ChannelStatus status = ChannelStatus::StateViolation;
};

void pointerSelectReceiveEntry(void *raw) noexcept {
  auto *task = static_cast<PointerSelectReceiveTask *>(raw);
  channelabi::SelectCaseV1 cases[2];
  cases[0].channel = task->first;
  cases[0].receive_value = &task->values[0];
  cases[0].receive_ok = &task->received[0];
  cases[1].channel = task->second;
  cases[1].receive_value = &task->values[1];
  cases[1].receive_ok = &task->received[1];
  channelabi::SelectFrameV1 frame;
  frame.scheduler = task->scheduler;
  frame.cases = cases;
  frame.case_count = std::size(cases);
  frame.chosen = &task->chosen;
  frame.has_default = task->has_default;
  task->status = static_cast<ChannelStatus>(lions_rt_v1_channel_select(&frame));
}

struct PointerSelectSendTask final {
  Scheduler *scheduler = nullptr;
  Channel *first = nullptr;
  Channel *second = nullptr;
  PointerValue values[2];
  std::uintptr_t chosen = std::numeric_limits<std::uintptr_t>::max();
  bool has_default = false;
  ChannelStatus status = ChannelStatus::StateViolation;
};

void pointerSelectSendEntry(void *raw) noexcept {
  auto *task = static_cast<PointerSelectSendTask *>(raw);
  channelabi::SelectCaseV1 cases[2];
  cases[0].channel = task->first;
  cases[0].send_value = &task->values[0];
  cases[0].operation = channelabi::SelectOperationV1::Send;
  cases[1].channel = task->second;
  cases[1].send_value = &task->values[1];
  cases[1].operation = channelabi::SelectOperationV1::Send;
  channelabi::SelectFrameV1 frame;
  frame.scheduler = task->scheduler;
  frame.cases = cases;
  frame.case_count = std::size(cases);
  frame.chosen = &task->chosen;
  frame.has_default = task->has_default;
  task->status = static_cast<ChannelStatus>(lions_rt_v1_channel_select(&frame));
}

} // namespace

int main() {
  expect(sizeof(channelabi::MakeFrameV1) == 48 && sizeof(channelabi::MakeFrameV2) == 48 &&
             sizeof(channelabi::MeasureFrameV1) == 24 && sizeof(channelabi::SendFrameV1) == 32 &&
             sizeof(channelabi::ReceiveFrameV1) == 40 && sizeof(channelabi::CloseFrameV1) == 16 &&
             sizeof(channelabi::SelectCaseV1) == 40 && sizeof(channelabi::SelectFrameV1) == 48,
         "channel/select provider v1 frame and case sizes are frozen");
  expect(&lions_rt_v1_channel_make != nullptr && &lions_rt_v2_channel_make != nullptr &&
             &lions_rt_v1_channel_length != nullptr && &lions_rt_v1_channel_capacity != nullptr &&
             &lions_rt_v1_channel_send != nullptr && &lions_rt_v1_channel_receive != nullptr &&
             &lions_rt_v1_channel_close != nullptr && &lions_rt_v1_channel_select != nullptr,
         "Runtime exports all channel/select provider v1 symbols");

  const abi::TypeDescriptor int_type = intType();
  Channel *buffered = nullptr;
  channelabi::MakeFrameV1 make;
  make.element_type = &int_type;
  make.capacity = 2;
  make.result = &buffered;
  expect(lions_rt_v1_channel_make(&make) == 0 && buffered != nullptr,
         "channel make creates a typed buffered channel");
  std::uintptr_t measured = 0;
  channelabi::MeasureFrameV1 measure;
  measure.channel = buffered;
  measure.result = &measured;
  expect(lions_rt_v1_channel_capacity(&measure) == 0 && measured == 2,
         "channel cap reports the frozen capacity");
  std::int64_t sent = 73;
  channelabi::SendFrameV1 send;
  send.channel = buffered;
  send.value = &sent;
  expect(lions_rt_v1_channel_send(&send) == 0 && lions_rt_v1_channel_length(&measure) == 0 &&
             measured == 1,
         "buffered send updates channel length");
  std::int64_t received_value = 0;
  bool received = false;
  channelabi::ReceiveFrameV1 receive;
  receive.channel = buffered;
  receive.value = &received_value;
  receive.received = &received;
  expect(lions_rt_v1_channel_receive(&receive) == 0 && received && received_value == sent,
         "buffered receive preserves the typed payload");
  channelabi::CloseFrameV1 close;
  close.channel = buffered;
  expect(lions_rt_v1_channel_close(&close) == 0, "first close succeeds");
  received_value = 99;
  received = true;
  expect(lions_rt_v1_channel_receive(&receive) == 0 && !received && received_value == 0,
         "closed receive produces the element zero value and comma-ok false");
  expect(lions_rt_v1_channel_close(&close) ==
                 static_cast<std::int32_t>(channelabi::StatusV1::Closed) &&
             lions_rt_v1_channel_send(&send) ==
                 static_cast<std::int32_t>(channelabi::StatusV1::Closed),
         "double close and send-on-closed have distinct panic status");
  delete buffered;

  lions::runtime::Runtime pointer_runtime;
  const abi::TypeDescriptor pointer_type = pointerValueType();

  lions::runtime::Runtime managed_runtime;
  Scheduler managed_scheduler;
  Channel *managed_channel = nullptr;
  const std::uint8_t managed_root_bitmap[] = {1};
  const abi::RootRange managed_root{&managed_channel, sizeof(managed_channel), managed_root_bitmap,
                                    1};
  abi::ModuleDescriptor managed_module;
  managed_module.module_name = "book10.channel-managed-v2";
  managed_module.roots = &managed_root;
  managed_module.root_count = 1;
  expect(managed_runtime.registerModule(managed_module) == abi::Status::Ok,
         "managed channel fixture publishes one exact module root");
  expect(managed_runtime.beginConcurrentMark() == abi::Status::Ok,
         "managed channel fixture starts with an active concurrent mark");
  channelabi::MakeFrameV2 managed_make;
  managed_make.runtime = &managed_runtime;
  managed_make.scheduler = &managed_scheduler;
  managed_make.element_type = &pointer_type;
  managed_make.capacity = 1;
  managed_make.result = &managed_channel;
  expect(lions_rt_v2_channel_make(&managed_make) == 0 && managed_channel != nullptr,
         "channel make v2 registers a Runtime-managed handle finalizer during active mark");
  expect(managed_runtime.finishConcurrentMark() == abi::Status::Ok,
         "a managed handle allocated black survives the active cycle without a stale snapshot");
  void *managed_target = nullptr;
  expect(managed_runtime.allocate(int_type, 1, managed_target) == abi::Status::Ok &&
             managed_target != nullptr,
         "managed channel lifetime fixture allocates a transitive target");
  *static_cast<std::int64_t *>(managed_target) = 107;
  PointerValue managed_sent{managed_target, 23};
  channelabi::SendFrameV1 managed_send;
  managed_send.channel = managed_channel;
  managed_send.value = &managed_sent;
  expect(lions_rt_v1_channel_send(&managed_send) == 0,
         "v2 handle remains compatible with frozen v1 channel operations");
  const std::uint64_t managed_live_bytes = managed_runtime.allocationStats().live_bytes;
  expect(managed_live_bytes > sizeof(Channel) &&
             managed_runtime.collectStopTheWorld() == abi::Status::Ok &&
             managed_runtime.allocationStats().live_bytes == managed_live_bytes,
         "module-rooted v2 handle retains its native channel and pointer payload across STW");
  managed_channel = nullptr;
  expect(managed_runtime.collectStopTheWorld() == abi::Status::Ok &&
             managed_runtime.allocationStats().live_bytes == managed_live_bytes,
         "first unreachable observation queues the managed channel finalizer exactly once");
  expect(managed_runtime.runFinalizers() == abi::Status::Ok &&
             managed_runtime.collectStopTheWorld() == abi::Status::Ok &&
             managed_runtime.allocationStats().live_bytes == 0 &&
             managed_runtime.runFinalizers() == abi::Status::Ok,
         "managed channel finalization unregisters payload roots and is idempotently drained");

  Channel *pointer_buffered = nullptr;
  make.runtime = &pointer_runtime;
  make.element_type = &pointer_type;
  make.capacity = 1;
  make.result = &pointer_buffered;
  expect(lions_rt_v1_channel_make(&make) == 0 && pointer_buffered != nullptr,
         "channel make retains the exact pointer-bearing element descriptor");
  void *target = nullptr;
  expect(pointer_runtime.allocate(int_type, 1, target) == abi::Status::Ok && target != nullptr,
         "pointer-bearing channel fixture allocates a managed target");
  *static_cast<std::int64_t *>(target) = 109;
  PointerValue pointer_sent{target, 13};
  send.channel = pointer_buffered;
  send.value = &pointer_sent;
  expect(lions_rt_v1_channel_send(&send) == 0,
         "buffered pointer-bearing send enters managed typed storage");
  const std::uint64_t rooted_live_bytes = pointer_runtime.allocationStats().live_bytes;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == rooted_live_bytes,
         "buffered channel payload root retains storage and its transitive target across STW");
  PointerValue pointer_received;
  received = false;
  receive.channel = pointer_buffered;
  receive.value = &pointer_received;
  receive.received = &received;
  expect(lions_rt_v1_channel_receive(&receive) == 0 && received &&
             pointer_received.pointer == target && pointer_received.tag == 13 &&
             *static_cast<std::int64_t *>(pointer_received.pointer) == 109,
         "pointer-bearing receive uses the exact descriptor and preserves the payload");
  close.channel = pointer_buffered;
  expect(lions_rt_v1_channel_close(&close) == 0,
         "pointer-bearing channel closes after draining its managed buffer");
  pointer_received = PointerValue{target, 99};
  received = true;
  expect(lions_rt_v1_channel_receive(&receive) == 0 && !received &&
             pointer_received.pointer == nullptr && pointer_received.tag == 0,
         "closed pointer-bearing receive uses typed zero and comma-ok false");
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "draining the channel unregisters its payload root and makes storage collectible");
  delete pointer_buffered;

  pointer_buffered = nullptr;
  make.result = &pointer_buffered;
  expect(lions_rt_v1_channel_make(&make) == 0 && pointer_buffered != nullptr,
         "pointer-bearing destructor fixture creates a second managed channel");
  target = nullptr;
  expect(pointer_runtime.allocate(int_type, 1, target) == abi::Status::Ok && target != nullptr,
         "pointer-bearing destructor fixture allocates a managed target");
  pointer_sent = PointerValue{target, 17};
  send.channel = pointer_buffered;
  send.value = &pointer_sent;
  expect(lions_rt_v1_channel_send(&send) == 0,
         "pointer-bearing destructor fixture retains one buffered payload");
  delete pointer_buffered;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "destroying a non-empty channel unregisters buffered payload roots");

  Scheduler pointer_scheduler;
  std::uint64_t pointer_machine = 0;
  expect(pointer_scheduler.registerMachine(pointer_machine) == SchedulerStatus::Ok &&
             pointer_scheduler.acquireProcessor(pointer_machine, 1) == SchedulerStatus::Ok,
         "active-mark channel fixture owns one M/P pair");

  Channel *mark_receive_channel = nullptr;
  make.runtime = &pointer_runtime;
  make.scheduler = &pointer_scheduler;
  make.element_type = &pointer_type;
  make.capacity = 0;
  make.result = &mark_receive_channel;
  expect(lions_rt_v1_channel_make(&make) == 0 && mark_receive_channel != nullptr,
         "active-mark receiver fixture creates an unbuffered typed channel");
  PointerReceiveTask mark_receiver;
  mark_receiver.channel = mark_receive_channel;
  std::uint64_t mark_receiver_g = 0;
  expect(pointer_scheduler.spawn(pointerReceiveEntry, &mark_receiver, mark_receiver_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             mark_receive_channel->waitingReceivers() == 1,
         "pointer-bearing receive parks with managed staging");
  lions::runtime::schedabi::GoroutineRecord mark_receiver_record;
  lions::runtime::schedabi::WaitNodeRecord mark_receiver_wait;
  lions::runtime::GoroutineExecutionSnapshot mark_receiver_execution;
  const bool mark_receiver_recorded =
      pointer_scheduler.goroutine(mark_receiver_g, mark_receiver_record) &&
      pointer_scheduler.waitNode(mark_receiver_record.wait_node, mark_receiver_wait) &&
      pointer_scheduler.execution(mark_receiver_g, mark_receiver_execution);
  const std::uintptr_t old_mark_stack = mark_receiver_execution.stack_base;
  [[maybe_unused]] const std::uint64_t old_mark_payload = mark_receiver_wait.payload_address;
#if defined(__has_feature) && __has_feature(address_sanitizer)
  expect(mark_receiver_recorded &&
             (mark_receiver_wait.flags & lions::runtime::schedabi::WaitNodeHasStackPointer) == 0,
         "ASan fake stack keeps typed receive frame roots outside the movable stack");
#else
  expect(mark_receiver_recorded &&
             (mark_receiver_wait.flags & lions::runtime::schedabi::WaitNodeHasStackPointer) != 0 &&
             mark_receiver_wait.payload_address >= mark_receiver_execution.stack_base &&
             mark_receiver_wait.payload_address - mark_receiver_execution.stack_base <
                 mark_receiver_execution.stack_capacity,
         "typed receive publishes its final language-frame slot to the wait owner");
#endif
  expect(pointer_runtime.beginConcurrentMark() == abi::Status::Ok &&
             pointer_scheduler.growParkedStack(mark_receiver_g, 128U * 1024U) ==
                 SchedulerStatus::Ok &&
             pointer_scheduler.execution(mark_receiver_g, mark_receiver_execution) &&
             pointer_scheduler.waitNode(mark_receiver_record.wait_node, mark_receiver_wait),
         "typed receive stack can relocate while the payload Runtime is marking");
#if defined(__has_feature) && __has_feature(address_sanitizer)
  expect(mark_receiver_execution.stack_base != old_mark_stack &&
             mark_receiver_wait.payload_address == 0,
         "ASan fake-stack destination remains stable across native stack relocation");
#else
  expect(mark_receiver_execution.stack_base != old_mark_stack &&
             mark_receiver_wait.payload_address != old_mark_payload &&
             mark_receiver_wait.payload_address >= mark_receiver_execution.stack_base &&
             mark_receiver_wait.payload_address - mark_receiver_execution.stack_base <
                 mark_receiver_execution.stack_capacity,
         "wait-owned frame root follows the relocated receive stack");
#endif
  void *mark_target = nullptr;
  expect(pointer_runtime.allocate(int_type, 1, mark_target) == abi::Status::Ok &&
             mark_target != nullptr,
         "active-mark receiver fixture allocates a black target");
  *static_cast<std::int64_t *>(mark_target) = 149;
  PointerValue mark_sent{mark_target, 23};
  send.channel = mark_receive_channel;
  send.value = &mark_sent;
  send.blocking = false;
  expect(lions_rt_v1_channel_send(&send) == 0 &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             mark_receiver.status == 0 && mark_receiver.received &&
             mark_receiver.value.pointer == mark_target && mark_receiver.value.tag == 23 &&
             *static_cast<std::int64_t *>(mark_receiver.value.pointer) == 149 &&
             finishConcurrent(pointer_runtime),
         "receive-before-send delivers once through relocated frame roots during marking");
  delete mark_receive_channel;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "receive-before-send releases staging and payload roots");

  Channel *mark_send_channel = nullptr;
  make.result = &mark_send_channel;
  expect(lions_rt_v1_channel_make(&make) == 0 && mark_send_channel != nullptr,
         "active-mark sender fixture creates an unbuffered typed channel");
  void *send_first_target = nullptr;
  expect(pointer_runtime.allocate(int_type, 1, send_first_target) == abi::Status::Ok &&
             send_first_target != nullptr,
         "send-before-receive fixture allocates a managed target");
  *static_cast<std::int64_t *>(send_first_target) = 163;
  PointerSendTask mark_sender{mark_send_channel, PointerValue{send_first_target, 29}};
  std::uint64_t mark_sender_g = 0;
  expect(pointer_scheduler.spawn(pointerSendEntry, &mark_sender, mark_sender_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             mark_send_channel->waitingSenders() == 1 &&
             pointer_runtime.beginConcurrentMark() == abi::Status::Ok,
         "send-before-receive roots its staged payload before concurrent mark snapshot");
  PointerValue send_first_received;
  bool send_first_ok = false;
  receive.channel = mark_send_channel;
  receive.value = &send_first_received;
  receive.received = &send_first_ok;
  receive.blocking = false;
  expect(lions_rt_v1_channel_receive(&receive) == 0 && send_first_ok &&
             send_first_received.pointer == send_first_target && send_first_received.tag == 29 &&
             *static_cast<std::int64_t *>(send_first_received.pointer) == 163 &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             mark_sender.status == 0 && finishConcurrent(pointer_runtime),
         "send-before-receive survives active mark and wakes its owner exactly once");
  delete mark_send_channel;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "send-before-receive releases its managed staging root");

  Channel *mark_close_channel = nullptr;
  make.result = &mark_close_channel;
  expect(lions_rt_v1_channel_make(&make) == 0 && mark_close_channel != nullptr,
         "active-mark close fixture creates an unbuffered typed channel");
  PointerReceiveTask mark_close_receiver;
  mark_close_receiver.channel = mark_close_channel;
  std::uint64_t mark_close_g = 0;
  close.channel = mark_close_channel;
  expect(pointer_scheduler.spawn(pointerReceiveEntry, &mark_close_receiver, mark_close_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             pointer_runtime.beginConcurrentMark() == abi::Status::Ok &&
             lions_rt_v1_channel_close(&close) == 0 &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             mark_close_receiver.status == 0 && !mark_close_receiver.received &&
             mark_close_receiver.value.pointer == nullptr && mark_close_receiver.value.tag == 0 &&
             finishConcurrent(pointer_runtime),
         "close zeroes a parked pointer-bearing frame during active mark");
  delete mark_close_channel;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "active-mark close releases its zero staging owner");

  lions::runtime::Runtime failure_runtime;
  Scheduler failure_scheduler;
  std::uint64_t failure_machine = 0;
  expect(failure_scheduler.registerMachine(failure_machine) == SchedulerStatus::Ok &&
             failure_scheduler.acquireProcessor(failure_machine, 1) == SchedulerStatus::Ok,
         "waiter failure fixture owns one scheduler machine");
  abi::TypeDescriptor failure_type = pointerValueType();
  const std::uint8_t *const valid_failure_bitmap = failure_type.pointer_bitmap;
  const auto invalid_status = static_cast<std::int32_t>(channelabi::StatusV1::InvalidArgument);

  Channel receive_copy_failure(failure_runtime, failure_scheduler, failure_type, 0);
  PointerReceiveTask failed_receiver;
  failed_receiver.channel = &receive_copy_failure;
  std::uint64_t failed_receiver_g = 0;
  expect(failure_scheduler.spawn(pointerReceiveEntry, &failed_receiver, failed_receiver_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Parked),
         "copy-failure receiver commits before descriptor mutation");
  failure_type.pointer_bitmap = nullptr;
  const PointerValue failed_send_value{nullptr, 67};
  const ChannelStatus failed_send = receive_copy_failure.send(&failed_send_value, false);
  failure_type.pointer_bitmap = valid_failure_bitmap;
  expect(failed_send == ChannelStatus::InvalidArgument &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Finished) &&
             failed_receiver.status == invalid_status &&
             receive_copy_failure.waitingReceivers() == 0,
         "failed receiver copy wakes its committed waiter with the same terminal status");

  Channel send_copy_failure(failure_runtime, failure_scheduler, failure_type, 0);
  PointerSendTask failed_sender{&send_copy_failure, PointerValue{nullptr, 71}};
  std::uint64_t failed_sender_g = 0;
  expect(failure_scheduler.spawn(pointerSendEntry, &failed_sender, failed_sender_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Parked),
         "copy-failure sender commits before descriptor mutation");
  failure_type.pointer_bitmap = nullptr;
  PointerValue failed_receive_value;
  bool failed_receive_ok = false;
  const ChannelStatus failed_receive =
      send_copy_failure.receive(&failed_receive_value, failed_receive_ok, false);
  failure_type.pointer_bitmap = valid_failure_bitmap;
  expect(failed_receive == ChannelStatus::InvalidArgument && !failed_receive_ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Finished) &&
             failed_sender.status == invalid_status && send_copy_failure.waitingSenders() == 0,
         "failed sender copy wakes its committed waiter without consuming a receive");

  Channel close_zero_failure(failure_runtime, failure_scheduler, failure_type, 0);
  PointerReceiveTask failed_close_receiver;
  failed_close_receiver.channel = &close_zero_failure;
  std::uint64_t failed_close_g = 0;
  expect(failure_scheduler.spawn(pointerReceiveEntry, &failed_close_receiver, failed_close_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Parked),
         "zero-failure receiver commits before close");
  failure_type.pointer_bitmap = nullptr;
  const ChannelStatus failed_close = close_zero_failure.close();
  failure_type.pointer_bitmap = valid_failure_bitmap;
  expect(failed_close == ChannelStatus::InvalidArgument && close_zero_failure.closed() &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Finished) &&
             failed_close_receiver.status == invalid_status &&
             close_zero_failure.waitingReceivers() == 0,
         "failed close zero still wakes and removes every committed receiver");

  Channel select_copy_failure_first(failure_runtime, failure_scheduler, failure_type, 0);
  Channel select_copy_failure_second(failure_runtime, failure_scheduler, failure_type, 0);
  PointerSelectReceiveTask failed_select;
  failed_select.scheduler = &failure_scheduler;
  failed_select.first = &select_copy_failure_first;
  failed_select.second = &select_copy_failure_second;
  std::uint64_t failed_select_g = 0;
  expect(failure_scheduler.spawn(pointerSelectReceiveEntry, &failed_select, failed_select_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Parked),
         "copy-failure select commits one shared waiter");
  failure_type.pointer_bitmap = nullptr;
  const ChannelStatus failed_select_send =
      select_copy_failure_second.send(&failed_send_value, false);
  failure_type.pointer_bitmap = valid_failure_bitmap;
  expect(failed_select_send == ChannelStatus::InvalidArgument &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Finished) &&
             failed_select.status == ChannelStatus::InvalidArgument && failed_select.chosen == 1 &&
             select_copy_failure_first.waitingReceivers() == 0 &&
             select_copy_failure_second.waitingReceivers() == 0,
         "failed select copy wakes the chosen wait and cancels its losing queue node");

  Channel buffer_stage_failure(failure_runtime, failure_scheduler, failure_type, 1);
  const PointerValue buffered_before_failure{nullptr, 73};
  expect(buffer_stage_failure.send(&buffered_before_failure, false) == ChannelStatus::Ok,
         "buffer-refill failure fixture fills its only slot");
  PointerSendTask failed_buffer_sender{&buffer_stage_failure, PointerValue{nullptr, 79}};
  std::uint64_t failed_buffer_sender_g = 0;
  expect(failure_scheduler.spawn(pointerSendEntry, &failed_buffer_sender,
                                 failed_buffer_sender_g, 1) == SchedulerStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Parked) &&
             buffer_stage_failure.waitingSenders() == 1 &&
             buffer_stage_failure.injectPayloadStorageFailureForTesting(
                 ChannelStatus::AllocationFailure) == ChannelStatus::Ok,
         "buffer-refill failure is armed after the blocked sender owns staging");
  PointerValue buffered_received;
  bool buffered_received_ok = false;
  const ChannelStatus buffer_refill_status =
      buffer_stage_failure.receive(&buffered_received, buffered_received_ok, false);
  expect(buffer_refill_status == ChannelStatus::AllocationFailure && buffered_received_ok &&
             buffered_received.tag == 73 &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Finished) &&
             failed_buffer_sender.status ==
                 static_cast<std::int32_t>(channelabi::StatusV1::AllocationFailure) &&
             buffer_stage_failure.waitingSenders() == 0 && buffer_stage_failure.size() == 0,
         "failed buffer refill preserves the received value and terminates its sender");

  Channel wake_failure(failure_runtime, failure_scheduler, failure_type, 0);
  PointerReceiveTask wake_failure_receiver;
  wake_failure_receiver.channel = &wake_failure;
  std::uint64_t wake_failure_receiver_g = 0;
  expect(failure_scheduler.spawn(pointerReceiveEntry, &wake_failure_receiver,
                                 wake_failure_receiver_g, 1) == SchedulerStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Parked),
         "wake-failure receiver commits before one-shot scheduler injection");
  const auto wake_stats_before = failure_scheduler.stats();
  const PointerValue wake_value{nullptr, 83};
  expect(failure_scheduler.injectWakeFailureForTesting(
             SchedulerStatus::AllocationFailure) == SchedulerStatus::Ok &&
             wake_failure.send(&wake_value, false) == ChannelStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Finished),
         "wake failure falls back to committed cancellation in the same channel operation");
  const auto wake_stats_after = failure_scheduler.stats();
  expect(wake_failure_receiver.status ==
                 static_cast<std::int32_t>(channelabi::StatusV1::Ok) &&
             wake_failure_receiver.received && wake_failure_receiver.value.tag == 83 &&
             wake_failure.waitingReceivers() == 0 &&
             wake_stats_after.wait_nodes_woken == wake_stats_before.wait_nodes_woken &&
             wake_stats_after.wait_nodes_cancelled ==
                 wake_stats_before.wait_nodes_cancelled + 1,
         "wake fallback preserves the semantic result and removes the claimed waiter");

  Channel wake_select_first(failure_runtime, failure_scheduler, failure_type, 0);
  Channel wake_select_second(failure_runtime, failure_scheduler, failure_type, 0);
  PointerSelectReceiveTask wake_select;
  wake_select.scheduler = &failure_scheduler;
  wake_select.first = &wake_select_first;
  wake_select.second = &wake_select_second;
  std::uint64_t wake_select_g = 0;
  expect(failure_scheduler.spawn(pointerSelectReceiveEntry, &wake_select, wake_select_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Parked) &&
             failure_scheduler.injectWakeFailureForTesting(
                 SchedulerStatus::AllocationFailure) == SchedulerStatus::Ok &&
             wake_select_second.send(&wake_value, false) == ChannelStatus::Ok &&
             runOne(failure_scheduler, failure_machine, GoroutineStopReason::Finished) &&
             wake_select.status == ChannelStatus::Ok && wake_select.chosen == 1 &&
             wake_select.received[1] && wake_select.values[1].tag == 83 &&
             wake_select_first.waitingReceivers() == 0 &&
             wake_select_second.waitingReceivers() == 0,
         "select wake fallback terminates the shared wait and removes its losing queue node");
  expect(failure_runtime.collectStopTheWorld() == abi::Status::Ok &&
             failure_runtime.allocationStats().live_bytes == 0,
         "waiter failure fixtures release all managed staging roots");

  Channel *select_receive_first = nullptr;
  Channel *select_receive_second = nullptr;
  make.result = &select_receive_first;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_receive_first != nullptr,
         "typed receive-select creates its first unbuffered channel");
  make.result = &select_receive_second;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_receive_second != nullptr,
         "typed receive-select creates its second unbuffered channel");
  PointerSelectReceiveTask select_default;
  select_default.scheduler = &pointer_scheduler;
  select_default.first = select_receive_first;
  select_default.second = select_receive_second;
  select_default.has_default = true;
  std::uint64_t select_default_g = 0;
  expect(pointer_scheduler.spawn(pointerSelectReceiveEntry, &select_default, select_default_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             select_default.status == ChannelStatus::WouldBlock &&
             select_default.chosen == std::numeric_limits<std::uintptr_t>::max() &&
             select_receive_first->waitingReceivers() == 0 &&
             select_receive_second->waitingReceivers() == 0,
         "select provider reports an immediate default edge without publishing waiters");
  PointerSelectReceiveTask select_receiver;
  select_receiver.scheduler = &pointer_scheduler;
  select_receiver.first = select_receive_first;
  select_receiver.second = select_receive_second;
  std::uint64_t select_receiver_g = 0;
  expect(pointer_scheduler.spawn(pointerSelectReceiveEntry, &select_receiver, select_receiver_g,
                                 1) == SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             select_receive_first->waitingReceivers() == 1 &&
             select_receive_second->waitingReceivers() == 1 &&
             pointer_runtime.beginConcurrentMark() == abi::Status::Ok,
         "typed receive-select parks one shared wait with two managed destinations");
  void *select_receive_target = nullptr;
  expect(pointer_runtime.allocate(int_type, 1, select_receive_target) == abi::Status::Ok &&
             select_receive_target != nullptr,
         "typed receive-select allocates a black target during active mark");
  *static_cast<std::int64_t *>(select_receive_target) = 173;
  PointerValue select_receive_sent{select_receive_target, 37};
  expect(select_receive_second->send(&select_receive_sent, false) == ChannelStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             select_receiver.status == ChannelStatus::Ok && select_receiver.chosen == 1 &&
             !select_receiver.received[0] && select_receiver.received[1] &&
             select_receiver.values[1].pointer == select_receive_target &&
             select_receiver.values[1].tag == 37 &&
             *static_cast<std::int64_t *>(select_receiver.values[1].pointer) == 173 &&
             select_receive_first->waitingReceivers() == 0 &&
             select_receive_second->waitingReceivers() == 0 && finishConcurrent(pointer_runtime),
         "typed receive-select chooses once and removes the losing managed waiter");
  PointerSelectReceiveTask select_mixed_nil;
  select_mixed_nil.scheduler = &pointer_scheduler;
  select_mixed_nil.second = select_receive_second;
  std::uint64_t select_mixed_nil_g = 0;
  PointerValue select_mixed_nil_sent{select_receive_target, 39};
  expect(pointer_scheduler.spawn(pointerSelectReceiveEntry, &select_mixed_nil, select_mixed_nil_g,
                                 1) == SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             select_receive_first->waitingReceivers() == 0 &&
             select_receive_second->waitingReceivers() == 1 &&
             select_receive_second->send(&select_mixed_nil_sent, false) == ChannelStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             select_mixed_nil.status == ChannelStatus::Ok && select_mixed_nil.chosen == 1 &&
             select_mixed_nil.received[1] &&
             select_mixed_nil.values[1].pointer == select_receive_target &&
             select_mixed_nil.values[1].tag == 39 && select_receive_second->waitingReceivers() == 0,
         "select provider disables nil cases and maps the winner to its original ordinal");
  delete select_receive_first;
  delete select_receive_second;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "typed receive-select releases winner and loser staging roots");

  Channel *select_send_first = nullptr;
  Channel *select_send_second = nullptr;
  make.result = &select_send_first;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_send_first != nullptr,
         "typed send-select creates its first unbuffered channel");
  make.result = &select_send_second;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_send_second != nullptr,
         "typed send-select creates its second unbuffered channel");
  void *select_send_target = nullptr;
  expect(pointer_runtime.allocate(int_type, 1, select_send_target) == abi::Status::Ok &&
             select_send_target != nullptr,
         "typed send-select allocates a target before publishing its cases");
  *static_cast<std::int64_t *>(select_send_target) = 181;
  PointerSelectSendTask select_sender;
  select_sender.scheduler = &pointer_scheduler;
  select_sender.first = select_send_first;
  select_sender.second = select_send_second;
  select_sender.values[0] = PointerValue{select_send_target, 41};
  select_sender.values[1] = PointerValue{select_send_target, 43};
  std::uint64_t select_sender_g = 0;
  expect(pointer_scheduler.spawn(pointerSelectSendEntry, &select_sender, select_sender_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             select_send_first->waitingSenders() == 1 &&
             select_send_second->waitingSenders() == 1 &&
             pointer_runtime.beginConcurrentMark() == abi::Status::Ok,
         "typed send-select roots both staged cases before concurrent mark snapshot");
  PointerValue select_send_received;
  bool select_send_ok = false;
  expect(select_send_second->receive(&select_send_received, select_send_ok, false) ==
                 ChannelStatus::Ok &&
             select_send_ok && select_send_received.pointer == select_send_target &&
             select_send_received.tag == 43 &&
             *static_cast<std::int64_t *>(select_send_received.pointer) == 181 &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             select_sender.status == ChannelStatus::Ok && select_sender.chosen == 1 &&
             select_send_first->waitingSenders() == 0 &&
             select_send_second->waitingSenders() == 0 && finishConcurrent(pointer_runtime),
         "typed send-select preserves both roots and delivers only the winning case");
  delete select_send_first;
  delete select_send_second;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "typed send-select releases winner and loser staging roots");

  Channel *select_close_first = nullptr;
  Channel *select_close_second = nullptr;
  make.result = &select_close_first;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_close_first != nullptr,
         "typed close-select creates its first unbuffered channel");
  make.result = &select_close_second;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_close_second != nullptr,
         "typed close-select creates its second unbuffered channel");
  PointerSelectReceiveTask select_close_receiver;
  select_close_receiver.scheduler = &pointer_scheduler;
  select_close_receiver.first = select_close_first;
  select_close_receiver.second = select_close_second;
  select_close_receiver.values[1] = PointerValue{select_send_target, 47};
  std::uint64_t select_close_receiver_g = 0;
  expect(
      pointer_scheduler.spawn(pointerSelectReceiveEntry, &select_close_receiver,
                              select_close_receiver_g, 1) == SchedulerStatus::Ok &&
          runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
          pointer_runtime.beginConcurrentMark() == abi::Status::Ok &&
          select_close_second->close() == ChannelStatus::Ok &&
          runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
          select_close_receiver.status == ChannelStatus::Ok && select_close_receiver.chosen == 1 &&
          !select_close_receiver.received[0] && !select_close_receiver.received[1] &&
          select_close_receiver.values[1].pointer == nullptr &&
          select_close_receiver.values[1].tag == 0 && select_close_first->waitingReceivers() == 0 &&
          select_close_second->waitingReceivers() == 0 && finishConcurrent(pointer_runtime),
      "close wins typed receive-select with exact zero,false and loser cleanup");
  delete select_close_first;
  delete select_close_second;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "typed close-select releases its zero and losing staging roots");

  Channel *select_cancel_first = nullptr;
  Channel *select_cancel_second = nullptr;
  make.result = &select_cancel_first;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_cancel_first != nullptr,
         "typed cancel-select creates its first unbuffered channel");
  make.result = &select_cancel_second;
  expect(lions_rt_v1_channel_make(&make) == 0 && select_cancel_second != nullptr,
         "typed cancel-select creates its second unbuffered channel");
  void *select_cancel_target = nullptr;
  expect(pointer_runtime.allocate(int_type, 1, select_cancel_target) == abi::Status::Ok &&
             select_cancel_target != nullptr,
         "typed cancel-select allocates a target retained by both staged cases");
  PointerSelectSendTask select_cancel_sender;
  select_cancel_sender.scheduler = &pointer_scheduler;
  select_cancel_sender.first = select_cancel_first;
  select_cancel_sender.second = select_cancel_second;
  select_cancel_sender.values[0] = PointerValue{select_cancel_target, 53};
  select_cancel_sender.values[1] = PointerValue{select_cancel_target, 59};
  std::uint64_t select_cancel_g = 0;
  lions::runtime::schedabi::GoroutineRecord select_cancel_record;
  expect(pointer_scheduler.spawn(pointerSelectSendEntry, &select_cancel_sender, select_cancel_g,
                                 1) == SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             pointer_scheduler.goroutine(select_cancel_g, select_cancel_record) &&
             select_cancel_record.wait_node != 0 && select_cancel_first->waitingSenders() == 1 &&
             select_cancel_second->waitingSenders() == 1 &&
             pointer_runtime.beginConcurrentMark() == abi::Status::Ok &&
             pointer_scheduler.cancelWait(select_cancel_record.wait_node) == SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             select_cancel_sender.status == ChannelStatus::StateViolation &&
             select_cancel_sender.chosen == std::numeric_limits<std::size_t>::max() &&
             select_cancel_first->waitingSenders() == 0 &&
             select_cancel_second->waitingSenders() == 0 && finishConcurrent(pointer_runtime),
         "cancelling typed select removes every queue node and drops all case roots");
  delete select_cancel_first;
  delete select_cancel_second;
  expect(pointer_runtime.collectStopTheWorld() == abi::Status::Ok &&
             pointer_runtime.allocationStats().live_bytes == 0,
         "typed cancel-select leaves no managed payload or transitive target live");

  PointerSelectReceiveTask select_all_nil;
  select_all_nil.scheduler = &pointer_scheduler;
  std::uint64_t select_all_nil_g = 0;
  lions::runtime::schedabi::GoroutineRecord select_all_nil_record;
  expect(pointer_scheduler.spawn(pointerSelectReceiveEntry, &select_all_nil, select_all_nil_g, 1) ==
                 SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Parked) &&
             pointer_scheduler.goroutine(select_all_nil_g, select_all_nil_record) &&
             select_all_nil_record.wait_node != 0 &&
             pointer_scheduler.cancelWait(select_all_nil_record.wait_node) == SchedulerStatus::Ok &&
             runOne(pointer_scheduler, pointer_machine, GoroutineStopReason::Finished) &&
             select_all_nil.status == ChannelStatus::StateViolation &&
             select_all_nil.chosen == std::numeric_limits<std::uintptr_t>::max(),
         "all-nil select commits one ownerless Select wait until external cancellation");

  make.runtime = nullptr;
  make.scheduler = nullptr;
  make.element_type = &int_type;
  make.capacity = 2;

  measure.channel = nullptr;
  measured = 99;
  expect(lions_rt_v1_channel_length(&measure) == 0 && measured == 0 &&
             lions_rt_v1_channel_capacity(&measure) == 0 && measured == 0,
         "nil channel len and cap are zero");
  send.channel = nullptr;
  send.blocking = false;
  receive.channel = nullptr;
  receive.blocking = false;
  expect(lions_rt_v1_channel_send(&send) ==
                 static_cast<std::int32_t>(channelabi::StatusV1::WouldBlock) &&
             lions_rt_v1_channel_receive(&receive) ==
                 static_cast<std::int32_t>(channelabi::StatusV1::WouldBlock),
         "nonblocking nil channel probes report would-block without a panic status");
  send.blocking = true;
  receive.blocking = true;

  Scheduler scheduler;
  std::uint64_t machine = 0;
  expect(scheduler.registerMachine(machine) == SchedulerStatus::Ok &&
             scheduler.acquireProcessor(machine, 1) == SchedulerStatus::Ok,
         "wakeup fixture owns one M/P pair");
  Channel *receive_channel = nullptr;
  make.scheduler = &scheduler;
  make.capacity = 0;
  make.result = &receive_channel;
  expect(lions_rt_v1_channel_make(&make) == 0 && receive_channel != nullptr,
         "provider creates an unbuffered channel on an explicit scheduler");
  ReceiveTask receive_task{receive_channel};
  std::uint64_t receiver = 0;
  expect(scheduler.spawn(receiveEntry, &receive_task, receiver, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             receive_channel->waitingReceivers() == 1,
         "blocking provider receive publishes one wait node");
  close.channel = receive_channel;
  expect(lions_rt_v1_channel_close(&close) == 0 &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             receive_task.status == 0 && !receive_task.received && receive_task.value == 0,
         "close wakes a blocked receiver with zero,false exactly once");
  delete receive_channel;

  Channel *send_channel = nullptr;
  make.result = &send_channel;
  expect(lions_rt_v1_channel_make(&make) == 0 && send_channel != nullptr,
         "provider creates the blocked-sender fixture");
  SendTask send_task{send_channel};
  std::uint64_t sender = 0;
  expect(scheduler.spawn(sendEntry, &send_task, sender, 1) == SchedulerStatus::Ok &&
             runOne(scheduler, machine, GoroutineStopReason::Parked) &&
             send_channel->waitingSenders() == 1,
         "blocking provider send publishes one wait node");
  close.channel = send_channel;
  expect(lions_rt_v1_channel_close(&close) == 0 &&
             runOne(scheduler, machine, GoroutineStopReason::Finished) &&
             send_task.status == static_cast<std::int32_t>(channelabi::StatusV1::Closed),
         "close wakes a blocked sender with send-on-closed status exactly once");
  delete send_channel;

  Scheduler nil_scheduler;
  std::uint64_t nil_machine = 0;
  expect(nil_scheduler.registerMachine(nil_machine) == SchedulerStatus::Ok &&
             nil_scheduler.acquireProcessor(nil_machine, 1) == SchedulerStatus::Ok,
         "nil-channel fixture owns one M/P pair");
  SendTask nil_send_task;
  ReceiveTask nil_receive_task;
  std::uint64_t nil_sender = 0;
  std::uint64_t nil_receiver = 0;
  expect(nil_scheduler.spawn(sendEntry, &nil_send_task, nil_sender, 1) == SchedulerStatus::Ok &&
             nil_scheduler.spawn(receiveEntry, &nil_receive_task, nil_receiver, 1) ==
                 SchedulerStatus::Ok &&
             runOne(nil_scheduler, nil_machine, GoroutineStopReason::Parked) &&
             runOne(nil_scheduler, nil_machine, GoroutineStopReason::Parked),
         "blocking nil send and receive each commit a scheduler park");
  const auto nil_metrics = nil_scheduler.metrics();
  const auto nil_stats = nil_scheduler.stats();
  expect(nil_send_task.status == -1 && nil_receive_task.status == -1 &&
             nil_receive_task.value == 99 && nil_receive_task.received &&
             nil_metrics.waiting == 2 && nil_metrics.runnable == 0 &&
             nil_stats.wait_nodes_prepared == 2 && nil_stats.wait_nodes_committed == 2 &&
             nil_stats.wait_nodes_woken == 0 && nil_stats.wait_nodes_cancelled == 0 &&
             nil_stats.wait_nodes_consumed == 0 && nil_scheduler.detectDeadlock(),
         "nil channel wait nodes cannot return or wake and remain visible to deadlock detection");

  expectRejected(lions_rt_v1_channel_make(nullptr), "null make frame is rejected");
  auto bad_make = make;
  bad_make.abi_version = 2;
  expectRejected(lions_rt_v1_channel_make(&bad_make), "v1 make rejects a v2 frame");
  bad_make = make;
  --bad_make.frame_size;
  expectRejected(lions_rt_v1_channel_make(&bad_make), "wrong make frame size is rejected");
  bad_make = make;
  bad_make.element_type = nullptr;
  expectRejected(lions_rt_v1_channel_make(&bad_make), "missing element descriptor is rejected");
  abi::TypeDescriptor invalid_type = int_type;
  invalid_type.kind = abi::TypeKind::Invalid;
  bad_make = make;
  bad_make.element_type = &invalid_type;
  expectRejected(lions_rt_v1_channel_make(&bad_make), "invalid element descriptor is rejected");
  bad_make = make;
  bad_make.result = nullptr;
  expectRejected(lions_rt_v1_channel_make(&bad_make), "missing make result is rejected");
  expectRejected(lions_rt_v2_channel_make(nullptr), "null managed make frame is rejected");
  auto bad_managed_make = managed_make;
  bad_managed_make.abi_version = channelabi::abiVersionV1;
  expectRejected(lions_rt_v2_channel_make(&bad_managed_make), "managed make rejects a v1 frame");
  bad_managed_make = managed_make;
  --bad_managed_make.frame_size;
  expectRejected(lions_rt_v2_channel_make(&bad_managed_make),
                 "managed make rejects a wrong frame size");
  bad_managed_make = managed_make;
  bad_managed_make.element_type = nullptr;
  expectRejected(lions_rt_v2_channel_make(&bad_managed_make),
                 "managed make rejects a missing element descriptor");
  bad_managed_make = managed_make;
  bad_managed_make.result = nullptr;
  expectRejected(lions_rt_v2_channel_make(&bad_managed_make),
                 "managed make rejects a missing result slot");
  lions::runtime::Runtime limited_managed_runtime;
  limited_managed_runtime.setAllocationLimit(1);
  Channel *limited_managed_channel = nullptr;
  bad_managed_make = managed_make;
  bad_managed_make.runtime = &limited_managed_runtime;
  bad_managed_make.result = &limited_managed_channel;
  expect(lions_rt_v2_channel_make(&bad_managed_make) ==
                 static_cast<std::int32_t>(channelabi::StatusV1::AllocationFailure) &&
             limited_managed_channel == nullptr,
         "managed make reports Runtime heap exhaustion without publishing a handle");
  measure.result = nullptr;
  expectRejected(lions_rt_v1_channel_length(&measure), "missing length result is rejected");
  send.value = nullptr;
  expectRejected(lions_rt_v1_channel_send(&send), "missing send payload is rejected");
  receive.received = nullptr;
  expectRejected(lions_rt_v1_channel_receive(&receive), "missing receive result is rejected");
  close.channel = nullptr;
  expectRejected(lions_rt_v1_channel_close(&close), "nil close channel is rejected");

  expectRejected(lions_rt_v1_channel_select(nullptr), "null select frame is rejected");
  PointerValue select_mutation_value;
  bool select_mutation_ok = false;
  channelabi::SelectCaseV1 select_case;
  select_case.receive_value = &select_mutation_value;
  select_case.receive_ok = &select_mutation_ok;
  std::uintptr_t select_mutation_chosen = 0;
  channelabi::SelectFrameV1 select_frame;
  select_frame.scheduler = &scheduler;
  select_frame.cases = &select_case;
  select_frame.case_count = 1;
  select_frame.chosen = &select_mutation_chosen;
  select_frame.has_default = true;
  auto bad_select = select_frame;
  bad_select.abi_version = 2;
  expectRejected(lions_rt_v1_channel_select(&bad_select), "unknown select version is rejected");
  bad_select = select_frame;
  --bad_select.frame_size;
  expectRejected(lions_rt_v1_channel_select(&bad_select), "wrong select frame size is rejected");
  bad_select = select_frame;
  bad_select.chosen = nullptr;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "missing select chosen output is rejected");
  bad_select = select_frame;
  bad_select.cases = nullptr;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "missing non-empty select case array is rejected");
  bad_select = select_frame;
  bad_select.case_count = 65537;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "select case count above the frozen bound is rejected");
  bad_select = select_frame;
  bad_select.reserved[0] = 1;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "nonzero select frame reserved byte is rejected");
  auto bad_select_case = select_case;
  bad_select_case.operation = static_cast<channelabi::SelectOperationV1>(2);
  bad_select = select_frame;
  bad_select.cases = &bad_select_case;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "unknown select case operation is rejected");
  bad_select_case = select_case;
  bad_select_case.reserved[0] = 1;
  bad_select.cases = &bad_select_case;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "nonzero select case reserved byte is rejected");
  bad_select_case = select_case;
  bad_select_case.receive_value = nullptr;
  bad_select.cases = &bad_select_case;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "missing select receive storage is rejected");
  bad_select_case = select_case;
  bad_select_case.operation = channelabi::SelectOperationV1::Send;
  bad_select_case.receive_value = nullptr;
  bad_select_case.send_value = nullptr;
  bad_select.cases = &bad_select_case;
  expectRejected(lions_rt_v1_channel_select(&bad_select),
                 "missing select send storage is rejected");

  if (failures != 0)
    return 1;
  std::cout << "PASS Book 10 channel provider ABI v1 with managed make v2: "
               "channel=48/48/24/32/40/16 "
               "select=40/48-byte case/frame, "
            << "buffered/root-STW/active-mark-frame-relocation/typed-select-winner-cancel/"
               "closed/wakeup/nil-park semantics, "
            << rejected << " invalid mutations\n";
  return 0;
}
