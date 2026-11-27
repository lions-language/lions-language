// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Channel.h"
#include "lions/Runtime/Core.h"
#include "lions/Runtime/Memory.h"
#include "lions/Runtime/OperationABI.h"
#include "lions/Runtime/Scheduler.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <vector>

namespace {

using lions::runtime::Channel;
using lions::runtime::ChannelStatus;
using lions::runtime::GoroutineRunResult;
using lions::runtime::GoroutineStopReason;
using lions::runtime::LLVMLocationKind;
using lions::runtime::LLVMStackMap;
using lions::runtime::Scheduler;
using lions::runtime::SchedulerStatus;
using lions::runtime::SemanticStackMap;
namespace abi = lions::runtime::abi;
namespace gcabi = lions::runtime::gcabi;

struct Node final {
  std::int64_t value = 0;
};

struct Payload final {
  Node *pointer = nullptr;
  std::int64_t tag = 0;
};

extern "C" std::int64_t sourceReceive(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dproduction$2EReceive");
extern "C" std::int64_t sourceReceiveOK(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dproduction$2EReceiveOK");
extern "C" std::int64_t sourceAssign(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dproduction$2EAssign");
extern "C" std::int64_t sourceSend(Channel *, Channel *, std::int64_t)
    asm("lions$book10$2Fselect$2Dproduction$2ESend");
extern "C" std::int64_t sourceBreak(Channel *)
    asm("lions$book10$2Fselect$2Dproduction$2EBreak");
extern "C" Channel *makePointer(std::int64_t)
    asm("lions$book10$2Fselect$2Dproduction$2EMakePointer");
extern "C" Node *pointerReceive(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dproduction$2EPointerReceive");
extern "C" std::int64_t pointerSend(Channel *, Channel *, Node *)
    asm("lions$book10$2Fselect$2Dproduction$2EPointerSend");
extern "C" Channel *makePayload(std::int64_t)
    asm("lions$book10$2Fselect$2Dproduction$2EMakePayload");
extern "C" Payload payloadReceive(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dproduction$2EPayloadReceive");
extern "C" std::int64_t payloadSend(Channel *, Channel *, Payload)
    asm("lions$book10$2Fselect$2Dproduction$2EPayloadSend");
extern "C" Channel *makeAny(std::int64_t)
    asm("lions$book10$2Fselect$2Dproduction$2EMakeAny");
extern "C" abi::EmptyInterface anyReceive(Channel *, Channel *)
    asm("lions$book10$2Fselect$2Dproduction$2EAnyReceive");
extern "C" std::int64_t anySend(Channel *, Channel *, abi::EmptyInterface)
    asm("lions$book10$2Fselect$2Dproduction$2EAnySend");

extern "C" [[noreturn]] void selectGoPanic(const void *) noexcept
    asm("lions.rt.v1.go_panic");
extern "C" [[noreturn]] void selectGoPanic(const void *) noexcept { std::_Exit(98); }

bool runOne(Scheduler &scheduler, std::uint64_t machine, GoroutineStopReason expected) {
  GoroutineRunResult result;
  return scheduler.run(machine, result) == SchedulerStatus::Ok && result.reason == expected;
}

enum class Operation : std::uint8_t {
  Receive,
  ReceiveOK,
  Assign,
  Send,
  Break,
  MakePointer,
  PointerReceive,
  PointerSend,
  MakePayload,
  PayloadReceive,
  PayloadSend,
  MakeAny,
  AnyReceive,
  AnySend,
};

struct Task final {
  Operation operation = Operation::Receive;
  Channel *first = nullptr;
  Channel *second = nullptr;
  std::int64_t value = 0;
  std::int64_t result = std::numeric_limits<std::int64_t>::max();
  Channel *channel_result = nullptr;
  Node *pointer_value = nullptr;
  Node *pointer_result = nullptr;
  Payload payload_value;
  Payload payload_result;
  abi::EmptyInterface any_value;
  abi::EmptyInterface any_result;
};

void entry(void *raw) noexcept {
  auto *task = static_cast<Task *>(raw);
  switch (task->operation) {
  case Operation::Receive:
    task->result = sourceReceive(task->first, task->second);
    break;
  case Operation::ReceiveOK:
    task->result = sourceReceiveOK(task->first, task->second);
    break;
  case Operation::Assign:
    task->result = sourceAssign(task->first, task->second);
    break;
  case Operation::Send:
    task->result = sourceSend(task->first, task->second, task->value);
    break;
  case Operation::Break:
    task->result = sourceBreak(task->first);
    break;
  case Operation::MakePointer:
    task->channel_result = makePointer(task->value);
    break;
  case Operation::PointerReceive:
    task->pointer_result = pointerReceive(task->first, task->second);
    break;
  case Operation::PointerSend:
    task->result = pointerSend(task->first, task->second, task->pointer_value);
    break;
  case Operation::MakePayload:
    task->channel_result = makePayload(task->value);
    break;
  case Operation::PayloadReceive:
    task->payload_result = payloadReceive(task->first, task->second);
    break;
  case Operation::PayloadSend:
    task->result = payloadSend(task->first, task->second, task->payload_value);
    break;
  case Operation::MakeAny:
    task->channel_result = makeAny(task->value);
    break;
  case Operation::AnyReceive:
    task->any_result = anyReceive(task->first, task->second);
    break;
  case Operation::AnySend:
    task->result = anySend(task->first, task->second, task->any_value);
    break;
  }
}

bool finish(Scheduler &scheduler, std::uint64_t machine, Task &task) {
  std::uint64_t goroutine = 0;
  return scheduler.spawn(entry, &task, goroutine, 1) == SchedulerStatus::Ok &&
         runOne(scheduler, machine, GoroutineStopReason::Finished);
}

Channel *makeOn(Scheduler &scheduler, std::uint64_t machine, Operation operation,
                std::int64_t capacity) {
  Task task;
  task.operation = operation;
  task.value = capacity;
  return finish(scheduler, machine, task) ? task.channel_result : nullptr;
}

abi::TypeDescriptor nodeType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Int;
  type.alignment = alignof(Node);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(Node);
  type.type_hash = UINT64_C(0x10c103);
  type.name = "select.Node";
  return type;
}

abi::TypeDescriptor pointerType() {
  static constexpr std::uint8_t bitmap = 1;
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Pointer;
  type.alignment = alignof(void *);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(void *);
  type.pointer_bytes = sizeof(void *);
  type.pointer_bitmap = &bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = UINT64_C(0x10c104);
  type.name = "*select.Node";
  return type;
}

class ManagedChannelRoots final {
public:
  explicit ManagedChannelRoots(lions::runtime::Runtime &runtime) : runtime_(runtime) {
    range_.begin = slots_.data();
    range_.bytes = sizeof(slots_);
    range_.pointer_bitmap = bitmap_.data();
    range_.pointer_bitmap_bytes = bitmap_.size();
    module_.module_name = "book10.select-production-driver-roots";
    module_.roots = &range_;
    module_.root_count = 1;
    valid_ = runtime_.registerModule(module_) == abi::Status::Ok;
  }

  [[nodiscard]] bool valid() const noexcept { return valid_; }

  Channel *keep(Channel *channel) noexcept {
    if (!valid_ || channel == nullptr)
      return nullptr;
    const auto slot = std::find(slots_.begin(), slots_.end(), nullptr);
    if (slot == slots_.end())
      return nullptr;
    *slot = channel;
    return channel;
  }

  bool release(Channel *channel) noexcept {
    const auto slot = std::find(slots_.begin(), slots_.end(), channel);
    if (slot == slots_.end())
      return false;
    *slot = nullptr;
    return true;
  }

private:
  lions::runtime::Runtime &runtime_;
  std::array<Channel *, 2> slots_{};
  const std::array<std::uint8_t, 2> bitmap_{1, 1};
  abi::RootRange range_;
  abi::ModuleDescriptor module_;
  bool valid_ = false;
};

bool reap(lions::runtime::Runtime &runtime) {
  return runtime.collectStopTheWorld() == abi::Status::Ok &&
         runtime.runFinalizers() == abi::Status::Ok &&
         runtime.collectStopTheWorld() == abi::Status::Ok;
}

std::vector<std::byte> readBytes(const char *path) {
  std::ifstream stream(path, std::ios::binary | std::ios::ate);
  if (!stream)
    return {};
  const std::streamsize size = stream.tellg();
  if (size <= 0)
    return {};
  std::vector<std::byte> bytes(static_cast<std::size_t>(size));
  stream.seekg(0);
  if (!stream.read(reinterpret_cast<char *>(bytes.data()), size))
    return {};
  return bytes;
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3)
    return 53;
  const std::vector<std::byte> physical_bytes = readBytes(argv[1]);
  const std::vector<std::byte> semantic_bytes = readBytes(argv[2]);
  lions::runtime::LLVMStackMap physical;
  lions::runtime::SemanticStackMap semantic;
  std::string stackmap_error;
  if (physical_bytes.empty() || semantic_bytes.empty() ||
      lions::runtime::parseLLVMStackMap(physical_bytes.data(), physical_bytes.size(), physical,
                                       stackmap_error) != lions::runtime::MemoryStatus::Ok ||
      lions::runtime::parseSemanticStackMap(semantic_bytes.data(), semantic_bytes.size(), semantic,
                                            stackmap_error) !=
          lions::runtime::MemoryStatus::Ok)
    return 54;
  const std::uintptr_t function_addresses[] = {
      reinterpret_cast<std::uintptr_t>(&sourceReceive),
      reinterpret_cast<std::uintptr_t>(&sourceReceiveOK),
      reinterpret_cast<std::uintptr_t>(&sourceAssign),
      reinterpret_cast<std::uintptr_t>(&sourceSend),
      reinterpret_cast<std::uintptr_t>(&sourceBreak),
      reinterpret_cast<std::uintptr_t>(&makePointer),
      reinterpret_cast<std::uintptr_t>(&pointerReceive),
      reinterpret_cast<std::uintptr_t>(&pointerSend),
      reinterpret_cast<std::uintptr_t>(&makePayload),
      reinterpret_cast<std::uintptr_t>(&payloadReceive),
      reinterpret_cast<std::uintptr_t>(&payloadSend),
      reinterpret_cast<std::uintptr_t>(&makeAny),
      reinterpret_cast<std::uintptr_t>(&anyReceive),
      reinterpret_cast<std::uintptr_t>(&anySend),
  };
  if (physical.functions.size() != std::size(function_addresses))
    return 55;
  for (std::size_t index = 0; index < physical.functions.size(); ++index)
    physical.functions[index].address = function_addresses[index];

  std::vector<std::size_t> relocation_records;
  for (const gcabi::StackMapSite &site : semantic.sites) {
    if ((site.flags & gcabi::SiteRelocatesStackPointers) == 0)
      continue;
    const auto record = std::find_if(
        physical.records.begin(), physical.records.end(),
        [&](const lions::runtime::LLVMStackMapRecord &candidate) {
          return candidate.patchpoint_id == site.patchpoint_id;
        });
    if (record == physical.records.end())
      return 72;
    relocation_records.push_back(
        static_cast<std::size_t>(std::distance(physical.records.begin(), record)));
  }
  if (relocation_records.size() != 11)
    return 73;
  const auto rejects_install = [](const LLVMStackMap &physical_map,
                                  const SemanticStackMap &semantic_map,
                                  SchedulerStatus expected) {
    Scheduler candidate;
    return candidate.installStackMaps(physical_map, semantic_map) == expected;
  };

  LLVMStackMap physical_mutation = physical;
  const auto &first_record = physical_mutation.records[relocation_records.front()];
  physical_mutation.functions[first_record.function_index].address = 0;
  if (!rejects_install(physical_mutation, semantic, SchedulerStatus::InvalidArgument))
    return 74;

  physical_mutation = physical;
  const auto rooted_site = std::find_if(
      semantic.sites.begin(), semantic.sites.end(),
      [](const gcabi::StackMapSite &candidate) {
        return (candidate.flags & gcabi::SiteRelocatesStackPointers) != 0 &&
               candidate.root_count != 0;
      });
  if (rooted_site == semantic.sites.end())
    return 75;
  auto rooted_record = std::find_if(
      physical_mutation.records.begin(), physical_mutation.records.end(),
      [&](const lions::runtime::LLVMStackMapRecord &candidate) {
        return candidate.patchpoint_id == rooted_site->patchpoint_id;
      });
  const gcabi::StackMapRoot &semantic_root = semantic.roots[rooted_site->first_root];
  if (rooted_record == physical_mutation.records.end() ||
      semantic_root.location_index >= rooted_record->locations.size())
    return 75;
  auto &unsupported_location = rooted_record->locations[semantic_root.location_index];
  unsupported_location.kind = LLVMLocationKind::Direct;
  unsupported_location.dwarf_register = 6;
  unsupported_location.size = sizeof(std::uintptr_t);
  if (!rejects_install(physical_mutation, semantic, SchedulerStatus::InvalidArgument))
    return 76;

  physical_mutation = physical;
  const auto &duplicate_first = physical_mutation.records[relocation_records[0]];
  const auto &duplicate_second = physical_mutation.records[relocation_records[1]];
  const std::uintptr_t duplicate_pc =
      physical_mutation.functions[duplicate_first.function_index].address +
      duplicate_first.instruction_offset;
  if (duplicate_first.function_index == duplicate_second.function_index ||
      duplicate_pc <= duplicate_second.instruction_offset)
    return 77;
  physical_mutation.functions[duplicate_second.function_index].address =
      duplicate_pc - duplicate_second.instruction_offset;
  if (!rejects_install(physical_mutation, semantic, SchedulerStatus::InvalidArgument))
    return 78;

  SemanticStackMap semantic_mutation = semantic;
  for (gcabi::StackMapSite &site : semantic_mutation.sites)
    site.flags = gcabi::SiteNone;
  if (!rejects_install(physical, semantic_mutation, SchedulerStatus::InvalidArgument))
    return 79;

  Scheduler repeated_install;
  if (repeated_install.installStackMaps(physical, semantic) != SchedulerStatus::Ok ||
      repeated_install.installStackMaps(physical, semantic) != SchedulerStatus::StateViolation)
    return 80;
  Scheduler late_install;
  std::uint64_t late_machine = 0;
  if (late_install.registerMachine(late_machine) != SchedulerStatus::Ok ||
      late_install.installStackMaps(physical, semantic) != SchedulerStatus::StateViolation)
    return 81;

  Scheduler scheduler;
  if (scheduler.installStackMaps(physical, semantic) != SchedulerStatus::Ok)
    return 56;
  std::uint64_t machine = 0;
  if (scheduler.registerMachine(machine) != SchedulerStatus::Ok ||
      scheduler.acquireProcessor(machine, 1) != SchedulerStatus::Ok)
    return 2;

  Channel winner_first(scheduler, sizeof(std::int64_t));
  Channel winner_second(scheduler, sizeof(std::int64_t), 1);
  const std::int64_t winner_value = 83;
  if (winner_second.send(&winner_value, false) != ChannelStatus::Ok)
    return 3;
  Task winner{Operation::Receive, &winner_first, &winner_second};
  if (!finish(scheduler, machine, winner) || winner.result != 2083)
    return 4;

  Channel closed_first(scheduler, sizeof(std::int64_t));
  Channel closed_second(scheduler, sizeof(std::int64_t));
  if (closed_first.close() != ChannelStatus::Ok)
    return 5;
  Task closed{Operation::ReceiveOK, &closed_first, &closed_second};
  if (!finish(scheduler, machine, closed) || closed.result != -3)
    return 6;

  Channel assign_first(scheduler, sizeof(std::int64_t));
  Channel assign_second(scheduler, sizeof(std::int64_t));
  if (assign_first.close() != ChannelStatus::Ok)
    return 17;
  Task assigned{Operation::Assign, &assign_first, &assign_second};
  if (!finish(scheduler, machine, assigned) || assigned.result != -4)
    return 18;

  Channel default_first(scheduler, sizeof(std::int64_t));
  Channel default_second(scheduler, sizeof(std::int64_t));
  Task receive_default{Operation::ReceiveOK, &default_first, &default_second};
  if (!finish(scheduler, machine, receive_default) || receive_default.result != -1)
    return 7;

  Channel full_send(scheduler, sizeof(std::int64_t), 1);
  Channel ready_send(scheduler, sizeof(std::int64_t), 1);
  const std::int64_t occupied = 11;
  if (full_send.send(&occupied, false) != ChannelStatus::Ok)
    return 8;
  Task send_winner{Operation::Send, &full_send, &ready_send, 97};
  std::int64_t observed = 0;
  bool received = false;
  if (!finish(scheduler, machine, send_winner) || send_winner.result != 2 ||
      ready_send.receive(&observed, received, false) != ChannelStatus::Ok || !received ||
      observed != 97)
    return 9;

  Channel blocked_send_first(scheduler, sizeof(std::int64_t));
  Channel blocked_send_second(scheduler, sizeof(std::int64_t));
  Task send_default{Operation::Send, &blocked_send_first, &blocked_send_second, 101};
  if (!finish(scheduler, machine, send_default) || send_default.result != 0)
    return 10;

  Channel break_ready(scheduler, sizeof(std::int64_t), 1);
  const std::int64_t break_value = 1;
  if (break_ready.send(&break_value, false) != ChannelStatus::Ok)
    return 11;
  Task selected_break{Operation::Break, &break_ready};
  if (!finish(scheduler, machine, selected_break) || selected_break.result != 8)
    return 12;
  Channel break_empty(scheduler, sizeof(std::int64_t));
  Task default_break{Operation::Break, &break_empty};
  if (!finish(scheduler, machine, default_break) || default_break.result != 9)
    return 13;

  auto &runtime = abi::defaultRuntime();
  ManagedChannelRoots managed_roots(runtime);
  if (!managed_roots.valid() || runtime.collectStopTheWorld() != abi::Status::Ok)
    return 20;
  const std::uint64_t baseline = runtime.allocationStats().live_bytes;
  const abi::TypeDescriptor node_type = nodeType();
  const abi::TypeDescriptor pointer_type = pointerType();

  Channel *pointer_receive_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 0));
  Channel *pointer_receive_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 1));
  void *pointer_receive_raw = nullptr;
  if (pointer_receive_first == nullptr || pointer_receive_second == nullptr ||
      runtime.allocate(node_type, 1, pointer_receive_raw) != abi::Status::Ok)
    return 21;
  static_cast<Node *>(pointer_receive_raw)->value = 149;
  if (pointer_receive_second->send(&pointer_receive_raw, false) != ChannelStatus::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 22;
  Task pointer_received;
  pointer_received.operation = Operation::PointerReceive;
  pointer_received.first = pointer_receive_first;
  pointer_received.second = pointer_receive_second;
  if (!finish(scheduler, machine, pointer_received) || pointer_received.pointer_result == nullptr ||
      pointer_received.pointer_result->value != 149)
    return 23;
  if (!managed_roots.release(pointer_receive_first) ||
      !managed_roots.release(pointer_receive_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 24;

  Channel *pointer_send_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 1));
  Channel *pointer_send_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 1));
  void *pointer_occupied_raw = nullptr;
  void *pointer_send_raw = nullptr;
  if (pointer_send_first == nullptr || pointer_send_second == nullptr ||
      runtime.allocate(node_type, 1, pointer_occupied_raw) != abi::Status::Ok ||
      runtime.allocate(node_type, 1, pointer_send_raw) != abi::Status::Ok)
    return 25;
  static_cast<Node *>(pointer_occupied_raw)->value = 157;
  static_cast<Node *>(pointer_send_raw)->value = 163;
  if (pointer_send_first->send(&pointer_occupied_raw, false) != ChannelStatus::Ok)
    return 26;
  Task pointer_sent;
  pointer_sent.operation = Operation::PointerSend;
  pointer_sent.first = pointer_send_first;
  pointer_sent.second = pointer_send_second;
  pointer_sent.pointer_value = static_cast<Node *>(pointer_send_raw);
  if (!finish(scheduler, machine, pointer_sent) || pointer_sent.result != 2 ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 27;
  Node *pointer_observed = nullptr;
  bool pointer_ok = false;
  if (pointer_send_second->receive(&pointer_observed, pointer_ok, false) != ChannelStatus::Ok ||
      !pointer_ok || pointer_observed == nullptr || pointer_observed->value != 163)
    return 28;
  if (!managed_roots.release(pointer_send_first) ||
      !managed_roots.release(pointer_send_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 29;

  Channel *pointer_closed_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 0));
  Channel *pointer_closed_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 0));
  if (pointer_closed_first == nullptr || pointer_closed_second == nullptr ||
      pointer_closed_first->close() != ChannelStatus::Ok)
    return 30;
  Task pointer_closed;
  pointer_closed.operation = Operation::PointerReceive;
  pointer_closed.first = pointer_closed_first;
  pointer_closed.second = pointer_closed_second;
  if (!finish(scheduler, machine, pointer_closed) || pointer_closed.pointer_result != nullptr)
    return 31;
  if (!managed_roots.release(pointer_closed_first) ||
      !managed_roots.release(pointer_closed_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 82;

  Channel *payload_receive_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePayload, 0));
  Channel *payload_receive_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePayload, 1));
  void *payload_receive_raw = nullptr;
  if (payload_receive_first == nullptr || payload_receive_second == nullptr ||
      runtime.allocate(node_type, 1, payload_receive_raw) != abi::Status::Ok)
    return 32;
  static_cast<Node *>(payload_receive_raw)->value = 173;
  Payload payload_input{static_cast<Node *>(payload_receive_raw), 37};
  if (payload_receive_second->send(&payload_input, false) != ChannelStatus::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 33;
  Task payload_received;
  payload_received.operation = Operation::PayloadReceive;
  payload_received.first = payload_receive_first;
  payload_received.second = payload_receive_second;
  if (!finish(scheduler, machine, payload_received) ||
      payload_received.payload_result.pointer == nullptr ||
      payload_received.payload_result.pointer->value != 173 ||
      payload_received.payload_result.tag != 37)
    return 34;
  if (!managed_roots.release(payload_receive_first) ||
      !managed_roots.release(payload_receive_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 35;

  Channel *payload_send_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePayload, 1));
  Channel *payload_send_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePayload, 1));
  void *payload_occupied_raw = nullptr;
  void *payload_send_raw = nullptr;
  if (payload_send_first == nullptr || payload_send_second == nullptr ||
      runtime.allocate(node_type, 1, payload_occupied_raw) != abi::Status::Ok ||
      runtime.allocate(node_type, 1, payload_send_raw) != abi::Status::Ok)
    return 36;
  static_cast<Node *>(payload_occupied_raw)->value = 179;
  static_cast<Node *>(payload_send_raw)->value = 181;
  Payload payload_occupied{static_cast<Node *>(payload_occupied_raw), 39};
  if (payload_send_first->send(&payload_occupied, false) != ChannelStatus::Ok)
    return 37;
  Task payload_sent;
  payload_sent.operation = Operation::PayloadSend;
  payload_sent.first = payload_send_first;
  payload_sent.second = payload_send_second;
  payload_sent.payload_value = {static_cast<Node *>(payload_send_raw), 41};
  if (!finish(scheduler, machine, payload_sent) || payload_sent.result != 2 ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 38;
  Payload payload_observed;
  bool payload_ok = false;
  if (payload_send_second->receive(&payload_observed, payload_ok, false) != ChannelStatus::Ok ||
      !payload_ok || payload_observed.pointer == nullptr ||
      payload_observed.pointer->value != 181 || payload_observed.tag != 41)
    return 39;
  if (!managed_roots.release(payload_send_first) ||
      !managed_roots.release(payload_send_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 40;

  Channel *any_receive_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 0));
  Channel *any_receive_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 1));
  void *any_receive_raw = nullptr;
  if (any_receive_first == nullptr || any_receive_second == nullptr ||
      runtime.allocate(node_type, 1, any_receive_raw) != abi::Status::Ok)
    return 41;
  static_cast<Node *>(any_receive_raw)->value = 191;
  abi::EmptyInterface any_input{&pointer_type, any_receive_raw};
  if (any_receive_second->send(&any_input, false) != ChannelStatus::Ok ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 42;
  Task any_received;
  any_received.operation = Operation::AnyReceive;
  any_received.first = any_receive_first;
  any_received.second = any_receive_second;
  if (!finish(scheduler, machine, any_received) || any_received.any_result.type != &pointer_type ||
      any_received.any_result.data == nullptr ||
      static_cast<Node *>(any_received.any_result.data)->value != 191)
    return 43;
  if (!managed_roots.release(any_receive_first) ||
      !managed_roots.release(any_receive_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 44;

  Channel *any_send_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 1));
  Channel *any_send_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 1));
  void *any_occupied_raw = nullptr;
  void *any_send_raw = nullptr;
  if (any_send_first == nullptr || any_send_second == nullptr ||
      runtime.allocate(node_type, 1, any_occupied_raw) != abi::Status::Ok ||
      runtime.allocate(node_type, 1, any_send_raw) != abi::Status::Ok)
    return 45;
  static_cast<Node *>(any_occupied_raw)->value = 192;
  static_cast<Node *>(any_send_raw)->value = 193;
  abi::EmptyInterface any_occupied{&pointer_type, any_occupied_raw};
  if (any_send_first->send(&any_occupied, false) != ChannelStatus::Ok)
    return 46;
  Task any_sent;
  any_sent.operation = Operation::AnySend;
  any_sent.first = any_send_first;
  any_sent.second = any_send_second;
  any_sent.any_value = {&pointer_type, any_send_raw};
  if (!finish(scheduler, machine, any_sent) || any_sent.result != 2 ||
      runtime.collectStopTheWorld() != abi::Status::Ok)
    return 47;
  abi::EmptyInterface any_observed;
  bool any_ok = false;
  if (any_send_second->receive(&any_observed, any_ok, false) != ChannelStatus::Ok || !any_ok ||
      any_observed.type != &pointer_type || any_observed.data == nullptr ||
      static_cast<Node *>(any_observed.data)->value != 193)
    return 48;
  if (!managed_roots.release(any_send_first) ||
      !managed_roots.release(any_send_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 49;

  Channel *any_closed_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 0));
  Channel *any_closed_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 0));
  if (any_closed_first == nullptr || any_closed_second == nullptr ||
      any_closed_first->close() != ChannelStatus::Ok)
    return 50;
  Task any_closed;
  any_closed.operation = Operation::AnyReceive;
  any_closed.first = any_closed_first;
  any_closed.second = any_closed_second;
  if (!finish(scheduler, machine, any_closed) || any_closed.any_result.type != nullptr ||
      any_closed.any_result.data != nullptr)
    return 51;
  if (!managed_roots.release(any_closed_first) ||
      !managed_roots.release(any_closed_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 52;

  Channel *relocated_pointer_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 0));
  Channel *relocated_pointer_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePointer, 0));
  Task relocated_pointer;
  relocated_pointer.operation = Operation::PointerReceive;
  relocated_pointer.first = relocated_pointer_first;
  relocated_pointer.second = relocated_pointer_second;
  std::uint64_t relocated_pointer_g = 0;
  if (relocated_pointer_first == nullptr || relocated_pointer_second == nullptr ||
      scheduler.spawn(entry, &relocated_pointer, relocated_pointer_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Parked) ||
      scheduler.growParkedStack(relocated_pointer_g, 128U * 1024U) != SchedulerStatus::Ok)
    return 60;
  void *relocated_pointer_raw = nullptr;
  if (runtime.allocate(node_type, 1, relocated_pointer_raw) != abi::Status::Ok)
    return 61;
  static_cast<Node *>(relocated_pointer_raw)->value = 197;
  if (relocated_pointer_second->send(&relocated_pointer_raw, false) != ChannelStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) ||
      relocated_pointer.pointer_result == nullptr ||
      relocated_pointer.pointer_result->value != 197)
    return 62;
  if (!managed_roots.release(relocated_pointer_first) ||
      !managed_roots.release(relocated_pointer_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 63;

  Channel *relocated_payload_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePayload, 0));
  Channel *relocated_payload_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakePayload, 0));
  Task relocated_payload;
  relocated_payload.operation = Operation::PayloadReceive;
  relocated_payload.first = relocated_payload_first;
  relocated_payload.second = relocated_payload_second;
  std::uint64_t relocated_payload_g = 0;
  if (relocated_payload_first == nullptr || relocated_payload_second == nullptr ||
      scheduler.spawn(entry, &relocated_payload, relocated_payload_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Parked) ||
      scheduler.growParkedStack(relocated_payload_g, 128U * 1024U) != SchedulerStatus::Ok)
    return 64;
  void *relocated_payload_raw = nullptr;
  if (runtime.allocate(node_type, 1, relocated_payload_raw) != abi::Status::Ok)
    return 65;
  static_cast<Node *>(relocated_payload_raw)->value = 199;
  Payload relocated_payload_value{static_cast<Node *>(relocated_payload_raw), 43};
  if (relocated_payload_second->send(&relocated_payload_value, false) != ChannelStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) ||
      relocated_payload.payload_result.pointer == nullptr ||
      relocated_payload.payload_result.pointer->value != 199 ||
      relocated_payload.payload_result.tag != 43)
    return 66;
  if (!managed_roots.release(relocated_payload_first) ||
      !managed_roots.release(relocated_payload_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 67;

  Channel *relocated_any_first =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 0));
  Channel *relocated_any_second =
      managed_roots.keep(makeOn(scheduler, machine, Operation::MakeAny, 0));
  Task relocated_any;
  relocated_any.operation = Operation::AnyReceive;
  relocated_any.first = relocated_any_first;
  relocated_any.second = relocated_any_second;
  std::uint64_t relocated_any_g = 0;
  if (relocated_any_first == nullptr || relocated_any_second == nullptr ||
      scheduler.spawn(entry, &relocated_any, relocated_any_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Parked) ||
      scheduler.growParkedStack(relocated_any_g, 128U * 1024U) != SchedulerStatus::Ok)
    return 68;
  void *relocated_any_raw = nullptr;
  if (runtime.allocate(node_type, 1, relocated_any_raw) != abi::Status::Ok)
    return 69;
  static_cast<Node *>(relocated_any_raw)->value = 211;
  abi::EmptyInterface relocated_any_value{&pointer_type, relocated_any_raw};
  if (relocated_any_second->send(&relocated_any_value, false) != ChannelStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) ||
      relocated_any.any_result.type != &pointer_type || relocated_any.any_result.data == nullptr ||
      static_cast<Node *>(relocated_any.any_result.data)->value != 211)
    return 70;
  if (!managed_roots.release(relocated_any_first) ||
      !managed_roots.release(relocated_any_second) || !reap(runtime) ||
      runtime.allocationStats().live_bytes != baseline)
    return 71;

  Channel *committed_receive_first =
      makeOn(scheduler, machine, Operation::MakePointer, 0);
  Channel *committed_receive_second =
      makeOn(scheduler, machine, Operation::MakePointer, 0);
  Task committed_receive;
  committed_receive.operation = Operation::PointerReceive;
  committed_receive.first = committed_receive_first;
  committed_receive.second = committed_receive_second;
  std::uint64_t committed_receive_g = 0;
  if (committed_receive_first == nullptr || committed_receive_second == nullptr ||
      scheduler.spawn(entry, &committed_receive, committed_receive_g, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Parked))
    return 83;
  lions::runtime::ParkedRootSnapshot committed_roots;
  const std::uint64_t committed_receive_live = runtime.allocationStats().live_bytes;
  if (scheduler.snapshotParkedRoots(committed_roots) != SchedulerStatus::Ok ||
      committed_roots.waiting_goroutines != 1 || committed_roots.roots.size() != 2 ||
      !committed_roots.dynamic_roots.empty() ||
      runtime.collectStopTheWorld(scheduler) != abi::Status::Ok ||
      runtime.allocationStats().live_bytes != committed_receive_live ||
      runtime.collectStopTheWorld(scheduler) != abi::Status::Ok ||
      runtime.allocationStats().live_bytes != committed_receive_live)
    return 84;
  void *committed_receive_raw = nullptr;
  if (runtime.allocate(node_type, 1, committed_receive_raw) != abi::Status::Ok)
    return 85;
  static_cast<Node *>(committed_receive_raw)->value = 223;
  if (committed_receive_second->send(&committed_receive_raw, false) != ChannelStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) ||
      committed_receive.pointer_result == nullptr ||
      committed_receive.pointer_result->value != 223)
    return 86;
  committed_receive = {};
  committed_receive_first = nullptr;
  committed_receive_second = nullptr;
  committed_receive_raw = nullptr;
  if (!reap(runtime) || runtime.allocationStats().live_bytes != baseline)
    return 87;

  Channel parked_first(scheduler, sizeof(std::int64_t));
  Channel parked_second(scheduler, sizeof(std::int64_t));
  Task parked{Operation::Receive, &parked_first, &parked_second};
  std::uint64_t parked_goroutine = 0;
  if (scheduler.spawn(entry, &parked, parked_goroutine, 1) != SchedulerStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Parked))
    return 14;
  if (scheduler.growParkedStack(parked_goroutine, 128U * 1024U) != SchedulerStatus::Ok)
    return 57;
  const std::int64_t wake_value = 89;
  if (parked_second.send(&wake_value, false) != ChannelStatus::Ok ||
      !runOne(scheduler, machine, GoroutineStopReason::Finished) || parked.result != 2089)
    return 15;

  const auto stats = scheduler.stats();
  if (stats.parks != 5 || stats.wait_nodes_woken != 5 ||
      stats.parked_stack_relocations != 4)
    return 16;
  std::printf("select-source-ok winner=%lld close=%lld assign=%lld receive-default=%lld "
              "send-winner=%lld send-default=%lld break=%lld/%lld blocking=%lld "
              "pointer=149/163 pointer-close=1 payload=173:37/181:41 "
              "any=191/193 any-close=1 relocated=197/199:43/211 "
              "roots=%llu committed=1x2stw parks=%llu wakes=%llu relocations=%llu\n",
              static_cast<long long>(winner.result), static_cast<long long>(closed.result),
              static_cast<long long>(assigned.result),
              static_cast<long long>(receive_default.result),
              static_cast<long long>(send_winner.result),
              static_cast<long long>(send_default.result),
              static_cast<long long>(selected_break.result),
              static_cast<long long>(default_break.result), static_cast<long long>(parked.result),
              static_cast<unsigned long long>(runtime.allocationStats().live_bytes - baseline),
              static_cast<unsigned long long>(stats.parks),
              static_cast<unsigned long long>(stats.wait_nodes_woken),
              static_cast<unsigned long long>(stats.parked_stack_relocations));
  return 0;
}
