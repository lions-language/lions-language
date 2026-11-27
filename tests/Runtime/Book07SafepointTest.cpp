// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Memory.h"

#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

using lions::runtime::MemoryStatus;
using lions::runtime::SafepointCoordinator;
using lions::runtime::SafepointReason;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

} // namespace

int main() {
  SafepointCoordinator coordinator;
  std::uint64_t first = 0;
  std::uint64_t second = 0;
  std::uint64_t native = 0;
  expect(!coordinator.requested() && !coordinator.allStopped() && coordinator.epoch() == 0 &&
             coordinator.registerMutator(first) == MemoryStatus::Ok &&
             coordinator.registerMutator(second) == MemoryStatus::Ok &&
             coordinator.registerMutator(native) == MemoryStatus::Ok && first != 0 && second != 0 &&
             native != 0,
         "coordinator initializes three distinct running mutators");
  expect(coordinator.poll(999999) == MemoryStatus::InvalidArgument &&
             coordinator.enterNative(native, false) == MemoryStatus::RootViolation &&
             coordinator.enterNative(native, true) == MemoryStatus::Ok &&
             coordinator.poll(native) == MemoryStatus::PhaseViolation,
         "unknown identity and native entry without published roots fail closed");
  expect(coordinator.request(static_cast<SafepointReason>(99)) == MemoryStatus::InvalidArgument &&
             coordinator.epoch() == 0 &&
             coordinator.request(SafepointReason::StackGrowth) == MemoryStatus::Ok &&
             coordinator.requested() && coordinator.epoch() == 1 && !coordinator.allStopped(),
         "a valid request advances one epoch and observes running mutators");
  std::uint64_t rejected = 99;
  expect(coordinator.request(SafepointReason::Collection) == MemoryStatus::PhaseViolation &&
             coordinator.registerMutator(rejected) == MemoryStatus::PhaseViolation &&
             rejected == 0 && coordinator.epoch() == 1,
         "nested request and mutator registration reject an active stop epoch");
  expect(coordinator.poll(first) == MemoryStatus::SafepointRequired && !coordinator.allStopped() &&
             coordinator.poll(second) == MemoryStatus::SafepointRequired &&
             coordinator.allStopped() &&
             coordinator.leaveNative(native) == MemoryStatus::SafepointRequired &&
             coordinator.allStopped(),
         "poll and native exit park every mutator in the requested epoch");
  coordinator.resume();
  expect(!coordinator.requested() && !coordinator.allStopped() &&
             coordinator.poll(first) == MemoryStatus::Ok &&
             coordinator.leaveNative(native) == MemoryStatus::PhaseViolation,
         "resume returns parked mutators to running without inventing native state");

  expect(coordinator.enterNative(native, true) == MemoryStatus::Ok &&
             coordinator.request(SafepointReason::Collection) == MemoryStatus::Ok &&
             coordinator.poll(first) == MemoryStatus::SafepointRequired &&
             !coordinator.allStopped(),
         "native mutators count as stopped while another running mutator remains");
  coordinator.unregisterMutator(second);
  expect(coordinator.allStopped() && coordinator.epoch() == 2,
         "unregister removes a running mutator from the active stop quorum");
  coordinator.resume();
  expect(coordinator.leaveNative(native) == MemoryStatus::Ok,
         "native mutator returns to running after the stop epoch resumes");
  coordinator.unregisterMutator(first);
  coordinator.unregisterMutator(native);

  expect(coordinator.request(SafepointReason::Preemption) == MemoryStatus::Ok &&
             coordinator.allStopped() && coordinator.epoch() == 3,
         "an empty mutator set reaches a preemption safepoint immediately");
  coordinator.resume();
  expect(!coordinator.requested() && coordinator.poll(first) == MemoryStatus::InvalidArgument,
         "dead mutator tokens never become valid again");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 05D1 safepoints: park, native, quorum, epochs exact\n";
  return 0;
}
