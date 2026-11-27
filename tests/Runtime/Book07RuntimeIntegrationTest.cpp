// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"

#include <cstdint>
#include <iostream>

namespace {

namespace abi = lions::runtime::abi;
using lions::runtime::Runtime;

struct Payload final {
  std::uint64_t words[4] = {};
};

const abi::TypeDescriptor payload_type = [] {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Struct;
  type.alignment = alignof(Payload);
  type.flags = abi::TypeRegularMemory;
  type.size = sizeof(Payload);
  type.type_hash = 0x70020002U;
  type.name = "book07.RuntimePayload";
  return type;
}();

int failures = 0;

void expect(bool condition, const char *message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

} // namespace

int main() {
  Runtime runtime;
  void *global_slot = nullptr;
  const std::uint8_t root_bitmap[] = {1};
  const abi::RootRange roots[] = {{&global_slot, sizeof(global_slot), root_bitmap, 1}};
  const abi::ModuleDescriptor module{abi::module_magic,
                                     abi::object_abi_version,
                                     abi::helper_abi_version,
                                     "book07.runtime-integration",
                                     nullptr,
                                     0,
                                     roots,
                                     1,
                                     nullptr,
                                     0,
                                     {}};
  expect(runtime.registerModule(module) == abi::Status::Ok,
         "module global root registers with Runtime Heap");

  void *first = nullptr;
  expect(runtime.allocate(payload_type, 1, first) == abi::Status::Ok && first != nullptr,
         "Runtime allocation is served by the managed Heap");
  global_slot = first;
  expect(runtime.collectStopTheWorld() == abi::Status::Ok &&
             runtime.allocationStats().live_bytes == sizeof(Payload),
         "module global root retains its managed object during explicit STW");

  void *second = nullptr;
  expect(runtime.allocate(payload_type, 1, second) == abi::Status::Ok && second != first,
         "a rooted size-class span is not reused");
  global_slot = nullptr;
  expect(runtime.collectStopTheWorld() == abi::Status::Ok &&
             runtime.allocationStats().live_bytes == 0,
         "clearing the module root allows all unreachable Runtime objects to be swept");

  void *third = nullptr;
  expect(runtime.allocate(payload_type, 1, third) == abi::Status::Ok && third == first,
         "Runtime reuses the coalesced first Heap span after explicit STW");

  Runtime allocation_only;
  allocation_only.setAllocationLimit(2 * sizeof(Payload));
  void *unrooted_first = nullptr;
  void *unrooted_second = nullptr;
  expect(allocation_only.allocate(payload_type, 1, unrooted_first) == abi::Status::Ok &&
             allocation_only.allocate(payload_type, 1, unrooted_second) == abi::Status::Ok &&
             allocation_only.allocationStats().live_bytes == 2 * sizeof(Payload),
         "automatic collection stays disabled for Book 6 allocation-only lifetime semantics");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 02D Runtime integration: explicit STW and module roots exact\n";
  return 0;
}
