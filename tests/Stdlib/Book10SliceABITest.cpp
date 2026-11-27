// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"
#include "lions/Runtime/SliceABI.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string_view>

namespace {

namespace abi = lions::runtime::abi;
namespace sliceabi = lions::runtime::sliceabi;

int failures = 0;
int rejected = 0;
int copy_rejected = 0;
int make_rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expectRejected(std::int32_t status, std::string_view message) {
  const bool rejected_status =
      status == static_cast<std::int32_t>(abi::Status::InvalidOperationFrame) ||
      status == static_cast<std::int32_t>(abi::Status::InvalidDescriptor);
  expect(rejected_status, message);
  if (rejected_status)
    ++rejected;
}

void expectCopyRejected(std::int32_t status, std::string_view message) {
  const bool rejected_status =
      status == static_cast<std::int32_t>(abi::Status::InvalidOperationFrame) ||
      status == static_cast<std::int32_t>(abi::Status::InvalidDescriptor) ||
      status == static_cast<std::int32_t>(abi::Status::InvalidArgument) ||
      status == static_cast<std::int32_t>(abi::Status::Overflow);
  expect(rejected_status, message);
  if (rejected_status)
    ++copy_rejected;
}

void expectMakeRejected(std::int32_t status, std::string_view message) {
  const bool rejected_status = status != static_cast<std::int32_t>(abi::Status::Ok);
  expect(rejected_status, message);
  if (rejected_status)
    ++make_rejected;
}

abi::TypeDescriptor intType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Int;
  type.alignment = alignof(std::int64_t);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(std::int64_t);
  type.type_hash = 0x10c001;
  type.name = "int";
  return type;
}

abi::TypeDescriptor pointerType() {
  abi::TypeDescriptor type;
  type.kind = abi::TypeKind::Pointer;
  type.alignment = alignof(void *);
  type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeDirectInterface;
  type.size = sizeof(void *);
  type.pointer_bytes = sizeof(void *);
  static const std::uint8_t bitmap[] = {1};
  type.pointer_bitmap = bitmap;
  type.pointer_bitmap_bytes = 1;
  type.type_hash = 0x10c002;
  type.name = "*int";
  return type;
}

} // namespace

int main() {
  expect(sizeof(sliceabi::ClearFrameV1) == 40 && alignof(sliceabi::ClearFrameV1) == 8 &&
             offsetof(sliceabi::ClearFrameV1, abi_version) == 0 &&
             offsetof(sliceabi::ClearFrameV1, frame_size) == 4 &&
             offsetof(sliceabi::ClearFrameV1, runtime) == 8 &&
             offsetof(sliceabi::ClearFrameV1, element_type) == 16 &&
             offsetof(sliceabi::ClearFrameV1, data) == 24 &&
             offsetof(sliceabi::ClearFrameV1, length) == 32,
         "slice-clear provider v1 layout is frozen");
  expect(sizeof(sliceabi::CopyFrameV1) == 80 && alignof(sliceabi::CopyFrameV1) == 8 &&
             offsetof(sliceabi::CopyFrameV1, abi_version) == 0 &&
             offsetof(sliceabi::CopyFrameV1, frame_size) == 4 &&
             offsetof(sliceabi::CopyFrameV1, runtime) == 8 &&
             offsetof(sliceabi::CopyFrameV1, element_type) == 16 &&
             offsetof(sliceabi::CopyFrameV1, destination) == 24 &&
             offsetof(sliceabi::CopyFrameV1, source) == 48 &&
             offsetof(sliceabi::CopyFrameV1, copied) == 72,
         "slice-copy provider v1 layout is frozen");
  expect(&lions_rt_v1_slice_clear != nullptr, "Runtime exports the slice-clear provider v1 symbol");
  expect(&lions_rt_v1_slice_copy != nullptr, "Runtime exports the slice-copy provider v1 symbol");
  expect(&lions_rt_v2_slice_make_pointer_free != nullptr,
         "Runtime exports the pointer-free slice-make provider v2 symbol");

  lions::runtime::Runtime runtime;
  const abi::TypeDescriptor int_type = intType();
  std::int64_t values[] = {1, 2, 3, 4};
  sliceabi::ClearFrameV1 clear;
  clear.runtime = &runtime;
  clear.element_type = &int_type;
  clear.data = values;
  clear.length = 4;
  expect(lions_rt_v1_slice_clear(&clear) == static_cast<std::int32_t>(abi::Status::Ok) &&
             values[0] == 0 && values[1] == 0 && values[2] == 0 && values[3] == 0,
         "slice-clear v1 zeros every scalar element");

  const abi::TypeDescriptor pointer_type = pointerType();
  void *managed = nullptr;
  expect(runtime.allocate(pointer_type, 3, managed) == abi::Status::Ok && managed != nullptr,
         "pointer-bearing clear fixture allocates managed backing storage");
  auto **pointers = static_cast<void **>(managed);
  std::int64_t anchors[] = {7, 8, 9};
  for (std::size_t index = 0; index < 3; ++index) {
    void *value = &anchors[index];
    expect(runtime.typedCopy(pointer_type, pointers + index, &value) == abi::Status::Ok,
           "pointer-bearing clear fixture initializes through typed copy");
  }
  clear.element_type = &pointer_type;
  clear.data = pointers;
  clear.length = 3;
  expect(lions_rt_v1_slice_clear(&clear) == static_cast<std::int32_t>(abi::Status::Ok) &&
             pointers[0] == nullptr && pointers[1] == nullptr && pointers[2] == nullptr,
         "slice-clear v1 routes pointer-bearing elements through Runtime typed zero");

  clear.element_type = &int_type;
  clear.data = nullptr;
  clear.length = 0;
  expect(lions_rt_v1_slice_clear(&clear) == static_cast<std::int32_t>(abi::Status::Ok),
         "nil and empty slices clear as no-ops");

  std::int64_t scalar_source[] = {5, 6, 7};
  std::int64_t scalar_destination[] = {0, 0};
  std::uintptr_t copied = 99;
  sliceabi::CopyFrameV1 copy;
  copy.runtime = &runtime;
  copy.element_type = &int_type;
  copy.destination = {scalar_destination, 2, 2};
  copy.source = {scalar_source, 3, 3};
  copy.copied = &copied;
  expect(lions_rt_v1_slice_copy(&copy) == static_cast<std::int32_t>(abi::Status::Ok) &&
             copied == 2 && scalar_destination[0] == 5 && scalar_destination[1] == 6,
         "slice-copy v1 returns min length for scalar slices");

  void *overlap[] = {&anchors[0], &anchors[1], &anchors[2], nullptr};
  copy.element_type = &pointer_type;
  copy.destination = {overlap + 1, 3, 3};
  copy.source = {overlap, 3, 4};
  copied = 0;
  expect(lions_rt_v1_slice_copy(&copy) == static_cast<std::int32_t>(abi::Status::Ok) &&
             copied == 3 && overlap[0] == &anchors[0] && overlap[1] == &anchors[0] &&
             overlap[2] == &anchors[1] && overlap[3] == &anchors[2],
         "pointer-bearing slice-copy walks backward for destination-after-source overlap");
  overlap[0] = &anchors[0];
  overlap[1] = &anchors[1];
  overlap[2] = &anchors[2];
  overlap[3] = nullptr;
  copy.destination = {overlap, 3, 4};
  copy.source = {overlap + 1, 3, 3};
  copied = 0;
  expect(lions_rt_v1_slice_copy(&copy) == static_cast<std::int32_t>(abi::Status::Ok) &&
             copied == 3 && overlap[0] == &anchors[1] && overlap[1] == &anchors[2] &&
             overlap[2] == nullptr && overlap[3] == nullptr,
         "pointer-bearing slice-copy walks forward for destination-before-source overlap");
  copy.destination = {};
  copy.source = {};
  copied = 99;
  expect(lions_rt_v1_slice_copy(&copy) == static_cast<std::int32_t>(abi::Status::Ok) && copied == 0,
         "nil and empty slices copy as no-ops");

  expectRejected(lions_rt_v1_slice_clear(nullptr), "null slice-clear frame is rejected");
  auto mutation = clear;
  mutation.abi_version = 2;
  expectRejected(lions_rt_v1_slice_clear(&mutation), "unknown slice-clear version is rejected");
  mutation = clear;
  --mutation.frame_size;
  expectRejected(lions_rt_v1_slice_clear(&mutation), "wrong slice-clear frame size is rejected");
  mutation = clear;
  mutation.element_type = nullptr;
  expectRejected(lions_rt_v1_slice_clear(&mutation), "missing slice-clear descriptor is rejected");
  mutation = clear;
  mutation.data = values;
  mutation.length = std::numeric_limits<std::uintptr_t>::max();
  expectRejected(lions_rt_v1_slice_clear(&mutation),
                 "overflowing slice-clear byte span is rejected");
  mutation = clear;
  mutation.data = nullptr;
  mutation.length = 1;
  expectRejected(lions_rt_v1_slice_clear(&mutation),
                 "non-empty slice-clear requires backing storage");
  abi::TypeDescriptor invalid = int_type;
  invalid.kind = abi::TypeKind::Invalid;
  mutation = clear;
  mutation.element_type = &invalid;
  expectRejected(lions_rt_v1_slice_clear(&mutation),
                 "invalid slice-clear element descriptor is rejected");

  expectCopyRejected(lions_rt_v1_slice_copy(nullptr), "null slice-copy frame is rejected");
  auto copy_mutation = copy;
  copy_mutation.abi_version = 2;
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "unknown slice-copy version is rejected");
  copy_mutation = copy;
  --copy_mutation.frame_size;
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "wrong slice-copy frame size is rejected");
  copy_mutation = copy;
  copy_mutation.element_type = nullptr;
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "missing slice-copy descriptor is rejected");
  copy_mutation = copy;
  copy_mutation.copied = nullptr;
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "missing slice-copy result is rejected");
  copy_mutation = copy;
  copy_mutation.element_type = &invalid;
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "invalid slice-copy descriptor is rejected");
  copy_mutation = copy;
  copy_mutation.element_type = &int_type;
  copy_mutation.destination = {scalar_destination, 2, 1};
  copy_mutation.source = {scalar_source, 2, 3};
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "slice-copy rejects destination len greater than cap");
  copy_mutation = copy;
  copy_mutation.element_type = &int_type;
  copy_mutation.destination = {scalar_destination, 1, 2};
  copy_mutation.source = {nullptr, 1, 1};
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "slice-copy rejects a non-empty null source");
  copy_mutation = copy;
  copy_mutation.element_type = &int_type;
  copy_mutation.destination = {scalar_destination, std::numeric_limits<std::uintptr_t>::max(),
                               std::numeric_limits<std::uintptr_t>::max()};
  copy_mutation.source = {scalar_source, std::numeric_limits<std::uintptr_t>::max(),
                          std::numeric_limits<std::uintptr_t>::max()};
  expectCopyRejected(lions_rt_v1_slice_copy(&copy_mutation),
                     "slice-copy rejects an overflowing byte span");

  lions::runtime::Runtime make_runtime;
  void *made = nullptr;
  expect(lions_rt_v2_slice_make_pointer_free(&make_runtime, sizeof(std::int64_t),
                                             alignof(std::int64_t), 4, &made) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             made != nullptr && static_cast<std::int64_t *>(made)[0] == 0 &&
             static_cast<std::int64_t *>(made)[3] == 0 &&
             make_runtime.memoryStats().allocation_count == 1 &&
             make_runtime.memoryStats().allocated_bytes == 4 * sizeof(std::int64_t),
         "pointer-free slice-make publishes zeroed storage and exact allocation statistics");
  void *large_made_first = nullptr;
  void *large_made_second = nullptr;
  expect(lions_rt_v2_slice_make_pointer_free(&make_runtime, sizeof(std::int64_t),
                                             alignof(std::int64_t), 513,
                                             &large_made_first) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             lions_rt_v2_slice_make_pointer_free(&make_runtime, sizeof(std::int64_t),
                                                 alignof(std::int64_t), 513,
                                                 &large_made_second) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             large_made_first != nullptr && large_made_second != nullptr &&
             static_cast<std::int64_t *>(large_made_first)[0] == 0 &&
             static_cast<std::int64_t *>(large_made_first)[512] == 0 &&
             static_cast<std::int64_t *>(large_made_second)[0] == 0 &&
             static_cast<std::int64_t *>(large_made_second)[512] == 0 &&
             reinterpret_cast<std::uintptr_t>(large_made_second) -
                     reinterpret_cast<std::uintptr_t>(large_made_first) ==
                 4864 &&
             make_runtime.memoryStats().allocation_count == 3 &&
             make_runtime.memoryStats().allocated_bytes == 8240,
         "pointer-free slice-make caches zeroed page-rounded managed fallback storage");
  expectMakeRejected(lions_rt_v2_slice_make_pointer_free(
                         &make_runtime, sizeof(std::int64_t), alignof(std::int64_t), 1, nullptr),
                     "pointer-free slice-make rejects a missing result slot");
  made = reinterpret_cast<void *>(1);
  expectMakeRejected(lions_rt_v2_slice_make_pointer_free(&make_runtime, 0, 1, 1, &made),
                     "pointer-free slice-make rejects a zero element size");
  expect(made == nullptr, "rejected pointer-free slice-make clears the result");
  expectMakeRejected(lions_rt_v2_slice_make_pointer_free(&make_runtime, 8, 3, 1, &made),
                     "pointer-free slice-make rejects non-power-of-two alignment");
  expectMakeRejected(lions_rt_v2_slice_make_pointer_free(
                         &make_runtime, std::numeric_limits<std::uintptr_t>::max(), 8, 2, &made),
                     "pointer-free slice-make rejects overflowing byte size");

  lions::runtime::Runtime limited_runtime;
  limited_runtime.setAllocationLimit(16);
  expectMakeRejected(lions_rt_v2_slice_make_pointer_free(
                         &limited_runtime, sizeof(std::int64_t), alignof(std::int64_t), 3, &made),
                     "pointer-free slice-make preserves the logical heap limit");
  expect(made == nullptr && limited_runtime.memoryStats().allocation_count == 0,
         "heap-limit failure publishes neither storage nor allocation statistics");

  lions::runtime::Runtime marking_runtime;
  expect(marking_runtime.beginConcurrentMark() == abi::Status::Ok &&
             lions_rt_v2_slice_make_pointer_free(&marking_runtime, sizeof(std::uint64_t),
                                                  alignof(std::uint64_t), 2, &made) ==
                 static_cast<std::int32_t>(abi::Status::Ok) &&
             marking_runtime.finishConcurrentMark() == abi::Status::Ok &&
             marking_runtime.memoryStats().live_objects == 1 &&
             marking_runtime.collectStopTheWorld() == abi::Status::Ok &&
             marking_runtime.memoryStats().live_objects == 0,
         "pointer-free slice-make preserves active-mark publication and later reclamation");

  if (failures != 0)
    return 1;
  std::cout << "PASS Book 10 slice providers ABI v1/v2: clear=40 copy=80-byte frames, "
               "pointer-free make, scalar/pointer/overlap/nil, "
            << rejected << " clear, " << copy_rejected << " copy, and " << make_rejected
            << " make invalid mutations\n";
  return 0;
}
