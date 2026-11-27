// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/GoPanicABI.h"
#include "lions/Runtime/GoPanicABI.h"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace {

namespace panicabi = lions::panicabi;

int failures = 0;
int rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expectRejected(const panicabi::FrameV1 *frame, panicabi::ValidationError error,
                    std::string_view message) {
  const panicabi::ValidationError observed = panicabi::validateFrameV1(frame);
  expect(observed == error, message);
  if (observed == error)
    ++rejected;
}

panicabi::FrameV1 frame(panicabi::ReasonV1 reason, std::int64_t value,
                        std::int64_t bound, std::int32_t status) {
  panicabi::FrameV1 result;
  result.reason = reason;
  result.value = value;
  result.bound = bound;
  result.runtime_status = status;
  return result;
}

} // namespace

int main() {
  expect(sizeof(panicabi::FrameV1) == 40 && alignof(panicabi::FrameV1) == 8 &&
             offsetof(panicabi::FrameV1, abi_version) == 0 &&
             offsetof(panicabi::FrameV1, frame_size) == 4 &&
             offsetof(panicabi::FrameV1, reason) == 8 &&
             offsetof(panicabi::FrameV1, flags) == 12 &&
             offsetof(panicabi::FrameV1, value) == 16 &&
             offsetof(panicabi::FrameV1, bound) == 24 &&
             offsetof(panicabi::FrameV1, runtime_status) == 32 &&
             offsetof(panicabi::FrameV1, reserved) == 36,
         "go panic provider v1 layout is frozen");
  expect(&lions_rt_v1_go_panic != nullptr, "Runtime exports the v1 terminal provider symbol");

  const panicabi::FrameV1 index =
      frame(panicabi::ReasonV1::Index, 0, 0, panicabi::statusBounds);
  const panicabi::FrameV1 negative_index =
      frame(panicabi::ReasonV1::Index, -1, 4, panicabi::statusBounds);
  const panicabi::FrameV1 slice_low =
      frame(panicabi::ReasonV1::SliceLow, 4, 2, panicabi::statusBounds);
  const panicabi::FrameV1 slice_high =
      frame(panicabi::ReasonV1::SliceHigh, 6, 5, panicabi::statusBounds);
  const panicabi::FrameV1 make_length =
      frame(panicabi::ReasonV1::MakeSliceLength, -1, 0, panicabi::statusBounds);
  const panicabi::FrameV1 runtime_status =
      frame(panicabi::ReasonV1::RuntimeStatus, 7, 0, 4);
  expect(panicabi::validateFrameV1(&index) == panicabi::ValidationError::None &&
             panicabi::validateFrameV1(&negative_index) == panicabi::ValidationError::None &&
             panicabi::validateFrameV1(&slice_low) == panicabi::ValidationError::None &&
             panicabi::validateFrameV1(&slice_high) == panicabi::ValidationError::None &&
             panicabi::validateFrameV1(&make_length) == panicabi::ValidationError::None &&
             panicabi::validateFrameV1(&runtime_status) == panicabi::ValidationError::None,
         "all five panic reasons accept canonical failed predicates");

  expectRejected(nullptr, panicabi::ValidationError::NullFrame, "null frame is rejected");
  auto mutation = index;
  mutation.abi_version = 2;
  expectRejected(&mutation, panicabi::ValidationError::Version, "unknown version is rejected");
  mutation = index;
  --mutation.frame_size;
  expectRejected(&mutation, panicabi::ValidationError::Size, "wrong frame size is rejected");
  mutation = index;
  mutation.reason = static_cast<panicabi::ReasonV1>(5);
  expectRejected(&mutation, panicabi::ValidationError::Reason, "unknown reason is rejected");
  mutation = index;
  mutation.flags = 2;
  expectRejected(&mutation, panicabi::ValidationError::Flags, "unknown flags are rejected");
  mutation = index;
  mutation.reserved = 1;
  expectRejected(&mutation, panicabi::ValidationError::Reserved,
                 "nonzero reserved field is rejected");
  mutation = index;
  mutation.runtime_status = panicabi::statusOk;
  expectRejected(&mutation, panicabi::ValidationError::Status,
                 "bounds reason requires bounds status");
  mutation = runtime_status;
  mutation.runtime_status = panicabi::statusOk;
  expectRejected(&mutation, panicabi::ValidationError::Status,
                 "runtime-status reason requires a failing status");
  mutation = runtime_status;
  mutation.runtime_status = panicabi::maximumRuntimeStatusV0 + 1;
  expectRejected(&mutation, panicabi::ValidationError::Status,
                 "unknown runtime status is rejected");
  mutation = index;
  mutation.value = 1;
  mutation.bound = 2;
  expectRejected(&mutation, panicabi::ValidationError::Operand,
                 "in-range index cannot claim a panic");
  mutation = make_length;
  mutation.flags = 0;
  expectRejected(&mutation, panicabi::ValidationError::Operand,
                 "make length requires a signed negative operand");

  if (failures != 0)
    return 1;
  std::cout << "PASS Book 10 Go panic provider ABI v1: 40-byte frame, 6 canonical paths, "
            << rejected << " invalid mutations\n";
  return 0;
}
