// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/SliceABI.h"

#include "lions/Runtime/Core.h"
#include "lions/Runtime/OperationABI.h"

#include <cstddef>
#include <limits>

namespace {

bool validElementDescriptor(const lions::runtime::abi::TypeDescriptor &type) noexcept {
  using namespace lions::runtime;
  if (type.abi_version != abi::object_abi_version || type.kind == abi::TypeKind::Invalid ||
      type.name == nullptr || type.alignment == 0 ||
      (type.alignment & (type.alignment - 1U)) != 0 || type.pointer_bytes > type.size)
    return false;
  const std::uint64_t words = (type.pointer_bytes + sizeof(void *) - 1U) / sizeof(void *);
  if ((words != 0 && type.pointer_bitmap == nullptr) || type.pointer_bitmap_bytes < words)
    return false;
  for (std::uint64_t word = 0; word < words; ++word) {
    if (type.pointer_bitmap[word] > 1U)
      return false;
  }
  return true;
}

} // namespace

extern "C" std::int32_t lions_rt_v1_slice_clear(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<sliceabi::ClearFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != sliceabi::abiVersionV1 ||
      frame->frame_size != sizeof(sliceabi::ClearFrameV1) || frame->element_type == nullptr ||
      (frame->length != 0 && frame->data == nullptr) ||
      (frame->element_type->size != 0 &&
       frame->length > std::numeric_limits<std::uintptr_t>::max() / frame->element_type->size)) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  if (!validElementDescriptor(*frame->element_type))
    return static_cast<std::int32_t>(abi::Status::InvalidDescriptor);

  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(
      runtime.sliceClear(*frame->element_type, frame->data, frame->length));
}

extern "C" std::int32_t lions_rt_v1_slice_copy(void *raw) noexcept {
  using namespace lions::runtime;
  auto *frame = static_cast<sliceabi::CopyFrameV1 *>(raw);
  if (frame == nullptr || frame->abi_version != sliceabi::abiVersionV1 ||
      frame->frame_size != sizeof(sliceabi::CopyFrameV1) || frame->element_type == nullptr ||
      frame->copied == nullptr) {
    return static_cast<std::int32_t>(abi::Status::InvalidOperationFrame);
  }
  *frame->copied = 0;
  if (!validElementDescriptor(*frame->element_type))
    return static_cast<std::int32_t>(abi::Status::InvalidDescriptor);

  Runtime &runtime = frame->runtime == nullptr ? abi::defaultRuntime() : *frame->runtime;
  return static_cast<std::int32_t>(
      runtime.sliceCopy(*frame->element_type, frame->destination, frame->source, *frame->copied));
}

extern "C" std::int32_t lions_rt_v2_slice_make_pointer_free(lions::runtime::Runtime *runtime,
                                                            std::uintptr_t element_size,
                                                            std::uintptr_t element_alignment,
                                                            std::uintptr_t capacity,
                                                            void **result) noexcept {
  using namespace lions::runtime;
  if (result == nullptr)
    return static_cast<std::int32_t>(abi::Status::InvalidArgument);
  *result = nullptr;
  Runtime &selected = runtime == nullptr ? abi::defaultRuntime() : *runtime;
  return static_cast<std::int32_t>(
      selected.allocatePointerFree(element_size, element_alignment, capacity, *result));
}
