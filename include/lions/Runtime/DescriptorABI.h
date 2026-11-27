// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_RUNTIME_DESCRIPTOR_ABI_H
#define LIONS_RUNTIME_DESCRIPTOR_ABI_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/DescriptorABI.h"
#include "lions/Runtime/ObjectABI.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

namespace lions::runtime {

class Runtime;

namespace abi {

inline constexpr std::uint32_t dynamic_call_frame_version_v1 = 1;

struct DynamicCallFrameV1 final {
  std::uint32_t version = dynamic_call_frame_version_v1;
  std::uint32_t frame_size = sizeof(DynamicCallFrameV1);
  const char *bundle_fingerprint = nullptr;
  std::size_t bundle_fingerprint_size = 0;
  const char *signature_identity = nullptr;
  std::size_t signature_identity_size = 0;
  const void *arguments = nullptr;
  std::size_t argument_bytes = 0;
  void *results = nullptr;
  std::size_t result_bytes = 0;
  void *adapter_context = nullptr;
  bool panicked = false;
};

using DynamicCallAdapterV1 = Status (*)(Runtime &, void *, const descriptor::v1::CallPlanRecord &,
                                        const void *, std::size_t, void *, std::size_t,
                                        bool &) noexcept;

} // namespace abi

class DescriptorRegistryV1 final {
public:
  DescriptorRegistryV1();
  DescriptorRegistryV1(DescriptorRegistryV1 &&) noexcept;
  DescriptorRegistryV1 &operator=(DescriptorRegistryV1 &&) noexcept;
  ~DescriptorRegistryV1();

  DescriptorRegistryV1(const DescriptorRegistryV1 &) = delete;
  DescriptorRegistryV1 &operator=(const DescriptorRegistryV1 &) = delete;

  [[nodiscard]] abi::Status registerBundle(ArrayRef<std::uint8_t> bytes,
                                           std::string_view expected_target) noexcept;
  [[nodiscard]] const descriptor::v1::Bundle *
  findBundle(std::string_view fingerprint) const noexcept;
  [[nodiscard]] abi::Status invoke(Runtime &runtime, abi::DynamicCallFrameV1 &frame,
                                   abi::DynamicCallAdapterV1 adapter) const noexcept;

private:
  class Impl;
  std::unique_ptr<Impl> impl_;
};

} // namespace lions::runtime

#endif
