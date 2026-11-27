// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/DescriptorABI.h"

#include "lions/Runtime/Core.h"

#include <algorithm>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace lions::runtime {
namespace {

std::size_t alignTo(std::size_t value, std::size_t alignment) noexcept {
  if (alignment == 0 || value > std::numeric_limits<std::size_t>::max() - (alignment - 1U)) {
    return std::numeric_limits<std::size_t>::max();
  }
  return (value + alignment - 1U) & ~(alignment - 1U);
}

const descriptor::v1::TypeRecord *typeFor(const descriptor::v1::Bundle &bundle,
                                          std::string_view identity) noexcept {
  const auto found = std::lower_bound(bundle.types.begin(), bundle.types.end(), identity,
                                      [](const descriptor::v1::TypeRecord &type,
                                         std::string_view key) { return type.identity < key; });
  return found == bundle.types.end() || found->identity != identity ? nullptr : &*found;
}

const descriptor::v1::CallPlanRecord *planFor(const descriptor::v1::Bundle &bundle,
                                              std::string_view signature) noexcept {
  const auto found =
      std::lower_bound(bundle.call_plans.begin(), bundle.call_plans.end(), signature,
                       [](const descriptor::v1::CallPlanRecord &plan, std::string_view key) {
                         return plan.signature_identity < key;
                       });
  return found == bundle.call_plans.end() || found->signature_identity != signature ? nullptr
                                                                                    : &*found;
}

std::size_t logicalBytes(const descriptor::v1::Bundle &bundle,
                         const std::vector<descriptor::v1::ValueLocation> &locations) noexcept {
  std::size_t cursor = 0;
  for (const descriptor::v1::ValueLocation &location : locations) {
    const descriptor::v1::TypeRecord *type = typeFor(bundle, location.type_identity);
    if (type == nullptr || type->alignment == 0 ||
        type->size > std::numeric_limits<std::size_t>::max()) {
      return std::numeric_limits<std::size_t>::max();
    }
    cursor = alignTo(cursor, type->alignment);
    if (cursor == std::numeric_limits<std::size_t>::max() ||
        type->size > std::numeric_limits<std::size_t>::max() - cursor) {
      return std::numeric_limits<std::size_t>::max();
    }
    cursor += static_cast<std::size_t>(type->size);
  }
  return cursor;
}

} // namespace

class DescriptorRegistryV1::Impl final {
public:
  std::map<std::string, std::unique_ptr<descriptor::v1::Bundle>, std::less<>> bundles;
};

DescriptorRegistryV1::DescriptorRegistryV1() : impl_(std::make_unique<Impl>()) {}
DescriptorRegistryV1::DescriptorRegistryV1(DescriptorRegistryV1 &&) noexcept = default;
DescriptorRegistryV1 &DescriptorRegistryV1::operator=(DescriptorRegistryV1 &&) noexcept = default;
DescriptorRegistryV1::~DescriptorRegistryV1() = default;

abi::Status DescriptorRegistryV1::registerBundle(ArrayRef<std::uint8_t> bytes,
                                                 std::string_view expected_target) noexcept {
  if (impl_ == nullptr || bytes.empty() || expected_target.empty()) {
    return abi::Status::InvalidArgument;
  }
  descriptor::v1::ReadOptions options;
  options.expected_target_fingerprint = std::string(expected_target);
  auto decoded = descriptor::v1::Codec::decode(bytes, std::move(options));
  if (!decoded) {
    return decoded.error().code == descriptor::v1::ErrorCode::UnsupportedVersion
               ? abi::Status::VersionMismatch
               : abi::Status::InvalidDescriptor;
  }
  auto bundle = std::make_unique<descriptor::v1::Bundle>(std::move(decoded).value());
  const auto existing = impl_->bundles.find(bundle->fingerprint);
  if (existing != impl_->bundles.end()) {
    return *existing->second == *bundle ? abi::Status::Ok : abi::Status::InvalidDescriptor;
  }
  impl_->bundles.emplace(bundle->fingerprint, std::move(bundle));
  return abi::Status::Ok;
}

const descriptor::v1::Bundle *
DescriptorRegistryV1::findBundle(std::string_view fingerprint) const noexcept {
  if (impl_ == nullptr || fingerprint.size() != 64U)
    return nullptr;
  const auto found = impl_->bundles.find(fingerprint);
  return found == impl_->bundles.end() ? nullptr : found->second.get();
}

abi::Status DescriptorRegistryV1::invoke(Runtime &runtime, abi::DynamicCallFrameV1 &frame,
                                         abi::DynamicCallAdapterV1 adapter) const noexcept {
  frame.panicked = false;
  if (impl_ == nullptr || adapter == nullptr ||
      frame.version != abi::dynamic_call_frame_version_v1 ||
      frame.frame_size != sizeof(abi::DynamicCallFrameV1) || frame.bundle_fingerprint == nullptr ||
      frame.bundle_fingerprint_size != 64U || frame.signature_identity == nullptr ||
      frame.signature_identity_size != 64U) {
    return abi::Status::InvalidOperationFrame;
  }
  const std::string_view fingerprint(frame.bundle_fingerprint, frame.bundle_fingerprint_size);
  const std::string_view signature(frame.signature_identity, frame.signature_identity_size);
  const descriptor::v1::Bundle *bundle = findBundle(fingerprint);
  const descriptor::v1::CallPlanRecord *plan =
      bundle == nullptr ? nullptr : planFor(*bundle, signature);
  if (bundle == nullptr || plan == nullptr)
    return abi::Status::InvalidDescriptor;
  const std::size_t required_arguments = logicalBytes(*bundle, plan->parameters);
  const std::size_t required_results = logicalBytes(*bundle, plan->results);
  if (required_arguments == std::numeric_limits<std::size_t>::max() ||
      required_results == std::numeric_limits<std::size_t>::max() ||
      frame.argument_bytes < required_arguments || frame.result_bytes < required_results ||
      (required_arguments != 0U && frame.arguments == nullptr) ||
      (required_results != 0U && frame.results == nullptr)) {
    return abi::Status::InvalidOperationFrame;
  }
  bool panicked = false;
  const abi::Status status =
      adapter(runtime, frame.adapter_context, *plan, frame.arguments, frame.argument_bytes,
              frame.results, frame.result_bytes, panicked);
  frame.panicked = panicked;
  if (!panicked && (status == abi::Status::Panic || status == abi::Status::Recovered)) {
    return abi::Status::InvalidOperationFrame;
  }
  if (!panicked)
    return status;
  switch (plan->panic_boundary) {
  case descriptor::v1::PanicBoundary::Status:
  case descriptor::v1::PanicBoundary::Propagate:
    return status == abi::Status::Panic ? status : abi::Status::InvalidOperationFrame;
  case descriptor::v1::PanicBoundary::RecoverToStatus:
    return abi::Status::Recovered;
  }
  return abi::Status::InvalidOperationFrame;
}

} // namespace lions::runtime
