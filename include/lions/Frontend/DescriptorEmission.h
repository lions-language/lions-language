// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_DESCRIPTOR_EMISSION_H
#define LIONS_FRONTEND_DESCRIPTOR_EMISSION_H

#include "lions/Basic/DescriptorABI.h"
#include "lions/Basic/Result.h"

#include <cstdint>
#include <string>
#include <vector>

namespace lions::sema {
class SemanticPackageModel;
}

namespace lions::frontend {

struct DescriptorEmissionOutput final {
  std::vector<std::uint8_t> bytes;
  std::string fingerprint;
  std::uint32_t type_count = 0;
  std::uint32_t signature_count = 0;
  std::uint32_t call_plan_count = 0;
};

enum class DescriptorEmissionErrorCode : std::uint8_t {
  InvalidInput,
  UnsupportedType,
  InvalidLayout,
  InvalidCallABI,
  EncodingFailed,
};

struct DescriptorEmissionError final {
  DescriptorEmissionErrorCode code = DescriptorEmissionErrorCode::InvalidInput;
  std::string message;
};

using DescriptorEmissionResult = Result<DescriptorEmissionOutput, DescriptorEmissionError>;

class DescriptorEmitterV1 final {
public:
  [[nodiscard]] static DescriptorEmissionResult emit(const sema::SemanticPackageModel &model,
                                                     std::string package_identity,
                                                     std::string target_triple);
};

} // namespace lions::frontend

#endif
