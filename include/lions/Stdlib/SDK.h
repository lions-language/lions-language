// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_STDLIB_SDK_H
#define LIONS_STDLIB_SDK_H

#include "lions/Basic/Result.h"

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <string>
#include <vector>

namespace lions::stdlib {

inline constexpr std::uint32_t sdkBootstrapSchemaVersion = 0;

enum class SDKErrorCode : std::uint8_t {
  UnsupportedSchema,
  InvalidInput,
  InventoryInvalid,
  SourceMismatch,
  ProviderUnavailable,
  BuildFailed,
  PublicationFailed,
};

struct SDKError final {
  SDKErrorCode code = SDKErrorCode::InvalidInput;
  std::string stable_code;
  std::string message;
};

struct SDKBootstrapOptions final {
  std::uint32_t schema_version = sdkBootstrapSchemaVersion;
  std::filesystem::path inventory_path;
  std::filesystem::path go_source_root;
  std::filesystem::path output_sdk;
  std::string linker;
  unsigned timeout_seconds = 120;
};

struct SDKPackageEvidence final {
  std::string import_path;
  std::vector<std::string> sources;
  std::string action_id;
  std::string export_abi_digest;
  std::string archive_digest;
  std::string object_digest;
  std::string cache_state;
};

struct SDKBootstrapResult final {
  std::string inventory_digest;
  std::string go_revision;
  std::string target;
  std::vector<SDKPackageEvidence> packages;
  std::filesystem::path manifest_path;
  std::string manifest_digest;
};

class FoundationSDKBootstrap final {
public:
  [[nodiscard]] static Result<SDKBootstrapResult, SDKError>
  execute(SDKBootstrapOptions options, std::ostream &diagnostic_output);
};

} // namespace lions::stdlib

#endif

