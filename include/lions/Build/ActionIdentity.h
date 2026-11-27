// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_ACTIONIDENTITY_H
#define LIONS_BUILD_ACTIONIDENTITY_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Build/BuildContract.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t actionIdentitySchemaVersion = 0;

struct NamedDigestInput final {
  std::string name;
  std::string digest;
};

struct NamedValueInput final {
  std::string name;
  std::string value;
};

struct ActionIdentityInput final {
  std::uint32_t schema_version = actionIdentitySchemaVersion;
  ActionKind kind = ActionKind::CompilePackage;
  std::string compiler_fingerprint;
  std::string package_identity;
  std::string target_fingerprint;
  std::string runtime_fingerprint;
  std::string profile;
  std::vector<NamedDigestInput> sources;
  std::vector<NamedDigestInput> embeds;
  std::vector<NamedDigestInput> manifests;
  std::vector<NamedDigestInput> dependencies;
  std::vector<NamedDigestInput> tools;
  std::vector<NamedValueInput> options;
  std::vector<NamedValueInput> environment;
};

class ActionIdentity final {
public:
  [[nodiscard]] static Result<ActionIdentity, ContractError> create(ActionIdentityInput input);

  [[nodiscard]] const Digest256 &digest() const noexcept { return digest_; }
  [[nodiscard]] const std::vector<std::uint8_t> &canonicalBytes() const noexcept {
    return canonical_bytes_;
  }
  [[nodiscard]] ActionKind kind() const noexcept { return kind_; }
  [[nodiscard]] const std::string &canonical() const noexcept { return canonical_; }

private:
  ActionIdentity(ActionKind kind, Digest256 digest, std::vector<std::uint8_t> canonical_bytes,
                 std::string canonical)
      : kind_(kind), digest_(std::move(digest)), canonical_bytes_(std::move(canonical_bytes)),
        canonical_(std::move(canonical)) {}

  ActionKind kind_ = ActionKind::CompilePackage;
  Digest256 digest_;
  std::vector<std::uint8_t> canonical_bytes_;
  std::string canonical_;
};

[[nodiscard]] Digest256 contentIdentity(ArrayRef<std::uint8_t> bytes);
[[nodiscard]] bool isWhitelistedActionEnvironment(std::string_view name) noexcept;

} // namespace lions::build

#endif
