// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_TARGETOPTIONS_H
#define LIONS_BASIC_TARGETOPTIONS_H

#include <string>
#include <string_view>
#include <utility>

namespace lions {

class TargetOptions final {
public:
  static constexpr std::string_view linuxX86_64Triple() noexcept {
    return "x86_64-unknown-linux-gnu";
  }

  explicit TargetOptions(std::string triple) : triple_(std::move(triple)) {}

  TargetOptions(const TargetOptions &) = default;
  TargetOptions(TargetOptions &&) noexcept = default;
  TargetOptions &operator=(const TargetOptions &) = delete;
  TargetOptions &operator=(TargetOptions &&) = delete;

  [[nodiscard]] const std::string &triple() const noexcept { return triple_; }

private:
  std::string triple_;
};

} // namespace lions

#endif
