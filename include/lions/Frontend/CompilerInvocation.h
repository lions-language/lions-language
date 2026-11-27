// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_COMPILERINVOCATION_H
#define LIONS_FRONTEND_COMPILERINVOCATION_H

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/Result.h"
#include "lions/Basic/TargetOptions.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace lions::frontend {

enum class FrontendActionKind : std::uint8_t {
  EmitObject,
  SyntaxOnly,
  SemanticOnly,
};

enum class OptimizationLevel : std::uint8_t {
  O0,
  O1,
  O2,
  O3,
  Os,
  Oz,
};

enum class DumpKind : std::uint8_t {
  Tokens,
  Syntax,
  Semantic,
  AST,
  HIR,
  MIR,
  LLVM,
};

using DumpMask = std::uint32_t;

enum class InvocationErrorCode : std::uint8_t {
  InvalidAction,
  InvalidOptimizationLevel,
  MissingInput,
  EmptyInput,
  EmptyOutput,
  EmptyTarget,
  InvalidDumpMask,
  InvalidDiagnosticColor,
  InvalidDiagnosticTabWidth,
};

struct InvocationError final {
  InvocationErrorCode code;
  std::string message;
};

[[nodiscard]] constexpr DumpMask dumpMaskFor(DumpKind kind) noexcept {
  const auto position = static_cast<std::uint8_t>(kind);
  return position < sizeof(DumpMask) * 8 ? DumpMask{1} << position : DumpMask{0};
}

[[nodiscard]] std::string_view frontendActionKindName(FrontendActionKind kind) noexcept;
[[nodiscard]] std::string_view optimizationLevelName(OptimizationLevel level) noexcept;
[[nodiscard]] std::string_view dumpKindName(DumpKind kind) noexcept;

struct CompilerInvocationOptions final {
  FrontendActionKind action = FrontendActionKind::EmitObject;
  std::vector<std::string> inputs;
  std::string output;
  std::string target_triple{TargetOptions::linuxX86_64Triple()};
  OptimizationLevel optimization = OptimizationLevel::O2;
  DumpMask dumps = 0;
  DiagnosticOptions diagnostics;
  bool go_types_test_environment = false;
};

class CompilerInvocation final {
public:
  CompilerInvocation(const CompilerInvocation &) = default;
  CompilerInvocation(CompilerInvocation &&) noexcept = default;
  CompilerInvocation &operator=(const CompilerInvocation &) = delete;
  CompilerInvocation &operator=(CompilerInvocation &&) = delete;

  [[nodiscard]] FrontendActionKind action() const noexcept { return action_; }
  [[nodiscard]] const std::vector<std::string> &inputs() const noexcept { return inputs_; }
  [[nodiscard]] const std::string &output() const noexcept { return output_; }
  [[nodiscard]] const TargetOptions &target() const noexcept { return target_; }
  [[nodiscard]] OptimizationLevel optimization() const noexcept { return optimization_; }
  [[nodiscard]] DumpMask dumps() const noexcept { return dumps_; }
  [[nodiscard]] const DiagnosticOptions &diagnosticOptions() const noexcept { return diagnostics_; }
  [[nodiscard]] bool useGoTypesTestEnvironment() const noexcept {
    return go_types_test_environment_;
  }
  [[nodiscard]] bool shouldDump(DumpKind kind) const noexcept {
    return (dumps_ & dumpMaskFor(kind)) != 0;
  }

private:
  friend class CompilerInvocationFactory;
  explicit CompilerInvocation(CompilerInvocationOptions options);

  FrontendActionKind action_;
  std::vector<std::string> inputs_;
  std::string output_;
  TargetOptions target_;
  OptimizationLevel optimization_;
  DumpMask dumps_;
  DiagnosticOptions diagnostics_;
  bool go_types_test_environment_ = false;
};

class CompilerInvocationFactory final {
public:
  [[nodiscard]] static Result<CompilerInvocation, InvocationError>
  create(CompilerInvocationOptions options);
};

} // namespace lions::frontend

#endif
