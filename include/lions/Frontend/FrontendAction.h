// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_FRONTENDACTION_H
#define LIONS_FRONTEND_FRONTENDACTION_H

#include "lions/Basic/Result.h"
#include "lions/Basic/SourceLocation.h"

#include <iosfwd>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace lions::frontend {

class CompilationSession;

enum class FrontendErrorCode {
  ActionFailure,
  SourceFailure,
  LexFailure,
  ParseFailure,
  SemaFailure,
  HIRFailure,
  MIRFailure,
  CodeGenFailure,
  PipelineUnavailable,
};

struct FrontendError final {
  FrontendErrorCode code;
  std::string message;
};

using FrontendResult = Result<std::monostate, FrontendError>;

[[nodiscard]] FrontendResult frontendSuccess();

class FrontendAction {
public:
  virtual ~FrontendAction() = default;

  [[nodiscard]] virtual std::string_view name() const noexcept = 0;
  [[nodiscard]] virtual FrontendResult begin(CompilationSession &session);
  [[nodiscard]] virtual FrontendResult execute(CompilationSession &session) = 0;
  [[nodiscard]] virtual FrontendResult end(CompilationSession &session);
};

class EmitObjectAction final : public FrontendAction {
public:
  explicit EmitObjectAction(std::ostream &dump_output) noexcept;

  [[nodiscard]] std::string_view name() const noexcept override;
  [[nodiscard]] FrontendResult begin(CompilationSession &session) override;
  [[nodiscard]] FrontendResult execute(CompilationSession &session) override;
  [[nodiscard]] FrontendResult end(CompilationSession &session) override;

private:
  std::ostream &dump_output_;
  std::vector<FileID> loaded_inputs_;
};

class SyntaxOnlyAction final : public FrontendAction {
public:
  explicit SyntaxOnlyAction(std::ostream &dump_output) noexcept : dump_output_(dump_output) {}

  [[nodiscard]] std::string_view name() const noexcept override;
  [[nodiscard]] FrontendResult begin(CompilationSession &session) override;
  [[nodiscard]] FrontendResult execute(CompilationSession &session) override;
  [[nodiscard]] FrontendResult end(CompilationSession &session) override;

private:
  std::ostream &dump_output_;
  std::vector<FileID> loaded_inputs_;
};

class SemanticOnlyAction final : public FrontendAction {
public:
  explicit SemanticOnlyAction(std::ostream &dump_output) noexcept : dump_output_(dump_output) {}

  [[nodiscard]] std::string_view name() const noexcept override;
  [[nodiscard]] FrontendResult begin(CompilationSession &session) override;
  [[nodiscard]] FrontendResult execute(CompilationSession &session) override;
  [[nodiscard]] FrontendResult end(CompilationSession &session) override;

private:
  std::ostream &dump_output_;
  std::vector<FileID> loaded_inputs_;
};

} // namespace lions::frontend

#endif
