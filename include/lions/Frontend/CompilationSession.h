// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_COMPILATIONSESSION_H
#define LIONS_FRONTEND_COMPILATIONSESSION_H

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/CompilerInvocation.h"
#include "lions/Frontend/FrontendAction.h"
#include "lions/Frontend/QueryContext.h"

namespace lions::frontend {

class CompilationSession final {
public:
  CompilationSession(CompilerInvocation invocation, DiagnosticConsumer &diagnostic_consumer);

  CompilationSession(const CompilationSession &) = delete;
  CompilationSession(CompilationSession &&) = delete;
  CompilationSession &operator=(const CompilationSession &) = delete;
  CompilationSession &operator=(CompilationSession &&) = delete;

  [[nodiscard]] const CompilerInvocation &invocation() const noexcept { return invocation_; }
  [[nodiscard]] SourceManager &sources() noexcept { return sources_; }
  [[nodiscard]] const SourceManager &sources() const noexcept { return sources_; }
  [[nodiscard]] DiagnosticEngine &diagnostics() noexcept { return diagnostics_; }
  [[nodiscard]] const DiagnosticEngine &diagnostics() const noexcept { return diagnostics_; }
  [[nodiscard]] QueryContext &queries() noexcept { return queries_; }
  [[nodiscard]] const QueryContext &queries() const noexcept { return queries_; }

  [[nodiscard]] FrontendResult executeAction(FrontendAction &action);

private:
  CompilerInvocation invocation_;
  SourceManager sources_;
  DiagnosticEngine diagnostics_;
  QueryContext queries_;
};

} // namespace lions::frontend

#endif
