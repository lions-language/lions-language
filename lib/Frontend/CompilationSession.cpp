// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/CompilationSession.h"

#include <utility>

namespace lions::frontend {

CompilationSession::CompilationSession(CompilerInvocation invocation,
                                       DiagnosticConsumer &diagnostic_consumer)
    : invocation_(std::move(invocation)),
      diagnostics_(sources_, diagnostic_consumer, invocation_.diagnosticOptions()) {}

FrontendResult CompilationSession::executeAction(FrontendAction &action) {
  auto begin_result = action.begin(*this);
  if (!begin_result) {
    return begin_result;
  }

  auto execute_result = action.execute(*this);
  auto end_result = action.end(*this);
  if (!execute_result) {
    return execute_result;
  }
  return end_result;
}

} // namespace lions::frontend
