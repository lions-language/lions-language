// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_SEMA_SEMA_H
#define LIONS_SEMA_SEMA_H

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/Result.h"
#include "lions/Sema/SemanticModel.h"

#include <cstdint>
#include <iosfwd>
#include <string>

namespace lions::sema {

enum class SemaFailureCode : std::uint8_t {
  InvalidInput,
  ResourceLimit,
};

struct SemaFailure final {
  SemaFailureCode code;
  std::string message;
};

struct SemaOutput final {
  SemanticModel model;
  std::uint32_t semantic_error_count = 0;
  bool complete = false;

  [[nodiscard]] bool hadErrors() const noexcept { return semantic_error_count != 0; }
};

using SemaResult = Result<SemaOutput, SemaFailure>;

class Sema final {
public:
  [[nodiscard]] static SemaResult analyze(const ast::File &file, const SourceManager &sources,
                                          DiagnosticEngine &diagnostics);

  Sema(const Sema &) = delete;
  Sema(Sema &&) = delete;
  Sema &operator=(const Sema &) = delete;
  Sema &operator=(Sema &&) = delete;
};

void printSemaOutput(const SemaOutput &output, std::ostream &stream);

} // namespace lions::sema

#endif
