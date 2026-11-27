// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"

#include <algorithm>

namespace lions {
namespace {

bool fixitsOverlap(SourceSpan left, SourceSpan right) noexcept {
  if (left.begin().file() != right.begin().file()) {
    return false;
  }
  if (left.isEmpty() && right.isEmpty()) {
    return left.begin().offset() == right.begin().offset();
  }
  return left.begin().offset() < right.end().offset() &&
         right.begin().offset() < left.end().offset();
}

} // namespace

std::string_view diagnosticSeverityName(DiagnosticSeverity severity) noexcept {
  switch (severity) {
  case DiagnosticSeverity::Note:
    return "note";
  case DiagnosticSeverity::Remark:
    return "remark";
  case DiagnosticSeverity::Warning:
    return "warning";
  case DiagnosticSeverity::Error:
    return "error";
  case DiagnosticSeverity::Fatal:
    return "fatal error";
  }
  return "unknown";
}

std::string_view diagnosticColorModeName(DiagnosticColorMode mode) noexcept {
  switch (mode) {
  case DiagnosticColorMode::Auto:
    return "auto";
  case DiagnosticColorMode::Always:
    return "always";
  case DiagnosticColorMode::Never:
    return "never";
  }
  return "unknown";
}

std::string_view fixItApplicabilityName(FixItApplicability applicability) noexcept {
  switch (applicability) {
  case FixItApplicability::MachineApplicable:
    return "machine-applicable";
  case FixItApplicability::MaybeIncorrect:
    return "maybe-incorrect";
  case FixItApplicability::HasPlaceholders:
    return "has-placeholders";
  case FixItApplicability::Unspecified:
    return "unspecified";
  }
  return "unknown";
}

DiagnosticConsumer::~DiagnosticConsumer() = default;

void RecordingDiagnosticConsumer::handle(const Diagnostic &diagnostic, const SourceManager &) {
  diagnostics_.push_back(diagnostic);
}

DiagnosticBuilder::DiagnosticBuilder(DiagnosticEngine &engine, Diagnostic diagnostic)
    : engine_(&engine), diagnostic_(std::move(diagnostic)) {}

DiagnosticBuilder::DiagnosticBuilder(DiagnosticBuilder &&other) noexcept
    : engine_(other.engine_), diagnostic_(std::move(other.diagnostic_)), active_(other.active_) {
  other.engine_ = nullptr;
  other.active_ = false;
}

DiagnosticBuilder::~DiagnosticBuilder() {
  if (active_) {
    static_cast<void>(emit());
  }
}

bool DiagnosticBuilder::setPrimary(SourceSpan span, std::string message) {
  if (!active_ || span.isInvalid() || diagnostic_.primary.has_value()) {
    return false;
  }
  diagnostic_.primary = DiagnosticLabel{span, std::move(message)};
  return true;
}

bool DiagnosticBuilder::addSecondary(SourceSpan span, std::string message) {
  if (!active_ || span.isInvalid()) {
    return false;
  }
  diagnostic_.secondary.push_back(DiagnosticLabel{span, std::move(message)});
  return true;
}

void DiagnosticBuilder::addNote(std::string message) {
  if (active_) {
    diagnostic_.notes.push_back(DiagnosticNote{std::nullopt, std::move(message)});
  }
}

bool DiagnosticBuilder::addNoteAt(SourceSpan span, std::string message) {
  if (!active_ || span.isInvalid()) {
    return false;
  }
  diagnostic_.notes.push_back(DiagnosticNote{span, std::move(message)});
  return true;
}

bool DiagnosticBuilder::addFixIt(SourceSpan span, std::string replacement,
                                 FixItApplicability applicability) {
  if (!active_ || span.isInvalid()) {
    return false;
  }
  const bool overlaps =
      std::any_of(diagnostic_.fixits.begin(), diagnostic_.fixits.end(),
                  [span](const FixIt &fixit) { return fixitsOverlap(span, fixit.span); });
  if (overlaps) {
    return false;
  }
  diagnostic_.fixits.push_back(FixIt{span, std::move(replacement), applicability});
  return true;
}

bool DiagnosticBuilder::emit() {
  if (!active_) {
    return false;
  }
  active_ = false;
  DiagnosticEngine *engine = engine_;
  engine_ = nullptr;
  return engine->emit(std::move(diagnostic_));
}

DiagnosticEngine::DiagnosticEngine(SourceManager &sources, DiagnosticConsumer &consumer,
                                   DiagnosticOptions options)
    : sources_(sources), consumer_(consumer), options_(options) {
  definitions_.reserve(diag::builtinDefinitions.size());
  definition_codes_.reserve(diag::builtinDefinitions.size());
  for (const DiagnosticDefinition definition : diag::builtinDefinitions) {
    definitions_.emplace(definition.id.value(),
                         RegisteredDefinition{definition.severity, std::string(definition.code)});
    definition_codes_.emplace(definition.code, definition.id.value());
  }
}

Diagnostic DiagnosticEngine::makeDiagnostic(DiagnosticDefinition definition,
                                            std::string message) const {
  return Diagnostic{
      definition.id,
      definition.severity,
      std::string(definition.code),
      std::move(message),
      std::nullopt,
      {},
      {},
      {},
  };
}

DiagnosticBuilder DiagnosticEngine::report(DiagnosticDefinition definition, std::string message) {
  if (!definition.isValid()) {
    return DiagnosticBuilder(
        *this, makeDiagnostic(diag::identityConflict,
                              "a diagnostic definition has an invalid ID or empty stable code"));
  }

  const auto existing = definitions_.find(definition.id.value());
  if (existing != definitions_.end()) {
    if (existing->second.severity != definition.severity ||
        existing->second.code != definition.code) {
      return DiagnosticBuilder(
          *this, makeDiagnostic(diag::identityConflict,
                                "diagnostic ID " + std::to_string(definition.id.value()) +
                                    " was reused by both '" + existing->second.code + "' and '" +
                                    std::string(definition.code) + "'"));
    }
  } else {
    const auto code_existing = definition_codes_.find(std::string(definition.code));
    if (code_existing != definition_codes_.end()) {
      return DiagnosticBuilder(
          *this, makeDiagnostic(diag::identityConflict,
                                "diagnostic code '" + std::string(definition.code) +
                                    "' was reused by IDs " + std::to_string(code_existing->second) +
                                    " and " + std::to_string(definition.id.value())));
    }
    definitions_.emplace(definition.id.value(),
                         RegisteredDefinition{definition.severity, std::string(definition.code)});
    definition_codes_.emplace(definition.code, definition.id.value());
  }

  return DiagnosticBuilder(*this, makeDiagnostic(definition, std::move(message)));
}

bool DiagnosticEngine::emit(Diagnostic diagnostic) {
  if (stopped_) {
    ++suppressed_count_;
    return false;
  }

  if (diagnostic.severity == DiagnosticSeverity::Error && options_.error_limit != 0 &&
      error_count_ >= options_.error_limit) {
    ++suppressed_count_;
    emitTooManyErrors();
    return false;
  }

  deliver(std::move(diagnostic));
  return true;
}

void DiagnosticEngine::deliver(Diagnostic diagnostic) {
  switch (diagnostic.severity) {
  case DiagnosticSeverity::Warning:
    ++warning_count_;
    break;
  case DiagnosticSeverity::Error:
  case DiagnosticSeverity::Fatal:
    ++error_count_;
    break;
  case DiagnosticSeverity::Note:
  case DiagnosticSeverity::Remark:
    break;
  }

  ++emitted_count_;
  const bool is_fatal = diagnostic.severity == DiagnosticSeverity::Fatal;
  consumer_.handle(diagnostic, sources_);
  if (is_fatal) {
    fatal_occurred_ = true;
    stopped_ = true;
  }
}

void DiagnosticEngine::emitTooManyErrors() {
  if (stopped_) {
    return;
  }
  deliver(makeDiagnostic(diag::tooManyErrors, "too many errors emitted; stopping after " +
                                                  std::to_string(options_.error_limit) +
                                                  " errors"));
}

} // namespace lions
