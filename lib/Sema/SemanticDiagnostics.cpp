// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/AdvancedSemantics.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::sema {
namespace {

std::size_t editDistance(std::string_view left, std::string_view right) {
  std::vector<std::size_t> previous(right.size() + 1U);
  std::vector<std::size_t> current(right.size() + 1U);
  for (std::size_t index = 0; index <= right.size(); ++index) {
    previous[index] = index;
  }
  for (std::size_t left_index = 0; left_index < left.size(); ++left_index) {
    current[0] = left_index + 1U;
    for (std::size_t right_index = 0; right_index < right.size(); ++right_index) {
      const std::size_t replacement =
          previous[right_index] + (left[left_index] == right[right_index] ? 0U : 1U);
      current[right_index + 1U] =
          std::min({previous[right_index + 1U] + 1U, current[right_index] + 1U, replacement});
    }
    previous.swap(current);
  }
  return previous.back();
}

} // namespace

SemanticInvalidValue SemanticInvalidValue::invalid(TypeContext &types, ObjectID object) {
  Operand operand;
  operand.mode = OperandMode::Invalid;
  operand.type = types.invalidType();
  return SemanticInvalidValue{types.invalidType(), std::move(operand), object, true};
}

bool SemanticDiagnosticBuffer::report(SemanticDiagnostic diagnostic,
                                      std::optional<std::uint64_t> cascade_key) {
  if (stopped_) {
    ++suppressed_count_;
    return false;
  }
  if (cascade_key && cascade_roots_.find(*cascade_key) != cascade_roots_.end()) {
    ++suppressed_count_;
    return false;
  }
  if (diagnostics_.size() >= error_limit_) {
    diagnostics_.push_back(SemanticDiagnostic{SemanticDiagnosticCode::TooManyErrors,
                                              {},
                                              "too many semantic errors; stopping analysis",
                                              {}});
    stopped_ = true;
    ++suppressed_count_;
    return false;
  }
  if (cascade_key) {
    cascade_roots_.insert(*cascade_key);
  }
  diagnostics_.push_back(std::move(diagnostic));
  return true;
}

SemanticDiagnostic diagnoseCandidates(std::string_view name, SourceSpan source,
                                      ArrayRef<std::string> candidates) {
  struct Candidate final {
    std::string name;
    std::size_t distance = 0;
  };
  std::vector<Candidate> ranked;
  ranked.reserve(candidates.size());
  for (const std::string &candidate : candidates) {
    if (candidate == name) {
      continue;
    }
    ranked.push_back(Candidate{candidate, editDistance(name, candidate)});
  }
  std::sort(ranked.begin(), ranked.end(), [](const Candidate &left, const Candidate &right) {
    return left.distance != right.distance ? left.distance < right.distance
                                           : left.name < right.name;
  });
  const std::size_t threshold = std::max<std::size_t>(2U, name.size() / 3U);
  SemanticDiagnostic result{
      SemanticDiagnosticCode::UndefinedName, source, "undefined name " + std::string(name), {}};
  for (const Candidate &candidate : ranked) {
    if (result.notes.size() == 3U || candidate.distance > threshold) {
      break;
    }
    result.notes.push_back(
        SemanticDiagnosticNote{{}, "candidate: did you mean " + candidate.name + "?"});
  }
  return result;
}

SemanticDiagnostic diagnoseMissingMethod(const MissingMethodResult &missing, SourceSpan source,
                                         const TypeContext &types) {
  SemanticDiagnostic result{SemanticDiagnosticCode::MissingMethod, source, missing.message, {}};
  result.notes.push_back(SemanticDiagnosticNote{
      {}, "required signature: " + types.format(missing.required.signature)});
  if (missing.found) {
    result.notes.push_back(
        SemanticDiagnosticNote{{}, "found signature: " + types.format(missing.found->signature)});
  }
  if (missing.reason == MissingMethodReason::PointerReceiver) {
    result.notes.push_back(
        SemanticDiagnosticNote{{}, "the method belongs to the pointer method set"});
  }
  return result;
}

SemanticDiagnostic diagnoseInferenceFailure(const ConstraintError &error, SourceSpan source) {
  SemanticDiagnostic result{SemanticDiagnosticCode::InferenceFailure, source, error.message, {}};
  result.notes.reserve(error.trace.size());
  for (const std::string &step : error.trace) {
    result.notes.push_back(SemanticDiagnosticNote{{}, step});
  }
  return result;
}

} // namespace lions::sema
