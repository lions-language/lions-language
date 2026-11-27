// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/SemanticQuery.h"
#include "lions/Sema/PackageModel.h"

#include <algorithm>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <unordered_set>
#include <utility>

namespace lions::sema {
namespace {

std::string escapeQuoted(std::string_view value) {
  std::ostringstream output;
  output << '"';
  for (const unsigned char byte : value) {
    switch (byte) {
    case '\\':
      output << "\\\\";
      break;
    case '"':
      output << "\\\"";
      break;
    case '\n':
      output << "\\n";
      break;
    case '\r':
      output << "\\r";
      break;
    case '\t':
      output << "\\t";
      break;
    default:
      if (byte < 0x20U || byte == 0x7fU) {
        output << "\\x" << std::hex << std::setw(2) << std::setfill('0')
               << static_cast<unsigned>(byte) << std::dec;
      } else {
        output << static_cast<char>(byte);
      }
      break;
    }
  }
  output << '"';
  return output.str();
}

} // namespace

Result<PackageQueryKey, PackageQueryKeyError> PackageQueryKey::create(std::string package_path,
                                                                      std::vector<FileID> files) {
  if (package_path.empty()) {
    return Result<PackageQueryKey, PackageQueryKeyError>::failure(PackageQueryKeyError{
        PackageQueryKeyErrorCode::EmptyPackagePath, "semantic package path must be non-empty"});
  }
  if (files.empty()) {
    return Result<PackageQueryKey, PackageQueryKeyError>::failure(PackageQueryKeyError{
        PackageQueryKeyErrorCode::EmptyFileSet, "semantic package query requires source files"});
  }
  std::unordered_set<std::uint32_t> seen_files;
  for (const FileID file : files) {
    if (!file.isValid()) {
      return Result<PackageQueryKey, PackageQueryKeyError>::failure(
          PackageQueryKeyError{PackageQueryKeyErrorCode::InvalidFile,
                               "semantic package query contains an invalid FileID"});
    }
    if (!seen_files.insert(file.value()).second) {
      return Result<PackageQueryKey, PackageQueryKeyError>::failure(
          PackageQueryKeyError{PackageQueryKeyErrorCode::DuplicateFile,
                               "semantic package query contains the same FileID more than once"});
    }
  }
  return Result<PackageQueryKey, PackageQueryKeyError>::success(
      PackageQueryKey(std::move(package_path), std::move(files)));
}

std::string describePackageQueryKey(const PackageQueryKey &key) {
  std::ostringstream output;
  output << "path=" << escapeQuoted(key.packagePath()) << ",files=[";
  for (std::size_t index = 0; index < key.files().size(); ++index) {
    if (index != 0) {
      output << ',';
    }
    output << key.files()[index].value();
  }
  output << ']';
  return output.str();
}

std::string_view semanticPhaseName(SemanticPhase phase) noexcept {
  switch (phase) {
  case SemanticPhase::Input:
    return "input";
  case SemanticPhase::Declarations:
    return "declarations";
  case SemanticPhase::Signatures:
    return "signatures";
  case SemanticPhase::Bodies:
    return "bodies";
  case SemanticPhase::Finalized:
    return "finalized";
  }
  return "unknown";
}

std::string_view semanticRecoveryValueKindName(SemanticRecoveryValueKind kind) noexcept {
  switch (kind) {
  case SemanticRecoveryValueKind::InvalidObject:
    return "invalid-object";
  case SemanticRecoveryValueKind::InvalidType:
    return "invalid-type";
  case SemanticRecoveryValueKind::InvalidOperand:
    return "invalid-operand";
  case SemanticRecoveryValueKind::IncompletePackage:
    return "incomplete-package";
  }
  return "unknown";
}

std::string_view semanticRecoveryReasonName(SemanticRecoveryReason reason) noexcept {
  switch (reason) {
  case SemanticRecoveryReason::SyntaxError:
    return "syntax-error";
  case SemanticRecoveryReason::QueryCycle:
    return "query-cycle";
  case SemanticRecoveryReason::MissingProvider:
    return "missing-provider";
  case SemanticRecoveryReason::ProviderFailure:
    return "provider-failure";
  case SemanticRecoveryReason::ResourceLimit:
    return "resource-limit";
  }
  return "unknown";
}

PackageSemanticArtifact::PackageSemanticArtifact(PackageQueryKey key, SemanticPhase completed_phase,
                                                 std::uint32_t semantic_error_count,
                                                 std::vector<SemanticRecoveryValue> recoveries,
                                                 std::shared_ptr<const SemanticPackageModel> model)
    : key_(std::move(key)), completed_phase_(completed_phase),
      semantic_error_count_(semantic_error_count), recoveries_(std::move(recoveries)),
      model_(std::move(model)) {}

bool PackageSemanticArtifact::hadErrors() const noexcept {
  return semantic_error_count_ != 0 || !recoveries_.empty() ||
         (model_ != nullptr && model_->hadErrors());
}

PackageSemanticArtifactPtr
makePackageSemanticArtifact(PackageQueryKey key, SemanticPhase completed_phase,
                            std::uint32_t semantic_error_count,
                            std::vector<SemanticRecoveryValue> recoveries,
                            std::shared_ptr<const SemanticPackageModel> model) {
  return std::make_shared<const PackageSemanticArtifact>(std::move(key), completed_phase,
                                                         semantic_error_count,
                                                         std::move(recoveries), std::move(model));
}

void printPackageSemanticArtifact(const PackageSemanticArtifact &artifact, std::ostream &stream) {
  stream << "semantic-package " << describePackageQueryKey(artifact.key())
         << " phase=" << semanticPhaseName(artifact.completedPhase())
         << " complete=" << (artifact.analysisComplete() ? "true" : "false")
         << " errors=" << artifact.semanticErrorCount()
         << " recoveries=" << artifact.recoveries().size() << " model-issues="
         << (artifact.model() == nullptr ? 0U : artifact.model()->issues().size())
         << " lowering-valid=" << (artifact.isValidForLowering() ? "true" : "false") << '\n';
  for (const SemanticRecoveryValue &recovery : artifact.recoveries()) {
    stream << "  recovery value=" << semanticRecoveryValueKindName(recovery.kind)
           << " reason=" << semanticRecoveryReasonName(recovery.reason)
           << " origin=" << recovery.origin_query << '(' << recovery.origin_key << ')';
    if (recovery.cause.isValid()) {
      stream << " diagnostic=" << recovery.cause.value();
    }
    if (!recovery.dependency_chain.empty()) {
      stream << " chain=";
      for (std::size_t index = 0; index < recovery.dependency_chain.size(); ++index) {
        if (index != 0) {
          stream << " -> ";
        }
        stream << recovery.dependency_chain[index];
      }
    }
    stream << '\n';
  }
}

} // namespace lions::sema
