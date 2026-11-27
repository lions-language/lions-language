// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_SEMA_SEMANTICQUERY_H
#define LIONS_SEMA_SEMANTICQUERY_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/Result.h"

#include <cstdint>
#include <iosfwd>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::sema {

class SemanticPackageModel;

enum class PackageQueryKeyErrorCode : std::uint8_t {
  EmptyPackagePath,
  EmptyFileSet,
  InvalidFile,
  DuplicateFile,
};

struct PackageQueryKeyError final {
  PackageQueryKeyErrorCode code;
  std::string message;
};

// PackageQueryKey is a session-local query identity. The ordered FileID list
// is intentionally part of equality because declaration and initialization
// order must not depend on an unrecorded caller-side ordering decision. FileID
// values are not persistent source identities, so this key cannot be written
// to an incremental cache or package archive.
class PackageQueryKey final {
public:
  [[nodiscard]] static Result<PackageQueryKey, PackageQueryKeyError>
  create(std::string package_path, std::vector<FileID> files);

  [[nodiscard]] const std::string &packagePath() const noexcept { return package_path_; }
  [[nodiscard]] ArrayRef<FileID> files() const noexcept {
    return ArrayRef<FileID>(files_.data(), files_.size());
  }

  friend bool operator==(const PackageQueryKey &, const PackageQueryKey &) noexcept = default;

private:
  PackageQueryKey(std::string package_path, std::vector<FileID> files)
      : package_path_(std::move(package_path)), files_(std::move(files)) {}

  std::string package_path_;
  std::vector<FileID> files_;
};

[[nodiscard]] std::string describePackageQueryKey(const PackageQueryKey &key);

enum class SemanticPhase : std::uint8_t {
  Input,
  Declarations,
  Signatures,
  Bodies,
  Finalized,
};

[[nodiscard]] std::string_view semanticPhaseName(SemanticPhase phase) noexcept;

// Recovery values are explicit semantic sentinels. A localized checker error
// produces one of these values and a successful query artifact; infrastructure
// contract violations still remain QueryError failures. Downstream lowering
// must reject every artifact that contains a recovery value.
enum class SemanticRecoveryValueKind : std::uint8_t {
  InvalidObject,
  InvalidType,
  InvalidOperand,
  IncompletePackage,
};

[[nodiscard]] std::string_view
semanticRecoveryValueKindName(SemanticRecoveryValueKind kind) noexcept;

enum class SemanticRecoveryReason : std::uint8_t {
  SyntaxError,
  QueryCycle,
  MissingProvider,
  ProviderFailure,
  ResourceLimit,
};

[[nodiscard]] std::string_view semanticRecoveryReasonName(SemanticRecoveryReason reason) noexcept;

struct SemanticRecoveryValue final {
  SemanticRecoveryValueKind kind = SemanticRecoveryValueKind::IncompletePackage;
  SemanticRecoveryReason reason = SemanticRecoveryReason::ProviderFailure;
  DiagnosticID cause;
  SourceSpan source;
  std::string origin_query;
  std::string origin_key;
  std::vector<std::string> dependency_chain;
};

// PackageSemanticArtifact is the owned result envelope of the package query.
// Book 3 chapters append semantic tables behind this boundary; the envelope
// already fixes completion, recovery, diagnostic-count and lowering validity
// semantics without pretending that Chapter 00 has implemented the type
// system.
class PackageSemanticArtifact final {
public:
  PackageSemanticArtifact(PackageQueryKey key, SemanticPhase completed_phase,
                          std::uint32_t semantic_error_count,
                          std::vector<SemanticRecoveryValue> recoveries,
                          std::shared_ptr<const SemanticPackageModel> model = {});

  [[nodiscard]] const PackageQueryKey &key() const noexcept { return key_; }
  [[nodiscard]] SemanticPhase completedPhase() const noexcept { return completed_phase_; }
  [[nodiscard]] std::uint32_t semanticErrorCount() const noexcept { return semantic_error_count_; }
  [[nodiscard]] ArrayRef<SemanticRecoveryValue> recoveries() const noexcept {
    return ArrayRef<SemanticRecoveryValue>(recoveries_.data(), recoveries_.size());
  }
  [[nodiscard]] bool analysisComplete() const noexcept {
    return completed_phase_ == SemanticPhase::Finalized;
  }
  [[nodiscard]] bool hadErrors() const noexcept;
  [[nodiscard]] bool isValidForLowering() const noexcept {
    return analysisComplete() && !hadErrors();
  }
  [[nodiscard]] const SemanticPackageModel *model() const noexcept { return model_.get(); }

private:
  PackageQueryKey key_;
  SemanticPhase completed_phase_;
  std::uint32_t semantic_error_count_;
  std::vector<SemanticRecoveryValue> recoveries_;
  std::shared_ptr<const SemanticPackageModel> model_;
};

using PackageSemanticArtifactPtr = std::shared_ptr<const PackageSemanticArtifact>;

[[nodiscard]] PackageSemanticArtifactPtr
makePackageSemanticArtifact(PackageQueryKey key, SemanticPhase completed_phase,
                            std::uint32_t semantic_error_count = 0,
                            std::vector<SemanticRecoveryValue> recoveries = {},
                            std::shared_ptr<const SemanticPackageModel> model = {});

struct PackageSemanticsQuery final {
  using Key = PackageQueryKey;
  using Value = PackageSemanticArtifactPtr;

  [[nodiscard]] static constexpr std::string_view name() noexcept {
    return "sema.package-semantics";
  }
  [[nodiscard]] static std::string describeKey(const Key &key) {
    return describePackageQueryKey(key);
  }
};

void printPackageSemanticArtifact(const PackageSemanticArtifact &artifact, std::ostream &stream);

} // namespace lions::sema

#endif
