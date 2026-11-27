// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/SemanticQuerySupport.h"

#include <vector>

namespace lions::frontend {

QueryResult<sema::PackageSemanticArtifactPtr>
recoverPackageSemantics(const sema::PackageQueryKey &key, const QueryError &error) {
  sema::SemanticRecoveryReason reason;
  switch (error.code) {
  case QueryErrorCode::CycleDetected:
    reason = sema::SemanticRecoveryReason::QueryCycle;
    break;
  case QueryErrorCode::ProviderNotFound:
    reason = sema::SemanticRecoveryReason::MissingProvider;
    break;
  case QueryErrorCode::ProviderFailure:
    reason = sema::SemanticRecoveryReason::ProviderFailure;
    break;
  case QueryErrorCode::EmptyQueryName:
  case QueryErrorCode::EmptyProvider:
  case QueryErrorCode::DuplicateProvider:
  case QueryErrorCode::QueryIdentityConflict:
    return QueryResult<sema::PackageSemanticArtifactPtr>::failure(error);
  }

  sema::SemanticRecoveryValue recovery;
  recovery.kind = sema::SemanticRecoveryValueKind::IncompletePackage;
  recovery.reason = reason;
  recovery.origin_query = error.query_name;
  recovery.origin_key = error.key;
  recovery.dependency_chain = error.cycle;
  std::vector<sema::SemanticRecoveryValue> recoveries;
  recoveries.push_back(std::move(recovery));
  return QueryResult<sema::PackageSemanticArtifactPtr>::success(
      sema::makePackageSemanticArtifact(key, sema::SemanticPhase::Input, 1, std::move(recoveries)));
}

} // namespace lions::frontend
