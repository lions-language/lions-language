// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_SEMANTICQUERYSUPPORT_H
#define LIONS_FRONTEND_SEMANTICQUERYSUPPORT_H

#include "lions/Frontend/QueryContext.h"
#include "lions/Sema/SemanticQuery.h"

namespace lions::frontend {

// Converts dependency failures that have defined semantic recovery into an
// incomplete-package value. Registry identity/configuration failures remain
// hard QueryError results because continuing would hide a compiler contract
// violation.
[[nodiscard]] QueryResult<sema::PackageSemanticArtifactPtr>
recoverPackageSemantics(const sema::PackageQueryKey &key, const QueryError &error);

} // namespace lions::frontend

#endif
