// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_HIR_EXECUTABLEHIR_H
#define LIONS_HIR_EXECUTABLEHIR_H

#include "lions/HIR/TypedHIR.h"

namespace lions::hir::typed {

// Builds the production scalar execution projection from the already checked
// token/tree/model tuple.  Unsupported backend surface is recorded on Package;
// it is not a semantic recovery path and never changes language acceptance.
void projectExecutablePackage(Package &package, const sema::PackageSemanticArtifact &artifact,
                              ArrayRef<sema::SemanticFileInput> files,
                              const SourceManager &sources);

} // namespace lions::hir::typed

#endif
