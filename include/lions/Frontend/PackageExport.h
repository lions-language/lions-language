// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_PACKAGEEXPORT_H
#define LIONS_FRONTEND_PACKAGEEXPORT_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Frontend/ExportMetadata.h"
#include "lions/Sema/PackageModel.h"
#include "lions/Sema/SemanticQuery.h"

#include <cstdint>
#include <string>
#include <vector>

namespace lions {
class SourceManager;
}

namespace lions::frontend {

struct PackageExportRequest final {
  std::uint32_t schema_version = exportMetadataSchemaVersion;
  std::string package_identity;
  std::string target_fingerprint;
  std::string runtime_fingerprint;
  std::vector<ExportDependencyRecord> dependencies;
};

enum class PackageExportErrorCode : std::uint8_t {
  InvalidRequest,
  InvalidArtifact,
  InvalidSource,
  UnsupportedType,
  UnsupportedGenericBody,
};

struct PackageExportError final {
  PackageExportErrorCode code = PackageExportErrorCode::InvalidRequest;
  std::string message;
};

using PackageExportResult = Result<ExportPackageModel, PackageExportError>;

class PackageExportBuilder final {
public:
  [[nodiscard]] static PackageExportResult
  build(PackageExportRequest request, const sema::PackageSemanticArtifact &artifact,
        ArrayRef<sema::SemanticFileInput> files, const SourceManager &sources);
};

} // namespace lions::frontend

#endif
