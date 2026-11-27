// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_IMPORTEDGENERIC_H
#define LIONS_FRONTEND_IMPORTEDGENERIC_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"

#include <cstdint>
#include <string>
#include <vector>

namespace lions::frontend {

struct ImportedGenericRequest final {
  ArrayRef<std::uint8_t> metadata;
  std::string generic_definition_key;
  std::vector<std::string> type_argument_keys;
  std::string expected_target_fingerprint;
  std::string expected_runtime_fingerprint;
  std::string target_triple;
  std::string output_path;
};

enum class ImportedGenericErrorCode : std::uint8_t {
  InvalidRequest,
  InvalidMetadata,
  MissingGeneric,
  UnsupportedBody,
  UnsupportedType,
  MIRFailure,
  CodeGenFailure,
};

struct ImportedGenericError final {
  ImportedGenericErrorCode code = ImportedGenericErrorCode::InvalidRequest;
  std::string message;
};

struct ImportedGenericOutput final {
  std::string instance_key;
  std::string stable_name;
  std::string native_symbol;
  std::string output_path;
  std::uint64_t mir_semantic_hash = 0;
  std::vector<std::uint32_t> escaping_parameter_indices;
  std::vector<std::string> private_global_definition_keys;
  std::vector<std::string> referenced_callee_definition_keys;
  bool has_interface_global_store = false;
  bool has_interface_local_box = false;
};

using ImportedGenericResult = Result<ImportedGenericOutput, ImportedGenericError>;

class ImportedGenericCompiler final {
public:
  [[nodiscard]] static ImportedGenericResult compile(ImportedGenericRequest request);
};

} // namespace lions::frontend

#endif
