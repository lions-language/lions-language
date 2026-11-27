// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_PACKAGECOMPILATION_H
#define LIONS_FRONTEND_PACKAGECOMPILATION_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Frontend/CompilerInvocation.h"
#include <cstdint>
#include <iosfwd>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace lions {
class DiagnosticEngine;
class SourceManager;
} // namespace lions

namespace lions::sema {
class SemanticPackageModel;
}

namespace lions::frontend {

class LoadedSourcePackage;

inline constexpr std::uint32_t packageCompilationSchemaVersion = 0;

enum class PackageInputMode : std::uint8_t {
  DirectCompatibility,
  BuildSystem,
  BuildSystemExecutable,
};

struct PackageSource final {
  std::string relative_path;
  std::string contents;
};

enum class PackageCompilationErrorCode : std::uint8_t {
  InvalidInput,
  SourceFailure,
  LexFailure,
  ParseFailure,
  SemanticFailure,
  HIRFailure,
  MIRFailure,
  CodeGenFailure,
};

struct PackageCompilationError final {
  PackageCompilationErrorCode code = PackageCompilationErrorCode::InvalidInput;
  std::string message;
};

class PackageCompilationInput final {
public:
  [[nodiscard]] static Result<PackageCompilationInput, PackageCompilationError>
  create(std::uint32_t schema_version, PackageInputMode mode, std::string package_identity,
         std::string package_path, std::vector<PackageSource> sources, std::string target_triple,
         OptimizationLevel optimization, std::string output_path,
         bool emit_descriptor_v1 = false);

  [[nodiscard]] std::uint32_t schemaVersion() const noexcept { return schema_version_; }
  [[nodiscard]] PackageInputMode mode() const noexcept { return mode_; }
  [[nodiscard]] const std::string &packageIdentity() const noexcept { return package_identity_; }
  [[nodiscard]] const std::string &packagePath() const noexcept { return package_path_; }
  [[nodiscard]] const std::vector<PackageSource> &sources() const noexcept { return sources_; }
  [[nodiscard]] const std::string &targetTriple() const noexcept { return target_triple_; }
  [[nodiscard]] OptimizationLevel optimization() const noexcept { return optimization_; }
  [[nodiscard]] const std::string &outputPath() const noexcept { return output_path_; }
  [[nodiscard]] bool emitDescriptorV1() const noexcept { return emit_descriptor_v1_; }

private:
  PackageCompilationInput(std::uint32_t schema_version, PackageInputMode mode,
                          std::string package_identity, std::string package_path,
                          std::vector<PackageSource> sources, std::string target_triple,
                          OptimizationLevel optimization, std::string output_path,
                          bool emit_descriptor_v1)
      : schema_version_(schema_version), mode_(mode),
        package_identity_(std::move(package_identity)), package_path_(std::move(package_path)),
        sources_(std::move(sources)), target_triple_(std::move(target_triple)),
        optimization_(optimization), output_path_(std::move(output_path)),
        emit_descriptor_v1_(emit_descriptor_v1) {}

  std::uint32_t schema_version_ = packageCompilationSchemaVersion;
  PackageInputMode mode_ = PackageInputMode::BuildSystem;
  std::string package_identity_;
  std::string package_path_;
  std::vector<PackageSource> sources_;
  std::string target_triple_;
  OptimizationLevel optimization_ = OptimizationLevel::O2;
  std::string output_path_;
  bool emit_descriptor_v1_ = false;
};

struct PackageCompilationOutput final {
  std::uint32_t schema_version = packageCompilationSchemaVersion;
  std::string package_identity;
  std::string package_path;
  std::string package_name;
  std::string output_path;
  std::uint64_t typed_hir_semantic_hash = 0;
  std::uint64_t mir_semantic_hash = 0;
  std::vector<std::string> ordered_sources;
  std::vector<std::string> body_symbols;
  std::vector<std::uint8_t> descriptor_bundle_v1;
  std::string descriptor_fingerprint_v1;
  std::uint32_t descriptor_type_count_v1 = 0;
  std::uint32_t descriptor_signature_count_v1 = 0;
  std::uint32_t descriptor_call_plan_count_v1 = 0;
};

// A production importer receives the persistent exported-name authority from
// a validated package archive.  The semantic model is the clean-build,
// session-local type graph used to materialize those persistent declarations;
// it is never serialized or included in an ActionID.
struct PackageSemanticDependency final {
  std::string import_path;
  std::string package_identity;
  std::string package_name;
  std::string export_abi_digest;
  std::vector<std::string> exported_objects;
  std::shared_ptr<const sema::SemanticPackageModel> semantic_model;
};

struct PackageCompilationContext final {
  std::vector<PackageSemanticDependency> dependencies;
  std::vector<std::string> entry_initializers;
};

using PackageCompilationResult = Result<PackageCompilationOutput, PackageCompilationError>;

class PackageCompiler final {
public:
  [[nodiscard]] static PackageCompilationResult compile(const PackageCompilationInput &input,
                                                        SourceManager &sources,
                                                        DiagnosticEngine &diagnostics,
                                                        DumpMask dumps, std::ostream &dump_output);
  [[nodiscard]] static PackageCompilationResult compile(const PackageCompilationInput &input,
                                                        ArrayRef<FileID> registered_files,
                                                        SourceManager &sources,
                                                        DiagnosticEngine &diagnostics,
                                                        DumpMask dumps, std::ostream &dump_output);
  [[nodiscard]] static PackageCompilationResult compile(const PackageCompilationInput &input,
                                                        const PackageCompilationContext &context,
                                                        SourceManager &sources,
                                                        DiagnosticEngine &diagnostics,
                                                        DumpMask dumps, std::ostream &dump_output);
  [[nodiscard]] static PackageCompilationResult compile(const PackageCompilationInput &input,
                                                        ArrayRef<FileID> registered_files,
                                                        const PackageCompilationContext &context,
                                                        SourceManager &sources,
                                                        DiagnosticEngine &diagnostics,
                                                        DumpMask dumps, std::ostream &dump_output);
  // Local production planning has already lexed, parsed, and finalized this
  // exact source package. Reuse that immutable frontend result on an action
  // miss instead of repeating the frontend in the same process.
  [[nodiscard]] static PackageCompilationResult
  compileFinalized(const PackageCompilationInput &input, const LoadedSourcePackage &package,
                   const PackageCompilationContext &context, SourceManager &sources,
                   DiagnosticEngine &diagnostics, DumpMask dumps,
                   std::ostream &dump_output);
};

} // namespace lions::frontend

#endif
