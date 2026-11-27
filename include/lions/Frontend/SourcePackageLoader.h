// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_SOURCEPACKAGELOADER_H
#define LIONS_FRONTEND_SOURCEPACKAGELOADER_H

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/Result.h"
#include "lions/Lex/Token.h"
#include "lions/Parse/SyntaxTree.h"
#include "lions/Sema/PackageModel.h"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace lions::frontend {

class LoadedSourcePackage;
using LoadedSourcePackagePtr = std::shared_ptr<const LoadedSourcePackage>;

enum class PackageSourceErrorCode : std::uint8_t {
  InvalidImportPath,
  NotFound,
  ReadFailure,
  DuplicateIdentity,
  InternalImport,
  ImportCycle,
  InvalidSource,
};

struct PackageSourceError final {
  PackageSourceErrorCode code;
  std::string import_path;
  std::string message;
  std::vector<std::string> dependency_chain;
};

struct SourcePackageFile final {
  std::string name;
  std::string contents;
};

struct SourcePackageInput final {
  std::string import_path;
  std::string canonical_identity;
  std::vector<SourcePackageFile> files;
};

using PackageSourceResult = Result<SourcePackageInput, PackageSourceError>;

class PackageSourceProvider {
public:
  virtual ~PackageSourceProvider();
  [[nodiscard]] virtual PackageSourceResult open(std::string_view import_path) = 0;
};

// A deterministic provider used by semantic unit tests and embedding clients.
// addPackage rejects duplicate import paths; canonical_identity may be shared
// intentionally to exercise duplicate-identity recovery.
class InMemoryPackageSourceProvider final : public PackageSourceProvider {
public:
  [[nodiscard]] bool addPackage(std::string import_path, std::vector<SourcePackageFile> files,
                                std::string canonical_identity = {});
  [[nodiscard]] PackageSourceResult open(std::string_view import_path) override;

private:
  std::unordered_map<std::string, SourcePackageInput> packages_;
};

// Resolves import path p only below explicit_source_root/p. It has no module,
// GOPATH, network, archive, build-tag, cgo, or package-cache policy; those are
// deliberate Book 9 extension points.
class FileSystemPackageSourceProvider final : public PackageSourceProvider {
public:
  explicit FileSystemPackageSourceProvider(std::filesystem::path explicit_source_root);
  [[nodiscard]] PackageSourceResult open(std::string_view import_path) override;
  [[nodiscard]] const std::filesystem::path &sourceRoot() const noexcept { return source_root_; }

private:
  std::filesystem::path source_root_;
};

enum class PackageLoadState : std::uint8_t {
  Loading,
  Complete,
  Recovered,
};

struct ImportedPackageFailure final {
  std::string import_path;
  PackageSourceError error;
};

enum class ImportedObjectLookupErrorCode : std::uint8_t {
  InvalidName,
  ImportNotFound,
  PackageUnavailable,
  ObjectNotFound,
  ObjectNotExported,
  AmbiguousDotImport,
};

struct ImportedObjectLookupError final {
  ImportedObjectLookupErrorCode code;
  std::string message;
};

struct ImportedObjectReference final {
  LoadedSourcePackagePtr package;
  sema::ObjectID object;
};

using ImportedObjectLookupResult = Result<ImportedObjectReference, ImportedObjectLookupError>;

struct ResolvedImportEdge final {
  sema::ImportSpec specification;
  LoadedSourcePackagePtr package;
};

class LoadedSourcePackage final {
public:
  LoadedSourcePackage(const LoadedSourcePackage &) = delete;
  LoadedSourcePackage(LoadedSourcePackage &&) = delete;
  LoadedSourcePackage &operator=(const LoadedSourcePackage &) = delete;
  LoadedSourcePackage &operator=(LoadedSourcePackage &&) = delete;

  [[nodiscard]] const std::string &importPath() const noexcept { return import_path_; }
  [[nodiscard]] const std::string &canonicalIdentity() const noexcept {
    return canonical_identity_;
  }
  [[nodiscard]] PackageLoadState state() const noexcept { return state_; }
  [[nodiscard]] const sema::SemanticPackageModel &model() const noexcept { return *model_; }
  [[nodiscard]] std::shared_ptr<const sema::SemanticPackageModel> modelPtr() const noexcept {
    return model_;
  }
  [[nodiscard]] std::vector<sema::SemanticFileInput> semanticInputs() const;
  [[nodiscard]] ArrayRef<std::shared_ptr<const LoadedSourcePackage>> imports() const noexcept;
  [[nodiscard]] ArrayRef<ImportedPackageFailure> importFailures() const noexcept;
  [[nodiscard]] ArrayRef<ResolvedImportEdge> resolvedImports() const noexcept;
  [[nodiscard]] ImportedObjectLookupResult
  lookupImportedObject(FileID file, std::string_view qualifier, std::string_view name) const;
  [[nodiscard]] bool isComplete() const noexcept {
    return state_ == PackageLoadState::Complete && !model_->hadErrors();
  }

private:
  friend class SourcePackageLoader;
  LoadedSourcePackage(std::string import_path, std::string canonical_identity)
      : import_path_(std::move(import_path)), canonical_identity_(std::move(canonical_identity)) {}

  std::string import_path_;
  std::string canonical_identity_;
  PackageLoadState state_ = PackageLoadState::Loading;
  std::vector<lex::TokenBuffer> token_buffers_;
  std::vector<parse::SyntaxTree> syntax_trees_;
  std::shared_ptr<const sema::SemanticPackageModel> model_;
  std::vector<std::shared_ptr<const LoadedSourcePackage>> imports_;
  std::vector<ResolvedImportEdge> resolved_imports_;
  std::vector<ImportedPackageFailure> import_failures_;
};
using PackageLoadResult = Result<LoadedSourcePackagePtr, PackageSourceError>;

class SourcePackageLoader final {
public:
  SourcePackageLoader(SourceManager &sources, DiagnosticEngine &diagnostics,
                      PackageSourceProvider &provider)
      : sources_(sources), diagnostics_(diagnostics), provider_(provider) {}

  [[nodiscard]] PackageLoadResult load(std::string import_path, std::string importer_path = {});
  [[nodiscard]] std::size_t loadedPackageCount() const noexcept { return cache_.size(); }

private:
  [[nodiscard]] PackageLoadResult loadImpl(const std::string &import_path,
                                           const std::string &importer_path);

  SourceManager &sources_;
  DiagnosticEngine &diagnostics_;
  PackageSourceProvider &provider_;
  std::unordered_map<std::string, std::shared_ptr<LoadedSourcePackage>> cache_;
  std::unordered_map<std::string, std::string> canonical_owners_;
  std::vector<std::string> active_stack_;
};

} // namespace lions::frontend

#endif
