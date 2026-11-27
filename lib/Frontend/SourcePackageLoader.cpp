// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/SourcePackageLoader.h"

#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/SyntaxParser.h"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <system_error>
#include <unordered_set>
#include <utility>

namespace lions::frontend {
namespace {

PackageLoadResult loadFailure(PackageSourceErrorCode code, std::string path, std::string message,
                              std::vector<std::string> chain = {}) {
  return PackageLoadResult::failure(
      PackageSourceError{code, std::move(path), std::move(message), std::move(chain)});
}

PackageSourceResult sourceFailure(PackageSourceErrorCode code, std::string path,
                                  std::string message) {
  return PackageSourceResult::failure(
      PackageSourceError{code, std::move(path), std::move(message), {}});
}

bool validImportPath(std::string_view path) noexcept {
  if (path.empty() || path.front() == '/' || path.back() == '/' || path.find('\\') != path.npos) {
    return false;
  }
  constexpr std::string_view illegal = "!\"#$%&'()*,:;<=>?[\\]^{|}`";
  for (const unsigned char byte : path) {
    if (byte < 0x20U || byte == 0x7fU || byte == ' ' || illegal.find(byte) != illegal.npos) {
      return false;
    }
  }
  for (std::size_t start = 0; start < path.size();) {
    const std::size_t slash = path.find('/', start);
    const std::string_view element =
        path.substr(start, slash == path.npos ? path.npos : slash - start);
    if (element.empty() || element == "." || element == "..") {
      return false;
    }
    if (slash == path.npos) {
      break;
    }
    start = slash + 1U;
  }
  return true;
}

bool internalImportAllowed(std::string_view imported, std::string_view importer) noexcept {
  std::size_t position = std::string_view::npos;
  for (std::size_t start = 0; start < imported.size();) {
    const std::size_t slash = imported.find('/', start);
    const std::string_view element =
        imported.substr(start, slash == imported.npos ? imported.npos : slash - start);
    if (element == "internal") {
      position = start == 0 ? 0 : start - 1U;
      break;
    }
    if (slash == imported.npos) {
      break;
    }
    start = slash + 1U;
  }
  if (position == std::string_view::npos || importer.empty()) {
    return true;
  }
  const std::string_view parent = imported.substr(0, position);
  if (parent.empty()) {
    return true;
  }
  return importer == parent ||
         (importer.size() > parent.size() && importer.substr(0, parent.size()) == parent &&
          importer[parent.size()] == '/');
}

bool pathBelow(const std::filesystem::path &root, const std::filesystem::path &candidate) {
  auto root_iterator = root.begin();
  auto candidate_iterator = candidate.begin();
  for (; root_iterator != root.end(); ++root_iterator, ++candidate_iterator) {
    if (candidate_iterator == candidate.end() || *root_iterator != *candidate_iterator) {
      return false;
    }
  }
  return true;
}

bool ignoredGoFile(std::string_view name) {
  return name.empty() || name.front() == '.' || name.front() == '_' || name.size() < 3U ||
         name.substr(name.size() - 3U) != ".go" ||
         (name.size() >= 8U && name.substr(name.size() - 8U) == "_test.go");
}

bool normalizeSourceFiles(std::vector<SourcePackageFile> &files) {
  for (const SourcePackageFile &file : files) {
    if (file.name.empty() || file.name.find('/') != file.name.npos ||
        file.name.find('\\') != file.name.npos) {
      return false;
    }
  }
  std::sort(files.begin(), files.end(),
            [](const SourcePackageFile &left, const SourcePackageFile &right) {
              return left.name < right.name;
            });
  return std::adjacent_find(files.begin(), files.end(),
                            [](const SourcePackageFile &left, const SourcePackageFile &right) {
                              return left.name == right.name;
                            }) == files.end();
}

std::string importPathBase(std::string_view path) {
  const std::size_t slash = path.rfind('/');
  return std::string(slash == path.npos ? path : path.substr(slash + 1U));
}

} // namespace

PackageSourceProvider::~PackageSourceProvider() = default;

bool InMemoryPackageSourceProvider::addPackage(std::string import_path,
                                               std::vector<SourcePackageFile> files,
                                               std::string canonical_identity) {
  if (!validImportPath(import_path) || packages_.find(import_path) != packages_.end() ||
      files.empty() || !normalizeSourceFiles(files)) {
    return false;
  }
  if (canonical_identity.empty()) {
    canonical_identity = "memory://" + import_path;
  }
  SourcePackageInput input{import_path, std::move(canonical_identity), std::move(files)};
  packages_.emplace(input.import_path, std::move(input));
  return true;
}

PackageSourceResult InMemoryPackageSourceProvider::open(std::string_view import_path) {
  if (!validImportPath(import_path)) {
    return sourceFailure(PackageSourceErrorCode::InvalidImportPath, std::string(import_path),
                         "import path is not canonical");
  }
  const auto found = packages_.find(std::string(import_path));
  if (found == packages_.end()) {
    return sourceFailure(PackageSourceErrorCode::NotFound, std::string(import_path),
                         "in-memory source package was not found");
  }
  return PackageSourceResult::success(found->second);
}

FileSystemPackageSourceProvider::FileSystemPackageSourceProvider(
    std::filesystem::path explicit_source_root)
    : source_root_(std::move(explicit_source_root)) {}

PackageSourceResult FileSystemPackageSourceProvider::open(std::string_view import_path) {
  if (!validImportPath(import_path)) {
    return sourceFailure(PackageSourceErrorCode::InvalidImportPath, std::string(import_path),
                         "import path is not canonical");
  }
  std::error_code error;
  const std::filesystem::path root = std::filesystem::weakly_canonical(source_root_, error);
  if (error) {
    return sourceFailure(PackageSourceErrorCode::ReadFailure, std::string(import_path),
                         "explicit source root cannot be canonicalized: " + error.message());
  }
  const std::filesystem::path directory =
      std::filesystem::weakly_canonical(root / std::filesystem::path(import_path), error);
  if (error || !pathBelow(root, directory)) {
    return sourceFailure(PackageSourceErrorCode::InvalidImportPath, std::string(import_path),
                         "import path escapes the explicit source root");
  }
  if (!std::filesystem::is_directory(directory, error) || error) {
    return sourceFailure(PackageSourceErrorCode::NotFound, std::string(import_path),
                         "source package directory was not found");
  }
  std::vector<std::pair<std::string, std::filesystem::path>> paths;
  for (std::filesystem::directory_iterator iterator(directory, error), end;
       !error && iterator != end; iterator.increment(error)) {
    std::error_code entry_error;
    if (!iterator->is_regular_file(entry_error)) {
      if (entry_error) {
        return sourceFailure(PackageSourceErrorCode::ReadFailure, std::string(import_path),
                             "source package entry cannot be inspected: " + entry_error.message());
      }
      continue;
    }
    const std::string name = iterator->path().filename().string();
    if (!ignoredGoFile(name)) {
      const std::filesystem::path physical =
          std::filesystem::weakly_canonical(iterator->path(), entry_error);
      if (entry_error || !pathBelow(root, physical)) {
        return sourceFailure(PackageSourceErrorCode::InvalidImportPath, std::string(import_path),
                             "source file symlink escapes the explicit source root");
      }
      paths.emplace_back(name, physical);
    }
  }
  if (error) {
    return sourceFailure(PackageSourceErrorCode::ReadFailure, std::string(import_path),
                         "source package directory cannot be enumerated: " + error.message());
  }
  std::sort(paths.begin(), paths.end(),
            [](const auto &left, const auto &right) { return left.first < right.first; });
  if (paths.empty()) {
    return sourceFailure(PackageSourceErrorCode::NotFound, std::string(import_path),
                         "source package contains no buildable .go files");
  }
  std::vector<SourcePackageFile> files;
  for (const auto &[name, path] : paths) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
      return sourceFailure(PackageSourceErrorCode::ReadFailure, std::string(import_path),
                           "source file cannot be opened: " + path.string());
    }
    std::string contents{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    if (stream.bad()) {
      return sourceFailure(PackageSourceErrorCode::ReadFailure, std::string(import_path),
                           "source file cannot be read: " + path.string());
    }
    files.push_back(SourcePackageFile{name, std::move(contents)});
  }
  return PackageSourceResult::success(
      SourcePackageInput{std::string(import_path), directory.generic_string(), std::move(files)});
}

ArrayRef<std::shared_ptr<const LoadedSourcePackage>> LoadedSourcePackage::imports() const noexcept {
  return ArrayRef<std::shared_ptr<const LoadedSourcePackage>>(imports_.data(), imports_.size());
}

ArrayRef<ImportedPackageFailure> LoadedSourcePackage::importFailures() const noexcept {
  return ArrayRef<ImportedPackageFailure>(import_failures_.data(), import_failures_.size());
}

ArrayRef<ResolvedImportEdge> LoadedSourcePackage::resolvedImports() const noexcept {
  return ArrayRef<ResolvedImportEdge>(resolved_imports_.data(), resolved_imports_.size());
}

std::vector<sema::SemanticFileInput> LoadedSourcePackage::semanticInputs() const {
  std::vector<sema::SemanticFileInput> result;
  if (token_buffers_.size() != syntax_trees_.size()) {
    return result;
  }
  result.reserve(token_buffers_.size());
  for (std::size_t index = 0; index < token_buffers_.size(); ++index) {
    result.push_back({&token_buffers_[index], &syntax_trees_[index]});
  }
  return result;
}

ImportedObjectLookupResult LoadedSourcePackage::lookupImportedObject(FileID file,
                                                                     std::string_view qualifier,
                                                                     std::string_view name) const {
  const auto failure = [](ImportedObjectLookupErrorCode code, std::string message) {
    return ImportedObjectLookupResult::failure(ImportedObjectLookupError{code, std::move(message)});
  };
  if (!file.isValid() || name.empty() || name == "_" || qualifier == "_") {
    return failure(ImportedObjectLookupErrorCode::InvalidName,
                   "imported object lookup has an invalid file or name");
  }
  std::vector<const ResolvedImportEdge *> candidates;
  for (const ResolvedImportEdge &edge : resolved_imports_) {
    if (edge.specification.file != file || edge.specification.blank) {
      continue;
    }
    if ((!qualifier.empty() && !edge.specification.dot &&
         edge.specification.local_name == qualifier) ||
        (qualifier.empty() && edge.specification.dot)) {
      candidates.push_back(&edge);
    }
  }
  if (candidates.empty()) {
    return failure(ImportedObjectLookupErrorCode::ImportNotFound,
                   qualifier.empty() ? "no dot import provides the requested object"
                                     : "import qualifier was not found in this file");
  }
  if (qualifier.empty()) {
    const auto source_file =
        std::find(model().key().files().begin(), model().key().files().end(), file);
    if (source_file != model().key().files().end()) {
      const std::size_t file_index =
          static_cast<std::size_t>(source_file - model().key().files().begin());
      if (model().scopeGraph().lookupLocal(model().fileScopes()[file_index], name).isValid()) {
        return failure(ImportedObjectLookupErrorCode::AmbiguousDotImport,
                       "dot-imported name conflicts with a file-local declaration");
      }
    }
  }
  ImportedObjectReference match;
  bool unavailable = false;
  for (const ResolvedImportEdge *edge : candidates) {
    if (!edge->package) {
      unavailable = true;
      continue;
    }
    const sema::ScopeGraph &scopes = edge->package->model().scopeGraph();
    const sema::ObjectID object = scopes.lookupLocal(scopes.packageScope(), name);
    const sema::SemanticObject *semantic_object = scopes.object(object);
    if (semantic_object == nullptr) {
      continue;
    }
    if (!semantic_object->exported) {
      if (!qualifier.empty()) {
        return failure(ImportedObjectLookupErrorCode::ObjectNotExported,
                       "qualified import member is not exported");
      }
      continue;
    }
    if (match.object.isValid()) {
      return failure(ImportedObjectLookupErrorCode::AmbiguousDotImport,
                     "multiple dot imports provide the same exported name");
    }
    match = ImportedObjectReference{edge->package, object};
  }
  if (!match.object.isValid()) {
    if (unavailable) {
      return failure(ImportedObjectLookupErrorCode::PackageUnavailable,
                     "imported package is unavailable because loading failed");
    }
    return failure(ImportedObjectLookupErrorCode::ObjectNotFound,
                   "imported package has no exported object with this name");
  }
  return ImportedObjectLookupResult::success(std::move(match));
}

PackageLoadResult SourcePackageLoader::load(std::string import_path, std::string importer_path) {
  if (!validImportPath(import_path)) {
    return loadFailure(PackageSourceErrorCode::InvalidImportPath, std::move(import_path),
                       "import path is not canonical");
  }
  return loadImpl(import_path, importer_path);
}

PackageLoadResult SourcePackageLoader::loadImpl(const std::string &import_path,
                                                const std::string &importer_path) {
  if (!internalImportAllowed(import_path, importer_path)) {
    return loadFailure(PackageSourceErrorCode::InternalImport, import_path,
                       "use of internal package is not allowed from importer " + importer_path);
  }
  const auto active = std::find(active_stack_.begin(), active_stack_.end(), import_path);
  if (active != active_stack_.end()) {
    std::vector<std::string> chain(active, active_stack_.end());
    chain.push_back(import_path);
    return loadFailure(PackageSourceErrorCode::ImportCycle, import_path,
                       "source import cycle detected", std::move(chain));
  }
  const auto cached = cache_.find(import_path);
  if (cached != cache_.end()) {
    return PackageLoadResult::success(cached->second);
  }
  auto opened = provider_.open(import_path);
  if (!opened) {
    return PackageLoadResult::failure(std::move(opened).error());
  }
  SourcePackageInput input = std::move(opened).value();
  if (input.import_path != import_path || input.files.empty() || input.canonical_identity.empty() ||
      !normalizeSourceFiles(input.files)) {
    return loadFailure(PackageSourceErrorCode::InvalidSource, import_path,
                       "source provider returned inconsistent identity or file names");
  }
  const auto owner = canonical_owners_.find(input.canonical_identity);
  if (owner != canonical_owners_.end() && owner->second != import_path) {
    return loadFailure(PackageSourceErrorCode::DuplicateIdentity, import_path,
                       "import paths " + owner->second + " and " + import_path +
                           " resolve to the same canonical package identity");
  }

  auto package = std::shared_ptr<LoadedSourcePackage>(
      new LoadedSourcePackage(import_path, input.canonical_identity));
  cache_.emplace(import_path, package);
  canonical_owners_.emplace(input.canonical_identity, import_path);
  active_stack_.push_back(import_path);

  std::vector<FileID> file_ids;
  package->token_buffers_.reserve(input.files.size());
  package->syntax_trees_.reserve(input.files.size());
  for (SourcePackageFile &source_file : input.files) {
    auto file = sources_.addVirtualFile(import_path + '/' + source_file.name,
                                        std::move(source_file.contents));
    if (!file) {
      active_stack_.pop_back();
      cache_.erase(import_path);
      canonical_owners_.erase(input.canonical_identity);
      return loadFailure(PackageSourceErrorCode::InvalidSource, import_path, file.error().message);
    }
    auto tokens = lex::Lexer::lex(sources_, diagnostics_, file.value());
    if (!tokens || !tokens.value().isComplete()) {
      active_stack_.pop_back();
      cache_.erase(import_path);
      canonical_owners_.erase(input.canonical_identity);
      return loadFailure(PackageSourceErrorCode::InvalidSource, import_path,
                         tokens ? "lexer returned an incomplete token buffer"
                                : tokens.error().message);
    }
    auto syntax = parse::SyntaxParser::parse(tokens.value(), sources_, diagnostics_);
    if (!syntax || !syntax.value().isComplete()) {
      active_stack_.pop_back();
      cache_.erase(import_path);
      canonical_owners_.erase(input.canonical_identity);
      return loadFailure(PackageSourceErrorCode::InvalidSource, import_path,
                         syntax ? "parser returned an incomplete syntax tree"
                                : syntax.error().message);
    }
    file_ids.push_back(file.value());
    package->token_buffers_.push_back(std::move(tokens).value());
    package->syntax_trees_.push_back(std::move(syntax).value().tree);
  }
  auto key = sema::PackageQueryKey::create(import_path, std::move(file_ids));
  if (!key) {
    active_stack_.pop_back();
    cache_.erase(import_path);
    canonical_owners_.erase(input.canonical_identity);
    return loadFailure(PackageSourceErrorCode::InvalidSource, import_path, key.error().message);
  }
  std::vector<sema::SemanticFileInput> semantic_files;
  semantic_files.reserve(package->token_buffers_.size());
  for (std::size_t index = 0; index < package->token_buffers_.size(); ++index) {
    semantic_files.push_back(
        sema::SemanticFileInput{&package->token_buffers_[index], &package->syntax_trees_[index]});
  }
  auto model = sema::collectFileObjects(
      std::move(key).value(),
      ArrayRef<sema::SemanticFileInput>(semantic_files.data(), semantic_files.size()), sources_);
  if (!model) {
    active_stack_.pop_back();
    cache_.erase(import_path);
    canonical_owners_.erase(input.canonical_identity);
    return loadFailure(PackageSourceErrorCode::InvalidSource, import_path, model.error().message);
  }
  auto mutable_model = std::make_shared<sema::SemanticPackageModel>(std::move(model).value());
  package->model_ = mutable_model;

  std::unordered_map<std::string, LoadedSourcePackagePtr> resolved_packages;
  std::unordered_set<std::string> attempted_imports;
  for (std::size_t import_index = 0; import_index < mutable_model->imports().size();
       ++import_index) {
    const sema::ImportSpec original = mutable_model->imports()[import_index];
    if (attempted_imports.insert(original.path).second) {
      auto dependency = loadImpl(original.path, import_path);
      if (!dependency) {
        package->import_failures_.push_back(
            ImportedPackageFailure{original.path, std::move(dependency).error()});
      } else {
        LoadedSourcePackagePtr imported = std::move(dependency).value();
        resolved_packages.emplace(original.path, imported);
        if (!imported->isComplete()) {
          package->import_failures_.push_back(ImportedPackageFailure{
              original.path, PackageSourceError{PackageSourceErrorCode::InvalidSource,
                                                original.path,
                                                "imported package completed with semantic recovery",
                                                {import_path, original.path}}});
        }
        package->imports_.push_back(imported);
      }
    }
    const auto resolved = resolved_packages.find(original.path);
    const std::string package_name = resolved != resolved_packages.end() &&
                                             !resolved->second->model().packageName().empty() &&
                                             resolved->second->model().packageName() != "_"
                                         ? resolved->second->model().packageName()
                                         : importPathBase(original.path);
    if (!original.explicit_name) {
      auto bound = mutable_model->bindDefaultImport(import_index, package_name);
      if (!bound) {
        const sema::ObjectID recovery = mutable_model->scopeGraph().addInvalidObject(
            mutable_model->fileScopes()[static_cast<std::size_t>(
                std::find(mutable_model->key().files().begin(), mutable_model->key().files().end(),
                          original.file) -
                mutable_model->key().files().begin())],
            package_name, original.declaration);
        mutable_model->recordIssue(
            sema::PackageModelIssue{sema::PackageModelIssueKind::DuplicateDeclaration,
                                    original.declaration, bound.error().message, recovery});
      }
    }
    package->resolved_imports_.push_back(ResolvedImportEdge{
        mutable_model->imports()[import_index],
        resolved != resolved_packages.end() ? resolved->second : LoadedSourcePackagePtr{}});
  }
  const sema::SemanticImportResolver semantic_imports =
      [package](FileID file, std::string_view qualifier,
                std::string_view name) -> sema::SemanticImportLookupResult {
    auto imported = package->lookupImportedObject(file, qualifier, name);
    if (imported) {
      return sema::SemanticImportLookupResult::success(
          sema::ImportedSemanticObject{&imported.value().package->model(),
                                       imported.value().object});
    }
    sema::SemanticImportLookupErrorCode code = sema::SemanticImportLookupErrorCode::NotFound;
    switch (imported.error().code) {
    case ImportedObjectLookupErrorCode::PackageUnavailable:
      code = sema::SemanticImportLookupErrorCode::Unavailable;
      break;
    case ImportedObjectLookupErrorCode::AmbiguousDotImport:
      code = sema::SemanticImportLookupErrorCode::Ambiguous;
      break;
    case ImportedObjectLookupErrorCode::InvalidName:
    case ImportedObjectLookupErrorCode::ImportNotFound:
    case ImportedObjectLookupErrorCode::ObjectNotFound:
    case ImportedObjectLookupErrorCode::ObjectNotExported:
      break;
    }
    return sema::SemanticImportLookupResult::failure(
        sema::SemanticImportLookupError{code, imported.error().message});
  };
  auto checked = sema::checkPackageSemantics(
      *mutable_model,
      ArrayRef<sema::SemanticFileInput>(semantic_files.data(), semantic_files.size()), sources_,
      semantic_imports);
  if (!checked) {
    active_stack_.pop_back();
    cache_.erase(import_path);
    canonical_owners_.erase(input.canonical_identity);
    return loadFailure(PackageSourceErrorCode::InvalidSource, import_path,
                       checked.error().message);
  }
  active_stack_.pop_back();
  package->state_ = package->model_->hadErrors() || !package->import_failures_.empty()
                        ? PackageLoadState::Recovered
                        : PackageLoadState::Complete;
  return PackageLoadResult::success(std::move(package));
}

} // namespace lions::frontend
