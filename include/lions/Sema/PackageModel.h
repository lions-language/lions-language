// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_SEMA_PACKAGEMODEL_H
#define LIONS_SEMA_PACKAGEMODEL_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Lex/Token.h"
#include "lions/Parse/SyntaxTree.h"
#include "lions/Sema/AdvancedSemantics.h"
#include "lions/Sema/SemanticCore.h"
#include "lions/Sema/SemanticQuery.h"

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace lions {
class SourceManager;
}

namespace lions::sema {

struct SemanticFileInput final {
  const lex::TokenBuffer *tokens = nullptr;
  const parse::SyntaxTree *syntax = nullptr;
};

struct ImportSpec final {
  FileID file;
  std::string path;
  std::string local_name;
  SourceSpan declaration;
  ObjectID object;
  bool blank = false;
  bool dot = false;
  bool explicit_name = false;
};

enum class PackageModelIssueKind : std::uint8_t {
  InvalidInput,
  SyntaxError,
  PackageNameMismatch,
  DuplicateDeclaration,
  InvalidDeclaration,
  InvalidImport,
  UndefinedName,
  InvalidType,
  InvalidExpression,
  InvalidAssignment,
  InvalidStatement,
  InvalidControlFlow,
  UnusedImport,
};

[[nodiscard]] std::string_view packageModelIssueKindName(PackageModelIssueKind kind) noexcept;

struct PackageModelIssue final {
  PackageModelIssueKind kind = PackageModelIssueKind::InvalidInput;
  SourceSpan source;
  std::string message;
  ObjectID recovery_object;
};

enum class PackageModelErrorCode : std::uint8_t {
  InputCountMismatch,
  InvalidFileIdentity,
  IncompleteTokenBuffer,
  IncompleteSyntaxTree,
};

struct PackageModelError final {
  PackageModelErrorCode code;
  std::string message;
};

class SemanticPackageModel final {
public:
  explicit SemanticPackageModel(PackageQueryKey key) : key_(std::move(key)) {}
  SemanticPackageModel(const SemanticPackageModel &) = delete;
  SemanticPackageModel(SemanticPackageModel &&) noexcept = default;
  SemanticPackageModel &operator=(const SemanticPackageModel &) = delete;
  SemanticPackageModel &operator=(SemanticPackageModel &&) noexcept = default;

  [[nodiscard]] const PackageQueryKey &key() const noexcept { return key_; }
  [[nodiscard]] const std::string &packageName() const noexcept { return package_name_; }
  [[nodiscard]] ScopeGraph &scopeGraph() noexcept { return scopes_; }
  [[nodiscard]] const ScopeGraph &scopeGraph() const noexcept { return scopes_; }
  [[nodiscard]] TypeContext &typeContext() noexcept { return types_; }
  [[nodiscard]] const TypeContext &typeContext() const noexcept { return types_; }
  [[nodiscard]] ExpressionTable &expressionTable() noexcept { return expressions_; }
  [[nodiscard]] const ExpressionTable &expressionTable() const noexcept { return expressions_; }
  [[nodiscard]] DeclarationGraph &declarationGraph() noexcept { return declarations_; }
  [[nodiscard]] const DeclarationGraph &declarationGraph() const noexcept { return declarations_; }
  [[nodiscard]] ArrayRef<ScopeID> fileScopes() const noexcept;
  [[nodiscard]] ArrayRef<ImportSpec> imports() const noexcept;
  [[nodiscard]] ArrayRef<PackageModelIssue> issues() const noexcept;
  [[nodiscard]] bool hadErrors() const noexcept { return !issues_.empty(); }
  void recordIssue(PackageModelIssue issue) { issues_.push_back(std::move(issue)); }
  [[nodiscard]] ExpressionID recordExpression(FileID file, std::uint32_t syntax_node,
                                               Operand operand);
  [[nodiscard]] const Operand *expression(FileID file, std::uint32_t syntax_node) const noexcept;
  void recordSelection(FileID file, std::uint32_t syntax_node, Selection selection);
  [[nodiscard]] const Selection *selection(FileID file,
                                            std::uint32_t syntax_node) const noexcept;
  void recordInstanceArguments(FileID file, std::uint32_t syntax_node,
                               std::vector<TypeID> arguments);
  [[nodiscard]] ArrayRef<TypeID> instanceArguments(FileID file,
                                                    std::uint32_t syntax_node) const noexcept;
  void recordGenericFunction(ObjectID object, GenericFunction function);
  [[nodiscard]] const GenericFunction *genericFunction(ObjectID object) const noexcept;
  void recordConstant(ObjectID object, ConstantValue value);
  [[nodiscard]] const ConstantValue *constant(ObjectID object) const noexcept;
  void recordInitializationOrder(std::vector<ObjectID> order) {
    initialization_order_ = std::move(order);
  }
  [[nodiscard]] ArrayRef<ObjectID> initializationOrder() const noexcept {
    return ArrayRef<ObjectID>(initialization_order_.data(), initialization_order_.size());
  }
  [[nodiscard]] Result<ObjectID, DeclarationError> bindDefaultImport(std::size_t import_index,
                                                                     std::string package_name);

private:
  friend Result<SemanticPackageModel, PackageModelError>
  collectFileObjects(PackageQueryKey, ArrayRef<SemanticFileInput>, const SourceManager &);

  PackageQueryKey key_;
  std::string package_name_;
  ScopeGraph scopes_;
  TypeContext types_;
  ExpressionTable expressions_;
  DeclarationGraph declarations_;
  std::vector<ScopeID> file_scopes_;
  std::vector<ImportSpec> imports_;
  std::vector<PackageModelIssue> issues_;
  std::unordered_map<std::uint64_t, ExpressionID> syntax_expressions_;
  std::unordered_map<std::uint64_t, Selection> selections_;
  std::unordered_map<std::uint64_t, std::vector<TypeID>> instances_;
  std::unordered_map<std::uint32_t, GenericFunction> generic_functions_;
  std::unordered_map<std::uint32_t, ConstantValue> constants_;
  std::vector<ObjectID> initialization_order_;
};

// Projects declarations and lexical scopes from an already accepted lossless
// SyntaxTree. It never changes syntax acceptance and treats a tree with error
// nodes as a recoverable semantic input, while broken FileID/tree invariants
// are hard PackageModelError failures.
[[nodiscard]] Result<SemanticPackageModel, PackageModelError>
collectFileObjects(PackageQueryKey key, ArrayRef<SemanticFileInput> files,
                   const SourceManager &sources);

struct ImportedSemanticObject final {
  const SemanticPackageModel *package = nullptr;
  ObjectID object;
};

enum class SemanticImportLookupErrorCode : std::uint8_t {
  NotFound,
  Unavailable,
  Ambiguous,
};

struct SemanticImportLookupError final {
  SemanticImportLookupErrorCode code = SemanticImportLookupErrorCode::NotFound;
  std::string message;
};

using SemanticImportLookupResult =
    Result<ImportedSemanticObject, SemanticImportLookupError>;
using SemanticImportResolver =
    std::function<SemanticImportLookupResult(FileID, std::string_view, std::string_view)>;

struct SemanticCheckOptions final {
  // Mirrors the extra universe builtins and the small standard-library
  // surface used by internal/types/testdata.  Production semantic checks
  // leave this disabled and continue to require a real import resolver.
  bool go_types_test_environment = false;
};

// Completes declaration types, exact constants, expressions, statements,
// methods, generic instances, initialization order and entry constraints from
// the authoritative TokenBuffer + SyntaxTree inputs. Semantic source errors
// are accumulated in the model and recover through invalid operands/types;
// broken file/tree identity remains a hard PackageModelError.
[[nodiscard]] Result<bool, PackageModelError>
checkPackageSemantics(SemanticPackageModel &model, ArrayRef<SemanticFileInput> files,
                      const SourceManager &sources,
                      const SemanticImportResolver &imports = {},
                      SemanticCheckOptions options = {});

// A deterministic, source-independent semantic view for diagnostics, golden
// tests and downstream debugging. File-local syntax facts remain available
// through the typed side-table query methods above.
void printSemanticPackageModel(const SemanticPackageModel &model, std::ostream &stream);

} // namespace lions::sema

#endif
