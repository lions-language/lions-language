// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/PackageModel.h"

#include "lions/Basic/SourceManager.h"
#include "lions/Sema/AdvancedSemantics.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace lions::sema {
namespace {

using lex::TokenKind;
using parse::SyntaxKind;

struct FileState final {
  const lex::TokenBuffer *tokens = nullptr;
  const parse::SyntaxTree *tree = nullptr;
  std::vector<std::vector<std::uint32_t>> children;
  ScopeID file_scope;
  unsigned language_minor = 24;
  bool legacy_aliases = false;
};

enum class GoTypesTestBuiltin : std::uint8_t {
  Assert,
  Trace,
  UnsafeAlignof,
  UnsafeSizeof,
  UnsafeSlice,
  UnsafeSliceData,
  SlicesClone,
};

std::optional<GoTypesTestBuiltin> importedBuiltin(std::string_view package_path,
                                                  std::string_view name) {
  if (package_path == "unsafe") {
    if (name == "Alignof") return GoTypesTestBuiltin::UnsafeAlignof;
    if (name == "Sizeof") return GoTypesTestBuiltin::UnsafeSizeof;
    if (name == "Slice") return GoTypesTestBuiltin::UnsafeSlice;
    if (name == "SliceData") return GoTypesTestBuiltin::UnsafeSliceData;
  }
  if (package_path == "slices" && name == "Clone") {
    return GoTypesTestBuiltin::SlicesClone;
  }
  return std::nullopt;
}

struct EvalValue final {
  EvalValue(Operand value, ObjectID resolved_object = {}, std::string qualifier = {},
            std::vector<TypeID> explicit_arguments = {},
            std::optional<GoTypesTestBuiltin> resolved_builtin = std::nullopt)
      : operand(std::move(value)), object(resolved_object),
        package_qualifier(std::move(qualifier)),
        explicit_type_arguments(std::move(explicit_arguments)), builtin(resolved_builtin) {}

  Operand operand;
  ObjectID object;
  std::string package_qualifier;
  std::vector<TypeID> explicit_type_arguments;
  std::optional<GoTypesTestBuiltin> builtin;
};

struct TypeEnvironment final {
  std::unordered_map<std::string, TypeID> parameters;
  std::unordered_map<std::string, TypeSet> constraints;
};

struct GenericType final {
  ObjectID object;
  std::vector<std::string> names;
  std::vector<TypeID> parameters;
  std::vector<TypeSet> constraints;
  TypeID underlying;
};

struct GenericTypeInstanceRecord final {
  ObjectID origin;
  TypeID instance;
  std::unordered_map<std::uint32_t, TypeID> substitutions;
};

struct ConstantDefinition final {
  FileID file;
  std::uint32_t specification = 0;
  std::uint32_t expression = UINT32_MAX;
  std::uint32_t explicit_type = UINT32_MAX;
  std::uint64_t iota = 0;
};

std::uint64_t nodeKey(FileID file, std::uint32_t node) noexcept {
  return (static_cast<std::uint64_t>(file.value()) << 32U) | node;
}

unsigned parseLanguageMinor(std::string_view source) noexcept {
  unsigned result = 24;
  const std::size_t first_end = source.find('\n');
  const std::string_view first = source.substr(0, first_end);
  const std::size_t lang = first.find("-lang=go1.");
  if (lang != std::string_view::npos) {
    const std::string_view digits = first.substr(lang + 10U);
    unsigned parsed = 0;
    const auto converted = std::from_chars(digits.data(), digits.data() + digits.size(), parsed);
    if (converted.ec == std::errc{}) {
      result = parsed;
    }
  }
  // A go1.N build constraint raises or lowers the language version of that
  // file in go/types. The pinned corpus uses this to exercise range changes.
  const std::size_t build = source.find("//go:build go1.");
  if (build != std::string_view::npos) {
    const std::string_view digits = source.substr(build + 15U);
    unsigned parsed = 0;
    const auto converted = std::from_chars(digits.data(), digits.data() + digits.size(), parsed);
    if (converted.ec == std::errc{}) {
      result = parsed < 21U ? 21U : parsed;
    }
  }
  return result;
}

bool contains(SourceSpan extent, SourceLocation location) noexcept {
  return extent.isValid() && location.isValid() && extent.begin().file() == location.file() &&
         extent.begin().offset() <= location.offset() && location.offset() < extent.end().offset();
}

TokenKind compoundOperation(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::PlusAssign:
    return TokenKind::Plus;
  case TokenKind::MinusAssign:
    return TokenKind::Minus;
  case TokenKind::StarAssign:
    return TokenKind::Star;
  case TokenKind::SlashAssign:
    return TokenKind::Slash;
  case TokenKind::PercentAssign:
    return TokenKind::Percent;
  case TokenKind::AmpersandAssign:
    return TokenKind::Ampersand;
  case TokenKind::PipeAssign:
    return TokenKind::Pipe;
  case TokenKind::CaretAssign:
    return TokenKind::Caret;
  case TokenKind::AndNotAssign:
    return TokenKind::AndNot;
  case TokenKind::ShiftLeftAssign:
    return TokenKind::ShiftLeft;
  case TokenKind::ShiftRightAssign:
    return TokenKind::ShiftRight;
  default:
    return TokenKind::Invalid;
  }
}

class SourceChecker final {
public:
  SourceChecker(SemanticPackageModel &model, ArrayRef<SemanticFileInput> inputs,
                const SourceManager &sources, const SemanticImportResolver &imports,
                SemanticCheckOptions options)
      : model_(model), sources_(sources), imports_(imports), options_(options),
        generic_instances_(model.typeContext()) {
    files_.reserve(inputs.size());
    for (std::size_t index = 0; index < inputs.size(); ++index) {
      FileState file;
      file.tokens = inputs[index].tokens;
      file.tree = inputs[index].syntax;
      file.file_scope = model.fileScopes()[index];
      if (auto contents = sources_.getContents(file.tokens->file())) {
        file.language_minor = parseLanguageMinor(contents.value());
        const std::size_t first_end = contents.value().find('\n');
        file.legacy_aliases =
            contents.value().substr(0, first_end).find("-gotypesalias=0") !=
            std::string_view::npos;
      }
      file.children.resize(file.tree->nodes().size());
      for (std::uint32_t node = 0; node < file.tree->nodes().size(); ++node) {
        const std::uint32_t parent = file.tree->nodes()[node].parentIndex();
        if (parent != UINT32_MAX && parent < file.children.size()) {
          file.children[parent].push_back(node);
        }
      }
      file_indices_.emplace(file.tokens->file().value(), files_.size());
      files_.push_back(std::move(file));
    }
    if (options_.go_types_test_environment) {
      const std::size_t import_count = model_.imports().size();
      for (std::size_t index = 0; index < import_count; ++index) {
        const ImportSpec &specification = model_.imports()[index];
        if (specification.explicit_name) {
          continue;
        }
        const std::size_t slash = specification.path.find_last_of('/');
        const std::string package_name = specification.path.substr(
            slash == std::string::npos ? 0U : slash + 1U);
        auto bound = model_.bindDefaultImport(index, package_name);
        if (!bound) {
          report(PackageModelIssueKind::InvalidImport, specification.declaration,
                 bound.error().message);
        }
      }
    }
    const ObjectID comparable = model_.scopeGraph().lookupLocal(
        model_.scopeGraph().universeScope(), "comparable");
    if (const SemanticObject *object = model_.scopeGraph().object(comparable)) {
      constraint_only_types_.insert(object->type.value());
    }
  }

  bool run() {
    checkLanguageFeatures();
    predeclareTypes();
    predeclareConstants();
    completeTypes();
    completeFunctionSignatures();
    completeConstantsAndVariables();
    checkFunctionBodies();
    computeInitializationOrder();
    checkPackageRules();
    return !model_.hadErrors();
  }

private:
  FileState &file(FileID id) { return files_[file_indices_.at(id.value())]; }
  const FileState &file(FileID id) const { return files_[file_indices_.at(id.value())]; }

  const parse::SyntaxNode &node(const FileState &file_state, std::uint32_t index) const {
    return file_state.tree->nodes()[index];
  }

  std::string spelling(const FileState &file_state, std::uint32_t token) const {
    auto text = file_state.tokens->spelling(sources_, token);
    return text ? std::string(text.value()) : std::string{};
  }

  SourceSpan span(const FileState &file_state, std::uint32_t node_index) const {
    auto result = file_state.tree->span(node(file_state, node_index), *file_state.tokens, sources_);
    return result ? result.value() : SourceSpan{};
  }

  SourceSpan tokenSpan(const FileState &file_state, std::uint32_t token) const {
    return token < file_state.tokens->tokens().size()
               ? file_state.tokens->tokens()[token].span()
               : SourceSpan{};
  }

  const std::vector<std::uint32_t> &children(const FileState &file_state,
                                             std::uint32_t node_index) const {
    return file_state.children[node_index];
  }

  std::vector<std::uint32_t> childrenOfKind(const FileState &file_state,
                                            std::uint32_t node_index,
                                            SyntaxKind kind) const {
    std::vector<std::uint32_t> result;
    for (const std::uint32_t child : children(file_state, node_index)) {
      if (node(file_state, child).kind() == kind) {
        result.push_back(child);
      }
    }
    return result;
  }

  std::optional<std::uint32_t> firstChild(const FileState &file_state,
                                          std::uint32_t node_index,
                                          SyntaxKind kind) const {
    for (const std::uint32_t child : children(file_state, node_index)) {
      if (node(file_state, child).kind() == kind) {
        return child;
      }
    }
    return std::nullopt;
  }

  std::optional<std::uint32_t> firstDescendant(const FileState &file_state,
                                               std::uint32_t node_index,
                                               SyntaxKind kind) const {
    const auto &owner = node(file_state, node_index);
    for (std::uint32_t candidate = node_index + 1U;
         candidate < file_state.tree->nodes().size(); ++candidate) {
      const auto &nested = node(file_state, candidate);
      if (nested.firstToken() >= owner.tokenEnd()) {
        break;
      }
      if (nested.kind() == kind && hasAncestor(file_state, candidate, owner.kind())) {
        for (std::uint32_t parent = nested.parentIndex(); parent != UINT32_MAX;
             parent = node(file_state, parent).parentIndex()) {
          if (parent == node_index) {
            return candidate;
          }
          if (parent >= file_state.tree->nodes().size()) {
            break;
          }
        }
      }
    }
    return std::nullopt;
  }

  bool hasAncestor(const FileState &file_state, std::uint32_t node_index,
                   SyntaxKind kind) const noexcept {
    for (std::uint32_t parent = node(file_state, node_index).parentIndex(); parent != UINT32_MAX;) {
      if (parent >= file_state.tree->nodes().size()) {
        return false;
      }
      if (node(file_state, parent).kind() == kind) {
        return true;
      }
      parent = node(file_state, parent).parentIndex();
    }
    return false;
  }

  ScopeID scopeAt(const FileState &file_state, SourceLocation location) const {
    ScopeID result = file_state.file_scope;
    std::uint32_t best_width = std::numeric_limits<std::uint32_t>::max();
    for (const SemanticScope &scope : model_.scopeGraph().scopes()) {
      if (scope.kind == ScopeKind::Universe || scope.kind == ScopeKind::Package ||
          scope.kind == ScopeKind::File || scope.kind == ScopeKind::Label ||
          !contains(scope.extent, location)) {
        continue;
      }
      const std::uint32_t width = scope.extent.end().offset() - scope.extent.begin().offset();
      if (width <= best_width) {
        best_width = width;
        result = scope.id;
      }
    }
    return result;
  }

  ScopeID scopeAt(const FileState &file_state, std::uint32_t node_index) const {
    return scopeAt(file_state, tokenSpan(file_state, node(file_state, node_index).firstToken()).begin());
  }

  void report(PackageModelIssueKind kind, SourceSpan source, std::string message,
              ObjectID recovery = {}) {
    if (suppress_reports_) {
      return;
    }
    const std::uint64_t key = source.isValid()
                                  ? (static_cast<std::uint64_t>(source.begin().file().value()) <<
                                     32U) |
                                        source.begin().offset()
                                  : 0;
    const std::string identity = std::to_string(static_cast<unsigned>(kind)) + ":" +
                                 std::to_string(key) + ":" + message;
    if (!reported_.insert(identity).second) {
      return;
    }
    model_.recordIssue(PackageModelIssue{kind, source, std::move(message), recovery});
  }

  Operand invalidOperand() const {
    return Operand{OperandMode::Invalid, model_.typeContext().invalidType(), {}, {}, {}, false,
                   false, false};
  }

  TypeID invalidType() const { return model_.typeContext().invalidType(); }

  ObjectID declarationObject(const FileState &file_state, std::string_view name,
                             SourceSpan declaration, ScopeID preferred = {}) const {
    ObjectID fallback;
    for (const SemanticObject &object : model_.scopeGraph().objects()) {
      if (object.name != name || !object.declaration.isValid() ||
          object.declaration.begin().file() != file_state.tokens->file()) {
        continue;
      }
      if (object.declaration.begin().offset() == declaration.begin().offset()) {
        return object.id;
      }
      if (preferred.isValid() && object.parent_scope == preferred) {
        fallback = object.id;
      }
    }
    if (fallback.isValid()) {
      return fallback;
    }
    return model_.scopeGraph().lookupLocal(model_.scopeGraph().packageScope(), name);
  }

  std::vector<std::uint32_t> leadingNameTokens(const FileState &file_state,
                                               std::uint32_t node_index) const {
    std::vector<std::uint32_t> result;
    bool expect_name = true;
    const auto &syntax = node(file_state, node_index);
    for (std::uint32_t token = syntax.firstToken(); token < syntax.tokenEnd(); ++token) {
      const TokenKind kind = file_state.tokens->tokens()[token].kind();
      if (kind == TokenKind::Assign || kind == TokenKind::Define) {
        break;
      }
      if (expect_name && kind == TokenKind::Identifier) {
        result.push_back(token);
        expect_name = false;
      } else if (!expect_name && kind == TokenKind::Comma) {
        expect_name = true;
      } else if (!result.empty()) {
        break;
      }
    }
    return result;
  }

  std::uint32_t namedDeclarationToken(const FileState &file_state,
                                      std::uint32_t node_index) const {
    const auto &syntax = node(file_state, node_index);
    std::uint32_t begin = syntax.firstToken();
    if (syntax.kind() == SyntaxKind::MethodDecl) {
      if (const auto receiver = firstChild(file_state, node_index, SyntaxKind::Receiver)) {
        begin = node(file_state, *receiver).tokenEnd();
      }
    }
    for (std::uint32_t token = begin; token < syntax.tokenEnd(); ++token) {
      if (file_state.tokens->tokens()[token].kind() == TokenKind::Identifier) {
        return token;
      }
    }
    return syntax.firstToken();
  }

  TypeEnvironment *typeEnvironmentAt(const FileState &file_state,
                                     std::uint32_t node_index) {
    for (std::uint32_t current = node_index; current != UINT32_MAX;) {
      if (current >= file_state.tree->nodes().size()) {
        return nullptr;
      }
      const SyntaxKind kind = node(file_state, current).kind();
      if (kind == SyntaxKind::FuncDecl || kind == SyntaxKind::MethodDecl ||
          kind == SyntaxKind::FunctionLiteralExpr) {
        const auto found = function_type_environments_.find(
            nodeKey(file_state.tokens->file(), current));
        if (found != function_type_environments_.end()) {
          return &found->second;
        }
      }
      current = node(file_state, current).parentIndex();
    }
    return nullptr;
  }

  TypeID resolveType(FileState &file_state, std::uint32_t node_index,
                     TypeEnvironment *environment = nullptr);
  TypeID resolveSignature(FileState &file_state, std::uint32_t owner,
                          TypeEnvironment *environment, std::vector<std::string> *parameter_names,
                          std::vector<std::string> *result_names);
  TypeSet resolveConstraint(FileState &file_state, std::uint32_t parameter,
                            TypeEnvironment &environment);
  TypeID importType(const SemanticPackageModel &source, TypeID type,
                    std::unordered_map<std::uint32_t, TypeID> &memo);
  TypeID substituteType(TypeID type, const std::unordered_map<std::uint32_t, TypeID> &arguments,
                        std::unordered_map<std::uint32_t, TypeID> &memo);
  TypeID substituteGenericNamedType(
      TypeID type, const std::unordered_map<std::uint32_t, TypeID> &arguments);
  std::optional<std::vector<std::pair<TypeID, TypeID>>>
  matchGenericNamedTypes(TypeID pattern, TypeID actual) const;
  bool contextualizeGenericFunction(Operand &value, TypeID destination, SourceSpan source,
                                    bool diagnose = true);
  bool typeArgumentSatisfies(TypeID argument, const TypeSet &constraint) const;
  bool isConstraintOnlyType(TypeID type) const;
  bool isConstraintTypePosition(const FileState &file_state,
                                std::uint32_t node_index) const;
  TypeID byteSequenceOperationType(TypeID type);
  TypeID instantiateGenericType(const GenericType &generic, ArrayRef<TypeID> arguments,
                                SourceSpan source);
  void ensureGenericInstanceMethods(TypeID instance);
  ImportedSemanticObject lookupImported(FileID file_id, std::string_view qualifier,
                                        std::string_view name, SourceSpan source);
  ObjectID goTypesTestImportObject(std::string_view package_path, std::string_view name);
  Result<Operand, CheckError> checkGoTypesTestBuiltin(
      GoTypesTestBuiltin builtin, ArrayRef<Operand> arguments, bool has_ellipsis);
  std::pair<TypeEnvironment, std::vector<TypeParameterDecl>>
  resolveTypeParameters(FileState &file_state, std::uint32_t parameter_list,
                        TypeEnvironment inherited = {});
  EvalValue evaluate(FileState &file_state, std::uint32_t node_index, ScopeID scope,
                     std::uint64_t iota = UINT64_MAX, bool record = true,
                     bool type_switch_guard = false);
  std::vector<Operand> evaluateList(FileState &file_state, std::uint32_t list, ScopeID scope,
                                    std::uint64_t iota = UINT64_MAX, bool record = true);
  void predeclareTypes();
  void predeclareConstants();
  void checkLanguageFeatures();
  void completeTypes();
  void completeFunctionSignatures();
  void completeConstantsAndVariables();
  bool ensureConstant(ObjectID object);
  void checkFunctionBodies();
  void computeInitializationOrder();
  void checkPackageRules();

  std::string methodDependencyKey(TypeID receiver, std::string_view name) const {
    const TypeContext &types = model_.typeContext();
    receiver = types.unalias(receiver);
    const SemanticType *written = types.type(receiver);
    if (written != nullptr && written->kind == TypeKind::Pointer) {
      receiver = types.unalias(written->element);
    }
    return std::to_string(receiver.value()) + ":" + std::string(name);
  }

  bool typeParameterSupports(TypeID type,
                             const std::function<bool(TypeID)> &predicate) const {
    const auto found = type_parameter_constraints_.find(
        model_.typeContext().unalias(type).value());
    if (found == type_parameter_constraints_.end() || found->second.empty ||
        found->second.all_types || found->second.terms.empty()) {
      return false;
    }
    return std::all_of(found->second.terms.begin(), found->second.terms.end(),
                       [&](const TypeTerm &term) { return predicate(term.type); });
  }

  SemanticPackageModel &model_;
  const SourceManager &sources_;
  const SemanticImportResolver &imports_;
  SemanticCheckOptions options_;
  std::vector<FileState> files_;
  std::unordered_map<std::uint32_t, std::size_t> file_indices_;
  std::unordered_set<std::string> reported_;
  bool suppress_reports_ = false;
  std::unordered_map<std::uint32_t, TypeEnvironment> declaration_type_environments_;
  std::unordered_map<std::uint32_t, TypeSet> named_constraints_;
  std::unordered_map<std::uint32_t, TypeSet> type_parameter_constraints_;
  std::unordered_set<std::uint32_t> constraint_only_types_;
  std::unordered_map<std::uint64_t, TypeEnvironment> function_type_environments_;
  std::unordered_map<std::uint32_t, GenericFunction> generic_functions_;
  std::unordered_map<std::uint32_t, GenericType> generic_types_;
  std::unordered_map<std::uint64_t, TypeID> resolved_types_;
  std::unordered_map<std::string, TypeID> imported_named_types_;
  std::unordered_map<std::string, ObjectID> go_types_test_import_objects_;
  std::unordered_map<std::uint32_t, GoTypesTestBuiltin> go_types_test_builtins_;
  std::unordered_map<std::string, TypeID> generic_type_instances_;
  std::vector<GenericTypeInstanceRecord> generic_type_instance_records_;
  std::unordered_set<std::uint32_t> generic_instance_methods_complete_;
  std::unordered_set<std::uint32_t> generic_instance_methods_active_;
  std::size_t generic_type_instantiation_depth_ = 0;
  std::unordered_map<std::uint64_t, std::uint32_t> syntax_declaration_objects_;
  std::unordered_map<std::uint64_t, TypeID> function_signatures_;
  std::unordered_map<std::uint64_t, bool> function_has_named_results_;
  std::unordered_set<std::size_t> used_imports_;
  std::unordered_set<std::uint32_t> parameter_objects_;
  std::unordered_map<std::uint32_t, ConstantDefinition> constant_definitions_;
  std::vector<ConstantDefinition> blank_constant_definitions_;
  std::unordered_set<std::uint32_t> active_constants_;
  std::unordered_set<std::uint32_t> failed_constants_;
  std::vector<InitializationNode> initialization_nodes_;
  std::vector<std::pair<ObjectID, ObjectID>> initialization_dependencies_;
  std::vector<ObjectID> active_initializers_;
  std::unordered_map<std::uint64_t, ObjectID> function_dependency_nodes_;
  std::unordered_map<std::string, ObjectID> method_dependency_nodes_;
  ObjectID active_function_dependency_;
  std::uint32_t next_synthetic_dependency_ = 0x80000000U;
  GenericInstanceCache generic_instances_;
};

void SourceChecker::checkLanguageFeatures() {
  for (FileState &file_state : files_) {
    if (file_state.language_minor >= 13U) {
      continue;
    }
    for (std::uint32_t token = 0; token < file_state.tokens->tokens().size(); ++token) {
      const TokenKind kind = file_state.tokens->tokens()[token].kind();
      if (kind != TokenKind::IntegerLiteral && kind != TokenKind::FloatLiteral &&
          kind != TokenKind::ImaginaryLiteral) {
        continue;
      }
      const std::string raw = spelling(file_state, token);
      const bool newer_form =
          raw.find('_') != std::string::npos || raw.rfind("0b", 0) == 0 ||
          raw.rfind("0B", 0) == 0 || raw.rfind("0o", 0) == 0 ||
          raw.rfind("0O", 0) == 0 || raw.find_first_of("pP") != std::string::npos;
      if (newer_form) {
        report(PackageModelIssueKind::InvalidExpression, tokenSpan(file_state, token),
               "numeric literal form requires go1.13 or later");
        break;
      }
    }
  }
}

ObjectID SourceChecker::goTypesTestImportObject(std::string_view package_path,
                                                std::string_view name) {
  const std::string key = std::string(package_path) + '.' + std::string(name);
  const auto cached = go_types_test_import_objects_.find(key);
  if (cached != go_types_test_import_objects_.end()) {
    return cached->second;
  }

  TypeContext &types = model_.typeContext();
  const auto universe_type = [&](std::string_view type_name) {
    const ObjectID object = model_.scopeGraph().lookupLocal(
        model_.scopeGraph().universeScope(), type_name);
    const SemanticObject *declaration = model_.scopeGraph().object(object);
    return declaration == nullptr ? types.invalidType() : declaration->type;
  };
  const TypeID any = universe_type("any");
  const TypeID error = universe_type("error");
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID uintptr = types.basic(BasicKind::Uintptr);
  const TypeID string = types.basic(BasicKind::String);
  const TypeID bytes = types.sliceOf(types.basic(BasicKind::Uint8));
  const auto signature = [&](std::vector<TypeID> parameters,
                             std::vector<TypeID> results = {}, bool variadic = false) {
    return types.signature(std::move(parameters), std::move(results), variadic);
  };

  ObjectKind kind = ObjectKind::Function;
  TypeID type = types.invalidType();
  std::optional<GoTypesTestBuiltin> builtin;
  if (package_path == "<go/types-test>" && name == "assert") {
    type = signature({types.basic(BasicKind::Bool)});
    builtin = GoTypesTestBuiltin::Assert;
  } else if (package_path == "<go/types-test>" && name == "trace") {
    type = signature({types.sliceOf(any)}, {}, true);
    builtin = GoTypesTestBuiltin::Trace;
  } else if (package_path == "io" && name == "Reader") {
    kind = ObjectKind::TypeName;
    const TypeID read = signature({bytes}, {integer, error});
    const TypeID interface_type = types.interfaceType({Method{"Read", read, false, "io"}});
    type = types.named("io", "Reader");
    static_cast<void>(types.setNamedUnderlying(type, interface_type));
  } else if ((package_path == "time" && name == "Time") ||
             (package_path == "testing" && name == "T")) {
    kind = ObjectKind::TypeName;
    auto structure = types.structure(std::vector<StructField>{});
    type = types.named(std::string(package_path), std::string(name));
    static_cast<void>(types.setNamedUnderlying(
        type, structure ? structure.value() : types.invalidType()));
    if (package_path == "testing") {
      static_cast<void>(types.addMethod(
          type, Method{"Log", signature({types.sliceOf(any)}, {}, true), true, "testing"}));
    }
  } else if (package_path == "reflect" && name == "Type") {
    kind = ObjectKind::TypeName;
    type = types.named("reflect", "Type");
    static_cast<void>(types.setNamedUnderlying(type, types.interfaceType()));
  } else if (package_path == "unsafe" && name == "Pointer") {
    kind = ObjectKind::TypeName;
    type = types.named("unsafe", "Pointer");
    static_cast<void>(types.setNamedUnderlying(type, uintptr));
  } else if (package_path == "runtime" && name == "SetFinalizer") {
    type = signature({any, any});
  } else if (package_path == "fmt" && name == "Println") {
    type = signature({types.sliceOf(any)}, {integer, error}, true);
  } else if (package_path == "fmt" && name == "Sprintf") {
    type = signature({string, types.sliceOf(any)}, {string}, true);
  } else if (package_path == "reflect" && name == "TypeOf") {
    const ObjectID reflected_type = goTypesTestImportObject("reflect", "Type");
    const SemanticObject *declaration = model_.scopeGraph().object(reflected_type);
    type = signature({any},
                     {declaration == nullptr ? any : declaration->type});
  } else if (package_path == "unsafe" &&
             (name == "Alignof" || name == "Sizeof")) {
    type = signature({any}, {uintptr});
    builtin = name == "Alignof" ? GoTypesTestBuiltin::UnsafeAlignof
                                : GoTypesTestBuiltin::UnsafeSizeof;
  } else if (package_path == "unsafe" && name == "Slice") {
    type = signature({any, integer}, {any});
    builtin = GoTypesTestBuiltin::UnsafeSlice;
  } else if (package_path == "unsafe" && name == "SliceData") {
    type = signature({any}, {any});
    builtin = GoTypesTestBuiltin::UnsafeSliceData;
  } else if (package_path == "slices" && name == "Clone") {
    type = signature({any}, {any});
    builtin = GoTypesTestBuiltin::SlicesClone;
  } else {
    return {};
  }
  if (type == types.invalidType()) {
    return {};
  }
  std::string object_name = "__go_types_test_" + std::string(package_path) + '_' +
                            std::string(name);
  std::replace(object_name.begin(), object_name.end(), '/', '_');
  auto declared = model_.scopeGraph().declareObject(
      model_.scopeGraph().universeScope(), kind, std::move(object_name), type, {}, 0,
      std::string(package_path));
  if (!declared) {
    return {};
  }
  go_types_test_import_objects_.emplace(key, declared.value());
  if (builtin) {
    go_types_test_builtins_.emplace(declared.value().value(), *builtin);
  }
  return declared.value();
}

Result<Operand, CheckError> SourceChecker::checkGoTypesTestBuiltin(
    GoTypesTestBuiltin builtin, ArrayRef<Operand> arguments, bool has_ellipsis) {
  TypeContext &types = model_.typeContext();
  const auto failure = [](CheckErrorCode code, std::string message) {
    return Result<Operand, CheckError>::failure(CheckError{code, std::move(message)});
  };
  const auto require_count = [&](std::size_t minimum, std::size_t maximum) {
    return arguments.size() >= minimum && arguments.size() <= maximum;
  };
  Operand result;
  result.call_result = true;
  switch (builtin) {
  case GoTypesTestBuiltin::Assert:
    if (has_ellipsis || !require_count(1, 1) ||
        !assignableTo(arguments.front(), types.basic(BasicKind::Bool), types)) {
      return failure(CheckErrorCode::InvalidBuiltin,
                     "assert requires one boolean argument");
    }
    result.mode = OperandMode::NoValue;
    result.statement_eligible = true;
    return Result<Operand, CheckError>::success(std::move(result));
  case GoTypesTestBuiltin::Trace:
    result.mode = OperandMode::NoValue;
    result.statement_eligible = true;
    return Result<Operand, CheckError>::success(std::move(result));
  case GoTypesTestBuiltin::UnsafeAlignof:
  case GoTypesTestBuiltin::UnsafeSizeof:
    if (has_ellipsis || !require_count(1, 1) ||
        arguments.front().mode == OperandMode::Type ||
        arguments.front().mode == OperandMode::NoValue) {
      return failure(CheckErrorCode::InvalidBuiltin,
                     "unsafe size/alignment query requires one value argument");
    }
    {
      constexpr std::uint64_t maximum_size =
          static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
      std::unordered_set<std::uint32_t> active;
      std::function<std::optional<std::uint64_t>(TypeID)> size_of =
          [&](TypeID candidate) -> std::optional<std::uint64_t> {
        candidate = types.unalias(candidate);
        const SemanticType *type = types.type(candidate);
        if (type == nullptr || candidate == types.invalidType()) {
          return std::uint64_t{1};
        }
        if (!active.insert(candidate.value()).second) {
          return std::uint64_t{8};
        }
        const auto finish = [&](std::optional<std::uint64_t> value) {
          active.erase(candidate.value());
          return value;
        };
        switch (type->kind) {
        case TypeKind::Basic:
          switch (type->basic) {
          case BasicKind::Bool:
          case BasicKind::Int8:
          case BasicKind::Uint8:
            return finish(1U);
          case BasicKind::Int16:
          case BasicKind::Uint16:
            return finish(2U);
          case BasicKind::Int32:
          case BasicKind::Uint32:
          case BasicKind::Float32:
            return finish(4U);
          case BasicKind::Complex128:
            return finish(16U);
          case BasicKind::String:
            return finish(16U);
          default:
            return finish(8U);
          }
        case TypeKind::Named:
          return finish(type->complete ? size_of(type->underlying)
                                       : std::optional<std::uint64_t>{8U});
        case TypeKind::Array: {
          const auto element_size = size_of(type->element);
          if (!element_size ||
              (*element_size != 0U &&
               type->array_length > maximum_size / *element_size)) {
            return finish(std::nullopt);
          }
          return finish(*element_size * type->array_length);
        }
        case TypeKind::Struct: {
          std::uint64_t total = 0;
          for (const StructField &field : type->fields) {
            const auto field_size = size_of(field.type);
            if (!field_size || total > maximum_size - *field_size) {
              return finish(std::nullopt);
            }
            total += *field_size;
          }
          return finish(total);
        }
        case TypeKind::Slice:
          return finish(24U);
        case TypeKind::Interface:
          return finish(16U);
        case TypeKind::TypeParameter:
          return finish(8U);
        case TypeKind::Invalid:
        case TypeKind::Alias:
        case TypeKind::Pointer:
        case TypeKind::Map:
        case TypeKind::Channel:
        case TypeKind::Tuple:
        case TypeKind::Signature:
          return finish(8U);
        }
        return finish(8U);
      };
      const auto size = size_of(arguments.front().type);
      if (!size) {
        return failure(CheckErrorCode::InvalidBuiltin,
                       "unsafe.Sizeof argument type is too large");
      }
      result.mode = OperandMode::Constant;
      result.type = types.basic(BasicKind::Uintptr);
      result.constant = ConstantValue::integer(std::to_string(
          builtin == GoTypesTestBuiltin::UnsafeAlignof ? 1U : *size));
      return Result<Operand, CheckError>::success(std::move(result));
    }
  case GoTypesTestBuiltin::UnsafeSliceData: {
    if (has_ellipsis || !require_count(1, 1)) {
      return failure(CheckErrorCode::ArityMismatch,
                     "unsafe.SliceData requires one slice argument");
    }
    const SemanticType *slice = types.type(types.underlying(arguments.front().type));
    if (slice == nullptr || slice->kind != TypeKind::Slice) {
      return failure(CheckErrorCode::TypeMismatch,
                     "unsafe.SliceData argument must have slice core type");
    }
    result.mode = OperandMode::Value;
    result.type = types.pointerTo(slice->element);
    return Result<Operand, CheckError>::success(std::move(result));
  }
  case GoTypesTestBuiltin::UnsafeSlice: {
    if (has_ellipsis || !require_count(2, 2) || !types.isInteger(arguments[1].type)) {
      return failure(CheckErrorCode::ArityMismatch,
                     "unsafe.Slice requires a pointer and an integer length");
    }
    const SemanticType *pointer = types.type(types.underlying(arguments.front().type));
    if (pointer == nullptr || pointer->kind != TypeKind::Pointer) {
      return failure(CheckErrorCode::TypeMismatch,
                     "unsafe.Slice first argument must have pointer core type");
    }
    result.mode = OperandMode::Value;
    result.type = types.sliceOf(pointer->element);
    return Result<Operand, CheckError>::success(std::move(result));
  }
  case GoTypesTestBuiltin::SlicesClone: {
    if (has_ellipsis || !require_count(1, 1)) {
      return failure(CheckErrorCode::ArityMismatch,
                     "slices.Clone requires one slice argument");
    }
    const SemanticType *slice = types.type(types.underlying(arguments.front().type));
    if (slice == nullptr || slice->kind != TypeKind::Slice) {
      return failure(CheckErrorCode::TypeMismatch,
                     "slices.Clone argument must have slice core type");
    }
    result.mode = OperandMode::Value;
    result.type = arguments.front().type;
    return Result<Operand, CheckError>::success(std::move(result));
  }
  }
  return failure(CheckErrorCode::InvalidBuiltin, "unknown go/types test builtin");
}

ImportedSemanticObject SourceChecker::lookupImported(FileID file_id, std::string_view qualifier,
                                                     std::string_view name, SourceSpan source) {
  if (!imports_) {
    if (options_.go_types_test_environment) {
      for (std::size_t index = 0; index < model_.imports().size(); ++index) {
        const ImportSpec &specification = model_.imports()[index];
        if (specification.file != file_id ||
            ((qualifier.empty() && !specification.dot) ||
             (!qualifier.empty() && specification.local_name != qualifier))) {
          continue;
        }
        const ObjectID object = goTypesTestImportObject(specification.path, name);
        if (object.isValid()) {
          used_imports_.insert(index);
          return ImportedSemanticObject{&model_, object};
        }
        break;
      }
    }
    report(PackageModelIssueKind::UndefinedName, source,
           qualifier.empty() ? "undefined name " + std::string(name)
                             : "imported package " + std::string(qualifier) +
                                   " is unavailable while resolving " + std::string(name));
    return {};
  }
  auto imported = imports_(file_id, qualifier, name);
  if (!imported) {
    report(PackageModelIssueKind::UndefinedName, source, imported.error().message);
    return {};
  }
  for (std::size_t index = 0; index < model_.imports().size(); ++index) {
    const ImportSpec &specification = model_.imports()[index];
    if (specification.file != file_id) {
      continue;
    }
    if ((qualifier.empty() && specification.dot) ||
        (!qualifier.empty() && specification.local_name == qualifier)) {
      used_imports_.insert(index);
    }
  }
  return imported.value();
}

TypeID SourceChecker::importType(const SemanticPackageModel &source, TypeID source_id,
                                 std::unordered_map<std::uint32_t, TypeID> &memo) {
  TypeContext &destination = model_.typeContext();
  if (&source == &model_) {
    return source_id;
  }
  if (!source_id.isValid() || source_id == source.typeContext().invalidType()) {
    return destination.invalidType();
  }
  const auto previous = memo.find(source_id.value());
  if (previous != memo.end()) {
    return previous->second;
  }
  const SemanticType *type = source.typeContext().type(source_id);
  if (type == nullptr) {
    return destination.invalidType();
  }
  if (type->kind == TypeKind::Basic) {
    const TypeID result = destination.basic(type->basic);
    memo.emplace(source_id.value(), result);
    return result;
  }
  if (type->kind == TypeKind::Named) {
    const std::string identity = type->package_path + "\n" + type->name;
    const auto existing = imported_named_types_.find(identity);
    if (existing != imported_named_types_.end()) {
      memo.emplace(source_id.value(), existing->second);
      return existing->second;
    }
    const TypeID result = destination.named(type->package_path, type->name);
    imported_named_types_.emplace(identity, result);
    memo.emplace(source_id.value(), result);
    const TypeID underlying = importType(source, type->underlying, memo);
    static_cast<void>(destination.setNamedUnderlying(result, underlying));
    for (const Method &method : type->methods) {
      static_cast<void>(destination.addMethod(
          result, Method{method.name, importType(source, method.signature, memo),
                         method.pointer_receiver, method.package_path}));
    }
    return result;
  }
  if (type->kind == TypeKind::Alias) {
    const TypeID target = importType(source, type->underlying, memo);
    const TypeID result = destination.alias(type->package_path, type->name, target);
    memo.emplace(source_id.value(), result);
    return result;
  }

  // Install a temporary recovery entry before descending so recursive unnamed
  // graphs fail closed rather than recursing indefinitely. Legal recursive Go
  // graphs always pass through a named type, which is handled above.
  memo.emplace(source_id.value(), destination.invalidType());
  TypeID result = destination.invalidType();
  switch (type->kind) {
  case TypeKind::Invalid:
    break;
  case TypeKind::Pointer:
    result = destination.pointerTo(importType(source, type->element, memo));
    break;
  case TypeKind::Array:
    result = destination.arrayOf(type->array_length, importType(source, type->element, memo));
    break;
  case TypeKind::Slice:
    result = destination.sliceOf(importType(source, type->element, memo));
    break;
  case TypeKind::Map:
    result = destination.mapOf(importType(source, type->key, memo),
                               importType(source, type->element, memo));
    break;
  case TypeKind::Channel:
    result = destination.channelOf(type->channel_direction,
                                   importType(source, type->element, memo));
    break;
  case TypeKind::Tuple: {
    std::vector<TypeID> elements;
    for (const TypeID element : type->elements) {
      elements.push_back(importType(source, element, memo));
    }
    result = destination.tuple(std::move(elements));
    break;
  }
  case TypeKind::Signature: {
    const std::size_t parameter_count = type->elements.size() - type->result_count;
    std::vector<TypeID> parameters;
    std::vector<TypeID> results;
    for (std::size_t index = 0; index < type->elements.size(); ++index) {
      (index < parameter_count ? parameters : results)
          .push_back(importType(source, type->elements[index], memo));
    }
    result = destination.signature(std::move(parameters), std::move(results), type->variadic);
    break;
  }
  case TypeKind::Struct: {
    std::vector<StructField> fields = type->fields;
    for (StructField &field : fields) {
      field.type = importType(source, field.type, memo);
    }
    auto structure = destination.structure(std::move(fields));
    result = structure ? structure.value() : destination.invalidType();
    break;
  }
  case TypeKind::Interface: {
    std::vector<Method> methods = type->methods;
    for (Method &method : methods) {
      method.signature = importType(source, method.signature, memo);
    }
    result = destination.interfaceType(std::move(methods));
    break;
  }
  case TypeKind::TypeParameter: {
    const TypeID constraint = importType(source, type->underlying, memo);
    result = destination.typeParameter(type->name, constraint);
    const TypeID core = type->element.isValid() ? importType(source, type->element, memo) : TypeID{};
    static_cast<void>(destination.setTypeParameterConstraint(result, constraint, core));
    break;
  }
  case TypeKind::Basic:
  case TypeKind::Named:
  case TypeKind::Alias:
    break;
  }
  memo[source_id.value()] = result;
  return result;
}

std::pair<TypeEnvironment, std::vector<TypeParameterDecl>>
SourceChecker::resolveTypeParameters(FileState &file_state, std::uint32_t parameter_list,
                                     TypeEnvironment inherited) {
  if (file_state.language_minor < 18U) {
    report(PackageModelIssueKind::InvalidType, span(file_state, parameter_list),
           "type parameters require go1.18 or later");
  }
  TypeEnvironment environment = std::move(inherited);
  std::vector<std::pair<std::string, std::uint32_t>> declarations;
  for (const std::uint32_t parameter : childrenOfKind(file_state, parameter_list,
                                                       SyntaxKind::ParameterDecl)) {
    const auto constraint = firstChild(file_state, parameter, SyntaxKind::Type);
    const std::uint32_t end = constraint ? node(file_state, *constraint).firstToken()
                                         : node(file_state, parameter).tokenEnd();
    for (std::uint32_t token = node(file_state, parameter).firstToken(); token < end; ++token) {
      if (file_state.tokens->tokens()[token].kind() == TokenKind::Identifier) {
        declarations.emplace_back(spelling(file_state, token), parameter);
      }
    }
  }
  std::vector<TypeID> parameter_types;
  parameter_types.reserve(declarations.size());
  for (const auto &[name, unused] : declarations) {
    static_cast<void>(unused);
    if (name == "_") {
      parameter_types.push_back(model_.typeContext().typeParameter(
          name, model_.typeContext().interfaceType()));
      continue;
    }
    if (environment.parameters.find(name) != environment.parameters.end()) {
      report(PackageModelIssueKind::InvalidType, span(file_state, parameter_list),
             "duplicate type parameter " + name);
      parameter_types.push_back(model_.typeContext().invalidType());
      continue;
    }
    const TypeID parameter = model_.typeContext().typeParameter(
        name, model_.typeContext().interfaceType());
    environment.parameters.emplace(name, parameter);
    parameter_types.push_back(parameter);
  }
  std::vector<TypeParameterDecl> result;
  result.reserve(declarations.size());
  for (std::size_t index = 0; index < declarations.size(); ++index) {
    const auto &[name, parameter] = declarations[index];
    const TypeID parameter_type = parameter_types[index];
    if (parameter_type == model_.typeContext().invalidType()) {
      continue;
    }
    TypeSet constraint = resolveConstraint(file_state, parameter, environment);
    if (name != "_") {
      environment.constraints[name] = constraint;
    }
    const TypeID carrier = model_.typeContext().interfaceType(constraint.methods);
    const TypeID resolved_core = coreType(constraint, model_.typeContext());
    auto completed = model_.typeContext().setTypeParameterConstraint(
        parameter_type, carrier,
        resolved_core == model_.typeContext().invalidType() ? TypeID{} : resolved_core);
    if (!completed) {
      report(PackageModelIssueKind::InvalidType, span(file_state, parameter),
             completed.error().message);
    }
    type_parameter_constraints_[parameter_type.value()] = constraint;
    result.push_back(TypeParameterDecl{parameter_type, std::move(constraint)});
  }
  return {std::move(environment), std::move(result)};
}

TypeSet SourceChecker::resolveConstraint(FileState &file_state, std::uint32_t parameter,
                                         TypeEnvironment &environment) {
  ConstraintSpec specification;
  const auto type_nodes = childrenOfKind(file_state, parameter, SyntaxKind::Type);
  const auto add_type = [&](std::uint32_t type_node, bool approximation,
                            bool union_member) {
    const auto &syntax = node(file_state, type_node);
    if (!union_member && !approximation && syntax.firstToken() < syntax.tokenEnd() &&
        file_state.tokens->tokens()[syntax.firstToken()].kind() == TokenKind::Identifier) {
      const std::string name = spelling(file_state, syntax.firstToken());
      const ObjectID object = model_.scopeGraph().lookup(
          scopeAt(file_state, type_node), name,
          tokenSpan(file_state, syntax.firstToken()).begin().offset());
      const auto named_constraint = named_constraints_.find(object.value());
      if (named_constraint != named_constraints_.end()) {
        TypeSet embedded = named_constraint->second;
        const auto generic = generic_types_.find(object.value());
        const auto argument_list =
            firstChild(file_state, type_node, SyntaxKind::TypeParameters);
        if (generic != generic_types_.end() && argument_list) {
          const auto arguments =
              childrenOfKind(file_state, *argument_list, SyntaxKind::Type);
          if (arguments.size() == generic->second.parameters.size()) {
            std::unordered_map<std::uint32_t, TypeID> substitutions;
            for (std::size_t index = 0; index < arguments.size(); ++index) {
              substitutions.emplace(generic->second.parameters[index].value(),
                                    resolveType(file_state, arguments[index], &environment));
            }
            std::unordered_map<std::uint32_t, TypeID> memo;
            for (TypeTerm &term : embedded.terms) {
              term.type = substituteType(term.type, substitutions, memo);
            }
            for (Method &method : embedded.methods) {
              method.signature = substituteType(method.signature, substitutions, memo);
            }
          }
        }
        specification.embedded.push_back(std::move(embedded));
        return;
      }
    }
    if (syntax.tokenEnd() == syntax.firstToken() + 1U &&
        file_state.tokens->tokens()[syntax.firstToken()].kind() == TokenKind::Identifier) {
      const std::string name = spelling(file_state, syntax.firstToken());
      if (name == "any") {
        specification.embedded.push_back(TypeSet{});
        return;
      }
      if (name == "comparable") {
        specification.comparable = true;
        return;
      }
      if (environment.parameters.count(name) != 0) {
        report(PackageModelIssueKind::InvalidType, span(file_state, type_node),
               "cannot use a type parameter as a constraint");
        TypeSet invalid;
        invalid.all_types = false;
        invalid.empty = true;
        specification.embedded.push_back(std::move(invalid));
        return;
      }
      const auto inherited = environment.constraints.find(name);
      if (inherited != environment.constraints.end()) {
        specification.embedded.push_back(inherited->second);
        return;
      }
      const ObjectID object = model_.scopeGraph().lookup(
          scopeAt(file_state, type_node), name,
          tokenSpan(file_state, syntax.firstToken()).begin().offset());
      const auto named_constraint = named_constraints_.find(object.value());
      if (!union_member && named_constraint != named_constraints_.end()) {
        specification.embedded.push_back(named_constraint->second);
        return;
      }
    }
    const TypeID resolved = resolveType(file_state, type_node, &environment);
    const SemanticType *underlying =
        model_.typeContext().type(model_.typeContext().underlying(resolved));
    if (!union_member && !approximation && underlying != nullptr &&
        underlying->kind == TypeKind::Interface) {
      TypeSet embedded;
      embedded.methods = underlying->methods;
      specification.embedded.push_back(std::move(embedded));
      return;
    }
    if (union_member) {
      specification.union_terms.push_back(TypeTerm{resolved, approximation});
    } else {
      TypeSet singleton;
      singleton.all_types = false;
      singleton.terms.push_back(TypeTerm{resolved, approximation});
      specification.embedded.push_back(std::move(singleton));
    }
  };

  if (type_nodes.size() == 1U) {
    const auto interface_node = firstChild(file_state, type_nodes.front(), SyntaxKind::InterfaceType);
    if (interface_node) {
      for (const std::uint32_t element :
           childrenOfKind(file_state, *interface_node, SyntaxKind::InterfaceElem)) {
        const std::uint32_t first = node(file_state, element).firstToken();
        if (first + 1U < node(file_state, element).tokenEnd() &&
            file_state.tokens->tokens()[first].kind() == TokenKind::Identifier &&
            file_state.tokens->tokens()[first + 1U].kind() == TokenKind::LeftParen) {
          specification.methods.push_back(Method{
              spelling(file_state, first),
              resolveSignature(file_state, element, &environment, nullptr, nullptr), false,
              model_.key().packagePath()});
          continue;
        }
        const auto element_types = childrenOfKind(file_state, element, SyntaxKind::Type);
        if (element_types.empty()) {
          if (first < node(file_state, element).tokenEnd() &&
              file_state.tokens->tokens()[first].kind() == TokenKind::Identifier) {
            specification.methods.push_back(Method{
                spelling(file_state, first),
                resolveSignature(file_state, element, &environment, nullptr, nullptr), false,
                model_.key().packagePath()});
          }
          continue;
        }
        bool union_element = false;
        for (std::uint32_t token = node(file_state, element).firstToken();
             token < node(file_state, element).tokenEnd(); ++token) {
          union_element = union_element ||
                          file_state.tokens->tokens()[token].kind() == TokenKind::Pipe;
        }
        for (const std::uint32_t type_node : element_types) {
          const std::uint32_t first = node(file_state, type_node).firstToken();
          const bool approximation = first > node(file_state, element).firstToken() &&
                                     file_state.tokens->tokens()[first - 1U].kind() ==
                                         TokenKind::Tilde;
          add_type(type_node, approximation, union_element);
        }
      }
    } else {
      const auto &syntax = node(file_state, type_nodes.front());
      const bool approximation = syntax.firstToken() > node(file_state, parameter).firstToken() &&
                                 file_state.tokens->tokens()[syntax.firstToken() - 1U].kind() ==
                                     TokenKind::Tilde;
      add_type(type_nodes.front(), approximation, false);
    }
  } else {
    for (const std::uint32_t type_node : type_nodes) {
      const auto &syntax = node(file_state, type_node);
      const bool approximation = syntax.firstToken() > node(file_state, parameter).firstToken() &&
                                 file_state.tokens->tokens()[syntax.firstToken() - 1U].kind() ==
                                     TokenKind::Tilde;
      add_type(type_node, approximation, type_nodes.size() > 1U);
    }
  }
  auto normalized = normalizeConstraint(std::move(specification), model_.typeContext());
  if (!normalized) {
    report(PackageModelIssueKind::InvalidType, span(file_state, parameter),
           normalized.error().message);
    TypeSet recovery;
    recovery.all_types = false;
    recovery.empty = true;
    return recovery;
  }
  return std::move(normalized).value();
}

void SourceChecker::predeclareTypes() {
  for (FileState &file_state : files_) {
    for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size(); ++node_index) {
      if (node(file_state, node_index).kind() != SyntaxKind::TypeSpec) {
        continue;
      }
      const std::uint32_t name_token = namedDeclarationToken(file_state, node_index);
      const std::string name = spelling(file_state, name_token);
      const ObjectID object = declarationObject(file_state, name, tokenSpan(file_state, name_token),
                                                scopeAt(file_state, node_index));
      if (!object.isValid()) {
        continue;
      }
      syntax_declaration_objects_[nodeKey(file_state.tokens->file(), node_index)] = object.value();
      bool alias = false;
      for (std::uint32_t token = name_token + 1U; token < node(file_state, node_index).tokenEnd();
           ++token) {
        if (file_state.tokens->tokens()[token].kind() == TokenKind::Assign) {
          alias = true;
          break;
        }
      }
      SemanticObject *declaration = model_.scopeGraph().object(object);
      if (declaration != nullptr) {
        declaration->type = alias ? model_.typeContext().invalidType()
                                  : model_.typeContext().named(model_.key().packagePath(), name);
      }
    }
  }
}

bool SourceChecker::isConstraintOnlyType(TypeID type) const {
  const TypeContext &types = model_.typeContext();
  return constraint_only_types_.count(type.value()) != 0 ||
         constraint_only_types_.count(types.unalias(type).value()) != 0;
}

bool SourceChecker::isConstraintTypePosition(const FileState &file_state,
                                             std::uint32_t node_index) const {
  const std::uint32_t parent = node(file_state, node_index).parentIndex();
  if (parent != UINT32_MAX && parent < file_state.tree->nodes().size() &&
      node(file_state, parent).kind() == SyntaxKind::TypeSpec) {
    return true;
  }
  for (std::uint32_t current = parent; current != UINT32_MAX;) {
    if (current >= file_state.tree->nodes().size()) {
      break;
    }
    const SyntaxKind kind = node(file_state, current).kind();
    if (kind == SyntaxKind::InterfaceType) {
      return true;
    }
    if (kind == SyntaxKind::TypeParameters) {
      const std::uint32_t owner = node(file_state, current).parentIndex();
      if (owner != UINT32_MAX && owner < file_state.tree->nodes().size()) {
        const SyntaxKind owner_kind = node(file_state, owner).kind();
        return owner_kind == SyntaxKind::TypeSpec || owner_kind == SyntaxKind::FuncDecl ||
               owner_kind == SyntaxKind::MethodDecl;
      }
      return false;
    }
    current = node(file_state, current).parentIndex();
  }
  return false;
}

TypeID SourceChecker::resolveType(FileState &file_state, std::uint32_t node_index,
                                  TypeEnvironment *environment) {
  if (environment == nullptr) {
    environment = typeEnvironmentAt(file_state, node_index);
  }
  const std::uint64_t cache_key = nodeKey(file_state.tokens->file(), node_index);
  const auto cached = resolved_types_.find(cache_key);
  if (cached != resolved_types_.end()) {
    return cached->second;
  }
  TypeContext &types = model_.typeContext();
  const parse::SyntaxNode &syntax = node(file_state, node_index);
  TypeID result = types.invalidType();
  const auto finish = [&](TypeID type) {
    resolved_types_[cache_key] = type;
    return type;
  };
  if (syntax.kind() != SyntaxKind::Type) {
    if (const auto nested = firstChild(file_state, node_index, SyntaxKind::Type)) {
      return finish(resolveType(file_state, *nested, environment));
    }
    return finish(result);
  }

  const auto pointer = firstChild(file_state, node_index, SyntaxKind::PointerType);
  if (pointer) {
    const auto element = firstChild(file_state, *pointer, SyntaxKind::Type);
    return finish(element ? types.pointerTo(resolveType(file_state, *element, environment))
                          : types.invalidType());
  }
  const auto slice = firstChild(file_state, node_index, SyntaxKind::SliceType);
  if (slice) {
    const auto element = firstChild(file_state, *slice, SyntaxKind::Type);
    return finish(element ? types.sliceOf(resolveType(file_state, *element, environment))
                          : types.invalidType());
  }
  const auto array = firstChild(file_state, node_index, SyntaxKind::ArrayType);
  if (array) {
    const auto element = firstChild(file_state, *array, SyntaxKind::Type);
    std::uint64_t length = 0;
    bool inferred_length = false;
    for (std::uint32_t token = node(file_state, *array).firstToken();
         token < node(file_state, *array).tokenEnd(); ++token) {
      inferred_length = inferred_length ||
                        file_state.tokens->tokens()[token].kind() == TokenKind::Ellipsis;
    }
    if (inferred_length) {
      const std::uint32_t parent = syntax.parentIndex();
      const bool composite_literal =
          parent != UINT32_MAX && parent < file_state.tree->nodes().size() &&
          firstChild(file_state, parent, SyntaxKind::CompositeLiteralExpr).has_value();
      if (!composite_literal) {
        report(PackageModelIssueKind::InvalidType, span(file_state, *array),
               "array length ellipsis is only valid in a composite literal");
      }
    }
    if (const auto length_expression = firstChild(file_state, *array, SyntaxKind::Expression)) {
      EvalValue value = evaluate(file_state, *length_expression,
                                 scopeAt(file_state, node_index), UINT64_MAX, false);
      if (value.operand.mode == OperandMode::Constant &&
          value.operand.constant.kind == ConstantKind::Integer &&
          value.operand.constant.real_numerator.front() != '-') {
        const std::string &digits = value.operand.constant.real_numerator;
        const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), length);
        if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size()) {
          length = 0;
          report(PackageModelIssueKind::InvalidType, span(file_state, *array),
                 "array length exceeds the implementation limit");
        } else if (length >
                   static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
          length = 0;
          report(PackageModelIssueKind::InvalidType, span(file_state, *array),
                 "array length exceeds the implementation limit");
        }
      } else {
        report(PackageModelIssueKind::InvalidType, span(file_state, *array),
               "array length must be a non-negative integer constant");
      }
    }
    return finish(element ? types.arrayOf(length, resolveType(file_state, *element, environment))
                          : types.invalidType());
  }
  const auto map = firstChild(file_state, node_index, SyntaxKind::MapType);
  if (map) {
    const auto elements = childrenOfKind(file_state, *map, SyntaxKind::Type);
    if (elements.size() == 2U) {
      result = types.mapOf(resolveType(file_state, elements[0], environment),
                           resolveType(file_state, elements[1], environment));
    }
    if (result == types.invalidType()) {
      report(PackageModelIssueKind::InvalidType, span(file_state, *map),
             "map key type must be comparable and both key/value types must be valid");
    }
    return finish(result);
  }
  const auto channel = firstChild(file_state, node_index, SyntaxKind::ChannelType);
  if (channel) {
    const auto element = firstChild(file_state, *channel, SyntaxKind::Type);
    ChannelDirection direction = ChannelDirection::SendReceive;
    const std::uint32_t first = node(file_state, *channel).firstToken();
    if (file_state.tokens->tokens()[first].kind() == TokenKind::Arrow) {
      direction = ChannelDirection::ReceiveOnly;
    } else if (first + 1U < node(file_state, *channel).tokenEnd() &&
               file_state.tokens->tokens()[first + 1U].kind() == TokenKind::Arrow) {
      direction = ChannelDirection::SendOnly;
    }
    return finish(element ? types.channelOf(direction, resolveType(file_state, *element, environment))
                          : types.invalidType());
  }
  const auto structure = firstChild(file_state, node_index, SyntaxKind::StructType);
  if (structure) {
    std::vector<StructField> fields;
    for (const std::uint32_t field_node : childrenOfKind(file_state, *structure,
                                                         SyntaxKind::FieldDecl)) {
      const auto field_type = firstChild(file_state, field_node, SyntaxKind::Type);
      std::vector<std::string> names;
      bool pointer_embedded = false;
      const std::uint32_t type_begin = field_type ? node(file_state, *field_type).firstToken()
                                                  : node(file_state, field_node).tokenEnd();
      for (std::uint32_t token = node(file_state, field_node).firstToken(); token < type_begin;
           ++token) {
        if (file_state.tokens->tokens()[token].kind() == TokenKind::Star) {
          pointer_embedded = true;
        }
        if (file_state.tokens->tokens()[token].kind() == TokenKind::Identifier) {
          names.push_back(spelling(file_state, token));
        }
      }
      bool embedded = !field_type.has_value();
      TypeID type = types.invalidType();
      if (field_type) {
        type = resolveType(file_state, *field_type, environment);
      } else {
        std::uint32_t first_identifier = node(file_state, field_node).firstToken();
        while (first_identifier < node(file_state, field_node).tokenEnd() &&
               file_state.tokens->tokens()[first_identifier].kind() != TokenKind::Identifier) {
          ++first_identifier;
        }
        if (first_identifier < node(file_state, field_node).tokenEnd()) {
          ObjectID embedded_object;
          std::string qualifier;
          std::string type_name = spelling(file_state, first_identifier);
          if (first_identifier + 2U < node(file_state, field_node).tokenEnd() &&
              file_state.tokens->tokens()[first_identifier + 1U].kind() == TokenKind::Dot) {
            qualifier = type_name;
            type_name = spelling(file_state, first_identifier + 2U);
          }
          if (!qualifier.empty()) {
            ImportedSemanticObject imported = lookupImported(
                file_state.tokens->file(), qualifier, type_name, tokenSpan(file_state, first_identifier));
            if (imported.package != nullptr) {
              const SemanticObject *object = imported.package->scopeGraph().object(imported.object);
              std::unordered_map<std::uint32_t, TypeID> memo;
              type = object == nullptr ? types.invalidType()
                                       : importType(*imported.package, object->type, memo);
            }
          } else {
            if (environment != nullptr) {
              const auto parameter = environment->parameters.find(type_name);
              if (parameter != environment->parameters.end()) {
                type = parameter->second;
              }
            }
            if (type == types.invalidType()) {
              embedded_object = model_.scopeGraph().lookup(
                  scopeAt(file_state, field_node), type_name,
                  tokenSpan(file_state, first_identifier).begin().offset());
              const SemanticObject *declaration = model_.scopeGraph().object(embedded_object);
              type = declaration == nullptr ? types.invalidType() : declaration->type;
            }
          }
          if (const auto type_arguments =
                  firstChild(file_state, field_node, SyntaxKind::TypeParameters);
              type_arguments && embedded_object.isValid()) {
            const auto generic = generic_types_.find(embedded_object.value());
            if (generic == generic_types_.end()) {
              report(PackageModelIssueKind::InvalidType, span(file_state, *type_arguments),
                     type_name + " is not a generic type");
              type = types.invalidType();
            } else {
              std::vector<TypeID> arguments;
              for (const std::uint32_t argument :
                   childrenOfKind(file_state, *type_arguments, SyntaxKind::Type)) {
                arguments.push_back(resolveType(file_state, argument, environment));
              }
              type = instantiateGenericType(
                  generic->second, ArrayRef<TypeID>(arguments.data(), arguments.size()),
                  span(file_state, *type_arguments));
            }
          }
          if (pointer_embedded) {
            type = types.pointerTo(type);
          }
          names = {type_name};
        }
      }
      std::string tag;
      for (std::uint32_t token = node(file_state, field_node).firstToken();
           token < node(file_state, field_node).tokenEnd(); ++token) {
        if (file_state.tokens->tokens()[token].kind() == TokenKind::StringLiteral) {
          tag = std::string(file_state.tokens->normalizedValue(token));
        }
      }
      if (names.empty()) {
        names.push_back("_");
      }
      for (const std::string &name : names) {
        fields.push_back(StructField{name, type, tag, embedded, isExportedIdentifier(name),
                                     model_.key().packagePath()});
      }
    }
    if (std::any_of(fields.begin(), fields.end(), [&](const StructField &field) {
          return field.type == types.invalidType() || types.type(field.type) == nullptr;
        })) {
      // The referenced declaration may become available on the next
      // fixed-point iteration. Its own resolver reports genuine errors, so a
      // second "invalid struct field" diagnostic would only be a cascade.
      return finish(types.invalidType());
    }
    auto checked = types.structure(std::move(fields));
    if (!checked) {
      report(PackageModelIssueKind::InvalidType, span(file_state, *structure),
             checked.error().message);
      return finish(types.invalidType());
    }
    return finish(checked.value());
  }
  const auto function = firstChild(file_state, node_index, SyntaxKind::FunctionType);
  if (function) {
    return finish(resolveSignature(file_state, *function, environment, nullptr, nullptr));
  }
  const auto interface_node = firstChild(file_state, node_index, SyntaxKind::InterfaceType);
  if (interface_node) {
    const auto interface_elements =
        childrenOfKind(file_state, *interface_node, SyntaxKind::InterfaceElem);
    if (interface_elements.size() == 1U) {
      const auto embedded =
          childrenOfKind(file_state, interface_elements.front(), SyntaxKind::Type);
      const std::uint32_t element_first =
          node(file_state, interface_elements.front()).firstToken();
      const bool is_method =
          element_first + 1U <
              node(file_state, interface_elements.front()).tokenEnd() &&
          file_state.tokens->tokens()[element_first].kind() == TokenKind::Identifier &&
          file_state.tokens->tokens()[element_first + 1U].kind() == TokenKind::LeftParen;
      bool union_or_approximation = false;
      for (std::uint32_t token = node(file_state, interface_elements.front()).firstToken();
           token < node(file_state, interface_elements.front()).tokenEnd(); ++token) {
        union_or_approximation =
            union_or_approximation ||
            file_state.tokens->tokens()[token].kind() == TokenKind::Pipe ||
            file_state.tokens->tokens()[token].kind() == TokenKind::Tilde;
      }
      // An interface containing exactly one embedded interface has the same
      // type set. Preserve that type directly, including while a recursive
      // named interface is still awaiting completion, so the fixed-point
      // declaration pass does not erase a coinductive edge into an empty
      // recovery interface.
      if (embedded.size() == 1U && !is_method && !union_or_approximation) {
        const TypeID embedded_type =
            resolveType(file_state, embedded.front(), environment);
        const SemanticType *written = types.type(types.unalias(embedded_type));
        const SemanticType *base = types.type(types.underlying(embedded_type));
        if (written != nullptr && written->kind == TypeKind::Named &&
            (base == nullptr || base->kind == TypeKind::Invalid ||
             base->kind == TypeKind::Interface)) {
          return finish(embedded_type);
        }
      }
    }
    std::vector<Method> methods;
    for (const std::uint32_t element : interface_elements) {
      const std::uint32_t first = node(file_state, element).firstToken();
      if (first + 1U < node(file_state, element).tokenEnd() &&
          file_state.tokens->tokens()[first].kind() == TokenKind::Identifier &&
          file_state.tokens->tokens()[first + 1U].kind() == TokenKind::LeftParen) {
        const std::string name = spelling(file_state, first);
        methods.push_back(Method{name,
                                 resolveSignature(file_state, element, environment, nullptr,
                                                  nullptr),
                                 false, model_.key().packagePath()});
        continue;
      }
      const auto embedded = childrenOfKind(file_state, element, SyntaxKind::Type);
      if (embedded.size() == 1U &&
          std::find_if(file_state.tokens->tokens().begin() + node(file_state, element).firstToken(),
                       file_state.tokens->tokens().begin() + node(file_state, element).tokenEnd(),
                       [](const lex::Token &token) {
                         return token.kind() == TokenKind::Pipe || token.kind() == TokenKind::Tilde;
                       }) == file_state.tokens->tokens().begin() +
                                  node(file_state, element).tokenEnd()) {
        const TypeID embedded_type = resolveType(file_state, embedded.front(), environment);
        const SemanticType *candidate = types.type(types.underlying(embedded_type));
        if (candidate != nullptr && candidate->kind == TypeKind::Interface) {
          methods.insert(methods.end(), candidate->methods.begin(), candidate->methods.end());
        } else if (file_state.language_minor < 18U) {
          report(PackageModelIssueKind::InvalidType, span(file_state, element),
                 "embedding a non-interface type requires go1.18 or later");
        }
      }
    }
    if (file_state.language_minor < 14U) {
      std::unordered_set<std::string> names;
      for (const Method &method : methods) {
        if (!names.insert(method.name).second) {
          report(PackageModelIssueKind::InvalidType, span(file_state, *interface_node),
                 "duplicate method " + method.name);
          break;
        }
      }
    }
    return finish(types.interfaceType(std::move(methods)));
  }

  // Parenthesized types contain a direct nested Type node.
  for (const std::uint32_t child : children(file_state, node_index)) {
    if (node(file_state, child).kind() == SyntaxKind::Type) {
      return finish(resolveType(file_state, child, environment));
    }
  }

  std::uint32_t identifier = syntax.firstToken();
  while (identifier < syntax.tokenEnd() &&
         file_state.tokens->tokens()[identifier].kind() != TokenKind::Identifier) {
    ++identifier;
  }
  if (identifier >= syntax.tokenEnd()) {
    report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
           "type syntax does not resolve to a type");
    return finish(types.invalidType());
  }
  std::string name = spelling(file_state, identifier);
  std::string qualifier;
  if (identifier + 2U < syntax.tokenEnd() &&
      file_state.tokens->tokens()[identifier + 1U].kind() == TokenKind::Dot) {
    qualifier = name;
    name = spelling(file_state, identifier + 2U);
  }
  bool deferred_declared_type = false;
  ObjectID object;
  if (!qualifier.empty()) {
    const ImportedSemanticObject imported = lookupImported(file_state.tokens->file(), qualifier,
                                                            name, tokenSpan(file_state, identifier));
    if (imported.package != nullptr) {
      const SemanticObject *declaration = imported.package->scopeGraph().object(imported.object);
      if (declaration != nullptr && declaration->kind == ObjectKind::TypeName) {
        std::unordered_map<std::uint32_t, TypeID> memo;
        result = importType(*imported.package, declaration->type, memo);
      }
    }
  } else if (environment != nullptr) {
    const auto parameter = environment->parameters.find(name);
    if (parameter != environment->parameters.end()) {
      result = parameter->second;
    }
  }
  if (result == types.invalidType() && qualifier.empty()) {
    object = model_.scopeGraph().lookup(scopeAt(file_state, node_index), name,
                                        tokenSpan(file_state, identifier).begin().offset());
    const SemanticObject *declaration = model_.scopeGraph().object(object);
    if (declaration != nullptr && declaration->kind == ObjectKind::TypeName) {
      result = declaration->type;
      deferred_declared_type = result == types.invalidType();
    }
  }
  if (result == types.invalidType()) {
    if (!deferred_declared_type) {
      report(PackageModelIssueKind::InvalidType, tokenSpan(file_state, identifier),
             name + " is not a type");
    }
    return finish(result);
  }
  if (name == "comparable" && file_state.language_minor < 18U) {
    report(PackageModelIssueKind::InvalidType, tokenSpan(file_state, identifier),
           "predeclared comparable requires go1.18 or later");
    return finish(types.invalidType());
  }
  if (isConstraintOnlyType(result) &&
      !isConstraintTypePosition(file_state, node_index)) {
    report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
           "constraint interface cannot be used outside a type constraint");
    return finish(types.invalidType());
  }

  const auto type_arguments = firstChild(file_state, node_index, SyntaxKind::TypeParameters);
  if (type_arguments && object.isValid()) {
    const auto generic = generic_types_.find(object.value());
    if (generic == generic_types_.end()) {
      report(PackageModelIssueKind::InvalidType, span(file_state, *type_arguments),
             name + " is not a generic type");
      return finish(types.invalidType());
    }
    std::vector<TypeID> arguments;
    for (const std::uint32_t argument : childrenOfKind(file_state, *type_arguments,
                                                       SyntaxKind::Type)) {
      arguments.push_back(resolveType(file_state, argument, environment));
    }
    result = instantiateGenericType(generic->second,
                                    ArrayRef<TypeID>(arguments.data(), arguments.size()),
                                    span(file_state, *type_arguments));
    model_.recordInstanceArguments(file_state.tokens->file(), node_index, std::move(arguments));
  } else if (object.isValid() && generic_types_.count(object.value()) != 0) {
    report(PackageModelIssueKind::InvalidType, tokenSpan(file_state, identifier),
           "generic type " + name + " requires instantiation");
    result = types.invalidType();
  }
  return finish(result);
}

TypeID SourceChecker::resolveSignature(FileState &file_state, std::uint32_t owner,
                                       TypeEnvironment *environment,
                                       std::vector<std::string> *parameter_names,
                                       std::vector<std::string> *result_names) {
  TypeContext &types = model_.typeContext();
  const auto lists = childrenOfKind(file_state, owner, SyntaxKind::ParameterList);
  std::unordered_set<std::string> signature_names;
  auto resolve_list = [&](std::uint32_t list, std::vector<std::string> *names,
                          bool &variadic) {
    std::vector<TypeID> result;
    const auto declarations = childrenOfKind(file_state, list, SyntaxKind::ParameterDecl);
    bool has_named = false;
    for (const std::uint32_t declaration : declarations) {
      const auto type_node = firstChild(file_state, declaration, SyntaxKind::Type);
      if (type_node && node(file_state, *type_node).firstToken() >
                           node(file_state, declaration).firstToken()) {
        has_named = true;
      }
      for (std::uint32_t token = node(file_state, declaration).firstToken();
           token < node(file_state, declaration).tokenEnd(); ++token) {
        if (file_state.tokens->tokens()[token].kind() == TokenKind::Ellipsis &&
            token != node(file_state, declaration).firstToken()) {
          has_named = true;
        }
      }
    }
    std::vector<std::string> pending;
    for (std::size_t declaration_index = 0; declaration_index < declarations.size();
         ++declaration_index) {
      const std::uint32_t declaration = declarations[declaration_index];
      const auto type_node = firstChild(file_state, declaration, SyntaxKind::Type);
      if (!type_node) {
        continue;
      }
      bool ellipsis = false;
      for (std::uint32_t token = node(file_state, declaration).firstToken();
           token < node(file_state, declaration).tokenEnd(); ++token) {
        ellipsis = ellipsis || file_state.tokens->tokens()[token].kind() == TokenKind::Ellipsis;
      }
      const bool explicit_name =
          node(file_state, *type_node).firstToken() > node(file_state, declaration).firstToken();
      if (has_named) {
        const std::uint32_t name_end = explicit_name ? node(file_state, *type_node).firstToken()
                                                     : node(file_state, declaration).tokenEnd();
        for (std::uint32_t token = node(file_state, declaration).firstToken(); token < name_end;
             ++token) {
          if (file_state.tokens->tokens()[token].kind() == TokenKind::Identifier) {
            pending.push_back(spelling(file_state, token));
          }
        }
        if (!explicit_name && declaration_index + 1U != declarations.size()) {
          continue;
        }
        TypeID type = resolveType(file_state, *type_node, environment);
        if (ellipsis) {
          type = types.sliceOf(type);
          variadic = true;
        }
        for (const std::string &name : pending) {
          result.push_back(type);
          if (name != "_" && !signature_names.insert(name).second) {
            report(PackageModelIssueKind::InvalidDeclaration,
                   span(file_state, declaration),
                   "duplicate parameter or result name " + name);
          }
          if (names != nullptr) {
            names->push_back(name);
          }
        }
        pending.clear();
      } else {
        TypeID type = resolveType(file_state, *type_node, environment);
        if (ellipsis) {
          type = types.sliceOf(type);
          variadic = true;
        }
        result.push_back(type);
        if (names != nullptr) {
          names->emplace_back();
        }
      }
    }
    return result;
  };

  bool variadic = false;
  std::vector<TypeID> parameters;
  std::vector<TypeID> results;
  if (!lists.empty()) {
    parameters = resolve_list(lists[0], parameter_names, variadic);
  }
  if (lists.size() > 1U) {
    bool result_variadic = false;
    results = resolve_list(lists[1], result_names, result_variadic);
  } else {
    for (const std::uint32_t child : children(file_state, owner)) {
      if (node(file_state, child).kind() == SyntaxKind::Type) {
        results.push_back(resolveType(file_state, child, environment));
        if (result_names != nullptr) {
          result_names->emplace_back();
        }
      }
    }
  }
  return types.signature(std::move(parameters), std::move(results), variadic);
}

TypeID SourceChecker::substituteType(
    TypeID type_id, const std::unordered_map<std::uint32_t, TypeID> &arguments,
    std::unordered_map<std::uint32_t, TypeID> &memo) {
  TypeContext &types = model_.typeContext();
  const auto argument = arguments.find(type_id.value());
  if (argument != arguments.end()) {
    return argument->second;
  }
  const auto existing = memo.find(type_id.value());
  if (existing != memo.end()) {
    return existing->second;
  }
  const SemanticType *type = types.type(type_id);
  if (type == nullptr || type_id == types.invalidType()) {
    return types.invalidType();
  }
  if (type->kind == TypeKind::Named) {
    const auto instance = std::find_if(
        generic_type_instance_records_.begin(), generic_type_instance_records_.end(),
        [type_id](const GenericTypeInstanceRecord &candidate) {
          return candidate.instance == type_id;
        });
    if (instance != generic_type_instance_records_.end()) {
      // Substitution may instantiate another generic type and grow the records
      // vector. Keep a value copy so recursive work cannot invalidate our
      // iterator or its substitutions map.
      const GenericTypeInstanceRecord record = *instance;
      const auto generic = generic_types_.find(record.origin.value());
      if (generic != generic_types_.end()) {
        std::vector<TypeID> composed;
        composed.reserve(generic->second.parameters.size());
        for (const TypeID parameter : generic->second.parameters) {
          const auto bound = record.substitutions.find(parameter.value());
          composed.push_back(bound == record.substitutions.end()
                                 ? parameter
                                 : substituteType(bound->second, arguments, memo));
        }
        return instantiateGenericType(
            generic->second, ArrayRef<TypeID>(composed.data(), composed.size()), {});
      }
    }
    return type_id;
  }
  if (type->kind == TypeKind::Basic || type->kind == TypeKind::Alias) {
    return type_id;
  }
  memo.emplace(type_id.value(), types.invalidType());
  TypeID result = types.invalidType();
  switch (type->kind) {
  case TypeKind::Pointer:
    result = types.pointerTo(substituteType(type->element, arguments, memo));
    break;
  case TypeKind::Array:
    result = types.arrayOf(type->array_length, substituteType(type->element, arguments, memo));
    break;
  case TypeKind::Slice:
    result = types.sliceOf(substituteType(type->element, arguments, memo));
    break;
  case TypeKind::Map:
    result = types.mapOf(substituteType(type->key, arguments, memo),
                         substituteType(type->element, arguments, memo));
    break;
  case TypeKind::Channel:
    result = types.channelOf(type->channel_direction,
                             substituteType(type->element, arguments, memo));
    break;
  case TypeKind::Tuple: {
    std::vector<TypeID> elements;
    for (const TypeID element : type->elements) {
      elements.push_back(substituteType(element, arguments, memo));
    }
    result = types.tuple(std::move(elements));
    break;
  }
  case TypeKind::Signature: {
    std::vector<TypeID> parameters;
    std::vector<TypeID> results;
    const std::size_t parameter_count = type->elements.size() - type->result_count;
    for (std::size_t index = 0; index < type->elements.size(); ++index) {
      (index < parameter_count ? parameters : results)
          .push_back(substituteType(type->elements[index], arguments, memo));
    }
    result = types.signature(std::move(parameters), std::move(results), type->variadic);
    break;
  }
  case TypeKind::Struct: {
    std::vector<StructField> fields = type->fields;
    for (StructField &field : fields) {
      field.type = substituteType(field.type, arguments, memo);
    }
    auto checked = types.structure(std::move(fields));
    result = checked ? checked.value() : types.invalidType();
    break;
  }
  case TypeKind::Interface: {
    std::vector<Method> methods = type->methods;
    for (Method &method : methods) {
      method.signature = substituteType(method.signature, arguments, memo);
    }
    result = types.interfaceType(std::move(methods));
    break;
  }
  case TypeKind::TypeParameter:
    result = arguments.count(type_id.value()) != 0 ? arguments.at(type_id.value()) : type_id;
    break;
  case TypeKind::Invalid:
  case TypeKind::Basic:
  case TypeKind::Named:
  case TypeKind::Alias:
    break;
  }
  memo[type_id.value()] = result;
  return result;
}

TypeID SourceChecker::substituteGenericNamedType(
    TypeID type, const std::unordered_map<std::uint32_t, TypeID> &arguments) {
  std::unordered_map<std::uint32_t, TypeID> memo;
  return substituteType(type, arguments, memo);
}

std::optional<std::vector<std::pair<TypeID, TypeID>>>
SourceChecker::matchGenericNamedTypes(TypeID pattern, TypeID actual) const {
  const auto find_instance = [&](TypeID type) -> const GenericTypeInstanceRecord * {
    const auto found = std::find_if(
        generic_type_instance_records_.begin(), generic_type_instance_records_.end(),
        [type](const GenericTypeInstanceRecord &record) { return record.instance == type; });
    return found == generic_type_instance_records_.end() ? nullptr : &*found;
  };
  const GenericTypeInstanceRecord *pattern_instance = find_instance(pattern);
  const GenericTypeInstanceRecord *actual_instance = find_instance(actual);
  if (pattern_instance == nullptr || actual_instance == nullptr ||
      pattern_instance->origin != actual_instance->origin) {
    return std::nullopt;
  }
  const auto generic = generic_types_.find(pattern_instance->origin.value());
  if (generic == generic_types_.end()) {
    return std::nullopt;
  }
  std::vector<std::pair<TypeID, TypeID>> equations;
  equations.reserve(generic->second.parameters.size());
  for (const TypeID parameter : generic->second.parameters) {
    const auto left = pattern_instance->substitutions.find(parameter.value());
    const auto right = actual_instance->substitutions.find(parameter.value());
    if (left == pattern_instance->substitutions.end() ||
        right == actual_instance->substitutions.end()) {
      return std::nullopt;
    }
    equations.emplace_back(left->second, right->second);
  }
  return equations;
}

bool SourceChecker::contextualizeGenericFunction(Operand &value, TypeID destination,
                                                 SourceSpan source, bool diagnose) {
  const auto generic = generic_functions_.find(value.object.value());
  if (generic == generic_functions_.end()) {
    return true;
  }
  TypeContext &types = model_.typeContext();
  if (source.isValid() && file(source.begin().file()).language_minor < 21U &&
      value.explicit_type_arguments.size() < generic->second.type_parameters.size() &&
      destination.isValid() && destination != types.invalidType()) {
    if (diagnose) {
      report(PackageModelIssueKind::InvalidExpression, source,
             value.explicit_type_arguments.empty()
                 ? "implicitly instantiated function in assignment or argument requires go1.21 or later"
                 : "partially instantiated function in assignment or argument requires go1.21 or later");
    }
    return false;
  }
  if (!destination.isValid() || destination == types.invalidType()) {
    std::unordered_map<std::uint32_t, TypeID> substitutions;
    for (std::size_t index = 0; index < generic->second.type_parameters.size(); ++index) {
      TypeID argument;
      if (index < value.explicit_type_arguments.size()) {
        argument = value.explicit_type_arguments[index];
      } else {
        // A partial instantiation keeps its remaining declaration parameters
        // available to constraint inference.  With no explicit prefix there
        // is no such context, so only a unique core type can instantiate the
        // function value on its own (for example g[Q int]).
        argument = value.explicit_type_arguments.empty()
                       ? coreType(generic->second.type_parameters[index].constraint, types)
                       : generic->second.type_parameters[index].type;
      }
      if (!argument.isValid() || argument == types.invalidType()) {
        if (diagnose) {
          report(PackageModelIssueKind::InvalidExpression, source,
                 "generic function value requires type arguments or a contextual function type");
        }
        return false;
      }
      substitutions.emplace(generic->second.type_parameters[index].type.value(), argument);
    }
    std::unordered_map<std::uint32_t, TypeID> memo;
    std::vector<TypeID> parameters;
    std::vector<TypeID> results;
    for (const TypeID parameter : generic->second.parameters) {
      parameters.push_back(substituteType(parameter, substitutions, memo));
    }
    for (const TypeID result : generic->second.results) {
      results.push_back(substituteType(result, substitutions, memo));
    }
    destination = types.signature(std::move(parameters), std::move(results),
                                  generic->second.variadic);
  }
  const SemanticType *context = types.type(types.underlying(destination));
  if (context == nullptr || context->kind != TypeKind::Signature) {
    return true;
  }
  const std::size_t parameter_count = context->elements.size() - context->result_count;
  std::vector<Operand> contextual_arguments;
  contextual_arguments.reserve(parameter_count);
  for (std::size_t index = 0; index < parameter_count; ++index) {
    contextual_arguments.push_back(Operand{OperandMode::Value, context->elements[index]});
  }
  for (const TypeID argument : value.explicit_type_arguments) {
    ensureGenericInstanceMethods(argument);
  }
  auto instance = generic_instances_.instantiate(
      generic->second,
      ArrayRef<TypeID>(value.explicit_type_arguments.data(),
                       value.explicit_type_arguments.size()),
      ArrayRef<Operand>(contextual_arguments.data(), contextual_arguments.size()),
      generic->second.variadic, &type_parameter_constraints_,
      [this](TypeID original,
             const std::unordered_map<std::uint32_t, TypeID> &substitutions) {
        return substituteGenericNamedType(original, substitutions);
      },
      [this](TypeID pattern, TypeID actual) {
        return matchGenericNamedTypes(pattern, actual);
      },
      destination);
  if (!instance) {
    if (diagnose) {
      report(PackageModelIssueKind::InvalidExpression, source, instance.error().message);
    }
    return false;
  }
  value.type = instance.value().signature;
  value.object = {};
  value.explicit_type_arguments.clear();
  return true;
}

TypeID SourceChecker::instantiateGenericType(const GenericType &generic,
                                             ArrayRef<TypeID> type_arguments,
                                             SourceSpan source) {
  TypeContext &types = model_.typeContext();
  if (type_arguments.size() != generic.parameters.size()) {
    report(PackageModelIssueKind::InvalidType, source,
           "generic type argument count does not match its parameter list");
    return types.invalidType();
  }
  std::string key = std::to_string(generic.object.value());
  std::unordered_map<std::uint32_t, TypeID> substitutions;
  for (std::size_t index = 0; index < type_arguments.size(); ++index) {
    // A referenced declaration may still be awaiting completion during the
    // fixed-point type pass. Its own lookup already owns the diagnostic (if
    // the type is genuinely invalid), so do not emit a misleading constraint
    // failure for the invalid sentinel or cache a poisoned instance.
    if (type_arguments[index] == types.invalidType() ||
        types.type(type_arguments[index]) == nullptr) {
      return types.invalidType();
    }
    if (!typeArgumentSatisfies(type_arguments[index], generic.constraints[index])) {
      const SemanticType *argument = types.type(types.unalias(type_arguments[index]));
      // Type-parameter constraints are resolved in declaration order, but a
      // preceding parameter may refer to a later one (M ~map[K]V).  Defer the
      // check until the enclosing generic declaration has installed K's
      // constraint; uses of the completed declaration are validated normally.
      if (argument != nullptr && argument->kind == TypeKind::TypeParameter &&
          type_parameter_constraints_.count(type_arguments[index].value()) == 0U) {
        substitutions.emplace(generic.parameters[index].value(), type_arguments[index]);
        key += ':' + std::to_string(type_arguments[index].value());
        continue;
      }
      const std::string parameter_name =
          index < generic.names.size() ? generic.names[index] : "<parameter>";
      report(PackageModelIssueKind::InvalidType, source,
             "type argument " + types.format(type_arguments[index]) +
                 " does not satisfy the constraint for " + parameter_name);
      return types.invalidType();
    }
    substitutions.emplace(generic.parameters[index].value(), type_arguments[index]);
    key += ':' + std::to_string(type_arguments[index].value());
  }
  const auto cached = generic_type_instances_.find(key);
  if (cached != generic_type_instances_.end()) {
    return cached->second;
  }
  if (generic_type_instantiation_depth_ >= 16U) {
    report(PackageModelIssueKind::InvalidType, source,
           "recursive generic type instantiation exceeds the semantic depth limit");
    return types.invalidType();
  }
  struct DepthGuard final {
    explicit DepthGuard(std::size_t &depth) : depth_(depth) { ++depth_; }
    ~DepthGuard() { --depth_; }
    std::size_t &depth_;
  } depth_guard(generic_type_instantiation_depth_);
  const SemanticObject *origin = model_.scopeGraph().object(generic.object);
  const std::string instance_name = origin == nullptr ? "<instance>" : origin->name;
  const TypeID instance = types.named(model_.key().packagePath(), instance_name);
  generic_type_instances_.emplace(key, instance);
  generic_type_instance_records_.push_back(
      GenericTypeInstanceRecord{generic.object, instance, substitutions});
  if (generic.underlying == types.invalidType()) {
    return instance;
  }
  std::unordered_map<std::uint32_t, TypeID> memo;
  const TypeID underlying = substituteType(generic.underlying, substitutions, memo);
  auto completed = types.setNamedUnderlying(instance, underlying);
  if (!completed) {
    report(PackageModelIssueKind::InvalidType, source, completed.error().message);
    return types.invalidType();
  }
  return instance;
}

bool SourceChecker::typeArgumentSatisfies(TypeID argument,
                                          const TypeSet &constraint) const {
  const auto contextual = type_parameter_constraints_.find(argument.value());
  const TypeContext &types = model_.typeContext();
  if (contextual == type_parameter_constraints_.end()) {
    return typeInSet(argument, constraint, types);
  }
  const TypeSet &available = contextual->second;
  if (available.empty || (!constraint.all_types && available.all_types)) {
    return false;
  }
  if (constraint.comparable && !available.comparable) {
    if (available.all_types ||
        !std::all_of(available.terms.begin(), available.terms.end(),
                     [&](const TypeTerm &term) {
                       return types.isStrictlyComparable(term.type);
                     })) {
      return false;
    }
  }
  if (!constraint.methods.empty()) {
    TypeSet methods_only = constraint;
    methods_only.all_types = true;
    methods_only.terms.clear();
    if (!typeInSet(argument, methods_only, types)) {
      return false;
    }
  }
  if (!constraint.all_types) {
    for (const TypeTerm &term : available.terms) {
      if (!typeInSet(term.type, constraint, types)) {
        return false;
      }
    }
  }
  return true;
}

TypeID SourceChecker::byteSequenceOperationType(TypeID type) {
  TypeContext &types = model_.typeContext();
  const auto found = type_parameter_constraints_.find(types.unalias(type).value());
  if (found == type_parameter_constraints_.end() || found->second.all_types ||
      found->second.terms.empty()) {
    return types.invalidType();
  }
  const TypeID byte = types.basic(BasicKind::Uint8);
  for (const TypeTerm &term : found->second.terms) {
    if (types.isString(term.type)) {
      continue;
    }
    const SemanticType *underlying = types.type(types.underlying(term.type));
    if (underlying == nullptr || underlying->kind != TypeKind::Slice ||
        !types.identical(underlying->element, byte)) {
      return types.invalidType();
    }
  }
  return types.sliceOf(byte);
}

void SourceChecker::ensureGenericInstanceMethods(TypeID instance) {
  TypeContext &types = model_.typeContext();
  const SemanticType *receiver = types.type(types.unalias(instance));
  if (receiver != nullptr && receiver->kind == TypeKind::Pointer) {
    instance = receiver->element;
  }
  if (generic_instance_methods_complete_.count(instance.value()) != 0 ||
      generic_instance_methods_active_.count(instance.value()) != 0) {
    return;
  }
  const auto found = std::find_if(
      generic_type_instance_records_.begin(), generic_type_instance_records_.end(),
      [instance](const GenericTypeInstanceRecord &candidate) {
        return candidate.instance == instance;
      });
  if (found == generic_type_instance_records_.end()) {
    return;
  }
  const GenericTypeInstanceRecord record = *found;
  const auto generic = generic_types_.find(record.origin.value());
  const SemanticObject *origin = model_.scopeGraph().object(record.origin);
  const SemanticType *origin_type = origin == nullptr ? nullptr : types.type(origin->type);
  if (generic == generic_types_.end() || origin_type == nullptr) {
    return;
  }

  // A generic method may mention a progressively nested instance, for
  // example R[P].m(R[R[P]]). Completing every nested method set eagerly
  // creates an infinite type graph. Mark this receiver active, instantiate
  // only its direct method signatures, and leave nested method sets for the
  // selector that actually needs them.
  generic_instance_methods_active_.insert(instance.value());
  const std::vector<Method> methods = origin_type->methods;
  for (const Method &method : methods) {
    std::unordered_map<std::uint32_t, TypeID> memo;
    Method substituted = method;
    substituted.signature = substituteType(method.signature, record.substitutions, memo);
    static_cast<void>(types.addMethod(instance, std::move(substituted)));
  }
  generic_instance_methods_active_.erase(instance.value());
  generic_instance_methods_complete_.insert(instance.value());
}

void SourceChecker::completeTypes() {
  TypeContext &types = model_.typeContext();
  // Named, non-generic constraint interfaces must be available before a
  // later generic declaration resolves `T Constraint`. Source order cannot
  // be used here: a constraint may be declared after its consumer. This is a
  // speculative seed pass because a method signature may itself depend on a
  // forward alias; the ordinary completion pass owns any final diagnostic.
  suppress_reports_ = true;
  for (FileState &file_state : files_) {
    for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size();
         ++node_index) {
      const auto type_node = firstChild(file_state, node_index, SyntaxKind::Type);
      if (node(file_state, node_index).kind() != SyntaxKind::TypeSpec ||
          hasAncestor(file_state, node_index, SyntaxKind::BlockStmt) ||
          firstChild(file_state, node_index, SyntaxKind::TypeParameters) || !type_node ||
          !firstChild(file_state, *type_node, SyntaxKind::InterfaceType)) {
        continue;
      }
      const std::string name =
          spelling(file_state, namedDeclarationToken(file_state, node_index));
      const ObjectID object = model_.scopeGraph().lookupLocal(
          model_.scopeGraph().packageScope(), name);
      if (object.isValid()) {
        TypeEnvironment environment;
        named_constraints_[object.value()] =
            resolveConstraint(file_state, node_index, environment);
      }
    }
  }
  suppress_reports_ = false;
  // Allocate every generic type parameter list before resolving any
  // underlying type. Go permits a generic declaration to refer to a later
  // generic declaration, so a source-ordered single pass is insufficient.
  for (FileState &file_state : files_) {
    for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size();
         ++node_index) {
      if (node(file_state, node_index).kind() != SyntaxKind::TypeSpec) {
        continue;
      }
      const auto parameter_list =
          firstChild(file_state, node_index, SyntaxKind::TypeParameters);
      if (!parameter_list) {
        continue;
      }
      const std::string name =
          spelling(file_state, namedDeclarationToken(file_state, node_index));
      const auto declared = syntax_declaration_objects_.find(
          nodeKey(file_state.tokens->file(), node_index));
      const ObjectID object = declared == syntax_declaration_objects_.end()
                                  ? ObjectID{}
                                  : ObjectID{declared->second};
      if (!object.isValid()) {
        continue;
      }
      auto resolved = resolveTypeParameters(file_state, *parameter_list);
      declaration_type_environments_[object.value()] = resolved.first;
      GenericType generic;
      generic.object = object;
      generic.underlying = types.invalidType();
      for (const TypeParameterDecl &parameter : resolved.second) {
        const SemanticType *parameter_type = types.type(parameter.type);
        generic.names.push_back(parameter_type == nullptr ? "<parameter>"
                                                          : parameter_type->name);
        generic.parameters.push_back(parameter.type);
        generic.constraints.push_back(parameter.constraint);
      }
      generic_types_[object.value()] = std::move(generic);
    }
  }
  std::size_t type_declaration_count = 0;
  for (const FileState &file_state : files_) {
    type_declaration_count += static_cast<std::size_t>(std::count_if(
        file_state.tree->nodes().begin(), file_state.tree->nodes().end(),
        [](const parse::SyntaxNode &syntax) { return syntax.kind() == SyntaxKind::TypeSpec; }));
  }
  for (std::size_t iteration = 0; iteration <= type_declaration_count; ++iteration) {
    bool progress = false;
    resolved_types_.clear();
    for (FileState &file_state : files_) {
      for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size();
           ++node_index) {
        if (node(file_state, node_index).kind() != SyntaxKind::TypeSpec) {
          continue;
        }
        const std::uint32_t name_token = namedDeclarationToken(file_state, node_index);
        const std::string name = spelling(file_state, name_token);
        if (name == "init") {
          report(PackageModelIssueKind::InvalidDeclaration,
                 tokenSpan(file_state, name_token),
                 "init must be declared as a function");
        }
        const auto declared = syntax_declaration_objects_.find(
            nodeKey(file_state.tokens->file(), node_index));
        const ObjectID object = declared == syntax_declaration_objects_.end()
                                    ? ObjectID{}
                                    : ObjectID{declared->second};
        SemanticObject *declaration = model_.scopeGraph().object(object);
        if (declaration == nullptr || declaration->kind != ObjectKind::TypeName) {
          continue;
        }
        bool alias = false;
        for (std::uint32_t token = name_token + 1U;
             token < node(file_state, node_index).tokenEnd(); ++token) {
          alias = alias ||
                  file_state.tokens->tokens()[token].kind() == TokenKind::Assign;
        }
        if (alias && file_state.language_minor < 9U) {
          report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
                 "type alias requires go1.9 or later", object);
        }
        const SemanticType *declared_type = types.type(declaration->type);
        if ((alias && declaration->type != types.invalidType()) ||
            (!alias && declared_type != nullptr && declared_type->complete)) {
          continue;
        }
        TypeEnvironment environment;
        std::vector<TypeParameterDecl> parameters;
        if (const auto parameter_list = firstChild(file_state, node_index,
                                                   SyntaxKind::TypeParameters)) {
          static_cast<void>(parameter_list);
          environment = declaration_type_environments_[object.value()];
          const GenericType &generic = generic_types_.at(object.value());
          for (std::size_t index = 0; index < generic.parameters.size(); ++index) {
            parameters.push_back(
                TypeParameterDecl{generic.parameters[index], generic.constraints[index]});
          }
        }
        const auto type_node = firstChild(file_state, node_index, SyntaxKind::Type);
        if (!type_node) {
          declaration->type = types.invalidType();
          report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
                 "type declaration has no type expression", object);
          continue;
        }
        const TypeID underlying = resolveType(file_state, *type_node, &environment);
        if (underlying == types.invalidType()) {
          continue;
        }
        if (alias) {
          if (!parameters.empty()) {
            report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
                   "generic type aliases require the experiment flag and are unavailable",
                   object);
            declaration->type = types.invalidType();
          } else {
            const bool constraint_alias = isConstraintOnlyType(underlying);
            declaration->type = types.alias(model_.key().packagePath(), name, underlying);
            if (constraint_alias) {
              constraint_only_types_.insert(declaration->type.value());
            }
            progress = true;
          }
        } else {
          auto completed = types.setNamedUnderlying(declaration->type, underlying);
          if (!completed) {
            report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
                   completed.error().message, object);
          } else {
            progress = true;
          }
          if (!parameters.empty()) {
            generic_types_[object.value()].underlying = underlying;
          }
        }
        if (firstChild(file_state, *type_node, SyntaxKind::InterfaceType)) {
          TypeSet constraint = resolveConstraint(file_state, node_index, environment);
          if (constraint.comparable || !constraint.all_types) {
            constraint_only_types_.insert(declaration->type.value());
          }
          named_constraints_[object.value()] = std::move(constraint);
        }
      }
    }
    if (!progress) {
      break;
    }
  }
  const std::vector<GenericTypeInstanceRecord> pending_instances =
      generic_type_instance_records_;
  for (const GenericTypeInstanceRecord &instance : pending_instances) {
    SemanticType *instance_type = types.type(instance.instance);
    if (instance_type == nullptr || instance_type->complete) {
      continue;
    }
    const auto generic = generic_types_.find(instance.origin.value());
    if (generic == generic_types_.end() || generic->second.underlying == types.invalidType()) {
      continue;
    }
    std::unordered_map<std::uint32_t, TypeID> memo;
    const TypeID underlying =
        substituteType(generic->second.underlying, instance.substitutions, memo);
    auto completed = types.setNamedUnderlying(instance.instance, underlying);
    if (!completed) {
      report(PackageModelIssueKind::InvalidType, {}, completed.error().message);
      continue;
    }
    // Methods are completed after every declaration signature is known. A
    // selector also calls this helper for instances created while checking a
    // method signature or body.
  }
  for (FileState &file_state : files_) {
    for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size();
         ++node_index) {
      if (node(file_state, node_index).kind() != SyntaxKind::TypeSpec) {
        continue;
      }
      const auto declared = syntax_declaration_objects_.find(
          nodeKey(file_state.tokens->file(), node_index));
      SemanticObject *object =
          declared == syntax_declaration_objects_.end()
              ? nullptr
              : model_.scopeGraph().object(ObjectID{declared->second});
      if (object == nullptr) {
        continue;
      }
      if (!object->type.isValid() || object->type == types.invalidType()) {
        report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
               "invalid recursive or unresolved type declaration", object->id);
        continue;
      }
      if (auto checked = types.validateNamedRecursion(object->type); !checked) {
        report(PackageModelIssueKind::InvalidType, span(file_state, node_index),
               checked.error().message, object->id);
      }
    }
  }

  if (std::any_of(files_.begin(), files_.end(),
                  [](const FileState &file_state) {
                    return file_state.legacy_aliases;
                  })) {
    for (const SemanticObject &object : model_.scopeGraph().objects()) {
      const SemanticType *alias = types.type(object.type);
      if (object.kind != ObjectKind::TypeName || alias == nullptr ||
          alias->kind != TypeKind::Alias) {
        continue;
      }
      const TypeID target = types.unalias(object.type);
      const auto instance = std::find_if(
          generic_type_instance_records_.begin(), generic_type_instance_records_.end(),
          [target](const GenericTypeInstanceRecord &record) {
            return record.instance == target;
          });
      if (instance == generic_type_instance_records_.end()) {
        continue;
      }
      std::unordered_set<std::uint32_t> active;
      std::function<bool(TypeID)> reaches_target = [&](TypeID candidate) {
        candidate = types.unalias(candidate);
        if (candidate == target) {
          return true;
        }
        if (!active.insert(candidate.value()).second) {
          return false;
        }
        const SemanticType *semantic = types.type(candidate);
        bool reaches = false;
        if (semantic != nullptr) {
          switch (semantic->kind) {
          case TypeKind::Named:
          case TypeKind::TypeParameter:
            reaches = semantic->complete && reaches_target(semantic->underlying);
            for (const Method &method : semantic->methods) {
              reaches = reaches || reaches_target(method.signature);
            }
            break;
          case TypeKind::Pointer:
          case TypeKind::Array:
          case TypeKind::Slice:
          case TypeKind::Channel:
            reaches = reaches_target(semantic->element);
            break;
          case TypeKind::Map:
            reaches = reaches_target(semantic->key) ||
                      reaches_target(semantic->element);
            break;
          case TypeKind::Struct:
            for (const StructField &field : semantic->fields) {
              reaches = reaches || reaches_target(field.type);
            }
            break;
          case TypeKind::Tuple:
          case TypeKind::Signature:
            for (const TypeID element : semantic->elements) {
              reaches = reaches || reaches_target(element);
            }
            break;
          case TypeKind::Interface:
            for (const Method &method : semantic->methods) {
              reaches = reaches || reaches_target(method.signature);
            }
            break;
          case TypeKind::Invalid:
          case TypeKind::Basic:
          case TypeKind::Alias:
            break;
          }
        }
        active.erase(candidate.value());
        return reaches;
      };
      bool invalid = false;
      for (const auto &[parameter, argument] : instance->substitutions) {
        static_cast<void>(parameter);
        invalid = invalid || reaches_target(argument);
      }
      if (invalid) {
        report(PackageModelIssueKind::InvalidType, object.declaration,
               "invalid use of type alias " + object.name + " in recursive type",
               object.id);
      }
    }
  }
}

void SourceChecker::completeFunctionSignatures() {
  TypeContext &types = model_.typeContext();
  std::unordered_set<std::uint64_t> predeclared_methods;
  std::unordered_set<std::uint64_t> rejected_predeclared_methods;
  const TypeID placeholder_method_signature = types.signature({}, {});
  for (FileState &file_state : files_) {
    for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size();
         ++node_index) {
      if (node(file_state, node_index).kind() != SyntaxKind::MethodDecl) {
        continue;
      }
      const auto receiver = firstChild(file_state, node_index, SyntaxKind::Receiver);
      const auto receiver_type =
          receiver ? firstDescendant(file_state, *receiver, SyntaxKind::Type) : std::nullopt;
      if (!receiver_type) {
        continue;
      }
      bool pointer_receiver = false;
      std::optional<std::uint32_t> base_token;
      for (std::uint32_t token = node(file_state, *receiver_type).firstToken();
           token < node(file_state, *receiver_type).tokenEnd(); ++token) {
        pointer_receiver = pointer_receiver ||
                           file_state.tokens->tokens()[token].kind() == TokenKind::Star;
        if (!base_token &&
            file_state.tokens->tokens()[token].kind() == TokenKind::Identifier) {
          base_token = token;
        }
      }
      if (!base_token) {
        continue;
      }
      const ObjectID receiver_object = model_.scopeGraph().lookupLocal(
          model_.scopeGraph().packageScope(), spelling(file_state, *base_token));
      const SemanticObject *receiver_declaration =
          model_.scopeGraph().object(receiver_object);
      if (receiver_declaration == nullptr ||
          receiver_declaration->kind != ObjectKind::TypeName) {
        continue;
      }
      const std::string method_name = spelling(
          file_state, namedDeclarationToken(file_state, node_index));
      const std::uint64_t key = nodeKey(file_state.tokens->file(), node_index);
      auto added = types.addMethod(
          receiver_declaration->type,
          Method{method_name, placeholder_method_signature, pointer_receiver,
                 model_.key().packagePath()});
      if (added) {
        predeclared_methods.insert(key);
      } else {
        rejected_predeclared_methods.insert(key);
        report(PackageModelIssueKind::InvalidDeclaration,
               span(file_state, node_index), added.error().message);
      }
    }
  }
  for (FileState &file_state : files_) {
    for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size(); ++node_index) {
      const SyntaxKind kind = node(file_state, node_index).kind();
      if (kind != SyntaxKind::FuncDecl && kind != SyntaxKind::MethodDecl &&
          kind != SyntaxKind::FunctionLiteralExpr) {
        continue;
      }
      const std::uint32_t name_token = namedDeclarationToken(file_state, node_index);
      const std::string name = kind == SyntaxKind::FunctionLiteralExpr
                                   ? std::string{"<literal>"}
                                   : spelling(file_state, name_token);
      TypeEnvironment environment;
      TypeID method_receiver = types.invalidType();
      TypeID receiver_variable_type = types.invalidType();
      ObjectID method_receiver_object;
      bool pointer_receiver = false;
      std::string receiver_name;
      if (kind == SyntaxKind::FunctionLiteralExpr) {
        for (std::uint32_t parent = node(file_state, node_index).parentIndex();
             parent != UINT32_MAX;) {
          const auto inherited = function_type_environments_.find(
              nodeKey(file_state.tokens->file(), parent));
          if (inherited != function_type_environments_.end()) {
            environment = inherited->second;
            break;
          }
          parent = node(file_state, parent).parentIndex();
        }
      } else if (kind == SyntaxKind::MethodDecl) {
        const auto receiver = firstChild(file_state, node_index, SyntaxKind::Receiver);
        const auto receiver_list =
            receiver ? firstChild(file_state, *receiver, SyntaxKind::ParameterList) : std::nullopt;
        const auto receiver_parameter = receiver_list
                                            ? firstChild(file_state, *receiver_list,
                                                         SyntaxKind::ParameterDecl)
                                            : std::nullopt;
        const auto receiver_type = receiver_parameter
                                       ? firstChild(file_state, *receiver_parameter, SyntaxKind::Type)
                                       : std::nullopt;
        if (receiver_parameter && receiver_type &&
            node(file_state, *receiver_type).firstToken() >
                node(file_state, *receiver_parameter).firstToken()) {
          receiver_name =
              spelling(file_state, node(file_state, *receiver_parameter).firstToken());
        }
        std::uint32_t base_token = receiver_type
                                       ? node(file_state, *receiver_type).firstToken()
                                       : node(file_state, node_index).firstToken();
        if (receiver_type) {
          for (std::uint32_t token = node(file_state, *receiver_type).firstToken();
               token < node(file_state, *receiver_type).tokenEnd(); ++token) {
            pointer_receiver = pointer_receiver ||
                               file_state.tokens->tokens()[token].kind() == TokenKind::Star;
            if (file_state.tokens->tokens()[token].kind() == TokenKind::Identifier) {
              base_token = token;
              break;
            }
          }
        }
        const std::string base_name = spelling(file_state, base_token);
        const ObjectID receiver_object = model_.scopeGraph().lookupLocal(
            model_.scopeGraph().packageScope(), base_name);
        method_receiver_object = receiver_object;
        const SemanticObject *receiver_declaration =
            model_.scopeGraph().object(receiver_object);
        if (receiver_declaration != nullptr &&
            receiver_declaration->kind == ObjectKind::TypeName) {
          method_receiver = receiver_declaration->type;
          const auto generic = generic_types_.find(receiver_object.value());
          const auto arguments = receiver_type
                                     ? firstDescendant(file_state, *receiver_type,
                                                       SyntaxKind::TypeParameters)
                                     : std::nullopt;
          if (generic != generic_types_.end() && arguments) {
            const auto argument_nodes =
                childrenOfKind(file_state, *arguments, SyntaxKind::Type);
            if (argument_nodes.size() != generic->second.parameters.size()) {
              report(PackageModelIssueKind::InvalidDeclaration, span(file_state, node_index),
                     "generic method receiver must declare one parameter per base type parameter");
            }
            for (std::size_t index = 0;
                 index < argument_nodes.size() && index < generic->second.parameters.size();
                 ++index) {
              const std::uint32_t token = node(file_state, argument_nodes[index]).firstToken();
              const std::string parameter_name = spelling(file_state, token);
              environment.parameters[parameter_name] = generic->second.parameters[index];
              environment.constraints[parameter_name] = generic->second.constraints[index];
            }
          }
          receiver_variable_type =
              pointer_receiver ? types.pointerTo(method_receiver) : method_receiver;
        }
      }
      std::vector<TypeParameterDecl> type_parameters;
      if (const auto type_parameter_list = firstChild(file_state, node_index,
                                                      SyntaxKind::TypeParameters)) {
        auto resolved =
            resolveTypeParameters(file_state, *type_parameter_list, std::move(environment));
        environment = std::move(resolved.first);
        type_parameters = std::move(resolved.second);
      }
      function_type_environments_[nodeKey(file_state.tokens->file(), node_index)] = environment;
      if (kind == SyntaxKind::FuncDecl && !type_parameters.empty()) {
        const ObjectID object = model_.scopeGraph().lookupLocal(
            model_.scopeGraph().packageScope(), name);
        if (object.isValid()) {
          // Make the generic origin and its explicit type-parameter prefix
          // available while resolving its own signature.  Array lengths may
          // legally contain unsafe.Sizeof(F[int]), so waiting until the full
          // signature is complete would misparse F[int] as ordinary indexing.
          GenericFunction provisional;
          provisional.origin = object;
          provisional.type_parameters = type_parameters;
          generic_functions_[object.value()] = std::move(provisional);
        }
      }
      std::vector<std::string> parameter_names;
      std::vector<std::string> result_names;
      const TypeID signature = resolveSignature(file_state, node_index, &environment,
                                                &parameter_names, &result_names);
      function_signatures_[nodeKey(file_state.tokens->file(), node_index)] = signature;
      function_has_named_results_[nodeKey(file_state.tokens->file(), node_index)] =
          std::any_of(result_names.begin(), result_names.end(),
                      [](const std::string &result) { return !result.empty() && result != "_"; });
      if (kind == SyntaxKind::FuncDecl) {
        const ObjectID object = model_.scopeGraph().lookupLocal(model_.scopeGraph().packageScope(),
                                                                 name);
        SemanticObject *declaration = model_.scopeGraph().object(object);
        if (declaration != nullptr) {
          declaration->type = signature;
          syntax_declaration_objects_[nodeKey(file_state.tokens->file(), node_index)] =
              object.value();
          declaration_type_environments_[object.value()] = environment;
          if (!type_parameters.empty()) {
            const SemanticType *signature_type = types.type(signature);
            const std::size_t parameter_count =
                signature_type == nullptr ? 0 : signature_type->elements.size() -
                                                     signature_type->result_count;
            GenericFunction generic;
            generic.origin = object;
            generic.type_parameters = type_parameters;
            generic.variadic = signature_type != nullptr && signature_type->variadic;
            if (signature_type != nullptr) {
              generic.parameters.assign(signature_type->elements.begin(),
                                        signature_type->elements.begin() + parameter_count);
              generic.results.assign(signature_type->elements.begin() + parameter_count,
                                     signature_type->elements.end());
            }
            model_.recordGenericFunction(object, generic);
            generic_functions_[object.value()] = std::move(generic);
          }
        }
      } else if (kind == SyntaxKind::MethodDecl) {
        SemanticType *written = types.type(types.unalias(method_receiver));
        if (written == nullptr || written->kind != TypeKind::Named ||
            written->package_path != model_.key().packagePath()) {
          report(PackageModelIssueKind::InvalidDeclaration, span(file_state, node_index),
                 "method receiver must be a non-pointer or pointer to a local defined type");
        } else {
          const std::uint64_t method_node_key =
              nodeKey(file_state.tokens->file(), node_index);
          bool installed = false;
          if (predeclared_methods.count(method_node_key) != 0U) {
            const auto placeholder = std::find_if(
                written->methods.begin(), written->methods.end(),
                [&](const Method &method) {
                  return method.name == name &&
                         (isExportedIdentifier(name) ||
                          method.package_path == model_.key().packagePath());
                });
            if (placeholder != written->methods.end()) {
              placeholder->signature = signature;
              placeholder->pointer_receiver = pointer_receiver;
              installed = true;
            }
          } else if (rejected_predeclared_methods.count(method_node_key) == 0U) {
            auto added = types.addMethod(
                method_receiver,
                Method{name, signature, pointer_receiver, model_.key().packagePath()});
            if (!added) {
              report(PackageModelIssueKind::InvalidDeclaration,
                     span(file_state, node_index), added.error().message);
            } else {
              installed = true;
            }
          }
          if (installed) {
            const std::vector<GenericTypeInstanceRecord> method_instances =
                generic_type_instance_records_;
            for (const GenericTypeInstanceRecord &instance : method_instances) {
              if (instance.origin != method_receiver_object) {
                continue;
              }
              std::unordered_map<std::uint32_t, TypeID> memo;
              const TypeID instance_signature =
                  substituteType(signature, instance.substitutions, memo);
              SemanticType *instance_type = types.type(instance.instance);
              const auto existing =
                  instance_type == nullptr
                      ? std::vector<Method>::iterator{}
                      : std::find_if(instance_type->methods.begin(),
                                     instance_type->methods.end(),
                                     [&](const Method &method) {
                                       return method.name == name &&
                                              (isExportedIdentifier(name) ||
                                               method.package_path ==
                                                   model_.key().packagePath());
                                     });
              if (instance_type != nullptr && existing != instance_type->methods.end()) {
                existing->signature = instance_signature;
                existing->pointer_receiver = pointer_receiver;
              } else {
                auto propagated = types.addMethod(
                    instance.instance,
                    Method{name, instance_signature, pointer_receiver,
                           model_.key().packagePath()});
                if (!propagated) {
                  report(PackageModelIssueKind::InvalidDeclaration,
                         span(file_state, node_index), propagated.error().message);
                }
              }
            }
          }
        }
      }

      ObjectID dependency_node;
      if (kind == SyntaxKind::FuncDecl) {
        dependency_node = model_.scopeGraph().lookupLocal(
            model_.scopeGraph().packageScope(), name);
      }
      if (!dependency_node.isValid()) {
        dependency_node = ObjectID{next_synthetic_dependency_++};
      }
      function_dependency_nodes_[nodeKey(file_state.tokens->file(), node_index)] =
          dependency_node;
      initialization_nodes_.push_back(
          InitializationNode{dependency_node, 0, 0, false, true});
      if (kind == SyntaxKind::MethodDecl && method_receiver.isValid() &&
          method_receiver != types.invalidType()) {
        method_dependency_nodes_[methodDependencyKey(method_receiver, name)] =
            dependency_node;
      }

      const SemanticType *signature_type = types.type(signature);
      if (signature_type == nullptr || signature_type->kind != TypeKind::Signature) {
        continue;
      }
      const auto body = firstChild(file_state, node_index, SyntaxKind::BlockStmt);
      if (kind == SyntaxKind::FuncDecl && name == "init" && !body) {
        report(PackageModelIssueKind::InvalidDeclaration,
               span(file_state, node_index), "func init must have a body");
      }
      const ScopeID body_scope = body ? scopeAt(file_state, *body) : ScopeID{};
      if (!receiver_name.empty() && body_scope.isValid()) {
        const ObjectID receiver = model_.scopeGraph().lookupLocal(body_scope, receiver_name);
        if (SemanticObject *object = model_.scopeGraph().object(receiver)) {
          object->type = receiver_variable_type;
          parameter_objects_.insert(receiver.value());
        }
      }
      const std::size_t parameter_count = signature_type->elements.size() -
                                          signature_type->result_count;
      for (std::size_t index = 0; index < parameter_names.size() && index < parameter_count;
           ++index) {
        if (parameter_names[index].empty() || parameter_names[index] == "_" ||
            !body_scope.isValid()) {
          continue;
        }
        const ObjectID parameter =
            model_.scopeGraph().lookupLocal(body_scope, parameter_names[index]);
        if (SemanticObject *object = model_.scopeGraph().object(parameter)) {
          object->type = signature_type->elements[index];
          parameter_objects_.insert(parameter.value());
        }
      }
      for (std::size_t index = 0; index < result_names.size(); ++index) {
        if (result_names[index].empty() || result_names[index] == "_" ||
            !body_scope.isValid()) {
          continue;
        }
        const ObjectID result = model_.scopeGraph().lookupLocal(body_scope, result_names[index]);
        if (SemanticObject *object = model_.scopeGraph().object(result)) {
          object->type = signature_type->elements[parameter_count + index];
          parameter_objects_.insert(result.value());
        }
      }
    }
  }
}

std::vector<Operand> SourceChecker::evaluateList(FileState &file_state, std::uint32_t list,
                                                 ScopeID scope, std::uint64_t iota,
                                                 bool record) {
  std::vector<Operand> result;
  for (const std::uint32_t expression : childrenOfKind(file_state, list, SyntaxKind::Expression)) {
    result.push_back(evaluate(file_state, expression, scope, iota, record).operand);
  }
  return result;
}

EvalValue SourceChecker::evaluate(FileState &file_state, std::uint32_t node_index, ScopeID scope,
                                  std::uint64_t iota, bool record, bool type_switch_guard) {
  TypeContext &types = model_.typeContext();
  const parse::SyntaxNode &syntax = node(file_state, node_index);
  auto finish = [&](EvalValue value) {
    if (record && syntax.kind() == SyntaxKind::Expression) {
      value.operand.expression =
          model_.recordExpression(file_state.tokens->file(), node_index, value.operand);
    }
    return value;
  };
  auto fail = [&](PackageModelIssueKind kind, SourceSpan source, std::string message) {
    report(kind, source, std::move(message));
    return EvalValue{invalidOperand(), {}, {}};
  };

  if (syntax.kind() == SyntaxKind::IdentifierExpr) {
    const std::uint32_t token = syntax.firstToken();
    const std::string name = spelling(file_state, token);
    if (name == "clear" && file_state.language_minor < 21U) {
      return finish(fail(PackageModelIssueKind::InvalidExpression,
                         tokenSpan(file_state, token),
                         "clear requires go1.21 or later"));
    }
    if (name == "_") {
      return finish(EvalValue{Operand{OperandMode::Variable, types.invalidType(), {}, {}, {}, true,
                                      false, false},
                              {}, {}});
    }
    if (name == "iota") {
      if (iota == UINT64_MAX) {
        return finish(fail(PackageModelIssueKind::InvalidExpression,
                           tokenSpan(file_state, token),
                           "iota may only be used in a constant declaration"));
      }
      return finish(EvalValue{Operand{OperandMode::Constant,
                                      types.basic(BasicKind::UntypedInt), iotaConstant(iota), {},
                                      {}, false, false, false},
                              {}, {}});
    }
    if (TypeEnvironment *environment = typeEnvironmentAt(file_state, node_index)) {
      const auto parameter = environment->parameters.find(name);
      if (parameter != environment->parameters.end()) {
        return finish(EvalValue{Operand{OperandMode::Type, parameter->second, {}, {}, {}, false,
                                        false, false},
                                {}, {}});
      }
    }
    ObjectID object = model_.scopeGraph().lookup(
        scope, name, tokenSpan(file_state, token).begin().offset());
    if (!object.isValid() && options_.go_types_test_environment &&
        (name == "assert" || name == "trace")) {
      object = goTypesTestImportObject("<go/types-test>", name);
    }
    if (!object.isValid()) {
      ImportedSemanticObject imported = lookupImported(file_state.tokens->file(), {}, name,
                                                        tokenSpan(file_state, token));
      if (imported.package != nullptr) {
        const SemanticObject *declaration = imported.package->scopeGraph().object(imported.object);
        if (declaration == nullptr) {
          return finish(EvalValue{invalidOperand(), {}, {}});
        }
        std::unordered_map<std::uint32_t, TypeID> memo;
        const TypeID imported_type = importType(*imported.package, declaration->type, memo);
        Operand operand;
        operand.type = imported_type;
        operand.object = imported.object;
        switch (declaration->kind) {
        case ObjectKind::Constant:
          operand.mode = OperandMode::Constant;
          if (const ConstantValue *constant = imported.package->constant(imported.object)) {
            operand.constant = *constant;
          }
          break;
        case ObjectKind::TypeName:
          operand.mode = OperandMode::Type;
          break;
        case ObjectKind::Variable:
          operand.mode = OperandMode::Variable;
          operand.addressable = true;
          break;
        case ObjectKind::Function:
          operand.mode = go_types_test_builtins_.count(imported.object.value()) != 0U
                             ? OperandMode::Builtin
                             : OperandMode::Value;
          break;
        default:
          operand.mode = OperandMode::Invalid;
          break;
        }
        const auto builtin = importedBuiltin(imported.package->key().packagePath(), name);
        if (builtin && declaration->kind == ObjectKind::Function) {
          operand.mode = OperandMode::Builtin;
        }
        return finish(EvalValue{std::move(operand), imported.object, {}, {}, builtin});
      }
      return finish(EvalValue{invalidOperand(), {}, {}});
    }
    SemanticObject *declaration = model_.scopeGraph().object(object);
    if (declaration == nullptr) {
      return finish(EvalValue{invalidOperand(), {}, {}});
    }
    declaration->used = true;
    for (const ObjectID initializer : active_initializers_) {
      if (declaration->parent_scope == model_.scopeGraph().packageScope()) {
        initialization_dependencies_.emplace_back(initializer, object);
      }
    }
    if (active_function_dependency_.isValid() &&
        declaration->parent_scope == model_.scopeGraph().packageScope() &&
        active_function_dependency_ != object &&
        (declaration->kind == ObjectKind::Variable ||
         declaration->kind == ObjectKind::Function)) {
      initialization_dependencies_.emplace_back(active_function_dependency_, object);
    }
    Operand operand;
    operand.type = declaration->type.isValid() ? declaration->type : types.invalidType();
    operand.object = object;
    switch (declaration->kind) {
    case ObjectKind::Constant:
      operand.mode = OperandMode::Constant;
      if (name == "true" || name == "false") {
        operand.constant = ConstantValue::booleanValue(name == "true");
      } else {
        if (model_.constant(object) == nullptr) {
          static_cast<void>(ensureConstant(object));
          declaration = model_.scopeGraph().object(object);
          operand.type = declaration == nullptr ? types.invalidType() : declaration->type;
        }
        if (const ConstantValue *constant = model_.constant(object)) {
          operand.constant = *constant;
        }
      }
      break;
    case ObjectKind::TypeName:
      operand.mode = OperandMode::Type;
      break;
    case ObjectKind::Variable:
      operand.mode = OperandMode::Variable;
      operand.addressable = true;
      break;
    case ObjectKind::Function:
      operand.mode = OperandMode::Value;
      break;
    case ObjectKind::Builtin:
      operand.mode = OperandMode::Builtin;
      break;
    case ObjectKind::Nil:
      operand.mode = OperandMode::Nil;
      operand.constant = ConstantValue::nil();
      break;
    case ObjectKind::PackageName:
      return finish(EvalValue{invalidOperand(), object, name});
    case ObjectKind::Invalid:
    case ObjectKind::Field:
    case ObjectKind::Label:
      operand.mode = OperandMode::Invalid;
      break;
    }
    return finish(EvalValue{std::move(operand), object, {}});
  }

  if (syntax.kind() == SyntaxKind::BasicLiteralExpr) {
    const std::uint32_t token = syntax.firstToken();
    const std::string_view normalized = file_state.tokens->normalizedValue(token);
    Operand operand;
    operand.mode = OperandMode::Constant;
    switch (file_state.tokens->tokens()[token].kind()) {
    case TokenKind::IntegerLiteral:
      operand.type = types.basic(BasicKind::UntypedInt);
      operand.constant = ConstantValue::integer(normalized);
      if (operand.constant.isValid() &&
          !representable(operand.constant, operand.type, types)) {
        operand.constant = {};
      }
      break;
    case TokenKind::FloatLiteral:
      operand.type = types.basic(BasicKind::UntypedFloat);
      operand.constant = ConstantValue::floating(normalized);
      break;
    case TokenKind::ImaginaryLiteral:
      operand.type = types.basic(BasicKind::UntypedComplex);
      operand.constant = ConstantValue::imaginary(normalized);
      break;
    case TokenKind::RuneLiteral:
      operand.type = types.basic(BasicKind::UntypedRune);
      operand.constant = ConstantValue::rune(normalized);
      break;
    case TokenKind::StringLiteral:
      operand.type = types.basic(BasicKind::UntypedString);
      operand.constant = ConstantValue::string(std::string(normalized));
      break;
    default:
      operand = invalidOperand();
      break;
    }
    if (operand.mode == OperandMode::Constant && !operand.constant.isValid()) {
      return finish(fail(PackageModelIssueKind::InvalidExpression, tokenSpan(file_state, token),
                         "literal cannot be represented by the exact constant engine"));
    }
    if (file_state.language_minor < 13U) {
      const std::string raw = spelling(file_state, token);
      const bool new_integer_form =
          raw.find('_') != std::string::npos || raw.rfind("0b", 0) == 0 ||
          raw.rfind("0B", 0) == 0 || raw.rfind("0o", 0) == 0 ||
          raw.rfind("0O", 0) == 0 || raw.find_first_of("pP") != std::string::npos;
      if (new_integer_form) {
        return finish(fail(PackageModelIssueKind::InvalidExpression,
                           tokenSpan(file_state, token),
                           "numeric literal form requires go1.13 or later"));
      }
    }
    return finish(EvalValue{std::move(operand), {}, {}});
  }

  if (syntax.kind() == SyntaxKind::Type) {
    return finish(EvalValue{Operand{OperandMode::Type, resolveType(file_state, node_index), {}, {},
                                    {}, false, false, false},
                            {}, {}});
  }

  if (syntax.kind() == SyntaxKind::ParenExpr) {
    const auto expression = firstChild(file_state, node_index, SyntaxKind::Expression);
    return finish(expression ? evaluate(file_state, *expression, scope, iota, record)
                             : EvalValue{invalidOperand(), {}, {}});
  }

  if (syntax.kind() == SyntaxKind::FunctionLiteralExpr) {
    const auto dependency = function_dependency_nodes_.find(
        nodeKey(file_state.tokens->file(), node_index));
    if (dependency != function_dependency_nodes_.end()) {
      for (const ObjectID initializer : active_initializers_) {
        initialization_dependencies_.emplace_back(initializer, dependency->second);
      }
      if (active_function_dependency_.isValid()) {
        initialization_dependencies_.emplace_back(active_function_dependency_,
                                                  dependency->second);
      }
    }
    TypeEnvironment environment;
    const TypeID signature =
        resolveSignature(file_state, node_index, &environment, nullptr, nullptr);
    auto checked = checkFunctionLiteral(signature, types);
    if (!checked) {
      return finish(fail(PackageModelIssueKind::InvalidExpression, span(file_state, node_index),
                         checked.error().message));
    }
    return finish(EvalValue{std::move(checked).value(), {}, {}});
  }

  auto evaluate_container = [&]() -> EvalValue {
    EvalValue current{invalidOperand(), {}, {}};
    bool has_current = false;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> deferred_ranges;
    for (const std::uint32_t child : children(file_state, node_index)) {
      const SyntaxKind child_kind = node(file_state, child).kind();
      if (child_kind == SyntaxKind::IndexExpr || child_kind == SyntaxKind::SliceExpr) {
        deferred_ranges.emplace_back(node(file_state, child).firstToken(),
                                     node(file_state, child).tokenEnd());
      }
    }
    const auto deferred_argument = [&](std::uint32_t child) {
      if (node(file_state, child).kind() != SyntaxKind::Expression &&
          node(file_state, child).kind() != SyntaxKind::Type) {
        return false;
      }
      for (const auto [begin, end] : deferred_ranges) {
        if (node(file_state, child).firstToken() > begin &&
            node(file_state, child).tokenEnd() < end) {
          return true;
        }
      }
      return false;
    };

    for (const std::uint32_t child : children(file_state, node_index)) {
      const SyntaxKind kind = node(file_state, child).kind();
      if (deferred_argument(child)) {
        continue;
      }
      if (kind == SyntaxKind::BinaryExpr) {
        EvalValue right = evaluate(file_state, child, scope, iota, record);
        if (!has_current) {
          current = std::move(right);
          has_current = true;
          continue;
        }
        const TokenKind operation =
            file_state.tokens->tokens()[node(file_state, child).firstToken()].kind();
        const TypeID original_left_type = current.operand.type;
        const bool same_type_parameter =
            types.identical(current.operand.type, right.operand.type) &&
            types.type(types.unalias(current.operand.type)) != nullptr &&
            types.type(types.unalias(current.operand.type))->kind == TypeKind::TypeParameter;
        bool supported_parameter_operation = false;
        if (same_type_parameter) {
          if (operation == TokenKind::Plus || operation == TokenKind::Minus ||
              operation == TokenKind::Star || operation == TokenKind::Slash) {
            supported_parameter_operation = typeParameterSupports(
                original_left_type, [&](TypeID term) { return types.isNumeric(term); });
          } else if (operation == TokenKind::Percent || operation == TokenKind::Ampersand ||
                     operation == TokenKind::Pipe || operation == TokenKind::Caret ||
                     operation == TokenKind::AndNot || operation == TokenKind::ShiftLeft ||
                     operation == TokenKind::ShiftRight) {
            supported_parameter_operation = typeParameterSupports(
                original_left_type, [&](TypeID term) { return types.isInteger(term); });
          }
        }
        if (supported_parameter_operation) {
          current = EvalValue{Operand{OperandMode::Value, original_left_type}, {}, {}};
          continue;
        }
        bool nested_shift = false;
        for (std::uint32_t token = node(file_state, child).firstToken();
             token < node(file_state, child).tokenEnd(); ++token) {
          nested_shift = nested_shift ||
                         file_state.tokens->tokens()[token].kind() ==
                             TokenKind::ShiftLeft ||
                         file_state.tokens->tokens()[token].kind() ==
                             TokenKind::ShiftRight;
        }
        if (operation != TokenKind::ShiftLeft &&
            operation != TokenKind::ShiftRight && nested_shift &&
            types.isUntyped(current.operand.type) &&
            !types.isInteger(current.operand.type)) {
          current = fail(PackageModelIssueKind::InvalidExpression,
                         span(file_state, child),
                         "shifted operand must be integer in its expression context");
          continue;
        }
        auto checked = checkBinary(operation,
                                   std::move(current.operand), std::move(right.operand), types);
        if (!checked) {
          current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                         checked.error().message);
        } else {
          current = EvalValue{std::move(checked).value(), {}, {}};
        }
        continue;
      }
      if (kind == SyntaxKind::SelectorExpr) {
        const std::string name = spelling(file_state, node(file_state, child).firstToken());
        if (!current.package_qualifier.empty()) {
          const ImportedSemanticObject imported = lookupImported(
              file_state.tokens->file(), current.package_qualifier, name, span(file_state, child));
          current = EvalValue{invalidOperand(), {}, {}};
          if (imported.package != nullptr) {
            const SemanticObject *declaration = imported.package->scopeGraph().object(imported.object);
            if (declaration != nullptr) {
              std::unordered_map<std::uint32_t, TypeID> memo;
              current.operand.type = importType(*imported.package, declaration->type, memo);
              current.operand.object = imported.object;
              current.object = imported.object;
              if (declaration->kind == ObjectKind::TypeName) {
                current.operand.mode = OperandMode::Type;
              } else if (declaration->kind == ObjectKind::Constant) {
                current.operand.mode = OperandMode::Constant;
                if (const ConstantValue *constant = imported.package->constant(imported.object)) {
                  current.operand.constant = *constant;
                }
                // Preserve the exact imported constant at the selector node.
                // Executable HIR must not recover this value from an import
                // name or from a wider enclosing constant expression.
                static_cast<void>(model_.recordExpression(file_state.tokens->file(), child,
                                                          current.operand));
              } else if (declaration->kind == ObjectKind::Variable) {
                current.operand.mode = OperandMode::Variable;
                current.operand.addressable = true;
              } else if (declaration->kind == ObjectKind::Function) {
                current.builtin = importedBuiltin(
                    imported.package->key().packagePath(), name);
                current.operand.mode = current.builtin ||
                                               go_types_test_builtins_.count(
                                                   imported.object.value()) != 0U
                                           ? OperandMode::Builtin
                                           : OperandMode::Value;
                if (current.builtin) {
                  // Preserve the resolved builtin identity at the selector node.
                  // Executable HIR may consume this checked fact, but must not
                  // rediscover an unsafe intrinsic from source spelling alone.
                  static_cast<void>(model_.recordExpression(
                      file_state.tokens->file(), child, current.operand));
                }
              }
            }
          }
        } else {
          ensureGenericInstanceMethods(current.operand.type);
          const TypeID selected_receiver = current.operand.type;
          auto selection = lookupFieldOrMethod(current.operand.type, name,
                                               current.operand.addressable,
                                               current.operand.mode == OperandMode::Type, types,
                                               model_.key().packagePath());
          if (!selection) {
            current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                           selection.error().message);
          } else {
            model_.recordSelection(file_state.tokens->file(), child, selection.value());
            if (selection.value().kind == SelectionKind::MethodValue ||
                selection.value().kind == SelectionKind::MethodExpression) {
              TypeID dependency_receiver = selected_receiver;
              for (std::size_t path_index = 0;
                   path_index + 1U < selection.value().index_path.size();
                   ++path_index) {
                const SemanticType *container =
                    types.type(types.underlying(dependency_receiver));
                const std::uint32_t field_index =
                    selection.value().index_path[path_index];
                if (container == nullptr || container->kind != TypeKind::Struct ||
                    field_index >= container->fields.size()) {
                  break;
                }
                dependency_receiver = container->fields[field_index].type;
              }
              const auto dependency = method_dependency_nodes_.find(
                  methodDependencyKey(dependency_receiver, name));
              if (dependency != method_dependency_nodes_.end()) {
                for (const ObjectID initializer : active_initializers_) {
                  initialization_dependencies_.emplace_back(initializer,
                                                            dependency->second);
                }
                if (active_function_dependency_.isValid()) {
                  initialization_dependencies_.emplace_back(
                      active_function_dependency_, dependency->second);
                }
              }
            }
            const bool field_addressable =
                selection.value().kind == SelectionKind::FieldValue &&
                (current.operand.addressable || selection.value().indirect);
            current.operand = Operand{field_addressable
                                         ? OperandMode::Variable
                                         : OperandMode::Value,
                                     selection.value().type,
                                     {},
                                     {},
                                     {},
                                     field_addressable,
                                     false,
                                     false};
            current.object = {};
          }
        }
        has_current = true;
        continue;
      }
      if (kind == SyntaxKind::CallExpr) {
        std::vector<Operand> arguments;
        if (const auto list = firstChild(file_state, child, SyntaxKind::ExpressionList)) {
          arguments = evaluateList(file_state, *list, scope, iota, record);
        }
        bool ellipsis = false;
        for (std::uint32_t token = node(file_state, child).firstToken();
             token < node(file_state, child).tokenEnd(); ++token) {
          ellipsis = ellipsis || file_state.tokens->tokens()[token].kind() == TokenKind::Ellipsis;
        }
        const auto contextualize_arguments = [&](TypeID signature_id) {
          const SemanticType *signature = types.type(types.underlying(signature_id));
          if (signature == nullptr || signature->kind != TypeKind::Signature) {
            return;
          }
          const std::size_t fixed_count =
              signature->variadic ? signature->elements.size() - signature->result_count - 1U
                                  : signature->elements.size() - signature->result_count;
          for (std::size_t index = 0; index < arguments.size(); ++index) {
            const std::size_t parameter_index = std::min(index, fixed_count);
            if (parameter_index >= signature->elements.size() - signature->result_count) {
              break;
            }
            TypeID destination = signature->elements[parameter_index];
            if (signature->variadic && !ellipsis && index >= fixed_count) {
              const SemanticType *slice = types.type(types.underlying(destination));
              if (slice != nullptr && slice->kind == TypeKind::Slice) {
                destination = slice->element;
              }
            }
            static_cast<void>(
                contextualizeGenericFunction(arguments[index], destination, span(file_state, child)));
          }
        };
        Result<Operand, CheckError> checked = Result<Operand, CheckError>::failure(
            CheckError{CheckErrorCode::InvalidCall, "invalid call target"});
        const auto generic = generic_functions_.find(current.object.value());
        const auto go_types_builtin =
            go_types_test_builtins_.find(current.object.value());
        if (current.builtin) {
          checked = checkGoTypesTestBuiltin(
              *current.builtin, ArrayRef<Operand>(arguments.data(), arguments.size()), ellipsis);
        } else if (go_types_builtin != go_types_test_builtins_.end()) {
          checked = checkGoTypesTestBuiltin(
              go_types_builtin->second,
              ArrayRef<Operand>(arguments.data(), arguments.size()), ellipsis);
        } else if (generic != generic_functions_.end()) {
          for (Operand &argument : arguments) {
            if (generic_functions_.count(argument.object.value()) != 0U) {
              static_cast<void>(contextualizeGenericFunction(
                  argument, TypeID{}, span(file_state, child), false));
            }
          }
          for (const TypeID argument : current.explicit_type_arguments) {
            ensureGenericInstanceMethods(argument);
          }
          for (const Operand &argument : arguments) {
            ensureGenericInstanceMethods(argument.type);
          }
          auto instance = generic_instances_.instantiate(
              generic->second,
              ArrayRef<TypeID>(current.explicit_type_arguments.data(),
                               current.explicit_type_arguments.size()),
              ArrayRef<Operand>(arguments.data(), arguments.size()), ellipsis,
              &type_parameter_constraints_,
              [this](TypeID original,
                     const std::unordered_map<std::uint32_t, TypeID> &substitutions) {
                return substituteGenericNamedType(original, substitutions);
              },
              [this](TypeID pattern, TypeID actual) {
                return matchGenericNamedTypes(pattern, actual);
              });
          if (!instance) {
            current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                           instance.error().message);
            has_current = true;
            continue;
          }
          model_.recordInstanceArguments(file_state.tokens->file(), child,
                                         instance.value().type_arguments);
          std::unordered_map<std::uint32_t, TypeID> substitutions;
          for (std::size_t index = 0;
               index < generic->second.type_parameters.size() &&
               index < instance.value().type_arguments.size(); ++index) {
            substitutions.emplace(generic->second.type_parameters[index].type.value(),
                                  instance.value().type_arguments[index]);
          }
          std::unordered_map<std::uint32_t, TypeID> memo;
          const TypeID signature =
              substituteType(instance.value().signature, substitutions, memo);
          contextualize_arguments(signature);
          checked = checkCall(signature,
                              ArrayRef<Operand>(arguments.data(), arguments.size()), ellipsis,
                              types);
        } else if (current.operand.mode == OperandMode::Type) {
          if (ellipsis || arguments.size() != 1U) {
            checked = Result<Operand, CheckError>::failure(
                CheckError{CheckErrorCode::ArityMismatch,
                           "conversion requires exactly one non-ellipsis argument"});
          } else {
            const auto constraint =
                type_parameter_constraints_.find(types.unalias(current.operand.type).value());
            if (constraint != type_parameter_constraints_.end() &&
                !constraint->second.all_types && !constraint->second.terms.empty()) {
              bool convertible_for_every_term = true;
              for (const TypeTerm &term : constraint->second.terms) {
                convertible_for_every_term =
                    convertible_for_every_term &&
                    (static_cast<bool>(convertOperand(arguments.front(), term.type, types)) ||
                     convertibleTo(arguments.front().type, term.type, types));
              }
              if (convertible_for_every_term) {
                Operand converted = arguments.front();
                converted.mode = OperandMode::Value;
                converted.type = current.operand.type;
                converted.constant = {};
                converted.addressable = false;
                converted.call_result = false;
                converted.statement_eligible = false;
                checked = Result<Operand, CheckError>::success(std::move(converted));
              } else {
                checked = Result<Operand, CheckError>::failure(CheckError{
                    CheckErrorCode::NotConvertible,
                    "source value is not convertible to every type in the type parameter set"});
              }
          } else {
            const SemanticType *source_type =
                types.type(types.underlying(arguments.front().type));
            const SemanticType *destination_type =
                types.type(types.underlying(current.operand.type));
            const bool slice_to_array =
                source_type != nullptr && source_type->kind == TypeKind::Slice &&
                destination_type != nullptr && destination_type->kind == TypeKind::Array;
            const bool slice_to_array_pointer =
                source_type != nullptr && source_type->kind == TypeKind::Slice &&
                destination_type != nullptr && destination_type->kind == TypeKind::Pointer &&
                types.type(types.underlying(destination_type->element)) != nullptr &&
                types.type(types.underlying(destination_type->element))->kind == TypeKind::Array;
            bool contains_shift = false;
            if (const auto list = firstChild(file_state, child, SyntaxKind::ExpressionList)) {
              for (std::uint32_t token = node(file_state, *list).firstToken();
                   token < node(file_state, *list).tokenEnd(); ++token) {
                contains_shift = contains_shift ||
                                 file_state.tokens->tokens()[token].kind() ==
                                     TokenKind::ShiftLeft ||
                                 file_state.tokens->tokens()[token].kind() ==
                                     TokenKind::ShiftRight;
              }
            }
            if (contains_shift && arguments.front().mode != OperandMode::Constant &&
                !types.isInteger(current.operand.type)) {
              checked = Result<Operand, CheckError>::failure(CheckError{
                  CheckErrorCode::InvalidOperand,
                  "shifted operand must be integer in the conversion context"});
            } else if ((slice_to_array && file_state.language_minor < 20U) ||
                (slice_to_array_pointer && file_state.language_minor < 17U)) {
              checked = Result<Operand, CheckError>::failure(CheckError{
                  CheckErrorCode::NotConvertible,
                  slice_to_array ? "conversion of slice to array requires go1.20 or later"
                                 : "conversion of slice to array pointer requires go1.17 or later"});
            } else {
            checked = convertOperand(arguments.front(), current.operand.type, types);
            }
          }
          }
        } else if (current.operand.mode == OperandMode::Builtin) {
          const SemanticObject *builtin = model_.scopeGraph().object(current.object);
          const auto builtin_kind =
              builtin == nullptr ? std::optional<BuiltinKind>{} : lookupBuiltin(builtin->name);
          const bool unsupported_type_parameter_builtin =
              builtin_kind &&
              (*builtin_kind == BuiltinKind::Real || *builtin_kind == BuiltinKind::Imag ||
               *builtin_kind == BuiltinKind::Complex) &&
              std::any_of(arguments.begin(), arguments.end(), [&](const Operand &argument) {
                const SemanticType *written = types.type(types.unalias(argument.type));
                return written != nullptr && written->kind == TypeKind::TypeParameter;
              });
          if (builtin_kind && *builtin_kind == BuiltinKind::Append && ellipsis &&
              arguments.size() == 2U) {
            const TypeID operation_type = byteSequenceOperationType(arguments[1].type);
            if (operation_type != types.invalidType()) {
              arguments[1].type = operation_type;
            }
          }
          checked = unsupported_type_parameter_builtin
                        ? Result<Operand, CheckError>::failure(CheckError{
                              CheckErrorCode::InvalidBuiltin,
                              "type parameter is not supported by real, imag, or complex"})
                        : builtin_kind
                        ? checkBuiltin(*builtin_kind,
                                       ArrayRef<Operand>(arguments.data(), arguments.size()), types,
                                       ellipsis)
                        : Result<Operand, CheckError>::failure(
                              CheckError{CheckErrorCode::InvalidBuiltin, "unknown builtin"});
        } else {
          contextualize_arguments(current.operand.type);
          checked = checkCall(current.operand.type,
                              ArrayRef<Operand>(arguments.data(), arguments.size()), ellipsis,
                              types);
        }
        if (!checked) {
          current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                         checked.error().message);
        } else {
          current = EvalValue{std::move(checked).value(), {}, {}};
        }
        has_current = true;
        continue;
      }
      if (kind == SyntaxKind::IndexExpr || kind == SyntaxKind::SliceExpr) {
        std::vector<std::pair<std::uint32_t, EvalValue>> indices;
        std::vector<TypeID> explicit_types;
        for (const std::uint32_t sibling : children(file_state, node_index)) {
          if (sibling == child || node(file_state, sibling).firstToken() <=
                                      node(file_state, child).firstToken() ||
              node(file_state, sibling).tokenEnd() >= node(file_state, child).tokenEnd()) {
            continue;
          }
          if (node(file_state, sibling).kind() == SyntaxKind::Expression) {
            EvalValue value = evaluate(file_state, sibling, scope, iota, record);
            indices.emplace_back(node(file_state, sibling).firstToken(), value);
            if (value.operand.mode == OperandMode::Type) {
              explicit_types.push_back(value.operand.type);
            }
          } else if (node(file_state, sibling).kind() == SyntaxKind::Type) {
            explicit_types.push_back(resolveType(file_state, sibling));
          }
        }
        const auto generic = generic_functions_.find(current.object.value());
        const auto generic_type = generic_types_.find(current.object.value());
        if (kind == SyntaxKind::IndexExpr && current.operand.mode == OperandMode::Type &&
            generic_type != generic_types_.end() && !explicit_types.empty()) {
          const TypeID instance = instantiateGenericType(
              generic_type->second,
              ArrayRef<TypeID>(explicit_types.data(), explicit_types.size()),
              span(file_state, child));
          model_.recordInstanceArguments(file_state.tokens->file(), child, explicit_types);
          current.operand = Operand{OperandMode::Type, instance, {}, current.object, {}, false,
                                    false, false};
          current.object = {};
        } else if (kind == SyntaxKind::IndexExpr && generic != generic_functions_.end() &&
            !explicit_types.empty()) {
          if (explicit_types.size() > generic->second.type_parameters.size()) {
            current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                           "too many explicit type arguments");
            has_current = true;
            continue;
          }
          // A generic function index may provide only a prefix of its type
          // arguments. Preserve both the origin and that prefix until the
          // following call supplies value arguments for inference.
          current.explicit_type_arguments = explicit_types;
          current.operand.explicit_type_arguments = explicit_types;
          model_.recordInstanceArguments(file_state.tokens->file(), child, explicit_types);
        } else if (kind == SyntaxKind::IndexExpr) {
          if (indices.size() != 1U) {
            current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                           "index expression requires exactly one index");
          } else {
            auto checked = checkIndex(std::move(current.operand),
                                      std::move(indices.front().second.operand), types);
            current = checked ? EvalValue{std::move(checked).value(), {}, {}}
                              : fail(PackageModelIssueKind::InvalidExpression,
                                     span(file_state, child), checked.error().message);
          }
        } else {
          std::optional<Operand> low;
          std::optional<Operand> high;
          std::optional<Operand> maximum;
          std::vector<std::uint32_t> colons;
          for (std::uint32_t token = node(file_state, child).firstToken();
               token < node(file_state, child).tokenEnd(); ++token) {
            if (file_state.tokens->tokens()[token].kind() == TokenKind::Colon) {
              colons.push_back(token);
            }
          }
          for (auto &[token, value] : indices) {
            if (!colons.empty() && token < colons[0]) {
              low = std::move(value.operand);
            } else if (colons.size() == 1U || (colons.size() > 1U && token < colons[1])) {
              high = std::move(value.operand);
            } else {
              maximum = std::move(value.operand);
            }
          }
          if (!maximum.has_value()) {
            const TypeID operation_type = byteSequenceOperationType(current.operand.type);
            if (operation_type != types.invalidType()) {
              current.operand.type = operation_type;
            }
          }
          auto checked = checkSlice(std::move(current.operand), low, high, maximum, types);
          current = checked ? EvalValue{std::move(checked).value(), {}, {}}
                            : fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                                   checked.error().message);
        }
        has_current = true;
        continue;
      }
      if (kind == SyntaxKind::TypeAssertionExpr) {
        const auto asserted = firstChild(file_state, child, SyntaxKind::Type);
        if (!asserted && type_switch_guard) {
          has_current = true;
          continue;
        }
        if (!asserted) {
          current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                         "type assertion outside a type switch requires a type");
        } else {
          auto checked = checkTypeAssertion(current.operand.type,
                                            resolveType(file_state, *asserted), true, types);
          current = checked
                        ? EvalValue{checked.value().operand, {}, {}}
                        : fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                               checked.error().message);
        }
        has_current = true;
        continue;
      }
      if (kind == SyntaxKind::CompositeLiteralExpr) {
        if (current.operand.mode != OperandMode::Type) {
          current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                         "composite literal requires a type expression");
          has_current = true;
          continue;
        }
        TypeID written_literal_type = current.operand.type;
        TypeID checked_literal_type = written_literal_type;
        const SemanticType *written_type = types.type(written_literal_type);
        if (written_type != nullptr && written_type->kind == TypeKind::TypeParameter) {
          if (TypeEnvironment *environment = typeEnvironmentAt(file_state, node_index)) {
            const auto constraint = environment->constraints.find(written_type->name);
            if (constraint != environment->constraints.end()) {
              const TypeID core = coreType(constraint->second, types);
              if (core != types.invalidType()) {
                checked_literal_type = core;
              }
            }
          }
        }
        std::vector<CompositeElement> elements;
        std::optional<EvalValue> pending_key;
        std::string pending_field_name;
        const SemanticType *literal_type = types.type(types.underlying(checked_literal_type));
        bool inferred_array_length = false;
        if (literal_type != nullptr && literal_type->kind == TypeKind::Array) {
          const auto literal_type_node = firstChild(file_state, node_index, SyntaxKind::Type);
          if (literal_type_node) {
            for (std::uint32_t token = node(file_state, *literal_type_node).firstToken();
                 token < node(file_state, *literal_type_node).tokenEnd(); ++token) {
              inferred_array_length =
                  inferred_array_length ||
                  file_state.tokens->tokens()[token].kind() == TokenKind::Ellipsis;
            }
          }
        }
        if (literal_type != nullptr &&
            (literal_type->kind == TypeKind::Array ||
             literal_type->kind == TypeKind::Slice)) {
          const SemanticType *element = types.type(types.unalias(literal_type->element));
          const bool has_elided_literal = std::any_of(
              children(file_state, child).begin(), children(file_state, child).end(),
              [&](std::uint32_t nested) {
                return node(file_state, nested).kind() == SyntaxKind::CompositeLiteralExpr;
              });
          if (has_elided_literal && element != nullptr &&
              element->kind == TypeKind::TypeParameter && !element->element.isValid()) {
            current = fail(PackageModelIssueKind::InvalidExpression,
                           span(file_state, child),
                           "invalid composite literal element type: type parameter has no core type");
            has_current = true;
            continue;
          }
        }
        const auto &literal_children = children(file_state, child);
        for (std::size_t child_index = 0; child_index < literal_children.size(); ++child_index) {
          const std::uint32_t element = literal_children[child_index];
          if (node(file_state, element).kind() == SyntaxKind::Expression) {
            if (pending_key) {
              elements.push_back(CompositeElement{{}, {}, pending_key->operand, false});
            }
            const bool keyed = child_index + 1U < literal_children.size() &&
                               node(file_state, literal_children[child_index + 1U]).kind() ==
                                   SyntaxKind::KeyValueExpr;
            const auto identifier = firstChild(file_state, element, SyntaxKind::IdentifierExpr);
            if (keyed && literal_type != nullptr && literal_type->kind == TypeKind::Struct &&
                identifier && node(file_state, element).firstToken() + 1U ==
                                  node(file_state, element).tokenEnd()) {
              pending_field_name =
                  spelling(file_state, node(file_state, *identifier).firstToken());
              pending_key = EvalValue{invalidOperand(), {}, {}};
            } else {
              pending_field_name.clear();
              pending_key = evaluate(file_state, element, scope, iota, record);
            }
          } else if (node(file_state, element).kind() == SyntaxKind::CompositeLiteralExpr &&
                     literal_type != nullptr &&
                     (literal_type->kind == TypeKind::Array ||
                      literal_type->kind == TypeKind::Slice)) {
            const TypeID element_type = literal_type->element;
            const SemanticType *element_structure =
                types.type(types.underlying(element_type));
            if (element_structure == nullptr ||
                element_structure->kind != TypeKind::Struct) {
              elements.push_back(CompositeElement{{}, {}, invalidOperand(), false});
              continue;
            }
            std::vector<CompositeElement> fields;
            const auto &nested_children = children(file_state, element);
            for (std::size_t nested_index = 0; nested_index < nested_children.size();) {
              const std::uint32_t key_node = nested_children[nested_index];
              const bool keyed = nested_index + 1U < nested_children.size() &&
                                 node(file_state, key_node).kind() == SyntaxKind::Expression &&
                                 node(file_state, nested_children[nested_index + 1U]).kind() ==
                                     SyntaxKind::KeyValueExpr;
              if (!keyed) {
                if (node(file_state, key_node).kind() != SyntaxKind::Expression) {
                  fields.push_back(CompositeElement{{}, {}, invalidOperand(), false});
                } else {
                  fields.push_back(CompositeElement{
                      {}, {}, evaluate(file_state, key_node, scope, iota, record).operand, false});
                }
                ++nested_index;
                continue;
              }
              const auto identifier =
                  firstChild(file_state, key_node, SyntaxKind::IdentifierExpr);
              const std::uint32_t value_container = nested_children[nested_index + 1U];
              const auto value_node =
                  firstChild(file_state, value_container, SyntaxKind::Expression);
              CompositeElement field;
              field.keyed = true;
              if (identifier)
                field.field_name =
                    spelling(file_state, node(file_state, *identifier).firstToken());
              field.value = value_node
                                ? evaluate(file_state, *value_node, scope, iota, record).operand
                                : invalidOperand();
              fields.push_back(std::move(field));
              nested_index += 2U;
            }
            auto checked_element = checkCompositeLiteral(
                element_type, ArrayRef<CompositeElement>(fields.data(), fields.size()),
                model_.key().packagePath(), types);
            if (!checked_element) {
              static_cast<void>(fail(PackageModelIssueKind::InvalidExpression,
                                     span(file_state, element),
                                     checked_element.error().message));
              elements.push_back(CompositeElement{{}, {}, invalidOperand(), false});
            } else {
              Operand value = std::move(checked_element).value();
              value.type = element_type;
              if (record)
                value.expression = model_.recordExpression(file_state.tokens->file(), element,
                                                           value);
              elements.push_back(CompositeElement{{}, {}, std::move(value), false});
            }
          } else if (node(file_state, element).kind() == SyntaxKind::KeyValueExpr) {
            const auto value_node = firstChild(file_state, element, SyntaxKind::Expression);
            const auto elided_literal =
                firstChild(file_state, element, SyntaxKind::CompositeLiteralExpr);
            if (elided_literal && literal_type != nullptr &&
                literal_type->kind == TypeKind::Struct) {
              static_cast<void>(fail(PackageModelIssueKind::InvalidExpression,
                                     span(file_state, *elided_literal),
                                     "struct field composite literal requires an explicit type"));
            }
            EvalValue value = value_node ? evaluate(file_state, *value_node, scope, iota, record)
                                         : EvalValue{invalidOperand(), {}, {}};
            CompositeElement checked;
            checked.key = pending_key ? pending_key->operand : invalidOperand();
            checked.value = std::move(value.operand);
            checked.keyed = true;
            checked.field_name = pending_field_name;
            if (pending_key && pending_key->object.isValid()) {
              if (const SemanticObject *field = model_.scopeGraph().object(pending_key->object)) {
                checked.field_name = field->name;
              }
            }
            if (checked.field_name.empty() && pending_key) {
              const std::uint32_t key_token = node(file_state, element).firstToken() >= 2U
                                                  ? node(file_state, element).firstToken() - 2U
                                                  : 0U;
              if (key_token < file_state.tokens->tokens().size() &&
                  file_state.tokens->tokens()[key_token].kind() == TokenKind::Identifier) {
                checked.field_name = spelling(file_state, key_token);
              }
            }
            elements.push_back(std::move(checked));
            pending_key.reset();
            pending_field_name.clear();
          }
        }
        if (pending_key) {
          elements.push_back(CompositeElement{{}, {}, pending_key->operand, false});
        }
        if (inferred_array_length && literal_type != nullptr) {
          std::uint64_t next_index = 0;
          std::uint64_t inferred_length = 0;
          bool valid_length = true;
          for (const CompositeElement &element : elements) {
            if (element.keyed) {
              const ConstantValue &key = element.key.constant;
              std::uint64_t explicit_index = 0;
              const bool integer_key =
                  element.key.mode == OperandMode::Constant &&
                  (key.kind == ConstantKind::Integer ||
                   key.kind == ConstantKind::Rational ||
                   key.kind == ConstantKind::Complex) &&
                  key.real_denominator == "1" && key.imaginary_numerator == "0" &&
                  !key.real_numerator.empty() && key.real_numerator.front() != '-';
              const char *begin = integer_key ? key.real_numerator.data() : nullptr;
              const char *end = integer_key ? begin + key.real_numerator.size() : nullptr;
              const auto parsed = integer_key
                                      ? std::from_chars(begin, end, explicit_index)
                                      : std::from_chars_result{};
              if (!integer_key || parsed.ec != std::errc{} || parsed.ptr != end) {
                valid_length = false;
                break;
              }
              next_index = explicit_index;
            }
            if (next_index >=
                static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
              static_cast<void>(fail(PackageModelIssueKind::InvalidExpression,
                                     span(file_state, child),
                                     "inferred array length exceeds the implementation limit"));
              valid_length = false;
              break;
            }
            inferred_length = std::max(inferred_length, next_index + 1U);
            ++next_index;
          }
          if (valid_length) {
            checked_literal_type = types.arrayOf(inferred_length, literal_type->element);
            written_literal_type = checked_literal_type;
          }
        }
        auto checked = checkCompositeLiteral(
            checked_literal_type, ArrayRef<CompositeElement>(elements.data(), elements.size()),
            model_.key().packagePath(), types);
        if (checked) {
          Operand operand = std::move(checked).value();
          if (operand.mode != OperandMode::Invalid) {
            operand.type = written_literal_type;
          }
          current = EvalValue{std::move(operand), {}, {}};
        } else {
          current = fail(PackageModelIssueKind::InvalidExpression, span(file_state, child),
                         checked.error().message);
        }
        has_current = true;
        continue;
      }

      if (!has_current &&
          (kind == SyntaxKind::Expression || kind == SyntaxKind::UnaryExpr ||
           kind == SyntaxKind::IdentifierExpr || kind == SyntaxKind::BasicLiteralExpr ||
           kind == SyntaxKind::ParenExpr || kind == SyntaxKind::Type ||
           kind == SyntaxKind::FunctionLiteralExpr)) {
        current = evaluate(file_state, child, scope, iota, record);
        has_current = true;
      }
    }
    if (syntax.kind() == SyntaxKind::UnaryExpr) {
      const TokenKind operation =
          file_state.tokens->tokens()[syntax.firstToken()].kind();
      if (operation == TokenKind::Star && current.operand.mode == OperandMode::Type) {
        current.operand.type = types.pointerTo(current.operand.type);
        current.object = {};
        return current;
      }
      const bool addresses_composite =
          operation == TokenKind::Ampersand &&
          std::any_of(children(file_state, node_index).begin(),
                      children(file_state, node_index).end(),
                      [&](std::uint32_t child) {
                        return node(file_state, child).kind() ==
                               SyntaxKind::CompositeLiteralExpr;
                      });
      if (addresses_composite && current.operand.mode != OperandMode::Invalid) {
        current.operand.mode = OperandMode::Value;
        current.operand.type = types.pointerTo(current.operand.type);
        current.operand.addressable = false;
        current.object = {};
        return current;
      }
      auto checked = checkUnary(operation,
                                std::move(current.operand), types);
      if (!checked) {
        return fail(PackageModelIssueKind::InvalidExpression, span(file_state, node_index),
                    checked.error().message);
      }
      current.operand = std::move(checked).value();
      current.object = {};
    }
    if (current.operand.mode == OperandMode::Type && current.object.isValid() &&
        generic_types_.count(current.object.value()) != 0) {
      return fail(PackageModelIssueKind::InvalidType, span(file_state, node_index),
                  "generic type requires instantiation");
    }
    return current;
  };

  if (syntax.kind() == SyntaxKind::Expression || syntax.kind() == SyntaxKind::BinaryExpr ||
      syntax.kind() == SyntaxKind::UnaryExpr) {
    return finish(evaluate_container());
  }
  return finish(EvalValue{invalidOperand(), {}, {}});
}

bool SourceChecker::ensureConstant(ObjectID object) {
  if (model_.constant(object) != nullptr) {
    return true;
  }
  if (failed_constants_.count(object.value()) != 0U) {
    return false;
  }
  const auto definition = constant_definitions_.find(object.value());
  if (definition == constant_definitions_.end()) {
    return false;
  }
  if (!active_constants_.insert(object.value()).second) {
    const FileState &file_state = file(definition->second.file);
    report(PackageModelIssueKind::InvalidDeclaration,
           span(file_state, definition->second.specification),
           "constant initialization cycle", object);
    if (SemanticObject *declaration = model_.scopeGraph().object(object)) {
      declaration->type = invalidType();
    }
    failed_constants_.insert(object.value());
    return false;
  }
  FileState &file_state = file(definition->second.file);
  SemanticObject *declaration = model_.scopeGraph().object(object);
  if (declaration == nullptr || definition->second.expression == UINT32_MAX) {
    failed_constants_.insert(object.value());
    active_constants_.erase(object.value());
    return false;
  }
  EvalValue value = evaluate(file_state, definition->second.expression,
                             scopeAt(file_state, definition->second.specification),
                             definition->second.iota, false);
  if (value.operand.mode != OperandMode::Constant || !value.operand.constant.isValid()) {
    report(PackageModelIssueKind::InvalidDeclaration,
           span(file_state, definition->second.specification),
           "constant initializer is not a constant expression", object);
    declaration->type = invalidType();
    failed_constants_.insert(object.value());
    active_constants_.erase(object.value());
    return false;
  }
  if (definition->second.explicit_type != UINT32_MAX) {
    const TypeID destination =
        resolveType(file_state, definition->second.explicit_type, nullptr);
    auto converted = convertOperand(std::move(value.operand), destination, model_.typeContext());
    if (!converted) {
      report(PackageModelIssueKind::InvalidDeclaration,
             span(file_state, definition->second.specification), converted.error().message,
             object);
      declaration->type = invalidType();
      failed_constants_.insert(object.value());
      active_constants_.erase(object.value());
      return false;
    }
    value.operand = std::move(converted).value();
  }
  declaration->type = value.operand.type;
  model_.recordConstant(object, std::move(value.operand.constant));
  active_constants_.erase(object.value());
  return true;
}

void SourceChecker::predeclareConstants() {
  // Freeze every const definition before evaluating any initializer so
  // type completion (not only later value completion) can resolve array
  // lengths through ensureConstant. Go package declaration dependencies are
  // not source ordered, and a type in one file may use a constant declared in
  // another file.
  for (FileState &file_state : files_) {
    for (std::uint32_t declaration = 0; declaration < file_state.tree->nodes().size();
         ++declaration) {
      if (node(file_state, declaration).kind() != SyntaxKind::ConstDecl) {
        continue;
      }
      std::vector<std::uint32_t> previous_expressions;
      std::uint32_t previous_type = UINT32_MAX;
      std::uint64_t iota = 0;
      for (const std::uint32_t specification : childrenOfKind(file_state, declaration,
                                                               SyntaxKind::ConstSpec)) {
        const auto names = leadingNameTokens(file_state, specification);
        const auto expression_list = firstChild(file_state, specification,
                                                SyntaxKind::ExpressionList);
        std::vector<std::uint32_t> expressions =
            expression_list
                ? childrenOfKind(file_state, *expression_list, SyntaxKind::Expression)
                : previous_expressions;
        const auto explicit_type = firstChild(file_state, specification, SyntaxKind::Type);
        const std::uint32_t type_node = explicit_type ? *explicit_type :
                                        expression_list ? UINT32_MAX : previous_type;
        if (expression_list) {
          previous_expressions = expressions;
          previous_type = explicit_type ? *explicit_type : UINT32_MAX;
        }
        if (expressions.size() != names.size()) {
          report(PackageModelIssueKind::InvalidDeclaration, span(file_state, specification),
                 "constant declaration name/value arity mismatch");
        }
        const ScopeID declaration_scope = scopeAt(file_state, specification);
        for (std::size_t index = 0; index < names.size(); ++index) {
          const std::string name = spelling(file_state, names[index]);
          if (name == "init") {
            report(PackageModelIssueKind::InvalidDeclaration,
                   tokenSpan(file_state, names[index]),
                   "init must be declared as a function");
          }
          const ObjectID object = declarationObject(file_state, name,
                                                     tokenSpan(file_state, names[index]),
                                                     declaration_scope);
          if (!object.isValid() || name == "_") {
            if (name == "_") {
              blank_constant_definitions_.push_back(ConstantDefinition{
                  file_state.tokens->file(), specification,
                  expressions.empty() ? UINT32_MAX
                                      : expressions[std::min(index, expressions.size() - 1U)],
                  type_node, iota});
            }
            continue;
          }
          constant_definitions_[object.value()] = ConstantDefinition{
              file_state.tokens->file(), specification,
              expressions.empty() ? UINT32_MAX
                                  : expressions[std::min(index, expressions.size() - 1U)],
              type_node, iota};
        }
        ++iota;
      }
    }
  }
}

void SourceChecker::completeConstantsAndVariables() {
  std::vector<ObjectID> constants;
  for (const SemanticObject &object : model_.scopeGraph().objects()) {
    if (object.kind == ObjectKind::Constant &&
        constant_definitions_.find(object.id.value()) != constant_definitions_.end()) {
      constants.push_back(object.id);
    }
  }
  for (const ObjectID object : constants) {
    static_cast<void>(ensureConstant(object));
  }
  for (const ConstantDefinition &definition : blank_constant_definitions_) {
    if (definition.expression == UINT32_MAX) {
      continue;
    }
    FileState &file_state = file(definition.file);
    EvalValue value = evaluate(file_state, definition.expression,
                               scopeAt(file_state, definition.specification),
                               definition.iota, false);
    if (value.operand.mode != OperandMode::Constant ||
        !value.operand.constant.isValid()) {
      report(PackageModelIssueKind::InvalidDeclaration,
             span(file_state, definition.specification),
             "constant initializer is not a constant expression");
      continue;
    }
    if (definition.explicit_type != UINT32_MAX) {
      const TypeID destination =
          resolveType(file_state, definition.explicit_type, nullptr);
      auto converted = convertOperand(std::move(value.operand), destination,
                                      model_.typeContext());
      if (!converted) {
        report(PackageModelIssueKind::InvalidDeclaration,
               span(file_state, definition.specification),
               converted.error().message);
      }
    }
  }

  TypeContext &types = model_.typeContext();
  std::uint32_t initialization_source_order = 0;
  std::uint32_t initialization_group = 0;
  for (FileState &file_state : files_) {
    for (std::uint32_t specification = 0; specification < file_state.tree->nodes().size();
         ++specification) {
      if (node(file_state, specification).kind() != SyntaxKind::VarSpec) {
        continue;
      }
      const auto names = leadingNameTokens(file_state, specification);
      const auto explicit_type = firstChild(file_state, specification, SyntaxKind::Type);
      const auto expression_list = firstChild(file_state, specification,
                                              SyntaxKind::ExpressionList);
      std::vector<ObjectID> declared_objects;
      declared_objects.reserve(names.size());
      for (const std::uint32_t name_token : names) {
        const std::string name = spelling(file_state, name_token);
        if (name == "init") {
          report(PackageModelIssueKind::InvalidDeclaration,
                 tokenSpan(file_state, name_token),
                 "init must be declared as a function");
        }
        declared_objects.push_back(declarationObject(file_state, name,
                                                      tokenSpan(file_state, name_token),
                                                      scopeAt(file_state, specification)));
      }
      ++initialization_group;
      active_initializers_.clear();
      for (const ObjectID object : declared_objects) {
        const SemanticObject *declaration = model_.scopeGraph().object(object);
        if (declaration != nullptr &&
            declaration->parent_scope == model_.scopeGraph().packageScope()) {
          active_initializers_.push_back(object);
          initialization_nodes_.push_back(InitializationNode{
              object, initialization_source_order++, initialization_group,
              expression_list.has_value(), false});
        }
      }
      std::vector<Operand> values;
      if (expression_list) {
        values = evaluateList(file_state, *expression_list, scopeAt(file_state, specification));
      }
      active_initializers_.clear();
      std::vector<TypeID> inferred;
      if (values.size() == 1U) {
        const SemanticType *tuple = types.type(types.underlying(values.front().type));
        if (tuple != nullptr && tuple->kind == TypeKind::Tuple) {
          inferred = tuple->elements;
        } else if ((values.front().mode == OperandMode::MapIndex ||
                    values.front().mode == OperandMode::CommaOk) && names.size() == 2U) {
          inferred = {values.front().type, types.basic(BasicKind::Bool)};
        }
      }
      if (inferred.empty()) {
        for (const Operand &value : values) {
          inferred.push_back(types.isUntyped(value.type) ? types.defaultType(value.type)
                                                        : value.type);
        }
      }
      std::vector<TypeID> destinations;
      const TypeID written_type = explicit_type ? resolveType(file_state, *explicit_type)
                                                : types.invalidType();
      for (std::size_t index = 0; index < names.size(); ++index) {
        const std::string name = spelling(file_state, names[index]);
        const ObjectID object = index < declared_objects.size() ? declared_objects[index]
                                                                : ObjectID{};
        SemanticObject *declaration = model_.scopeGraph().object(object);
        const TypeID type = explicit_type
                                ? written_type
                                : index < inferred.size() ? inferred[index] : types.invalidType();
        destinations.push_back(type);
        if (declaration != nullptr) {
          declaration->type = type;
        }
      }
      if (!expression_list && !explicit_type) {
        report(PackageModelIssueKind::InvalidDeclaration, span(file_state, specification),
               "variable declaration requires a type or initializer");
        continue;
      }
      if (expression_list) {
        if (destinations.size() == values.size()) {
          for (std::size_t index = 0; index < values.size(); ++index) {
            static_cast<void>(contextualizeGenericFunction(
                values[index], explicit_type ? destinations[index] : TypeID{},
                span(file_state, specification)));
            if (!explicit_type && generic_functions_.count(values[index].object.value()) == 0 &&
                values[index].type != types.invalidType()) {
              destinations[index] = values[index].type;
              if (index < declared_objects.size()) {
                if (SemanticObject *declaration =
                        model_.scopeGraph().object(declared_objects[index])) {
                  declaration->type = values[index].type;
                }
              }
            }
          }
        }
        auto checked = checkAssignment(ArrayRef<TypeID>(destinations.data(), destinations.size()),
                                       ArrayRef<Operand>(values.data(), values.size()), types);
        if (!checked) {
          std::string message = checked.error().message;
          if (destinations.size() == values.size()) {
            for (std::size_t index = 0; index < destinations.size(); ++index) {
              const SemanticType *destination = types.type(types.underlying(destinations[index]));
              if (destination == nullptr || destination->kind != TypeKind::Interface) {
                continue;
              }
              if (const auto missing = missingMethod(values[index].type, destinations[index], types)) {
                message = "cannot assign " + types.format(values[index].type) + " to " +
                          types.format(destinations[index]) + ": " + missing->message;
                break;
              }
            }
          }
          report(PackageModelIssueKind::InvalidAssignment, span(file_state, specification),
                 std::move(message));
        }
      }
    }
  }
}

void SourceChecker::computeInitializationOrder() {
  InitializationGraph initialization;
  for (const InitializationNode &entry : initialization_nodes_) {
    initialization.addNode(entry);
  }
  for (const auto &[source, dependency] : initialization_dependencies_) {
    initialization.addDependency(source, dependency);
  }
  InitializationOrder order = initialization.compute();
  if (!order.cycle.empty()) {
    report(PackageModelIssueKind::InvalidDeclaration, {},
           "package initialization dependency cycle");
  }
  model_.recordInitializationOrder(std::move(order.objects));
}

void SourceChecker::checkFunctionBodies() {
  TypeContext &types = model_.typeContext();
  for (FileState &file_state : files_) {
    const auto invalid_multi_expression_list = [&](ArrayRef<Operand> values) {
      if (std::any_of(values.begin(), values.end(), [](const Operand &value) {
            return value.mode == OperandMode::NoValue ||
                   value.mode == OperandMode::Builtin ||
                   value.mode == OperandMode::Type;
          })) {
        return true;
      }
      return values.size() > 1U &&
             std::any_of(values.begin(), values.end(), [&](const Operand &value) {
               const SemanticType *type = types.type(types.underlying(value.type));
               return type != nullptr && type->kind == TypeKind::Tuple;
             });
    };
    const auto nearest_function = [&](std::uint32_t node_index) {
      for (std::uint32_t parent = node(file_state, node_index).parentIndex();
           parent != UINT32_MAX;) {
        if (parent >= file_state.tree->nodes().size()) {
          return UINT32_MAX;
        }
        const SyntaxKind kind = node(file_state, parent).kind();
        if (kind == SyntaxKind::FuncDecl || kind == SyntaxKind::MethodDecl ||
            kind == SyntaxKind::FunctionLiteralExpr) {
          return parent;
        }
        parent = node(file_state, parent).parentIndex();
      }
      return UINT32_MAX;
    };
    const auto associated_left = [&](std::uint32_t statement) -> std::optional<std::uint32_t> {
      const std::uint32_t parent = node(file_state, statement).parentIndex();
      std::optional<std::uint32_t> best;
      for (std::uint32_t candidate = 0; candidate < file_state.tree->nodes().size(); ++candidate) {
        if (node(file_state, candidate).parentIndex() != parent ||
            node(file_state, candidate).kind() != SyntaxKind::ExpressionList) {
          continue;
        }
        const bool adjacent =
            node(file_state, candidate).tokenEnd() == node(file_state, statement).firstToken();
        const bool same_range =
            node(file_state, candidate).firstToken() == node(file_state, statement).firstToken() &&
            node(file_state, candidate).tokenEnd() == node(file_state, statement).tokenEnd();
        if (adjacent || same_range) {
          best = candidate;
        }
      }
      return best;
    };
    const auto is_statement = [&](std::uint32_t candidate) {
      switch (node(file_state, candidate).kind()) {
      case SyntaxKind::DeclStmt:
      case SyntaxKind::EmptyStmt:
      case SyntaxKind::LabeledStmt:
      case SyntaxKind::ExprStmt:
      case SyntaxKind::SendStmt:
      case SyntaxKind::IncDecStmt:
      case SyntaxKind::AssignmentStmt:
      case SyntaxKind::ShortVarDeclStmt:
      case SyntaxKind::GoStmt:
      case SyntaxKind::DeferStmt:
      case SyntaxKind::ReturnStmt:
      case SyntaxKind::BranchStmt:
      case SyntaxKind::IfStmt:
      case SyntaxKind::ForStmt:
      case SyntaxKind::SwitchStmt:
      case SyntaxKind::TypeSwitchStmt:
      case SyntaxKind::SelectStmt:
        return true;
      default:
        return false;
      }
    };

    const auto last_statement = [&](std::uint32_t container) -> std::optional<std::uint32_t> {
      std::optional<std::uint32_t> result;
      for (const std::uint32_t child : children(file_state, container)) {
        if (is_statement(child)) {
          result = child;
        }
      }
      return result;
    };

    const auto has_break_targeting = [&](std::uint32_t target) {
      for (std::uint32_t candidate = 0; candidate < file_state.tree->nodes().size(); ++candidate) {
        if (node(file_state, candidate).kind() != SyntaxKind::BranchStmt ||
            node(file_state, candidate).firstToken() >= node(file_state, target).tokenEnd() ||
            node(file_state, candidate).tokenEnd() <= node(file_state, target).firstToken()) {
          continue;
        }
        const TokenKind branch =
            file_state.tokens->tokens()[node(file_state, candidate).firstToken()].kind();
        if (branch != TokenKind::KeywordBreak ||
            node(file_state, candidate).firstToken() + 1U <
                node(file_state, candidate).tokenEnd()) {
          continue;
        }
        for (std::uint32_t parent = node(file_state, candidate).parentIndex();
             parent != UINT32_MAX && parent < file_state.tree->nodes().size();
             parent = node(file_state, parent).parentIndex()) {
          const SyntaxKind parent_kind = node(file_state, parent).kind();
          if (parent_kind == SyntaxKind::ForStmt || parent_kind == SyntaxKind::SwitchStmt ||
              parent_kind == SyntaxKind::TypeSwitchStmt || parent_kind == SyntaxKind::SelectStmt) {
            if (parent == target) {
              return true;
            }
            break;
          }
        }
      }
      return false;
    };

    std::function<bool(std::uint32_t)> is_terminating;
    is_terminating = [&](std::uint32_t statement) -> bool {
      const SyntaxKind kind = node(file_state, statement).kind();
      if (kind == SyntaxKind::ReturnStmt) {
        return true;
      }
      if (kind == SyntaxKind::ExprStmt &&
          node(file_state, statement).firstToken() + 1U <
              node(file_state, statement).tokenEnd() &&
          spelling(file_state, node(file_state, statement).firstToken()) == "panic") {
        const ObjectID callee = model_.scopeGraph().lookup(
            scopeAt(file_state, statement), "panic",
            file_state.tokens->tokens()[node(file_state, statement).firstToken()]
                .span()
                .begin()
                .offset());
        const SemanticObject *declaration = model_.scopeGraph().object(callee);
        return declaration != nullptr && declaration->kind == ObjectKind::Builtin;
      }
      if (kind == SyntaxKind::BlockStmt || kind == SyntaxKind::CaseClause ||
          kind == SyntaxKind::CommClause) {
        const auto last = last_statement(statement);
        return last && is_terminating(*last);
      }
      if (kind == SyntaxKind::LabeledStmt) {
        const auto last = last_statement(statement);
        return last && is_terminating(*last);
      }
      if (kind == SyntaxKind::IfStmt) {
        const auto blocks = childrenOfKind(file_state, statement, SyntaxKind::BlockStmt);
        if (blocks.empty() || !is_terminating(blocks.front())) {
          return false;
        }
        if (blocks.size() >= 2U) {
          return is_terminating(blocks.back());
        }
        for (const std::uint32_t child : children(file_state, statement)) {
          if (node(file_state, child).kind() == SyntaxKind::IfStmt) {
            return is_terminating(child);
          }
        }
        return false;
      }
      if (kind == SyntaxKind::ForStmt) {
        if (firstDescendant(file_state, statement, SyntaxKind::RangeClause) ||
            has_break_targeting(statement)) {
          return false;
        }
        const auto block = firstChild(file_state, statement, SyntaxKind::BlockStmt);
        if (!block) {
          return false;
        }
        std::vector<std::uint32_t> semicolons;
        for (std::uint32_t token = node(file_state, statement).firstToken() + 1U;
             token < node(file_state, *block).firstToken(); ++token) {
          if (file_state.tokens->tokens()[token].kind() == TokenKind::Semicolon) {
            semicolons.push_back(token);
          }
        }
        if (semicolons.empty()) {
          return node(file_state, *block).firstToken() ==
                 node(file_state, statement).firstToken() + 1U;
        }
        if (semicolons.size() >= 2U) {
          return semicolons[1] == semicolons[0] + 1U;
        }
        return false;
      }
      if (kind == SyntaxKind::SwitchStmt || kind == SyntaxKind::TypeSwitchStmt ||
          kind == SyntaxKind::SelectStmt) {
        if (has_break_targeting(statement)) {
          return false;
        }
        const SyntaxKind clause_kind =
            kind == SyntaxKind::SelectStmt ? SyntaxKind::CommClause : SyntaxKind::CaseClause;
        const auto clauses = childrenOfKind(file_state, statement, clause_kind);
        if (clauses.empty()) {
          return false;
        }
        bool has_default = kind == SyntaxKind::SelectStmt;
        for (const std::uint32_t clause : clauses) {
          has_default = has_default ||
                        file_state.tokens->tokens()[node(file_state, clause).firstToken()].kind() ==
                            TokenKind::KeywordDefault;
          if (!is_terminating(clause)) {
            return false;
          }
        }
        return has_default;
      }
      return false;
    };

    std::unordered_set<std::uint32_t> processed_short_declarations;
    const auto check_short_declaration = [&](std::uint32_t statement, ScopeID scope) {
      if (!processed_short_declarations.insert(statement).second) {
        return;
      }
      const auto left = associated_left(statement);
      const auto right = firstChild(file_state, statement, SyntaxKind::ExpressionList);
      if (!left || !right) {
        return;
      }
      const auto left_expressions =
          childrenOfKind(file_state, *left, SyntaxKind::Expression);
      std::vector<std::string> names;
      for (const std::uint32_t expression : left_expressions) {
        const auto identifier =
            firstChild(file_state, expression, SyntaxKind::IdentifierExpr);
        if (!identifier) {
          report(PackageModelIssueKind::InvalidAssignment,
                 span(file_state, expression),
                 "left side of := must contain identifiers only");
          names.emplace_back("<invalid>");
        } else {
          names.push_back(spelling(
              file_state, node(file_state, *identifier).firstToken()));
        }
      }
      std::vector<Operand> values = evaluateList(file_state, *right, scope);
      if (invalid_multi_expression_list(
              ArrayRef<Operand>(values.data(), values.size()))) {
        report(PackageModelIssueKind::InvalidAssignment,
               span(file_state, statement),
               "no-value or multiple-value expression used in a single-value list");
      }
      std::vector<TypeID> inferred;
      if (values.size() == 1U) {
        const SemanticType *tuple =
            types.type(types.underlying(values.front().type));
        if (tuple != nullptr && tuple->kind == TypeKind::Tuple) {
          inferred = tuple->elements;
        } else if ((values.front().mode == OperandMode::MapIndex ||
                    values.front().mode == OperandMode::CommaOk) &&
                   names.size() == 2U) {
          inferred = {values.front().type, types.basic(BasicKind::Bool)};
        }
      }
      if (inferred.empty()) {
        for (const Operand &value : values) {
          inferred.push_back(types.isUntyped(value.type)
                                 ? types.defaultType(value.type)
                                 : value.type);
        }
      }
      if (inferred.size() != names.size()) {
        report(PackageModelIssueKind::InvalidAssignment,
               span(file_state, statement),
               "short declaration name/value arity mismatch");
      }
      for (std::size_t index = 0; index < names.size(); ++index) {
        if (names[index] == "_" || names[index] == "<invalid>") {
          continue;
        }
        const ObjectID object = model_.scopeGraph().lookupLocal(scope, names[index]);
        if (SemanticObject *declaration = model_.scopeGraph().object(object)) {
          if (index < inferred.size() &&
              (!declaration->type.isValid() ||
               declaration->type == types.invalidType())) {
            declaration->type = inferred[index];
          }
        }
      }
    };

    for (std::uint32_t statement = 0; statement < file_state.tree->nodes().size(); ++statement) {
      const SyntaxKind kind = node(file_state, statement).kind();
      const std::uint32_t function = nearest_function(statement);
      if (function == UINT32_MAX) {
        continue;
      }
      const auto dependency_function = function_dependency_nodes_.find(
          nodeKey(file_state.tokens->file(), function));
      active_function_dependency_ =
          dependency_function == function_dependency_nodes_.end()
              ? ObjectID{}
              : dependency_function->second;
      const ScopeID scope = scopeAt(file_state, statement);

      if (kind == SyntaxKind::ExprStmt) {
        const std::uint32_t parent = node(file_state, statement).parentIndex();
        if (parent < file_state.tree->nodes().size()) {
          const SyntaxKind parent_kind = node(file_state, parent).kind();
          if (parent_kind == SyntaxKind::IfStmt || parent_kind == SyntaxKind::ForStmt ||
              parent_kind == SyntaxKind::SwitchStmt ||
              parent_kind == SyntaxKind::TypeSwitchStmt) {
            continue;
          }
        }
      }

      if (kind == SyntaxKind::TypeSwitchStmt) {
        const auto guard_list = firstChild(file_state, statement, SyntaxKind::ExpressionList);
        const auto guard_expression =
            guard_list ? firstChild(file_state, *guard_list, SyntaxKind::Expression) : std::nullopt;
        if (!guard_expression) {
          report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                 "type switch requires a guard expression");
          continue;
        }
        EvalValue guard = evaluate(file_state, *guard_expression,
                                   scopeAt(file_state, *guard_expression), UINT64_MAX,
                                   true, true);
        std::vector<TypeSwitchClause> clauses;
        for (const std::uint32_t clause :
             childrenOfKind(file_state, statement, SyntaxKind::CaseClause)) {
          const auto list = firstChild(file_state, clause, SyntaxKind::ExpressionList);
          if (!list) {
            continue;
          }
          TypeSwitchClause semantic_clause;
          for (const std::uint32_t expression :
               childrenOfKind(file_state, *list, SyntaxKind::Expression)) {
            EvalValue case_value = evaluate(file_state, expression, scopeAt(file_state, clause));
            if (case_value.operand.mode == OperandMode::Nil) {
              semantic_clause.cases.push_back({});
            } else if (case_value.operand.mode == OperandMode::Type) {
              semantic_clause.cases.push_back(case_value.operand.type);
            } else if (case_value.operand.mode != OperandMode::Invalid) {
              report(PackageModelIssueKind::InvalidStatement, span(file_state, expression),
                     "type switch case must name a type or nil");
            }
          }
          clauses.push_back(std::move(semantic_clause));
        }
        auto checked = checkTypeSwitch(
            guard.operand.type, ArrayRef<TypeSwitchClause>(clauses.data(), clauses.size()), types);
        if (!checked) {
          report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                 checked.error().message);
        }
        continue;
      }

      if (kind == SyntaxKind::CaseClause) {
        const std::uint32_t parent = node(file_state, statement).parentIndex();
        if (parent < file_state.tree->nodes().size() &&
            node(file_state, parent).kind() == SyntaxKind::SwitchStmt) {
          Operand tag{OperandMode::Constant, types.basic(BasicKind::UntypedBool),
                      ConstantValue::booleanValue(true)};
          std::uint32_t header_end = node(file_state, parent).tokenEnd();
          for (std::uint32_t token = node(file_state, parent).firstToken() + 1U;
               token < node(file_state, parent).tokenEnd(); ++token) {
            if (file_state.tokens->tokens()[token].kind() == TokenKind::LeftBrace) {
              header_end = token;
              break;
            }
          }
          std::optional<std::uint32_t> final_semicolon;
          for (std::uint32_t token = node(file_state, parent).firstToken() + 1U;
               token < header_end; ++token) {
            if (file_state.tokens->tokens()[token].kind() == TokenKind::Semicolon) {
              final_semicolon = token;
            }
          }
          std::optional<std::uint32_t> tag_list;
          for (const std::uint32_t child : childrenOfKind(file_state, parent,
                                                          SyntaxKind::ExpressionList)) {
            if (node(file_state, child).firstToken() < header_end &&
                (!final_semicolon || node(file_state, child).firstToken() > *final_semicolon)) {
              tag_list = child;
            }
          }
          if (tag_list) {
            const auto tag_expression = firstChild(file_state, *tag_list, SyntaxKind::Expression);
            if (tag_expression) {
              tag = evaluate(file_state, *tag_expression,
                             scopeAt(file_state, *tag_expression)).operand;
            }
          }
          std::uint32_t clause_header_end = node(file_state, statement).tokenEnd();
          for (std::uint32_t token = node(file_state, statement).firstToken();
               token < node(file_state, statement).tokenEnd(); ++token) {
            if (file_state.tokens->tokens()[token].kind() == TokenKind::Colon) {
              clause_header_end = token;
              break;
            }
          }
          std::optional<std::uint32_t> list;
          for (const std::uint32_t candidate :
               childrenOfKind(file_state, statement, SyntaxKind::ExpressionList)) {
            if (node(file_state, candidate).firstToken() < clause_header_end) {
              list = candidate;
              break;
            }
          }
          if (list) {
            for (const std::uint32_t expression :
                 childrenOfKind(file_state, *list, SyntaxKind::Expression)) {
              Operand case_operand = evaluate(file_state, expression, scope).operand;
              auto compared = checkBinary(TokenKind::EqualEqual, tag, case_operand, types);
              if (!compared) {
                report(PackageModelIssueKind::InvalidStatement, span(file_state, expression),
                       "invalid switch case: " + compared.error().message);
              }
            }
          }
        }
        continue;
      }

      if (kind == SyntaxKind::ShortVarDeclStmt) {
        check_short_declaration(statement, scope);
        continue;
      }

      if (kind == SyntaxKind::AssignmentStmt) {
        const auto left = associated_left(statement);
        const auto right = firstChild(file_state, statement, SyntaxKind::ExpressionList);
        if (!left || !right) {
          continue;
        }
        std::vector<Operand> destinations = evaluateList(file_state, *left, scope);
        std::vector<Operand> values = evaluateList(file_state, *right, scope);
        const TokenKind operation =
            file_state.tokens->tokens()[node(file_state, statement).firstToken()].kind();
        if (operation != TokenKind::Assign) {
          if (destinations.size() != 1U || values.size() != 1U) {
            report(PackageModelIssueKind::InvalidAssignment, span(file_state, statement),
                   "compound assignment requires one destination and one value");
            continue;
          }
          const TokenKind binary_operation = compoundOperation(operation);
          const bool same_type_parameter =
              types.identical(destinations.front().type, values.front().type) &&
              types.type(types.unalias(destinations.front().type)) != nullptr &&
              types.type(types.unalias(destinations.front().type))->kind ==
                  TypeKind::TypeParameter;
          bool supported_parameter_operation = false;
          if (same_type_parameter) {
            if (binary_operation == TokenKind::Plus ||
                binary_operation == TokenKind::Minus ||
                binary_operation == TokenKind::Star ||
                binary_operation == TokenKind::Slash) {
              supported_parameter_operation = typeParameterSupports(
                  destinations.front().type,
                  [&](TypeID term) { return types.isNumeric(term); });
            } else {
              supported_parameter_operation = typeParameterSupports(
                  destinations.front().type,
                  [&](TypeID term) { return types.isInteger(term); });
            }
          }
          Result<Operand, CheckError> binary =
              supported_parameter_operation
                  ? Result<Operand, CheckError>::success(
                        Operand{OperandMode::Value, destinations.front().type})
                  : checkBinary(binary_operation, destinations.front(), values.front(), types);
          if (!binary || !destinations.front().addressable ||
              !assignableTo(binary ? binary.value() : invalidOperand(),
                            destinations.front().type, types)) {
            report(PackageModelIssueKind::InvalidAssignment, span(file_state, statement),
                   binary ? "compound assignment destination is not assignable"
                          : binary.error().message);
          }
          continue;
        }
        std::vector<AssignmentTarget> targets;
        for (std::size_t index = 0; index < destinations.size(); ++index) {
          const auto expressions = childrenOfKind(file_state, *left, SyntaxKind::Expression);
          bool blank = false;
          if (index < expressions.size()) {
            const auto identifier = firstChild(file_state, expressions[index],
                                               SyntaxKind::IdentifierExpr);
            blank = identifier &&
                    spelling(file_state, node(file_state, *identifier).firstToken()) == "_";
          }
          targets.push_back(AssignmentTarget{destinations[index].type, blank,
                                             blank || destinations[index].addressable ||
                                                 destinations[index].mode == OperandMode::MapIndex});
        }
        if (targets.size() == values.size()) {
          for (std::size_t index = 0; index < values.size(); ++index) {
            static_cast<void>(contextualizeGenericFunction(
                values[index], targets[index].type, span(file_state, statement)));
          }
        }
        auto checked = checkAssignmentTargets(
            ArrayRef<AssignmentTarget>(targets.data(), targets.size()),
            ArrayRef<Operand>(values.data(), values.size()), types);
        if (!checked) {
          report(PackageModelIssueKind::InvalidAssignment, span(file_state, statement),
                 checked.error().message);
        }
        continue;
      }

      if (kind == SyntaxKind::SendStmt) {
        const auto left = associated_left(statement);
        const auto value_expression = firstChild(file_state, statement, SyntaxKind::Expression);
        if (left && value_expression) {
          std::vector<Operand> channels = evaluateList(file_state, *left, scope);
          EvalValue value = evaluate(file_state, *value_expression, scope);
          auto checked = channels.size() == 1U
                             ? checkSend(channels.front().type, value.operand, types)
                             : Result<bool, StatementError>::failure(
                                   StatementError{StatementErrorCode::InvalidSend,
                                                  "send statement requires one channel", {}});
          if (!checked) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                   checked.error().message);
          }
        }
        continue;
      }

      if (kind == SyntaxKind::IncDecStmt) {
        const auto left = associated_left(statement);
        if (left) {
          std::vector<Operand> operands = evaluateList(file_state, *left, scope);
          if (operands.size() != 1U || !operands.front().addressable ||
              !types.isNumeric(operands.front().type)) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                   "++/-- operand must be one addressable numeric value");
          }
        }
        continue;
      }

      if (kind == SyntaxKind::ExprStmt) {
        const auto expression_list = associated_left(statement);
        if (expression_list) {
          std::vector<Operand> operands = evaluateList(file_state, *expression_list, scope);
          if (operands.size() == 1U) {
            auto checked = checkExpressionContext(operands.front(), ExpressionContext::Statement);
            if (!checked) {
              report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                     checked.error().message);
            }
          }
        }
        continue;
      }

      if (kind == SyntaxKind::GoStmt || kind == SyntaxKind::DeferStmt) {
        const auto expression = firstChild(file_state, statement, SyntaxKind::Expression);
        if (expression) {
          EvalValue call = evaluate(file_state, *expression, scope);
          auto checked = checkGoDeferCall(call.operand);
          if (!checked) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                   checked.error().message);
          }
        }
        continue;
      }

      if (kind == SyntaxKind::ReturnStmt) {
        const auto signature_entry =
            function_signatures_.find(nodeKey(file_state.tokens->file(), function));
        if (signature_entry == function_signatures_.end()) {
          continue;
        }
        const SemanticType *signature = types.type(signature_entry->second);
        if (signature == nullptr || signature->kind != TypeKind::Signature) {
          continue;
        }
        const std::size_t parameter_count = signature->elements.size() - signature->result_count;
        std::vector<TypeID> results(signature->elements.begin() + parameter_count,
                                    signature->elements.end());
        const auto list = firstChild(file_state, statement, SyntaxKind::ExpressionList);
        if (!list) {
          if (!results.empty() && !function_has_named_results_[
                                      nodeKey(file_state.tokens->file(), function)]) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                   "empty return requires named result parameters");
          }
        } else {
          std::vector<Operand> values = evaluateList(file_state, *list, scope);
          if (invalid_multi_expression_list(
                  ArrayRef<Operand>(values.data(), values.size()))) {
            report(PackageModelIssueKind::InvalidStatement,
                   span(file_state, statement),
                   "no-value or multiple-value expression used in a single-value return list");
          }
          for (const Operand &value : values) {
            ensureGenericInstanceMethods(value.type);
          }
          if (results.size() == values.size()) {
            for (std::size_t index = 0; index < values.size(); ++index) {
              static_cast<void>(contextualizeGenericFunction(
                  values[index], results[index], span(file_state, statement)));
            }
          }
          auto checked = checkAssignment(ArrayRef<TypeID>(results.data(), results.size()),
                                         ArrayRef<Operand>(values.data(), values.size()), types);
          if (!checked) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                   checked.error().message);
          }
        }
        continue;
      }

      if (kind == SyntaxKind::RangeClause) {
        const auto expression = firstChild(file_state, statement, SyntaxKind::Expression);
        if (expression) {
          EvalValue ranged = evaluate(file_state, *expression, scope);
          auto checked = checkRange(ranged.operand.type, types);
          if (checked && file_state.language_minor < 22U &&
              types.isInteger(ranged.operand.type)) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                   "range over integer requires go1.22 or later");
            continue;
          }
          if (!checked) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, statement),
                   checked.error().message);
          } else {
            const std::uint32_t parent = node(file_state, statement).parentIndex();
            const auto left = parent < file_state.tree->nodes().size()
                                  ? associated_left(parent)
                                  : std::nullopt;
            if (left) {
              const auto expressions =
                  childrenOfKind(file_state, *left, SyntaxKind::Expression);
              if (expressions.size() > checked.value().maximum_variables) {
                report(PackageModelIssueKind::InvalidAssignment, span(file_state, *left),
                       "range clause has too many iteration variables");
              }
              const std::array<TypeID, 2> iteration_types{
                  checked.value().key, checked.value().value};
              const ScopeID range_scope = scopeAt(file_state, parent);
              for (std::size_t index = 0;
                   index < expressions.size() && index < iteration_types.size(); ++index) {
                const auto identifier = firstChild(file_state, expressions[index],
                                                   SyntaxKind::IdentifierExpr);
                if (!identifier) {
                  continue;
                }
                const std::string name =
                    spelling(file_state, node(file_state, *identifier).firstToken());
                if (name == "_") {
                  continue;
                }
                const ObjectID object = model_.scopeGraph().lookupLocal(range_scope, name);
                if (SemanticObject *declaration = model_.scopeGraph().object(object)) {
                  declaration->type = iteration_types[index];
                }
              }
            }
          }
        }
        continue;
      }

      if (kind == SyntaxKind::IfStmt || kind == SyntaxKind::ForStmt) {
        const auto block = firstChild(file_state, statement, SyntaxKind::BlockStmt);
        std::uint32_t condition_begin = node(file_state, statement).firstToken() + 1U;
        const std::uint32_t condition_end =
            block ? node(file_state, *block).firstToken()
                  : node(file_state, statement).tokenEnd();
        std::vector<std::uint32_t> semicolons;
        for (std::uint32_t token = condition_begin; token < condition_end; ++token) {
          if (file_state.tokens->tokens()[token].kind() == TokenKind::Semicolon) {
            semicolons.push_back(token);
          }
        }
        if (!semicolons.empty()) {
          for (const std::uint32_t child : children(file_state, statement)) {
            if (node(file_state, child).kind() == SyntaxKind::ShortVarDeclStmt &&
                node(file_state, child).firstToken() < semicolons.front()) {
              check_short_declaration(child, scopeAt(file_state, child));
            }
          }
        }
        if (kind == SyntaxKind::ForStmt && semicolons.size() >= 2U) {
          for (const std::uint32_t child : children(file_state, statement)) {
            if (node(file_state, child).kind() == SyntaxKind::ShortVarDeclStmt &&
                node(file_state, child).firstToken() > semicolons[1] &&
                node(file_state, child).tokenEnd() <= condition_end) {
              report(PackageModelIssueKind::InvalidStatement,
                     span(file_state, child),
                     "a for post statement may not be a short variable declaration");
            }
          }
        }
        std::uint32_t condition_limit = condition_end;
        if (kind == SyntaxKind::ForStmt && semicolons.size() >= 2U) {
          condition_begin = semicolons[0] + 1U;
          condition_limit = semicolons[1];
        } else if (kind == SyntaxKind::IfStmt && !semicolons.empty()) {
          condition_begin = semicolons.back() + 1U;
        }
        std::optional<std::uint32_t> condition;
        for (const std::uint32_t child : children(file_state, statement)) {
          if (block && child == *block) {
            break;
          }
          if (node(file_state, child).firstToken() < condition_begin ||
              node(file_state, child).tokenEnd() > condition_limit) {
            continue;
          }
          if (node(file_state, child).kind() == SyntaxKind::Expression) {
            condition = child;
          } else if (node(file_state, child).kind() == SyntaxKind::ExpressionList) {
            const auto expressions = childrenOfKind(file_state, child, SyntaxKind::Expression);
            if (expressions.size() == 1U) {
              condition = expressions.front();
            }
          }
        }
        if (condition && !firstDescendant(file_state, statement, SyntaxKind::RangeClause)) {
          EvalValue value = evaluate(file_state, *condition, scopeAt(file_state, *condition));
          if (!types.isBoolean(value.operand.type)) {
            report(PackageModelIssueKind::InvalidStatement, span(file_state, *condition),
                   "if/for condition must have boolean type");
          }
        }
        continue;
      }

      if (kind == SyntaxKind::BranchStmt) {
        const TokenKind branch =
            file_state.tokens->tokens()[node(file_state, statement).firstToken()].kind();
        const bool in_loop = hasAncestor(file_state, statement, SyntaxKind::ForStmt);
        const bool in_switch = hasAncestor(file_state, statement, SyntaxKind::SwitchStmt) ||
                               hasAncestor(file_state, statement, SyntaxKind::TypeSwitchStmt);
        const bool in_select = hasAncestor(file_state, statement, SyntaxKind::SelectStmt);
        const bool has_label = node(file_state, statement).firstToken() + 1U <
                               node(file_state, statement).tokenEnd();
        const std::string branch_label =
            has_label
                ? spelling(file_state,
                           node(file_state, statement).firstToken() + 1U)
                : std::string{};
        if ((branch == TokenKind::KeywordBreak ||
             branch == TokenKind::KeywordContinue) &&
            has_label) {
          std::optional<std::uint32_t> labeled_statement;
          for (std::uint32_t candidate = 0;
               candidate < file_state.tree->nodes().size(); ++candidate) {
            if (node(file_state, candidate).kind() == SyntaxKind::LabeledStmt &&
                nearest_function(candidate) == function &&
                spelling(file_state, node(file_state, candidate).firstToken()) ==
                    branch_label) {
              labeled_statement = candidate;
              break;
            }
          }
          SyntaxKind target_kind = SyntaxKind::SourceFile;
          if (labeled_statement) {
            for (const std::uint32_t child :
                 children(file_state, *labeled_statement)) {
              if (is_statement(child) ||
                  node(file_state, child).kind() == SyntaxKind::BlockStmt) {
                target_kind = node(file_state, child).kind();
                break;
              }
            }
          }
          const bool valid_target =
              labeled_statement &&
              node(file_state, *labeled_statement).firstToken() <=
                  node(file_state, statement).firstToken() &&
              (branch == TokenKind::KeywordContinue
                   ? target_kind == SyntaxKind::ForStmt
                   : target_kind == SyntaxKind::ForStmt ||
                         target_kind == SyntaxKind::SwitchStmt ||
                         target_kind == SyntaxKind::TypeSwitchStmt ||
                         target_kind == SyntaxKind::SelectStmt);
          if (!valid_target) {
            report(PackageModelIssueKind::InvalidControlFlow,
                   span(file_state, statement),
                   std::string(branch == TokenKind::KeywordContinue ? "invalid continue label "
                                                                    : "invalid break label ") +
                       branch_label);
          }
        }
        if (branch == TokenKind::KeywordContinue && !in_loop) {
          report(PackageModelIssueKind::InvalidControlFlow, span(file_state, statement),
                 "continue is not inside a for statement");
        } else if (branch == TokenKind::KeywordBreak && !in_loop && !in_switch && !in_select) {
          report(PackageModelIssueKind::InvalidControlFlow, span(file_state, statement),
                 "break is not inside for, switch, or select");
        } else if (branch == TokenKind::KeywordFallthrough) {
          const std::uint32_t clause = node(file_state, statement).parentIndex();
          const bool direct_case =
              clause < file_state.tree->nodes().size() &&
              node(file_state, clause).kind() == SyntaxKind::CaseClause;
          const std::uint32_t switch_statement =
              direct_case ? node(file_state, clause).parentIndex() : UINT32_MAX;
          const bool expression_switch =
              switch_statement < file_state.tree->nodes().size() &&
              node(file_state, switch_statement).kind() == SyntaxKind::SwitchStmt;
          bool final_statement = direct_case;
          if (direct_case) {
            for (const std::uint32_t sibling : children(file_state, clause)) {
              if (is_statement(sibling) &&
                  node(file_state, sibling).firstToken() >=
                      node(file_state, statement).tokenEnd()) {
                final_statement = false;
              }
            }
          }
          bool final_case = true;
          if (expression_switch) {
            for (const std::uint32_t sibling :
                 childrenOfKind(file_state, switch_statement, SyntaxKind::CaseClause)) {
              if (node(file_state, sibling).firstToken() > node(file_state, clause).firstToken()) {
                final_case = false;
              }
            }
          }
          if (!expression_switch || !final_statement || final_case) {
            report(PackageModelIssueKind::InvalidControlFlow, span(file_state, statement),
                   expression_switch ? "fallthrough statement is out of place"
                                     : "fallthrough is not permitted in a type switch");
          }
        } else if (branch == TokenKind::KeywordGoto &&
                   node(file_state, statement).firstToken() + 1U <
                       node(file_state, statement).tokenEnd()) {
          const std::string label = spelling(
              file_state, node(file_state, statement).firstToken() + 1U);
          if (label == "_") {
            report(PackageModelIssueKind::InvalidControlFlow,
                   span(file_state, statement),
                   "blank identifier is not a declared label");
            continue;
          }
          std::optional<std::uint32_t> target;
          for (std::uint32_t candidate = 0;
               candidate < file_state.tree->nodes().size(); ++candidate) {
            if (node(file_state, candidate).kind() != SyntaxKind::LabeledStmt ||
                nearest_function(candidate) != function ||
                spelling(file_state, node(file_state, candidate).firstToken()) != label) {
              continue;
            }
            target = candidate;
            break;
          }
          if (!target) {
            report(PackageModelIssueKind::InvalidControlFlow, span(file_state, statement),
                   "goto target " + label + " is not declared");
            continue;
          }
          const auto enclosing_block = [&](std::uint32_t candidate) {
            for (std::uint32_t current = candidate; current != UINT32_MAX;) {
              if (current >= file_state.tree->nodes().size()) {
                break;
              }
              if (node(file_state, current).kind() == SyntaxKind::BlockStmt) {
                return current;
              }
              current = node(file_state, current).parentIndex();
            }
            return UINT32_MAX;
          };
          const std::uint32_t branch_block = enclosing_block(statement);
          const std::uint32_t target_block = enclosing_block(*target);
          bool target_is_ancestor = false;
          for (std::uint32_t current = branch_block; current != UINT32_MAX;) {
            if (current == target_block) {
              target_is_ancestor = true;
              break;
            }
            current = current < file_state.tree->nodes().size()
                          ? node(file_state, current).parentIndex()
                          : UINT32_MAX;
          }
          if (!target_is_ancestor) {
            report(PackageModelIssueKind::InvalidControlFlow,
                   span(file_state, statement),
                   "goto " + label + " jumps into a block");
            continue;
          }
          if (branch_block == target_block &&
              node(file_state, statement).firstToken() <
                  node(file_state, *target).firstToken()) {
            const ScopeID block_scope = scopeAt(file_state, statement);
            const std::uint32_t branch_offset =
                span(file_state, statement).end().offset();
            const std::uint32_t target_offset =
                span(file_state, *target).begin().offset();
            const auto declaration = std::find_if(
                model_.scopeGraph().objects().begin(),
                model_.scopeGraph().objects().end(),
                [&](const SemanticObject &candidate) {
                  return candidate.kind == ObjectKind::Variable &&
                         candidate.parent_scope == block_scope &&
                         candidate.declaration.isValid() &&
                         candidate.declaration.begin().offset() >= branch_offset &&
                         candidate.declaration.begin().offset() < target_offset;
                });
            if (declaration != model_.scopeGraph().objects().end()) {
              report(PackageModelIssueKind::InvalidControlFlow,
                     span(file_state, statement),
                     "goto " + label +
                         " jumps over a local variable declaration");
            }
          }
        }
      }
    }

    active_function_dependency_ = {};

    for (std::uint32_t function = 0; function < file_state.tree->nodes().size(); ++function) {
      const SyntaxKind kind = node(file_state, function).kind();
      if (kind != SyntaxKind::FuncDecl && kind != SyntaxKind::MethodDecl &&
          kind != SyntaxKind::FunctionLiteralExpr) {
        continue;
      }
      const auto signature_entry =
          function_signatures_.find(nodeKey(file_state.tokens->file(), function));
      const SemanticType *signature =
          signature_entry == function_signatures_.end()
              ? nullptr
              : types.type(types.underlying(signature_entry->second));
      if (signature == nullptr || signature->kind != TypeKind::Signature ||
          signature->result_count == 0U) {
        continue;
      }
      const auto body = firstChild(file_state, function, SyntaxKind::BlockStmt);
      if (body && !is_terminating(*body)) {
        report(PackageModelIssueKind::InvalidControlFlow, span(file_state, *body),
               "missing return");
      }
    }
  }
}

void SourceChecker::checkPackageRules() {
  std::vector<EntryFunction> entries;
  std::vector<SourceSpan> entry_sources;
  for (FileState &file_state : files_) {
    for (std::uint32_t node_index = 0; node_index < file_state.tree->nodes().size(); ++node_index) {
      const SyntaxKind kind = node(file_state, node_index).kind();
      if (kind != SyntaxKind::FuncDecl && kind != SyntaxKind::MethodDecl) {
        continue;
      }
      const std::string name = spelling(file_state, namedDeclarationToken(file_state, node_index));
      const auto signature =
          function_signatures_.find(nodeKey(file_state.tokens->file(), node_index));
      entries.push_back(EntryFunction{
          name, signature == function_signatures_.end() ? invalidType() : signature->second,
          kind == SyntaxKind::MethodDecl,
          firstChild(file_state, node_index, SyntaxKind::TypeParameters).has_value()});
      entry_sources.push_back(span(file_state, node_index));
    }
  }
  const auto entry_errors = checkEntryFunctions(
      model_.packageName(), ArrayRef<EntryFunction>(entries.data(), entries.size()),
      model_.typeContext());
  for (const EntryError &error : entry_errors) {
    const SourceSpan source = error.function && *error.function < entry_sources.size()
                                  ? entry_sources[*error.function]
                                  : SourceSpan{};
    report(PackageModelIssueKind::InvalidDeclaration, source, error.message);
  }

  for (std::size_t index = 0; index < model_.imports().size(); ++index) {
    const ImportSpec &import = model_.imports()[index];
    if (!import.blank && used_imports_.find(index) == used_imports_.end()) {
      report(PackageModelIssueKind::UnusedImport, import.declaration,
             "import " + import.path + " is not used");
    }
  }
  for (const SemanticObject &object : model_.scopeGraph().objects()) {
    const SemanticScope *scope = model_.scopeGraph().scope(object.parent_scope);
    if (object.kind == ObjectKind::Variable && scope != nullptr &&
        scope->kind != ScopeKind::Package && scope->kind != ScopeKind::Universe &&
        object.name != "_" && !object.used &&
        parameter_objects_.find(object.id.value()) == parameter_objects_.end()) {
      report(PackageModelIssueKind::InvalidDeclaration, object.declaration,
             "declared and not used: " + object.name, object.id);
    }
  }
}

} // namespace

Result<bool, PackageModelError>
checkPackageSemantics(SemanticPackageModel &model, ArrayRef<SemanticFileInput> files,
                      const SourceManager &sources, const SemanticImportResolver &imports,
                      SemanticCheckOptions options) {
  if (files.size() != model.key().files().size()) {
    return Result<bool, PackageModelError>::failure(
        PackageModelError{PackageModelErrorCode::InputCountMismatch,
                          "semantic checker input count does not match package model"});
  }
  for (std::size_t index = 0; index < files.size(); ++index) {
    if (files[index].tokens == nullptr || files[index].syntax == nullptr ||
        files[index].tokens->file() != model.key().files()[index] ||
        files[index].syntax->file() != model.key().files()[index]) {
      return Result<bool, PackageModelError>::failure(
          PackageModelError{PackageModelErrorCode::InvalidFileIdentity,
                            "semantic checker token/tree identity does not match package model"});
    }
  }
  SourceChecker checker(model, files, sources, imports, options);
  return Result<bool, PackageModelError>::success(checker.run());
}

} // namespace lions::sema
