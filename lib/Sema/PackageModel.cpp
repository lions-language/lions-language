// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/PackageModel.h"

#include "lions/Basic/SourceManager.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <ostream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lions::sema {
namespace {

using lex::TokenKind;
using parse::SyntaxKind;

std::uint64_t syntaxKey(FileID file, std::uint32_t node) noexcept {
  return (static_cast<std::uint64_t>(file.value()) << 32U) | node;
}

SourceSpan tokenRangeSpan(const lex::TokenBuffer &tokens, const SourceManager &sources,
                          std::uint32_t begin, std::uint32_t end) {
  if (begin >= end || end > tokens.tokens().size()) {
    return {};
  }
  auto span = sources.getSpan(tokens.tokens()[begin].span().begin(),
                              tokens.tokens()[end - 1U].span().end());
  return span ? span.value() : SourceSpan{};
}

std::string spelling(const lex::TokenBuffer &tokens, const SourceManager &sources,
                     std::uint32_t index) {
  auto value = tokens.spelling(sources, index);
  return value ? std::string(value.value()) : std::string{};
}

bool hasAncestor(ArrayRef<parse::SyntaxNode> nodes, std::uint32_t index, SyntaxKind kind) noexcept {
  for (std::uint32_t parent = nodes[index].parentIndex(); parent != UINT32_MAX;) {
    if (parent >= nodes.size()) {
      return false;
    }
    if (nodes[parent].kind() == kind) {
      return true;
    }
    parent = nodes[parent].parentIndex();
  }
  return false;
}

std::uint32_t nearestFunctionAncestor(ArrayRef<parse::SyntaxNode> nodes,
                                      std::uint32_t index) noexcept {
  for (std::uint32_t parent = nodes[index].parentIndex(); parent != UINT32_MAX;) {
    if (parent >= nodes.size()) {
      return UINT32_MAX;
    }
    if (nodes[parent].kind() == SyntaxKind::FuncDecl ||
        nodes[parent].kind() == SyntaxKind::MethodDecl ||
        nodes[parent].kind() == SyntaxKind::FunctionLiteralExpr) {
      return parent;
    }
    parent = nodes[parent].parentIndex();
  }
  return UINT32_MAX;
}

std::vector<std::uint32_t> leadingNames(const parse::SyntaxNode &node,
                                        const lex::TokenBuffer &tokens,
                                        bool stop_at_define = false) {
  std::vector<std::uint32_t> names;
  bool expect_name = true;
  for (std::uint32_t index = node.firstToken();
       index < node.tokenEnd() && index < tokens.tokens().size(); ++index) {
    const TokenKind kind = tokens.tokens()[index].kind();
    if (stop_at_define && kind == TokenKind::Define) {
      break;
    }
    if (expect_name && kind == TokenKind::Identifier) {
      names.push_back(index);
      expect_name = false;
      continue;
    }
    if (!expect_name && kind == TokenKind::Comma) {
      expect_name = true;
      continue;
    }
    if (!names.empty()) {
      break;
    }
  }
  return names;
}

std::vector<std::uint32_t> functionName(const parse::SyntaxNode &node,
                                        const lex::TokenBuffer &tokens) {
  std::uint32_t parenthesis_depth = 0;
  bool receiver_complete = node.kind() == SyntaxKind::FuncDecl;
  for (std::uint32_t index = node.firstToken();
       index < node.tokenEnd() && index < tokens.tokens().size(); ++index) {
    const TokenKind kind = tokens.tokens()[index].kind();
    if (node.kind() == SyntaxKind::MethodDecl && !receiver_complete) {
      if (kind == TokenKind::LeftParen) {
        ++parenthesis_depth;
      } else if (kind == TokenKind::RightParen && parenthesis_depth != 0) {
        --parenthesis_depth;
        receiver_complete = parenthesis_depth == 0;
      }
      continue;
    }
    if (kind == TokenKind::Identifier) {
      return {index};
    }
  }
  return {};
}

bool isDescendantOf(ArrayRef<parse::SyntaxNode> nodes, std::uint32_t candidate,
                    std::uint32_t ancestor) noexcept {
  for (std::uint32_t parent = nodes[candidate].parentIndex(); parent != UINT32_MAX;) {
    if (parent == ancestor) {
      return true;
    }
    if (parent >= nodes.size()) {
      return false;
    }
    parent = nodes[parent].parentIndex();
  }
  return false;
}

std::vector<std::uint32_t> parameterNames(ArrayRef<parse::SyntaxNode> nodes,
                                          std::uint32_t node_index,
                                          const lex::TokenBuffer &tokens) {
  const parse::SyntaxNode &node = nodes[node_index];
  std::uint32_t type_begin = node.tokenEnd();
  for (std::uint32_t candidate = node_index + 1U; candidate < nodes.size(); ++candidate) {
    if (!isDescendantOf(nodes, candidate, node_index)) {
      if (nodes[candidate].firstToken() >= node.tokenEnd()) {
        break;
      }
      continue;
    }
    if (nodes[candidate].kind() == SyntaxKind::Type) {
      type_begin = nodes[candidate].firstToken();
      break;
    }
  }
  std::vector<std::uint32_t> names;
  bool list_has_named_parameters = false;
  if (node.parentIndex() != UINT32_MAX && node.parentIndex() < nodes.size()) {
    for (std::uint32_t candidate = node.parentIndex() + 1U; candidate < nodes.size();
         ++candidate) {
      if (nodes[candidate].parentIndex() != node.parentIndex()) {
        if (nodes[candidate].firstToken() >= nodes[node.parentIndex()].tokenEnd()) {
          break;
        }
        continue;
      }
      if (nodes[candidate].kind() != SyntaxKind::ParameterDecl) {
        continue;
      }
      for (std::uint32_t nested = candidate + 1U; nested < nodes.size(); ++nested) {
        if (!isDescendantOf(nodes, nested, candidate)) {
          if (nodes[nested].firstToken() >= nodes[candidate].tokenEnd()) {
            break;
          }
          continue;
        }
        if (nodes[nested].parentIndex() == candidate &&
            nodes[nested].kind() == SyntaxKind::Type &&
            nodes[nested].firstToken() > nodes[candidate].firstToken()) {
          list_has_named_parameters = true;
          break;
        }
      }
      if (list_has_named_parameters) {
        break;
      }
    }
  }
  if (list_has_named_parameters && type_begin == node.firstToken() &&
      tokens.tokens()[node.firstToken()].kind() == TokenKind::Identifier) {
    return {node.firstToken()};
  }
  bool expect_name = true;
  for (std::uint32_t index = node.firstToken(); index < type_begin; ++index) {
    const TokenKind kind = tokens.tokens()[index].kind();
    if (expect_name && kind == TokenKind::Identifier) {
      names.push_back(index);
      expect_name = false;
    } else if (!expect_name && kind == TokenKind::Comma) {
      expect_name = true;
    }
  }
  return names;
}

std::vector<std::uint32_t> shortDeclarationNames(ArrayRef<parse::SyntaxNode> nodes,
                                                 std::uint32_t node_index,
                                                 const lex::TokenBuffer &tokens) {
  const parse::SyntaxNode &statement = nodes[node_index];
  for (std::uint32_t candidate = node_index; candidate-- > 0;) {
    const parse::SyntaxNode &node = nodes[candidate];
    if (node.kind() == SyntaxKind::ExpressionList &&
        node.parentIndex() == statement.parentIndex() &&
        node.tokenEnd() == statement.firstToken()) {
      return leadingNames(node, tokens);
    }
  }
  return {};
}

ScopeID nearestMappedScope(ArrayRef<parse::SyntaxNode> nodes, std::uint32_t node_index,
                           const std::unordered_map<std::uint32_t, ScopeID> &node_scopes,
                           ScopeID fallback) noexcept {
  for (std::uint32_t parent = nodes[node_index].parentIndex(); parent != UINT32_MAX;) {
    if (parent >= nodes.size()) {
      return fallback;
    }
    const auto found = node_scopes.find(parent);
    if (found != node_scopes.end()) {
      return found->second;
    }
    parent = nodes[parent].parentIndex();
  }
  return fallback;
}

bool introducesLexicalBlock(SyntaxKind kind) noexcept {
  switch (kind) {
  case SyntaxKind::BlockStmt:
  case SyntaxKind::IfStmt:
  case SyntaxKind::ForStmt:
  case SyntaxKind::SwitchStmt:
  case SyntaxKind::TypeSwitchStmt:
  case SyntaxKind::CaseClause:
  case SyntaxKind::SelectStmt:
  case SyntaxKind::CommClause:
    return true;
  default:
    return false;
  }
}

void initializeUniverse(SemanticPackageModel &model) {
  ScopeGraph &scopes = model.scopeGraph();
  TypeContext &types = model.typeContext();
  const ScopeID universe = scopes.universeScope();
  const auto declare_type = [&](std::string name, TypeID type) {
    static_cast<void>(scopes.declareObject(universe, ObjectKind::TypeName, std::move(name), type));
  };
  constexpr std::array<BasicKind, 17> basics{
      BasicKind::Bool,    BasicKind::Int,     BasicKind::Int8,      BasicKind::Int16,
      BasicKind::Int32,   BasicKind::Int64,   BasicKind::Uint,      BasicKind::Uint8,
      BasicKind::Uint16,  BasicKind::Uint32,  BasicKind::Uint64,    BasicKind::Uintptr,
      BasicKind::Float32, BasicKind::Float64, BasicKind::Complex64, BasicKind::Complex128,
      BasicKind::String};
  for (const BasicKind basic : basics) {
    declare_type(std::string(basicKindName(basic)), types.basic(basic));
  }
  declare_type("byte", types.alias("", "byte", types.basic(BasicKind::Uint8)));
  declare_type("rune", types.alias("", "rune", types.basic(BasicKind::Int32)));
  declare_type("any", types.alias("", "any", types.interfaceType()));
  declare_type("comparable", types.alias("", "comparable", types.interfaceType()));
  const TypeID error_signature =
      types.signature({}, {types.basic(BasicKind::String)}, false);
  const TypeID error_interface =
      types.interfaceType({Method{"Error", error_signature, false, ""}});
  const TypeID error_type = types.named("", "error");
  static_cast<void>(types.setNamedUnderlying(error_type, error_interface));
  declare_type("error", error_type);
  static_cast<void>(scopes.declareObject(universe, ObjectKind::Constant, "true",
                                         types.basic(BasicKind::UntypedBool)));
  static_cast<void>(scopes.declareObject(universe, ObjectKind::Constant, "false",
                                         types.basic(BasicKind::UntypedBool)));
  static_cast<void>(
      scopes.declareObject(universe, ObjectKind::Nil, "nil", types.basic(BasicKind::UntypedNil)));
  for (std::size_t index = 0; index <= static_cast<std::size_t>(BuiltinKind::Recover); ++index) {
    static_cast<void>(
        scopes.declareObject(universe, ObjectKind::Builtin,
                             std::string(builtinKindName(static_cast<BuiltinKind>(index)))));
  }
}

void reportDuplicate(SemanticPackageModel &model, ScopeID scope, std::string name,
                     SourceSpan source, const DeclarationError &error) {
  const ObjectID recovery = model.scopeGraph().addInvalidObject(scope, std::move(name), source);
  model.recordIssue(PackageModelIssue{PackageModelIssueKind::DuplicateDeclaration, source,
                                      error.message, recovery});
}

void declareNames(SemanticPackageModel &model, ScopeID scope, ObjectKind kind,
                  const std::vector<std::uint32_t> &names, const lex::TokenBuffer &tokens,
                  const SourceManager &sources, bool package_level,
                  std::uint32_t visible_from_override = 0) {
  for (const std::uint32_t token_index : names) {
    const std::string name = spelling(tokens, sources, token_index);
    const SourceSpan source = tokens.tokens()[token_index].span();
    // The scope of a local type name begins at its identifier, which is
    // earlier than the end-of-spec rule used by local const/var declarations.
    // This distinction is what permits `type F func(F)` inside a function.
    const std::uint32_t visible_from =
        package_level                  ? 0
        : kind == ObjectKind::TypeName ? source.end().offset()
        : visible_from_override != 0   ? visible_from_override
                                       : source.end().offset();
    auto declared = model.scopeGraph().declareObject(scope, kind, name, {}, source, visible_from,
                                                     model.key().packagePath());
    if (!declared) {
      reportDuplicate(model, scope, name, source, declared.error());
      continue;
    }
    if (package_level) {
      model.declarationGraph().addDeclaration(declared.value());
    }
  }
}

} // namespace

std::string_view packageModelIssueKindName(PackageModelIssueKind kind) noexcept {
  switch (kind) {
  case PackageModelIssueKind::InvalidInput:
    return "invalid-input";
  case PackageModelIssueKind::SyntaxError:
    return "syntax-error";
  case PackageModelIssueKind::PackageNameMismatch:
    return "package-name-mismatch";
  case PackageModelIssueKind::DuplicateDeclaration:
    return "duplicate-declaration";
  case PackageModelIssueKind::InvalidDeclaration:
    return "invalid-declaration";
  case PackageModelIssueKind::InvalidImport:
    return "invalid-import";
  case PackageModelIssueKind::UndefinedName:
    return "undefined-name";
  case PackageModelIssueKind::InvalidType:
    return "invalid-type";
  case PackageModelIssueKind::InvalidExpression:
    return "invalid-expression";
  case PackageModelIssueKind::InvalidAssignment:
    return "invalid-assignment";
  case PackageModelIssueKind::InvalidStatement:
    return "invalid-statement";
  case PackageModelIssueKind::InvalidControlFlow:
    return "invalid-control-flow";
  case PackageModelIssueKind::UnusedImport:
    return "unused-import";
  }
  return "unknown";
}

ArrayRef<ScopeID> SemanticPackageModel::fileScopes() const noexcept {
  return ArrayRef<ScopeID>(file_scopes_.data(), file_scopes_.size());
}

ArrayRef<ImportSpec> SemanticPackageModel::imports() const noexcept {
  return ArrayRef<ImportSpec>(imports_.data(), imports_.size());
}

ArrayRef<PackageModelIssue> SemanticPackageModel::issues() const noexcept {
  return ArrayRef<PackageModelIssue>(issues_.data(), issues_.size());
}

ExpressionID SemanticPackageModel::recordExpression(FileID file, std::uint32_t syntax_node,
                                                     Operand operand) {
  const ExpressionID expression = expressions_.record(std::move(operand));
  syntax_expressions_[syntaxKey(file, syntax_node)] = expression;
  return expression;
}

const Operand *SemanticPackageModel::expression(FileID file,
                                                std::uint32_t syntax_node) const noexcept {
  const auto found = syntax_expressions_.find(syntaxKey(file, syntax_node));
  return found == syntax_expressions_.end() ? nullptr : expressions_.lookup(found->second);
}

void SemanticPackageModel::recordSelection(FileID file, std::uint32_t syntax_node,
                                           Selection selection) {
  selections_[syntaxKey(file, syntax_node)] = std::move(selection);
}

const Selection *SemanticPackageModel::selection(FileID file,
                                                 std::uint32_t syntax_node) const noexcept {
  const auto found = selections_.find(syntaxKey(file, syntax_node));
  return found == selections_.end() ? nullptr : &found->second;
}

void SemanticPackageModel::recordInstanceArguments(FileID file, std::uint32_t syntax_node,
                                                   std::vector<TypeID> arguments) {
  instances_[syntaxKey(file, syntax_node)] = std::move(arguments);
}

ArrayRef<TypeID> SemanticPackageModel::instanceArguments(FileID file,
                                                        std::uint32_t syntax_node) const noexcept {
  const auto found = instances_.find(syntaxKey(file, syntax_node));
  if (found == instances_.end()) {
    return {};
  }
  return ArrayRef<TypeID>(found->second.data(), found->second.size());
}

void SemanticPackageModel::recordGenericFunction(ObjectID object, GenericFunction function) {
  if (object.isValid() && function.origin == object) {
    generic_functions_.insert_or_assign(object.value(), std::move(function));
  }
}

const GenericFunction *SemanticPackageModel::genericFunction(ObjectID object) const noexcept {
  const auto found = generic_functions_.find(object.value());
  return found == generic_functions_.end() ? nullptr : &found->second;
}

void SemanticPackageModel::recordConstant(ObjectID object, ConstantValue value) {
  if (object.isValid()) {
    constants_[object.value()] = std::move(value);
  }
}

const ConstantValue *SemanticPackageModel::constant(ObjectID object) const noexcept {
  const auto found = constants_.find(object.value());
  return found == constants_.end() ? nullptr : &found->second;
}

Result<ObjectID, DeclarationError>
SemanticPackageModel::bindDefaultImport(std::size_t import_index, std::string package_name) {
  if (import_index >= imports_.size() || imports_[import_index].explicit_name ||
      package_name.empty() || package_name == "_" || package_name == ".") {
    return Result<ObjectID, DeclarationError>::failure(
        DeclarationError{DeclarationErrorCode::EmptyName,
                         "default import cannot be bound to an empty package name",
                         {}});
  }
  const auto file =
      std::find(key_.files().begin(), key_.files().end(), imports_[import_index].file);
  if (file == key_.files().end()) {
    return Result<ObjectID, DeclarationError>::failure(
        DeclarationError{DeclarationErrorCode::InvalidScope,
                         "default import file is not part of the package key",
                         {}});
  }
  const std::size_t file_index = static_cast<std::size_t>(file - key_.files().begin());
  auto declared =
      scopes_.declareObject(file_scopes_[file_index], ObjectKind::PackageName, package_name, {},
                            imports_[import_index].declaration,
                            imports_[import_index].declaration.end().offset(), key_.packagePath());
  if (declared) {
    imports_[import_index].local_name = std::move(package_name);
    imports_[import_index].object = declared.value();
  }
  return declared;
}

void printSemanticPackageModel(const SemanticPackageModel &model, std::ostream &stream) {
  stream << "package path=" << model.key().packagePath() << " name=" << model.packageName()
         << " accepted=" << (model.hadErrors() ? "false" : "true") << '\n';
  for (const ImportSpec &import : model.imports()) {
    stream << "import file=" << import.file.value() << " path=" << import.path
           << " name=" << import.local_name << " blank=" << (import.blank ? "true" : "false")
           << " dot=" << (import.dot ? "true" : "false") << '\n';
  }
  for (const SemanticObject &object : model.scopeGraph().objects()) {
    stream << "object id=" << object.id.value() << " kind=" << objectKindName(object.kind)
           << " name=" << object.name << " type=" << model.typeContext().format(object.type)
           << " scope=" << object.parent_scope.value()
           << " used=" << (object.used ? "true" : "false")
           << " recovered=" << (object.recovered ? "true" : "false");
    if (const ConstantValue *constant = model.constant(object.id)) {
      stream << " constant=" << constant->format();
    }
    stream << '\n';
  }
  stream << "init-order";
  for (const ObjectID object_id : model.initializationOrder()) {
    const SemanticObject *object = model.scopeGraph().object(object_id);
    stream << ' ' << (object == nullptr ? "<invalid>" : object->name);
  }
  stream << '\n';
  for (const PackageModelIssue &issue : model.issues()) {
    stream << "issue kind=" << packageModelIssueKindName(issue.kind);
    if (issue.source.isValid()) {
      stream << " file=" << issue.source.begin().file().value()
             << " offset=" << issue.source.begin().offset();
    }
    stream << " message=" << issue.message << '\n';
  }
}

Result<SemanticPackageModel, PackageModelError>
collectFileObjects(PackageQueryKey key, ArrayRef<SemanticFileInput> files,
                   const SourceManager &sources) {
  if (files.size() != key.files().size()) {
    return Result<SemanticPackageModel, PackageModelError>::failure(
        PackageModelError{PackageModelErrorCode::InputCountMismatch,
                          "semantic file input count does not match package query key"});
  }
  for (std::size_t index = 0; index < files.size(); ++index) {
    if (files[index].tokens == nullptr || files[index].syntax == nullptr ||
        files[index].tokens->file() != key.files()[index] ||
        files[index].syntax->file() != key.files()[index]) {
      return Result<SemanticPackageModel, PackageModelError>::failure(
          PackageModelError{PackageModelErrorCode::InvalidFileIdentity,
                            "semantic token/tree FileID does not match ordered package key"});
    }
    if (!files[index].tokens->isComplete()) {
      return Result<SemanticPackageModel, PackageModelError>::failure(
          PackageModelError{PackageModelErrorCode::IncompleteTokenBuffer,
                            "semantic projection requires a complete token buffer"});
    }
    if (files[index].syntax->root() == nullptr) {
      return Result<SemanticPackageModel, PackageModelError>::failure(
          PackageModelError{PackageModelErrorCode::IncompleteSyntaxTree,
                            "semantic projection requires a source-file syntax root"});
    }
  }

  SemanticPackageModel model(std::move(key));
  initializeUniverse(model);
  for (const SemanticFileInput &file : files) {
    const lex::TokenBuffer &tokens = *file.tokens;
    const parse::SyntaxTree &tree = *file.syntax;
    const ArrayRef<parse::SyntaxNode> nodes = tree.nodes();
    const ScopeID file_scope =
        model.scopeGraph().addScope(ScopeKind::File, model.scopeGraph().packageScope());
    model.file_scopes_.push_back(file_scope);
    std::unordered_map<std::uint32_t, ScopeID> node_scopes;
    std::unordered_map<std::uint32_t, ScopeID> function_labels;
    std::unordered_map<std::uint32_t, ScopeID> function_body_scopes;
    std::unordered_map<std::string, SourceSpan> imported_paths;

    if (tree.root()->hasError()) {
      model.issues_.push_back(PackageModelIssue{PackageModelIssueKind::SyntaxError,
                                                {},
                                                "syntax recovery entered semantic projection",
                                                {}});
    }

    for (std::uint32_t node_index = 0; node_index < nodes.size(); ++node_index) {
      const parse::SyntaxNode &node = nodes[node_index];
      if (node.kind() == SyntaxKind::PackageClause) {
        for (std::uint32_t token_index = node.firstToken(); token_index < node.tokenEnd();
             ++token_index) {
          if (tokens.tokens()[token_index].kind() != TokenKind::Identifier) {
            continue;
          }
          const std::string name = spelling(tokens, sources, token_index);
          if (name == "_") {
            model.issues_.push_back(PackageModelIssue{PackageModelIssueKind::InvalidDeclaration,
                                                      tokens.tokens()[token_index].span(),
                                                      "package name cannot be the blank identifier",
                                                      {}});
          }
          if (model.package_name_.empty()) {
            model.package_name_ = name;
          } else if (model.package_name_ != name) {
            model.issues_.push_back(PackageModelIssue{
                PackageModelIssueKind::PackageNameMismatch,
                tokens.tokens()[token_index].span(),
                "source files declare different package names: " + model.package_name_ + " and " +
                    name,
                {}});
          }
          break;
        }
      }
      if (node.kind() == SyntaxKind::FuncDecl || node.kind() == SyntaxKind::MethodDecl) {
        const SourceSpan extent =
            tokenRangeSpan(tokens, sources, node.firstToken(), node.tokenEnd());
        node_scopes.emplace(node_index,
                            model.scopeGraph().addScope(ScopeKind::Function, file_scope, extent));
        function_labels.emplace(node_index,
                                model.scopeGraph().addScope(ScopeKind::Label, file_scope, extent));
      }
    }

    for (std::uint32_t node_index = 0; node_index < nodes.size(); ++node_index) {
      const parse::SyntaxNode &node = nodes[node_index];
      if (node.kind() == SyntaxKind::FunctionLiteralExpr) {
        const ScopeID parent_scope = nearestMappedScope(nodes, node_index, node_scopes, file_scope);
        const SourceSpan extent =
            tokenRangeSpan(tokens, sources, node.firstToken(), node.tokenEnd());
        node_scopes.emplace(node_index,
                            model.scopeGraph().addScope(ScopeKind::Function, parent_scope, extent));
        function_labels.emplace(
            node_index, model.scopeGraph().addScope(ScopeKind::Label, parent_scope, extent));
        continue;
      }
      if (!introducesLexicalBlock(node.kind())) {
        continue;
      }
      const ScopeID parent_scope = nearestMappedScope(nodes, node_index, node_scopes, file_scope);
      const std::uint32_t function = nearestFunctionAncestor(nodes, node_index);
      const ScopeID block_scope = model.scopeGraph().addScope(
          ScopeKind::Block, parent_scope,
          tokenRangeSpan(tokens, sources, node.firstToken(), node.tokenEnd()));
      node_scopes.emplace(node_index, block_scope);
      const auto function_scope = node_scopes.find(function);
      if (node.kind() == SyntaxKind::BlockStmt && function_scope != node_scopes.end() &&
          parent_scope == function_scope->second) {
        function_body_scopes.emplace(function, block_scope);
      }
    }

    for (std::uint32_t node_index = 0; node_index < nodes.size(); ++node_index) {
      const parse::SyntaxNode &node = nodes[node_index];
      if (node.kind() == SyntaxKind::ImportSpec) {
        std::string local_name;
        std::string path;
        SourceSpan declaration =
            tokenRangeSpan(tokens, sources, node.firstToken(), node.tokenEnd());
        bool dot = false;
        bool blank = false;
        bool explicit_name = false;
        for (std::uint32_t token_index = node.firstToken(); token_index < node.tokenEnd();
             ++token_index) {
          const TokenKind kind = tokens.tokens()[token_index].kind();
          if (kind == TokenKind::Dot) {
            dot = true;
            explicit_name = true;
            local_name = ".";
          } else if (kind == TokenKind::Identifier && path.empty()) {
            explicit_name = true;
            local_name = spelling(tokens, sources, token_index);
            blank = local_name == "_";
          } else if (kind == TokenKind::StringLiteral) {
            path = std::string(tokens.normalizedValue(token_index));
          }
        }
        if (path.empty()) {
          model.issues_.push_back(PackageModelIssue{PackageModelIssueKind::InvalidImport,
                                                    declaration,
                                                    "import path is empty or invalid",
                                                    {}});
          continue;
        }
        const auto previous_import = imported_paths.find(path);
        if (previous_import != imported_paths.end()) {
          model.issues_.push_back(
              PackageModelIssue{PackageModelIssueKind::InvalidImport,
                                declaration,
                                "import path " + path + " is repeated in one source file",
                                {}});
        } else {
          imported_paths.emplace(path, declaration);
        }
        ObjectID object;
        if (explicit_name && !blank && !dot) {
          auto declared = model.scopeGraph().declareObject(
              file_scope, ObjectKind::PackageName, local_name, {}, declaration,
              declaration.end().offset(), model.key().packagePath());
          if (!declared) {
            reportDuplicate(model, file_scope, local_name, declaration, declared.error());
          } else {
            object = declared.value();
          }
        }
        model.imports_.push_back(ImportSpec{tokens.file(), std::move(path), std::move(local_name),
                                            declaration, object, blank, dot, explicit_name});
        continue;
      }

      const bool package_level = !hasAncestor(nodes, node_index, SyntaxKind::BlockStmt);
      bool declaration_is_package_level = package_level;
      ScopeID target_scope = package_level ? model.scopeGraph().packageScope() : file_scope;
      if (!package_level) {
        target_scope = nearestMappedScope(nodes, node_index, node_scopes, file_scope);
      }
      if (node.kind() == SyntaxKind::ShortVarDeclStmt) {
        const std::vector<std::uint32_t> name_tokens =
            shortDeclarationNames(nodes, node_index, tokens);
        std::vector<std::string> short_names;
        std::vector<Operand> values;
        short_names.reserve(name_tokens.size());
        values.reserve(name_tokens.size());
        for (const std::uint32_t token : name_tokens) {
          short_names.push_back(spelling(tokens, sources, token));
          values.push_back(Operand{});
        }
        const SourceSpan declaration =
            tokenRangeSpan(tokens, sources, node.firstToken(), node.tokenEnd());
        auto declared =
            checkShortDeclaration(model.scopeGraph(), target_scope,
                                  ArrayRef<std::string>(short_names.data(), short_names.size()),
                                  ArrayRef<Operand>(values.data(), values.size()),
                                  model.typeContext(), declaration, declaration.end().offset());
        if (!declared) {
          const ObjectID recovery = model.scopeGraph().addInvalidObject(
              target_scope, short_names.empty() ? "<short-declaration>" : short_names.front(),
              declaration);
          model.issues_.push_back(PackageModelIssue{PackageModelIssueKind::InvalidDeclaration,
                                                    declaration, declared.error().message,
                                                    recovery});
        }
        continue;
      }
      ObjectKind object_kind = ObjectKind::Invalid;
      std::vector<std::uint32_t> names;
      switch (node.kind()) {
      case SyntaxKind::ConstSpec:
        object_kind = ObjectKind::Constant;
        names = leadingNames(node, tokens);
        break;
      case SyntaxKind::TypeSpec:
        object_kind = ObjectKind::TypeName;
        names = leadingNames(node, tokens);
        break;
      case SyntaxKind::VarSpec:
        object_kind = ObjectKind::Variable;
        names = leadingNames(node, tokens);
        break;
      case SyntaxKind::FuncDecl:
        object_kind = ObjectKind::Function;
        names = functionName(node, tokens);
        if (!names.empty() && spelling(tokens, sources, names.front()) == "init") {
          // init declarations are not package-scope objects and multiple init
          // functions in one package are permitted.
          names.clear();
        }
        target_scope = model.scopeGraph().packageScope();
        break;
      case SyntaxKind::MethodDecl:
        // Methods are attached to receiver types and do not occupy package scope.
        break;
      case SyntaxKind::ParameterDecl: {
        if (hasAncestor(nodes, node_index, SyntaxKind::TypeParameters)) {
          break;
        }
        const std::uint32_t function = nearestFunctionAncestor(nodes, node_index);
        const auto found = function_body_scopes.find(function);
        if (found != function_body_scopes.end()) {
          target_scope = found->second;
          names = parameterNames(nodes, node_index, tokens);
          object_kind = ObjectKind::Variable;
          declaration_is_package_level = false;
        }
        break;
      }
      case SyntaxKind::LabeledStmt: {
        const std::uint32_t function = nearestFunctionAncestor(nodes, node_index);
        const auto found = function_labels.find(function);
        if (found != function_labels.end()) {
          target_scope = found->second;
          names = leadingNames(node, tokens);
          object_kind = ObjectKind::Label;
          declaration_is_package_level = false;
        }
        break;
      }
      default:
        break;
      }
      if (object_kind != ObjectKind::Invalid && !names.empty()) {
        const std::uint32_t visible_from =
            object_kind == ObjectKind::Label ? 0
            : node.tokenEnd() <= tokens.tokens().size() && node.tokenEnd() != 0
                ? tokens.tokens()[node.tokenEnd() - 1U].span().end().offset()
                : 0;
        declareNames(model, target_scope, object_kind, names, tokens, sources,
                     declaration_is_package_level, visible_from);
      }
    }
  }
  if (model.package_name_.empty()) {
    model.issues_.push_back(PackageModelIssue{
        PackageModelIssueKind::InvalidInput, {}, "package has no recoverable package clause", {}});
  }
  return Result<SemanticPackageModel, PackageModelError>::success(std::move(model));
}

} // namespace lions::sema
