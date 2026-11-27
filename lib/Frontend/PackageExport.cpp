// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/PackageExport.h"

#include "lions/Basic/SourceManager.h"
#include "lions/CodeGen/ProductionBackend.h"
#include "lions/Frontend/PortableGenericBody.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::frontend {
namespace {

using lex::TokenKind;
using parse::SyntaxKind;

PackageExportResult failure(PackageExportErrorCode code, std::string message) {
  return PackageExportResult::failure(PackageExportError{code, std::move(message)});
}

bool contains(SourceSpan outer, SourceSpan inner) noexcept {
  return outer.isValid() && inner.isValid() && outer.begin().file() == inner.begin().file() &&
         outer.begin().offset() <= inner.begin().offset() &&
         outer.end().offset() >= inner.end().offset();
}

std::string hexadecimal(const std::array<std::uint8_t, 32> &digest) {
  std::ostringstream stream;
  stream << std::hex << std::setfill('0');
  for (std::uint8_t byte : digest) {
    stream << std::setw(2) << static_cast<unsigned>(byte);
  }
  return stream.str();
}

std::string contentDigest(std::string_view contents) {
  llvm::SHA256 hash;
  hash.update(llvm::StringRef(contents.data(), contents.size()));
  return hexadecimal(hash.final());
}

std::string baseName(std::string_view name) {
  const std::size_t slash = name.find_last_of("/\\");
  return std::string(slash == std::string_view::npos ? name : name.substr(slash + 1));
}

std::optional<ExportObjectKind> exportObjectKind(sema::ObjectKind kind) {
  switch (kind) {
  case sema::ObjectKind::Constant:
    return ExportObjectKind::Constant;
  case sema::ObjectKind::Variable:
    return ExportObjectKind::Variable;
  case sema::ObjectKind::Function:
    return ExportObjectKind::Function;
  case sema::ObjectKind::TypeName:
    return ExportObjectKind::Type;
  case sema::ObjectKind::Invalid:
  case sema::ObjectKind::PackageName:
  case sema::ObjectKind::Field:
  case sema::ObjectKind::Builtin:
  case sema::ObjectKind::Nil:
  case sema::ObjectKind::Label:
    return std::nullopt;
  }
  return std::nullopt;
}

bool statementKind(SyntaxKind kind) noexcept {
  switch (kind) {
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
}

std::vector<std::uint32_t> children(ArrayRef<parse::SyntaxNode> nodes, std::uint32_t parent) {
  std::vector<std::uint32_t> result;
  for (std::uint32_t index = parent + 1; index < nodes.size(); ++index) {
    if (nodes[index].parentIndex() == parent) {
      result.push_back(index);
    }
    if (nodes[index].firstToken() >= nodes[parent].tokenEnd()) {
      break;
    }
  }
  return result;
}

bool descendantOf(ArrayRef<parse::SyntaxNode> nodes, std::uint32_t candidate,
                  std::uint32_t ancestor) noexcept {
  for (std::uint32_t parent = nodes[candidate].parentIndex(); parent != UINT32_MAX;) {
    if (parent == ancestor)
      return true;
    if (parent >= nodes.size())
      return false;
    parent = nodes[parent].parentIndex();
  }
  return false;
}

std::optional<std::uint32_t> firstDescendant(ArrayRef<parse::SyntaxNode> nodes,
                                             std::uint32_t parent, SyntaxKind kind) {
  for (std::uint32_t index = parent + 1; index < nodes.size(); ++index) {
    if (!descendantOf(nodes, index, parent)) {
      if (nodes[index].firstToken() >= nodes[parent].tokenEnd())
        break;
      continue;
    }
    if (nodes[index].kind() == kind)
      return index;
  }
  return std::nullopt;
}

class Projection final {
public:
  Projection(PackageExportRequest request, const sema::PackageSemanticArtifact &artifact,
             ArrayRef<sema::SemanticFileInput> files, const SourceManager &sources)
      : request_(std::move(request)), artifact_(artifact), model_(*artifact.model()), files_(files),
        sources_(sources) {}

  PackageExportResult run() {
    ExportPackageModel output;
    output.package_identity = request_.package_identity;
    output.package_path = artifact_.key().packagePath();
    output.target_fingerprint = request_.target_fingerprint;
    output.runtime_fingerprint = request_.runtime_fingerprint;
    output.dependencies = std::move(request_.dependencies);
    output_ = &output;
    if (!collectSources() || !collectParameterBinders() || !collectObjects()) {
      return PackageExportResult::failure(*error_);
    }
    collectInitSummary();
    output_ = nullptr;
    return PackageExportResult::success(std::move(output));
  }

private:
  struct Binder final {
    std::string definition_key;
    std::uint32_t index = 0;
  };

  struct ProjectedGenericBody final {
    std::string encoded;
    std::vector<const sema::SemanticObject *> private_objects;
  };

  bool fail(PackageExportErrorCode code, std::string message) {
    if (!error_) {
      error_ = PackageExportError{code, std::move(message)};
    }
    return false;
  }

  bool collectSources() {
    for (const sema::SemanticFileInput &file : files_) {
      if (file.tokens == nullptr || file.syntax == nullptr ||
          file.tokens->file() != file.syntax->file()) {
        return fail(PackageExportErrorCode::InvalidSource,
                    "package export requires matching token/tree source inputs");
      }
      auto buffer = sources_.getBuffer(file.tokens->file());
      if (!buffer) {
        return fail(PackageExportErrorCode::InvalidSource, buffer.error().message);
      }
      output_->sources.push_back(
          {baseName(buffer.value().get().name()), contentDigest(buffer.value().get().contents())});
    }
    return true;
  }

  std::string definitionKey(const sema::SemanticObject &object) const {
    const auto kind = exportObjectKind(object.kind);
    return kind ? ExportMetadataCodec::definitionKey(request_.package_identity, *kind, object.name)
                : std::string{};
  }

  bool collectParameterBinders() {
    for (const sema::SemanticObject &object : model_.scopeGraph().objects()) {
      if (object.parent_scope != model_.scopeGraph().packageScope()) {
        continue;
      }
      const sema::GenericFunction *generic = model_.genericFunction(object.id);
      if (generic == nullptr) {
        continue;
      }
      const std::string definition = definitionKey(object);
      for (std::size_t index = 0; index < generic->type_parameters.size(); ++index) {
        parameter_binders_.emplace(generic->type_parameters[index].type.value(),
                                   Binder{definition, static_cast<std::uint32_t>(index)});
      }
    }
    return true;
  }

  std::string packageIdentityFor(std::string_view package_path) const {
    return package_path.empty() || package_path == artifact_.key().packagePath()
               ? request_.package_identity
               : "import-path:" + std::string(package_path);
  }

  std::string projectType(sema::TypeID id) {
    if (!id.isValid() || id == model_.typeContext().invalidType()) {
      fail(PackageExportErrorCode::UnsupportedType,
           "package export encountered an invalid semantic type");
      return {};
    }
    const auto previous = type_keys_.find(id.value());
    if (previous != type_keys_.end()) {
      return previous->second;
    }
    if (!active_types_.insert(id.value()).second) {
      const sema::SemanticType *recursive = model_.typeContext().type(id);
      if (recursive != nullptr && recursive->kind == sema::TypeKind::Pointer) {
        const auto element = type_keys_.find(recursive->element.value());
        if (element != type_keys_.end()) {
          ExportTypeRecord pointer;
          pointer.kind = ExportTypeKind::Pointer;
          pointer.element_type_keys = {element->second};
          pointer.key = ExportMetadataCodec::typeKey(pointer);
          type_keys_.emplace(id.value(), pointer.key);
          output_->types.push_back(pointer);
          return pointer.key;
        }
      }
      std::string active;
      for (std::uint32_t active_id : active_types_) {
        const sema::SemanticType *candidate =
            model_.typeContext().type(sema::TypeID(active_id));
        active += (active.empty() ? "" : ",") + std::to_string(active_id) + ":" +
                  std::to_string(candidate == nullptr ? 0U
                                                     : static_cast<unsigned>(candidate->kind)) +
                  ":" + (candidate == nullptr ? std::string("<missing>") : candidate->name) +
                  ":" +
                  std::to_string(candidate == nullptr ? 0U : candidate->element.value());
      }
      fail(PackageExportErrorCode::UnsupportedType,
           "package export encountered an unnamed recursive type id=" +
               std::to_string(id.value()) + " kind=" +
               std::to_string(recursive == nullptr ? 0U
                                                   : static_cast<unsigned>(recursive->kind)) +
               " name=" + (recursive == nullptr ? std::string("<missing>")
                                                  : recursive->name) +
               " element=" +
               std::to_string(recursive == nullptr ? 0U : recursive->element.value()) +
               " active=" + active);
      return {};
    }
    const sema::SemanticType *semantic = model_.typeContext().type(id);
    if (semantic == nullptr) {
      fail(PackageExportErrorCode::UnsupportedType,
           "package export encountered a missing semantic type");
      return {};
    }
    ExportTypeRecord record;
    switch (semantic->kind) {
    case sema::TypeKind::Invalid:
      return fail(PackageExportErrorCode::UnsupportedType,
                  "package export cannot serialize the invalid type"),
             std::string{};
    case sema::TypeKind::Basic:
      record.kind = ExportTypeKind::Basic;
      record.basic_code = static_cast<std::uint16_t>(semantic->basic) + 1U;
      break;
    case sema::TypeKind::Named: {
      record.kind = ExportTypeKind::Named;
      record.definition_key = ExportMetadataCodec::definitionKey(
          packageIdentityFor(semantic->package_path), ExportObjectKind::Type, semantic->name);
      record.key = ExportMetadataCodec::typeKey(record);
      type_keys_.emplace(id.value(), record.key);
      output_->types.push_back(record);
      const std::size_t index = output_->types.size() - 1;
      const std::string underlying = projectType(semantic->underlying);
      if (underlying.empty()) {
        return {};
      }
      output_->types[index].element_type_keys = {underlying};
      const sema::SemanticType *underlying_type =
          model_.typeContext().type(model_.typeContext().underlying(id));
      const std::vector<sema::Method> &methods =
          underlying_type != nullptr && underlying_type->kind == sema::TypeKind::Interface
              ? underlying_type->methods
              : semantic->methods;
      for (const sema::Method &method : methods) {
        const std::string signature = projectType(method.signature);
        if (signature.empty()) {
          return {};
        }
        output_->types[index].methods.push_back(
            {method.name, packageIdentityFor(method.package_path), signature});
      }
      active_types_.erase(id.value());
      return record.key;
    }
    case sema::TypeKind::Alias:
      record.kind = ExportTypeKind::Alias;
      record.definition_key = ExportMetadataCodec::definitionKey(
          packageIdentityFor(semantic->package_path), ExportObjectKind::Type, semantic->name);
      record.element_type_keys = {projectType(semantic->underlying)};
      break;
    case sema::TypeKind::Pointer:
      record.kind = ExportTypeKind::Pointer;
      record.element_type_keys = {projectType(semantic->element)};
      break;
    case sema::TypeKind::Array:
      record.kind = ExportTypeKind::Array;
      record.array_length = semantic->array_length;
      record.element_type_keys = {projectType(semantic->element)};
      break;
    case sema::TypeKind::Slice:
      record.kind = ExportTypeKind::Slice;
      record.element_type_keys = {projectType(semantic->element)};
      break;
    case sema::TypeKind::Struct:
      record.kind = ExportTypeKind::Structure;
      for (const sema::StructField &field : semantic->fields) {
        record.fields.push_back({field.name, packageIdentityFor(field.package_path),
                                 projectType(field.type), field.tag, field.embedded});
      }
      break;
    case sema::TypeKind::Map:
      record.kind = ExportTypeKind::Map;
      record.element_type_keys = {projectType(semantic->key), projectType(semantic->element)};
      break;
    case sema::TypeKind::Channel:
      record.kind = ExportTypeKind::Channel;
      record.channel_direction = static_cast<std::uint8_t>(semantic->channel_direction);
      record.element_type_keys = {projectType(semantic->element)};
      break;
    case sema::TypeKind::Tuple:
      record.kind = ExportTypeKind::Tuple;
      for (sema::TypeID element : semantic->elements) {
        record.element_type_keys.push_back(projectType(element));
      }
      break;
    case sema::TypeKind::Signature:
      record.kind = ExportTypeKind::Signature;
      for (sema::TypeID element : semantic->elements) {
        record.element_type_keys.push_back(projectType(element));
      }
      record.result_count = semantic->result_count;
      record.variadic = semantic->variadic;
      break;
    case sema::TypeKind::Interface:
      record.kind = ExportTypeKind::Interface;
      for (const sema::Method &method : semantic->methods) {
        record.methods.push_back(
            {method.name, packageIdentityFor(method.package_path), projectType(method.signature)});
      }
      break;
    case sema::TypeKind::TypeParameter: {
      const auto binder = parameter_binders_.find(id.value());
      if (binder == parameter_binders_.end()) {
        return fail(PackageExportErrorCode::UnsupportedType,
                    "package export cannot identify a type-parameter binder"),
               std::string{};
      }
      record.kind = ExportTypeKind::TypeParameter;
      record.definition_key = binder->second.definition_key;
      record.binder_index = binder->second.index;
      record.element_type_keys = {projectType(semantic->underlying)};
      break;
    }
    }
    if (error_) {
      return {};
    }
    record.key = ExportMetadataCodec::typeKey(record);
    const auto [stored, inserted] = type_keys_.emplace(id.value(), record.key);
    if (inserted) {
      output_->types.push_back(std::move(record));
    } else if (stored->second != record.key) {
      return fail(PackageExportErrorCode::UnsupportedType,
                  "package export recursive structural type key is inconsistent"),
             std::string{};
    }
    active_types_.erase(id.value());
    return stored->second;
  }

  std::optional<std::pair<std::size_t, std::uint32_t>> functionNode(SourceSpan declaration) const {
    for (std::size_t file_index = 0; file_index < files_.size(); ++file_index) {
      const auto nodes = files_[file_index].syntax->nodes();
      for (std::uint32_t index = 0; index < nodes.size(); ++index) {
        if (nodes[index].kind() != SyntaxKind::FuncDecl) {
          continue;
        }
        auto span =
            files_[file_index].syntax->span(nodes[index], *files_[file_index].tokens, sources_);
        if (span && contains(span.value(), declaration)) {
          return std::pair<std::size_t, std::uint32_t>{file_index, index};
        }
      }
    }
    return std::nullopt;
  }

  std::optional<std::uint32_t> expressionInList(ArrayRef<parse::SyntaxNode> nodes,
                                                std::uint32_t list) const {
    for (std::uint32_t child : children(nodes, list)) {
      if (nodes[child].kind() == SyntaxKind::Expression)
        return child;
    }
    return std::nullopt;
  }

  std::optional<std::uint32_t> associatedLeft(ArrayRef<parse::SyntaxNode> nodes,
                                              std::uint32_t statement) const {
    const std::uint32_t parent = nodes[statement].parentIndex();
    std::optional<std::uint32_t> result;
    for (std::uint32_t sibling : children(nodes, parent)) {
      if (nodes[sibling].kind() == SyntaxKind::ExpressionList &&
          (nodes[sibling].tokenEnd() == nodes[statement].firstToken() ||
           (nodes[sibling].firstToken() == nodes[statement].firstToken() &&
            nodes[sibling].tokenEnd() == nodes[statement].tokenEnd()))) {
        result = sibling;
      }
    }
    return result;
  }

  const sema::SemanticObject *expressionObject(std::size_t file_index,
                                               std::uint32_t expression) const {
    const auto nodes = files_[file_index].syntax->nodes();
    const FileID file = files_[file_index].tokens->file();
    if (const sema::Operand *operand = model_.expression(file, expression)) {
      if (const sema::SemanticObject *object = model_.scopeGraph().object(operand->object)) {
        return object;
      }
    }
    for (std::uint32_t index = expression + 1; index < nodes.size(); ++index) {
      if (!descendantOf(nodes, index, expression)) {
        if (nodes[index].firstToken() >= nodes[expression].tokenEnd())
          break;
        continue;
      }
      const sema::Operand *operand = model_.expression(file, index);
      const sema::SemanticObject *object =
          operand == nullptr ? nullptr : model_.scopeGraph().object(operand->object);
      if (object != nullptr)
        return object;
    }
    return nullptr;
  }

  const sema::SemanticObject *identifierExpressionObject(std::size_t file_index,
                                                         std::uint32_t expression) const {
    const auto nodes = files_[file_index].syntax->nodes();
    const auto identifier = firstDescendant(nodes, expression, SyntaxKind::IdentifierExpr);
    if (!identifier || nodes[*identifier].firstToken() != nodes[expression].firstToken() ||
        nodes[*identifier].tokenEnd() != nodes[expression].tokenEnd()) {
      return nullptr;
    }
    return expressionObject(file_index, expression);
  }

  const sema::SemanticObject *resolvedIdentifierObject(std::size_t file_index,
                                                       std::uint32_t identifier) const {
    const auto nodes = files_[file_index].syntax->nodes();
    if (identifier >= nodes.size() || nodes[identifier].kind() != SyntaxKind::IdentifierExpr)
      return nullptr;
    auto spelling = files_[file_index].tokens->spelling(
        sources_, nodes[identifier].firstToken());
    auto use_span = files_[file_index].syntax->span(
        nodes[identifier], *files_[file_index].tokens, sources_);
    if (!spelling || !use_span)
      return nullptr;
    sema::ScopeID scope = model_.scopeGraph().packageScope();
    std::uint32_t best_width = UINT32_MAX;
    for (const sema::SemanticScope &candidate : model_.scopeGraph().scopes()) {
      if (!contains(candidate.extent, use_span.value()))
        continue;
      const std::uint32_t width =
          candidate.extent.end().offset() - candidate.extent.begin().offset();
      if (width <= best_width) {
        scope = candidate.id;
        best_width = width;
      }
    }
    return model_.scopeGraph().object(model_.scopeGraph().lookup(
        scope, spelling.value(), use_span.value().begin().offset()));
  }

  bool isBool(sema::TypeID type) const {
    const sema::SemanticType *value =
        model_.typeContext().type(model_.typeContext().underlying(type));
    return value != nullptr && value->kind == sema::TypeKind::Basic &&
           value->basic == sema::BasicKind::Bool;
  }

  bool isInterface(sema::TypeID type) const {
    const sema::SemanticType *value =
        model_.typeContext().type(model_.typeContext().underlying(type));
    return value != nullptr && value->kind == sema::TypeKind::Interface;
  }

  std::optional<ProjectedGenericBody>
  portableTypeForBody(const sema::SemanticObject &object, std::size_t file_index,
                      std::uint32_t function_index,
                      const sema::GenericFunction &generic) {
    if (generic.type_parameters.size() != 1U || !generic.parameters.empty() ||
        generic.results.size() != 1U || generic.variadic) {
      return std::nullopt;
    }
    const auto reject = [&](std::string reason) -> std::optional<ProjectedGenericBody> {
      portable_v2_rejection_ = std::move(reason);
      return std::nullopt;
    };
    const sema::TypeID type_parameter = generic.type_parameters.front().type;
    const sema::SemanticType *result_pointer =
        model_.typeContext().type(model_.typeContext().unalias(generic.results.front()));
    const sema::SemanticType *result_named =
        result_pointer != nullptr && result_pointer->kind == sema::TypeKind::Pointer
            ? model_.typeContext().type(model_.typeContext().unalias(result_pointer->element))
            : nullptr;
    if (result_named == nullptr || result_named->kind != sema::TypeKind::Named)
      return reject("result is not a pointer to a checked named type");

    const auto nodes = files_[file_index].syntax->nodes();
    const FileID file = files_[file_index].tokens->file();
    const auto block = firstDescendant(nodes, function_index, SyntaxKind::BlockStmt);
    if (!block)
      return reject("body block is absent");
    std::vector<std::uint32_t> statements;
    for (const std::uint32_t child : children(nodes, *block)) {
      if (statementKind(nodes[child].kind()) && nodes[child].kind() != SyntaxKind::EmptyStmt)
        statements.push_back(child);
    }
    if (statements.size() != 3U || nodes[statements[0]].kind() != SyntaxKind::DeclStmt ||
        nodes[statements[1]].kind() != SyntaxKind::IfStmt ||
        nodes[statements[2]].kind() != SyntaxKind::ReturnStmt)
      return reject("body is not decl/if/return");

    const auto statement_span = [&](std::uint32_t node) {
      return files_[file_index].syntax->span(nodes[node], *files_[file_index].tokens, sources_);
    };
    const auto declaration_span = statement_span(statements[0]);
    const auto if_span = statement_span(statements[1]);
    if (!declaration_span || !if_span)
      return reject("body statement source spans are absent");
    const sema::SemanticObject *zero_local = nullptr;
    const sema::SemanticObject *result_local = nullptr;
    for (const sema::SemanticObject &candidate : model_.scopeGraph().objects()) {
      if (candidate.parent_scope == model_.scopeGraph().packageScope() ||
          candidate.kind != sema::ObjectKind::Variable || !candidate.declaration.isValid())
        continue;
      if (contains(declaration_span.value(), candidate.declaration)) {
        if (zero_local != nullptr || candidate.type != type_parameter)
          return reject("zero local declaration/type is ambiguous");
        zero_local = &candidate;
      } else if (contains(if_span.value(), candidate.declaration)) {
        if (result_local != nullptr || candidate.type != generic.results.front())
          return reject("if initializer local declaration/type is ambiguous");
        result_local = &candidate;
      }
    }
    if (zero_local == nullptr || result_local == nullptr)
      return reject("zero or if initializer local is absent");

    const auto identifier_objects = [&](std::uint32_t parent) {
      std::vector<const sema::SemanticObject *> result;
      for (std::uint32_t index = parent + 1; index < nodes.size(); ++index) {
        if (!descendantOf(nodes, index, parent)) {
          if (nodes[index].firstToken() >= nodes[parent].tokenEnd())
            break;
          continue;
        }
        if (nodes[index].kind() == SyntaxKind::IdentifierExpr) {
          if (const sema::SemanticObject *referenced =
                  resolvedIdentifierObject(file_index, index))
            result.push_back(referenced);
        }
      }
      return result;
    };
    const auto count_object = [](const std::vector<const sema::SemanticObject *> &objects,
                                 sema::ObjectID id) {
      return std::count_if(objects.begin(), objects.end(),
                           [&](const sema::SemanticObject *candidate) {
                             return candidate != nullptr && candidate->id == id;
                           });
    };

    const auto if_objects = identifier_objects(statements[1]);
    const sema::SemanticObject *type_of = nullptr;
    std::size_t nil_count = 0;
    for (const sema::SemanticObject *candidate : if_objects) {
      if (candidate->parent_scope == model_.scopeGraph().packageScope() &&
          candidate->kind == sema::ObjectKind::Function) {
        if (type_of != nullptr && type_of->id != candidate->id)
          return reject("if initializer calls multiple package functions");
        type_of = candidate;
      }
      nil_count += candidate->kind == sema::ObjectKind::Nil ? 1U : 0U;
    }
    if (type_of == nullptr || count_object(if_objects, zero_local->id) != 1U ||
        count_object(if_objects, result_local->id) < 2U || nil_count != 1U)
      return reject("if initializer/condition/return object graph is not canonical " +
                    std::to_string(type_of != nullptr) + "/" +
                    std::to_string(count_object(if_objects, zero_local->id)) + "/" +
                    std::to_string(count_object(if_objects, result_local->id)) + "/" +
                    std::to_string(nil_count));
    const sema::SemanticType *type_of_signature =
        model_.typeContext().type(model_.typeContext().underlying(type_of->type));
    if (type_of_signature == nullptr || type_of_signature->kind != sema::TypeKind::Signature ||
        type_of_signature->variadic || type_of_signature->result_count != 1U ||
        type_of_signature->elements.size() != 2U ||
        !isInterface(type_of_signature->elements.front()) ||
        type_of_signature->elements.back() != generic.results.front())
      return reject("TypeOf-like callee signature is incompatible");

    bool saw_not_equal = false;
    for (std::uint32_t token = nodes[statements[1]].firstToken();
         token < nodes[statements[1]].tokenEnd(); ++token) {
      saw_not_equal = saw_not_equal ||
                      files_[file_index].tokens->tokens()[token].kind() == TokenKind::BangEqual;
    }
    std::size_t if_call_count = 0;
    for (std::uint32_t index = statements[1] + 1; index < nodes.size(); ++index) {
      if (!descendantOf(nodes, index, statements[1])) {
        if (nodes[index].firstToken() >= nodes[statements[1]].tokenEnd())
          break;
        continue;
      }
      if (nodes[index].kind() == SyntaxKind::CallExpr)
        ++if_call_count;
    }
    if (!saw_not_equal || if_call_count != 1U)
      return reject("if initializer or non-nil condition is not canonical");

    const auto return_objects = identifier_objects(statements[2]);
    if (count_object(return_objects, type_of->id) != 1U ||
        std::count_if(return_objects.begin(), return_objects.end(),
                      [](const sema::SemanticObject *candidate) {
                        return candidate->kind == sema::ObjectKind::Nil;
                      }) != 1U)
      return reject("fallback return lacks the same callee or typed nil");
    bool saw_pointer_to_parameter = false;
    const sema::Selection *method_selection = nullptr;
    for (std::uint32_t index = statements[2] + 1; index < nodes.size(); ++index) {
      if (!descendantOf(nodes, index, statements[2])) {
        if (nodes[index].firstToken() >= nodes[statements[2]].tokenEnd())
          break;
        continue;
      }
      if (const sema::Operand *operand = model_.expression(file, index)) {
        const sema::SemanticType *operand_type =
            model_.typeContext().type(model_.typeContext().unalias(operand->type));
        saw_pointer_to_parameter =
            saw_pointer_to_parameter ||
            (operand_type != nullptr && operand_type->kind == sema::TypeKind::Pointer &&
             operand_type->element == type_parameter);
      }
      if (nodes[index].kind() == SyntaxKind::SelectorExpr) {
        const sema::Selection *selection = model_.selection(file, index);
        if (selection != nullptr && selection->kind == sema::SelectionKind::MethodValue) {
          if (method_selection != nullptr)
            return reject("fallback return contains multiple method selections");
          method_selection = selection;
        }
      }
    }
    const sema::Method *selected_method = nullptr;
    if (method_selection != nullptr && method_selection->receiver == generic.results.front()) {
      for (const sema::Method &method : result_named->methods) {
        if (method.name == method_selection->name && method.pointer_receiver &&
            method.signature == method_selection->type) {
          if (selected_method != nullptr)
            return reject("fallback method selection is ambiguous");
          selected_method = &method;
        }
      }
    }
    const sema::SemanticType *method_signature =
        selected_method == nullptr
            ? nullptr
            : model_.typeContext().type(model_.typeContext().underlying(selected_method->signature));
    if (!saw_pointer_to_parameter || selected_method == nullptr || method_signature == nullptr ||
        method_signature->kind != sema::TypeKind::Signature || method_signature->variadic ||
        method_signature->result_count != 1U || method_signature->elements.size() != 1U ||
        method_signature->elements.front() != generic.results.front())
      return reject("fallback pointer conversion or method signature is incompatible");

    const std::string result_type_key = projectType(generic.results.front());
    const std::string type_of_key = definitionKey(*type_of);
    const std::string method_key = ExportMetadataCodec::definitionKey(
        packageIdentityFor(selected_method->package_path), ExportObjectKind::Function,
        selected_method->name, result_type_key);
    if (result_type_key.empty() || type_of_key.empty() || method_key.empty())
      return reject("portable v2 persistent callee/type identities are incomplete");
    portable::v2::Body body;
    body.type_parameter_count = 1;
    body.result_type = portable::v2::Type::exported(result_type_key);
    body.locals = {
        {portable::v2::Type::typeParameter(0), portable::v2::LocalInitializer::Zero},
        {portable::v2::Type::emptyInterface(), portable::v2::LocalInitializer::None},
        {portable::v2::Type::exported(result_type_key), portable::v2::LocalInitializer::None},
        {portable::v2::Type::pointerToTypeParameter(0), portable::v2::LocalInitializer::Nil},
        {portable::v2::Type::emptyInterface(), portable::v2::LocalInitializer::None},
        {portable::v2::Type::exported(result_type_key), portable::v2::LocalInitializer::None},
        {portable::v2::Type::exported(result_type_key), portable::v2::LocalInitializer::None},
    };
    body.blocks = {
        {portable::v2::Terminator::interfaceBox(0, 1, 1, 8)},
        {portable::v2::Terminator::call(portable::v2::Callee::function(type_of_key), {1}, 2, 2)},
        {portable::v2::Terminator::branchNonNil(2, 3, 4)},
        {portable::v2::Terminator::returnValue(2)},
        {portable::v2::Terminator::interfaceBox(3, 4, 5, 8)},
        {portable::v2::Terminator::call(portable::v2::Callee::function(type_of_key), {4}, 5, 6)},
        {portable::v2::Terminator::call(
            portable::v2::Callee::pointerMethod(method_key, result_type_key), {5}, 6, 7)},
        {portable::v2::Terminator::returnValue(6)},
        {portable::v2::Terminator::panic()},
    };
    auto encoded = portable::v2::Codec::encode(std::move(body));
    if (!encoded)
      return reject("portable v2 canonical body encoding failed");
    static_cast<void>(object);
    return ProjectedGenericBody{std::move(encoded).value(), {}};
  }

  std::optional<ProjectedGenericBody>
  portableEscapeBody(std::size_t file_index, std::uint32_t function_index,
                     const sema::GenericFunction &generic) const {
    const auto nodes = files_[file_index].syntax->nodes();
    const auto block = firstDescendant(nodes, function_index, SyntaxKind::BlockStmt);
    if (!block)
      return std::nullopt;
    std::vector<std::uint32_t> body_statements;
    for (std::uint32_t child : children(nodes, *block)) {
      if (child == *block || nodes[child].kind() == SyntaxKind::ExpressionList ||
          nodes[child].kind() == SyntaxKind::EmptyStmt) {
        continue;
      }
      body_statements.push_back(child);
    }
    if (body_statements.size() != 2U || nodes[body_statements[0]].kind() != SyntaxKind::IfStmt ||
        nodes[body_statements[1]].kind() != SyntaxKind::ReturnStmt) {
      return std::nullopt;
    }
    const std::uint32_t if_statement = body_statements[0];
    std::vector<std::uint32_t> if_blocks;
    std::optional<std::uint32_t> condition_statement;
    bool unsupported_if_child = false;
    for (std::uint32_t child : children(nodes, if_statement)) {
      if (nodes[child].kind() == SyntaxKind::BlockStmt)
        if_blocks.push_back(child);
      if (nodes[child].kind() == SyntaxKind::ExprStmt)
        condition_statement = child;
      if (statementKind(nodes[child].kind()) && nodes[child].kind() != SyntaxKind::ExprStmt) {
        unsupported_if_child = true;
      }
    }
    if (if_blocks.size() != 1U || !condition_statement || unsupported_if_child)
      return std::nullopt;
    const auto condition_list = associatedLeft(nodes, *condition_statement);
    const auto condition_expression =
        condition_list ? expressionInList(nodes, *condition_list) : std::nullopt;
    const sema::SemanticObject *condition =
        condition_expression ? identifierExpressionObject(file_index, *condition_expression)
                             : nullptr;

    std::vector<std::uint32_t> then_statements;
    for (std::uint32_t child : children(nodes, if_blocks.front())) {
      if (nodes[child].kind() != SyntaxKind::ExpressionList &&
          nodes[child].kind() != SyntaxKind::EmptyStmt) {
        then_statements.push_back(child);
      }
    }
    if (then_statements.size() != 1U ||
        nodes[then_statements.front()].kind() != SyntaxKind::AssignmentStmt) {
      return std::nullopt;
    }
    const std::uint32_t assignment = then_statements.front();
    if (files_[file_index].tokens->tokens()[nodes[assignment].firstToken()].kind() !=
        TokenKind::Assign) {
      return std::nullopt;
    }
    const auto left_list = associatedLeft(nodes, assignment);
    const auto right_list = firstDescendant(nodes, assignment, SyntaxKind::ExpressionList);
    const auto left_expression = left_list ? expressionInList(nodes, *left_list) : std::nullopt;
    const auto right_expression = right_list ? expressionInList(nodes, *right_list) : std::nullopt;
    const sema::SemanticObject *destination =
        left_expression ? identifierExpressionObject(file_index, *left_expression) : nullptr;
    const sema::SemanticObject *source =
        right_expression ? identifierExpressionObject(file_index, *right_expression) : nullptr;

    const auto return_list = firstDescendant(nodes, body_statements[1], SyntaxKind::ExpressionList);
    const auto return_expression =
        return_list ? expressionInList(nodes, *return_list) : std::nullopt;
    const sema::SemanticObject *returned =
        return_expression ? identifierExpressionObject(file_index, *return_expression) : nullptr;
    if (condition == nullptr || destination == nullptr || source == nullptr ||
        returned == nullptr || condition->parent_scope != model_.scopeGraph().packageScope() ||
        destination->parent_scope != model_.scopeGraph().packageScope() ||
        condition->kind != sema::ObjectKind::Variable ||
        destination->kind != sema::ObjectKind::Variable || !isBool(condition->type) ||
        !isInterface(destination->type) || source->id != returned->id ||
        source->parent_scope == model_.scopeGraph().packageScope() ||
        source->kind != sema::ObjectKind::Variable || source->type != generic.parameters.front()) {
      return std::nullopt;
    }
    const std::string condition_key = definitionKey(*condition);
    const std::string destination_key = definitionKey(*destination);
    if (condition_key.empty() || destination_key.empty())
      return std::nullopt;
    portable::v1::Body body;
    body.argument_count = 1;
    body.blocks = {
        {{},
         portable::v1::Terminator::branch(portable::v1::Value::privateGlobal(condition_key), 1, 2)},
        {{{portable::v1::InstructionKind::StoreInterfaceGlobal,
           portable::v1::Value::privateGlobal(destination_key), portable::v1::Value::argument(0)}},
         portable::v1::Terminator::goTo(2)},
        {{}, portable::v1::Terminator::returnValue(portable::v1::Value::argument(0))},
    };
    auto encoded = portable::v1::Codec::encode(std::move(body));
    if (!encoded)
      return std::nullopt;
    return ProjectedGenericBody{std::move(encoded).value(), {condition, destination}};
  }

  std::optional<ProjectedGenericBody> portableGenericBody(const sema::SemanticObject &object,
                                                          const sema::GenericFunction &generic,
                                                          std::string &source_path) {
    if (generic.type_parameters.size() != 1) {
      return std::nullopt;
    }
    const auto located = functionNode(object.declaration);
    if (!located) {
      return std::nullopt;
    }
    const auto [file_index, function_index] = *located;
    auto buffer = sources_.getBuffer(files_[file_index].tokens->file());
    if (!buffer) {
      return std::nullopt;
    }
    source_path = baseName(buffer.value().get().name());
    if (auto type_for = portableTypeForBody(object, file_index, function_index, generic)) {
      return type_for;
    }
    if (generic.parameters.size() != 1 || generic.results.size() != 1 ||
        generic.parameters.front() != generic.type_parameters[0].type ||
        generic.results.front() != generic.type_parameters[0].type || generic.variadic) {
      return std::nullopt;
    }
    if (auto escape = portableEscapeBody(file_index, function_index, generic)) {
      return escape;
    }
    const auto nodes = files_[file_index].syntax->nodes();
    std::vector<std::uint32_t> statements;
    std::optional<std::uint32_t> checked_expression;
    for (std::uint32_t index = function_index + 1; index < nodes.size(); ++index) {
      auto span =
          files_[file_index].syntax->span(nodes[index], *files_[file_index].tokens, sources_);
      auto function_span = files_[file_index].syntax->span(nodes[function_index],
                                                           *files_[file_index].tokens, sources_);
      if (!span || !function_span || !contains(function_span.value(), span.value())) {
        continue;
      }
      if (statementKind(nodes[index].kind())) {
        statements.push_back(index);
      }
      if ((nodes[index].kind() == SyntaxKind::Expression ||
           nodes[index].kind() == SyntaxKind::IdentifierExpr) &&
          model_.expression(files_[file_index].tokens->file(), index) != nullptr) {
        checked_expression = index;
      }
    }
    if (statements.size() != 1 || nodes[statements.front()].kind() != SyntaxKind::ReturnStmt ||
        !checked_expression) {
      return std::nullopt;
    }
    const sema::Operand *returned =
        model_.expression(files_[file_index].tokens->file(), *checked_expression);
    const sema::SemanticObject *returned_object =
        returned == nullptr ? nullptr : model_.scopeGraph().object(returned->object);
    auto return_span = files_[file_index].syntax->span(nodes[statements.front()],
                                                       *files_[file_index].tokens, sources_);
    if (returned_object == nullptr || returned_object->kind != sema::ObjectKind::Variable ||
        returned_object->type != generic.parameters.front() ||
        returned_object->parent_scope == model_.scopeGraph().packageScope() ||
        !returned_object->declaration.isValid() || !return_span ||
        returned_object->declaration.end().offset() > return_span.value().begin().offset()) {
      return std::nullopt;
    }
    return ProjectedGenericBody{"portable-hir-v0 return(local binder=0 argument=0)", {}};
  }

  bool emitPrivateObject(const sema::SemanticObject &object) {
    const auto kind = exportObjectKind(object.kind);
    const std::string definition = definitionKey(object);
    if (!kind || definition.empty() || object.parent_scope != model_.scopeGraph().packageScope() ||
        object.exported) {
      return fail(PackageExportErrorCode::UnsupportedGenericBody,
                  "portable generic body has an invalid private closure object");
    }
    if (!private_objects_.insert(definition).second)
      return true;
    const std::string type = projectType(object.type);
    if (type.empty())
      return false;
    std::string constant;
    if (const sema::ConstantValue *value = model_.constant(object.id))
      constant = value->format();
    output_->objects.push_back({definition, object.name, *kind, type, constant, false});
    return true;
  }

  bool collectObjects() {
    for (const sema::SemanticObject &object : model_.scopeGraph().objects()) {
      if (object.parent_scope != model_.scopeGraph().packageScope() || !object.exported) {
        continue;
      }
      const auto kind = exportObjectKind(object.kind);
      if (!kind) {
        continue;
      }
      const std::string type = projectType(object.type);
      if (type.empty()) {
        return false;
      }
      const std::string definition = definitionKey(object);
      std::string constant;
      if (const sema::ConstantValue *value = model_.constant(object.id)) {
        constant = value->format();
      }
      output_->objects.push_back({definition, object.name, *kind, type, constant, true});
      const sema::GenericFunction *generic = model_.genericFunction(object.id);
      if (generic == nullptr) {
        continue;
      }
      ExportGenericRecord exported;
      exported.definition_key = definition;
      for (const sema::TypeParameterDecl &parameter : generic->type_parameters) {
        exported.parameter_type_keys.push_back(projectType(parameter.type));
        const sema::SemanticType *parameter_type = model_.typeContext().type(parameter.type);
        exported.constraint_type_keys.push_back(
            parameter_type == nullptr ? std::string{} : projectType(parameter_type->underlying));
      }
      portable_v2_rejection_.clear();
      auto body = portableGenericBody(object, *generic, exported.source_path);
      if (!body) {
        return fail(PackageExportErrorCode::UnsupportedGenericBody,
                    "package export v0 cannot project checked generic body for " + object.name +
                        (portable_v2_rejection_.empty()
                             ? std::string{}
                             : ": portable-hir-v2 " + portable_v2_rejection_));
      }
      exported.portable_body = std::move(body->encoded);
      for (const sema::SemanticObject *private_object : body->private_objects) {
        if (private_object == nullptr || !emitPrivateObject(*private_object))
          return false;
        exported.private_definition_keys.push_back(definitionKey(*private_object));
      }
      output_->generics.push_back(std::move(exported));
    }
    return !error_.has_value();
  }

  void collectInitSummary() {
    for (const sema::SemanticObject &object : model_.scopeGraph().objects()) {
      output_->init.has_package_globals =
          output_->init.has_package_globals ||
          (object.parent_scope == model_.scopeGraph().packageScope() &&
           object.kind == sema::ObjectKind::Variable);
    }
    for (std::size_t file_index = 0; file_index < files_.size(); ++file_index) {
      std::uint32_t ordinal = 0;
      const auto nodes = files_[file_index].syntax->nodes();
      for (const parse::SyntaxNode &node : nodes) {
        if (node.kind() != SyntaxKind::FuncDecl) {
          continue;
        }
        for (std::uint32_t token = node.firstToken(); token < node.tokenEnd(); ++token) {
          if (files_[file_index].tokens->tokens()[token].kind() != TokenKind::Identifier) {
            continue;
          }
          auto spelling = files_[file_index].tokens->spelling(sources_, token);
          if (spelling && spelling.value() == "init") {
            auto buffer = sources_.getBuffer(files_[file_index].tokens->file());
            const std::string name = model_.key().packagePath() + ".init$" +
                                     (buffer ? baseName(buffer.value().get().name()) : "unknown") +
                                     "$" + std::to_string(ordinal++);
            output_->init.entry_keys.push_back(
                codegen::production::ProductionBackend::nativeSymbol(name));
            output_->init.has_init_functions = true;
          }
          break;
        }
      }
    }
  }

  PackageExportRequest request_;
  const sema::PackageSemanticArtifact &artifact_;
  const sema::SemanticPackageModel &model_;
  ArrayRef<sema::SemanticFileInput> files_;
  const SourceManager &sources_;
  ExportPackageModel *output_ = nullptr;
  std::optional<PackageExportError> error_;
  std::map<std::uint32_t, Binder> parameter_binders_;
  std::map<std::uint32_t, std::string> type_keys_;
  std::set<std::uint32_t> active_types_;
  std::set<std::string, std::less<>> private_objects_;
  std::string portable_v2_rejection_;
};

} // namespace

PackageExportResult PackageExportBuilder::build(PackageExportRequest request,
                                                const sema::PackageSemanticArtifact &artifact,
                                                ArrayRef<sema::SemanticFileInput> files,
                                                const SourceManager &sources) {
  if (request.schema_version != exportMetadataSchemaVersion || request.package_identity.empty() ||
      request.target_fingerprint.empty() || request.runtime_fingerprint.empty() || files.empty()) {
    return failure(PackageExportErrorCode::InvalidRequest,
                   "package export request is incomplete or has an unknown schema");
  }
  if (!artifact.isValidForLowering() || artifact.model() == nullptr ||
      artifact.model()->hadErrors()) {
    return failure(PackageExportErrorCode::InvalidArtifact,
                   "package export requires a finalized error-free semantic artifact");
  }
  return Projection(std::move(request), artifact, files, sources).run();
}

} // namespace lions::frontend
