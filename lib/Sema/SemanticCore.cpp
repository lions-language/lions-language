// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/SemanticCore.h"
#include "lions/Lex/UnicodeProperties.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <functional>
#include <limits>
#include <ostream>
#include <sstream>
#include <unordered_set>

namespace lions::sema {
namespace {

constexpr std::size_t kBasicKindCount = static_cast<std::size_t>(BasicKind::UntypedNil) + 1U;

std::string typeListKey(std::string_view prefix, ArrayRef<TypeID> elements) {
  std::ostringstream key;
  key << prefix;
  for (const TypeID element : elements) {
    key << ':' << element.value();
  }
  return key.str();
}

void appendKeyPart(std::ostringstream &key, std::string_view part) {
  key << part.size() << ':' << part;
}

} // namespace

std::string_view scopeKindName(ScopeKind kind) noexcept {
  switch (kind) {
  case ScopeKind::Universe:
    return "universe";
  case ScopeKind::Package:
    return "package";
  case ScopeKind::File:
    return "file";
  case ScopeKind::Function:
    return "function";
  case ScopeKind::Block:
    return "block";
  case ScopeKind::Label:
    return "label";
  }
  return "unknown";
}

std::string_view objectKindName(ObjectKind kind) noexcept {
  switch (kind) {
  case ObjectKind::Invalid:
    return "invalid";
  case ObjectKind::PackageName:
    return "package-name";
  case ObjectKind::Constant:
    return "constant";
  case ObjectKind::TypeName:
    return "type-name";
  case ObjectKind::Variable:
    return "variable";
  case ObjectKind::Function:
    return "function";
  case ObjectKind::Field:
    return "field";
  case ObjectKind::Builtin:
    return "builtin";
  case ObjectKind::Nil:
    return "nil";
  case ObjectKind::Label:
    return "label";
  }
  return "unknown";
}

bool isExportedIdentifier(std::string_view name) noexcept {
  return lex::isGoExportedIdentifier(name);
}

ScopeGraph::ScopeGraph() {
  universe_scope_ = addScope(ScopeKind::Universe, {});
  package_scope_ = addScope(ScopeKind::Package, universe_scope_);
}

ScopeID ScopeGraph::addScope(ScopeKind kind, ScopeID parent, SourceSpan extent) {
  if (parent.isValid() && scope(parent) == nullptr) {
    return {};
  }
  const ScopeID id(static_cast<std::uint32_t>(scopes_.size() + 1U));
  scopes_.push_back(SemanticScope{id, kind, parent, extent, {}, {}});
  bindings_.emplace_back();
  if (SemanticScope *parent_scope = scope(parent)) {
    parent_scope->children.push_back(id);
  }
  return id;
}

Result<ObjectID, DeclarationError> ScopeGraph::declareObject(ScopeID scope_id, ObjectKind kind,
                                                             std::string name, TypeID type,
                                                             SourceSpan declaration,
                                                             std::uint32_t visible_from,
                                                             std::string package_path) {
  SemanticScope *target = scope(scope_id);
  if (target == nullptr) {
    return Result<ObjectID, DeclarationError>::failure(
        DeclarationError{DeclarationErrorCode::InvalidScope, "declaration scope is invalid", {}});
  }
  if (name.empty()) {
    return Result<ObjectID, DeclarationError>::failure(
        DeclarationError{DeclarationErrorCode::EmptyName, "declaration name is empty", {}});
  }
  const bool blank = name == "_";
  if (!blank) {
    const auto found = bindings_[scope_id.value() - 1U].find(name);
    if (found != bindings_[scope_id.value() - 1U].end()) {
      return Result<ObjectID, DeclarationError>::failure(DeclarationError{
          DeclarationErrorCode::DuplicateName, "duplicate declaration of " + name, found->second});
    }
  }
  const ObjectID id(static_cast<std::uint32_t>(objects_.size() + 1U));
  objects_.push_back(SemanticObject{id, kind, std::move(name), std::move(package_path), type,
                                    scope_id, declaration, visible_from, false, false,
                                    kind == ObjectKind::Invalid});
  objects_.back().exported = isExportedIdentifier(objects_.back().name);
  target->declarations.push_back(id);
  if (!blank) {
    bindings_[scope_id.value() - 1U].emplace(objects_.back().name, id);
  }
  return Result<ObjectID, DeclarationError>::success(id);
}

ObjectID ScopeGraph::addInvalidObject(ScopeID scope_id, std::string name, SourceSpan declaration) {
  auto object = declareObject(scope_id, ObjectKind::Invalid, std::move(name), {}, declaration);
  if (object) {
    return object.value();
  }
  const ObjectID id(static_cast<std::uint32_t>(objects_.size() + 1U));
  objects_.push_back(SemanticObject{
      id, ObjectKind::Invalid, "<invalid>", {}, {}, scope_id, declaration, 0, false, false, true});
  if (SemanticScope *target = scope(scope_id)) {
    target->declarations.push_back(id);
  }
  return id;
}

ObjectID ScopeGraph::lookupLocal(ScopeID scope_id, std::string_view name,
                                 std::uint32_t use_offset) const {
  if (!scope_id.isValid() || scope_id.value() > bindings_.size() || name == "_") {
    return {};
  }
  const auto found = bindings_[scope_id.value() - 1U].find(name);
  if (found == bindings_[scope_id.value() - 1U].end()) {
    return {};
  }
  const SemanticObject *candidate = object(found->second);
  if (candidate == nullptr || candidate->visible_from > use_offset) {
    return {};
  }
  return found->second;
}

ObjectID ScopeGraph::lookup(ScopeID scope_id, std::string_view name,
                            std::uint32_t use_offset) const {
  for (ScopeID current = scope_id; current.isValid();) {
    if (const ObjectID found = lookupLocal(current, name, use_offset); found.isValid()) {
      return found;
    }
    const SemanticScope *current_scope = scope(current);
    current = current_scope == nullptr ? ScopeID{} : current_scope->parent;
  }
  return {};
}

const SemanticScope *ScopeGraph::scope(ScopeID id) const noexcept {
  return !id.isValid() || id.value() > scopes_.size() ? nullptr : &scopes_[id.value() - 1U];
}

SemanticScope *ScopeGraph::scope(ScopeID id) noexcept {
  return !id.isValid() || id.value() > scopes_.size() ? nullptr : &scopes_[id.value() - 1U];
}

const SemanticObject *ScopeGraph::object(ObjectID id) const noexcept {
  return !id.isValid() || id.value() > objects_.size() ? nullptr : &objects_[id.value() - 1U];
}

SemanticObject *ScopeGraph::object(ObjectID id) noexcept {
  return !id.isValid() || id.value() > objects_.size() ? nullptr : &objects_[id.value() - 1U];
}

ArrayRef<SemanticScope> ScopeGraph::scopes() const noexcept {
  return ArrayRef<SemanticScope>(scopes_.data(), scopes_.size());
}

ArrayRef<SemanticObject> ScopeGraph::objects() const noexcept {
  return ArrayRef<SemanticObject>(objects_.data(), objects_.size());
}

std::string_view semanticTypeKindName(TypeKind kind) noexcept {
  switch (kind) {
  case TypeKind::Invalid:
    return "invalid";
  case TypeKind::Basic:
    return "basic";
  case TypeKind::Named:
    return "named";
  case TypeKind::Alias:
    return "alias";
  case TypeKind::Pointer:
    return "pointer";
  case TypeKind::Array:
    return "array";
  case TypeKind::Slice:
    return "slice";
  case TypeKind::Struct:
    return "struct";
  case TypeKind::Map:
    return "map";
  case TypeKind::Channel:
    return "channel";
  case TypeKind::Tuple:
    return "tuple";
  case TypeKind::Signature:
    return "signature";
  case TypeKind::Interface:
    return "interface";
  case TypeKind::TypeParameter:
    return "type-parameter";
  }
  return "unknown";
}

std::string_view basicKindName(BasicKind kind) noexcept {
  constexpr std::array<std::string_view, kBasicKindCount> names{"bool",           "int",
                                                                "int8",           "int16",
                                                                "int32",          "int64",
                                                                "uint",           "uint8",
                                                                "uint16",         "uint32",
                                                                "uint64",         "uintptr",
                                                                "float32",        "float64",
                                                                "complex64",      "complex128",
                                                                "string",         "untyped bool",
                                                                "untyped int",    "untyped rune",
                                                                "untyped float",  "untyped complex",
                                                                "untyped string", "untyped nil"};
  const std::size_t index = static_cast<std::size_t>(kind);
  return index < names.size() ? names[index] : "unknown";
}

TypeContext::TypeContext() {
  invalid_type_ = addType(SemanticType{});
  basic_types_.reserve(kBasicKindCount);
  for (std::size_t index = 0; index < kBasicKindCount; ++index) {
    SemanticType type;
    type.kind = TypeKind::Basic;
    type.basic = static_cast<BasicKind>(index);
    type.name = std::string(basicKindName(type.basic));
    basic_types_.push_back(addType(std::move(type)));
  }
}

TypeID TypeContext::addType(SemanticType type) {
  const TypeID id(static_cast<std::uint32_t>(types_.size() + 1U));
  type.id = id;
  types_.push_back(std::move(type));
  return id;
}

TypeID TypeContext::intern(std::string key, SemanticType type) {
  const auto found = interned_.find(key);
  if (found != interned_.end()) {
    return found->second;
  }
  const TypeID id = addType(std::move(type));
  interned_.emplace(std::move(key), id);
  return id;
}

TypeID TypeContext::basic(BasicKind kind) const noexcept {
  const std::size_t index = static_cast<std::size_t>(kind);
  return index < basic_types_.size() ? basic_types_[index] : invalid_type_;
}

TypeID TypeContext::pointerTo(TypeID element) {
  element = unalias(element);
  if (type(element) == nullptr || element == invalid_type_) {
    return invalid_type_;
  }
  SemanticType result;
  result.kind = TypeKind::Pointer;
  result.element = element;
  return intern("ptr:" + std::to_string(element.value()), std::move(result));
}

TypeID TypeContext::arrayOf(std::uint64_t length, TypeID element) {
  element = unalias(element);
  if (type(element) == nullptr || element == invalid_type_) {
    return invalid_type_;
  }
  SemanticType result;
  result.kind = TypeKind::Array;
  result.element = element;
  result.array_length = length;
  return intern("array:" + std::to_string(length) + ':' + std::to_string(element.value()),
                std::move(result));
}

TypeID TypeContext::sliceOf(TypeID element) {
  element = unalias(element);
  if (type(element) == nullptr || element == invalid_type_) {
    return invalid_type_;
  }
  SemanticType result;
  result.kind = TypeKind::Slice;
  result.element = element;
  return intern("slice:" + std::to_string(element.value()), std::move(result));
}

TypeID TypeContext::mapOf(TypeID key, TypeID element) {
  key = unalias(key);
  element = unalias(element);
  if (type(key) == nullptr || type(element) == nullptr || key == invalid_type_ ||
      element == invalid_type_ || !isComparable(key)) {
    return invalid_type_;
  }
  SemanticType result;
  result.kind = TypeKind::Map;
  result.key = key;
  result.element = element;
  return intern("map:" + std::to_string(key.value()) + ':' + std::to_string(element.value()),
                std::move(result));
}

TypeID TypeContext::channelOf(ChannelDirection direction, TypeID element) {
  element = unalias(element);
  if (type(element) == nullptr || element == invalid_type_) {
    return invalid_type_;
  }
  SemanticType result;
  result.kind = TypeKind::Channel;
  result.element = element;
  result.channel_direction = direction;
  return intern("chan:" + std::to_string(static_cast<unsigned>(direction)) + ':' +
                    std::to_string(element.value()),
                std::move(result));
}

Result<TypeID, TypeError> TypeContext::structure(std::vector<StructField> fields) {
  std::unordered_set<std::string> names;
  std::ostringstream key;
  key << "struct";
  for (StructField &field : fields) {
    if (type(field.type) == nullptr || field.type == invalid_type_) {
      return Result<TypeID, TypeError>::failure(
          TypeError{TypeErrorCode::InvalidElement, "struct field has invalid type"});
    }
    if (field.embedded) {
      TypeID name_id = field.type;
      const SemanticType *written = type(name_id);
      bool pointer = false;
      if (written != nullptr && written->kind == TypeKind::Pointer) {
        pointer = true;
        name_id = written->element;
        written = type(name_id);
      }
      if (written == nullptr ||
          (written->kind != TypeKind::Named && written->kind != TypeKind::Alias)) {
        return Result<TypeID, TypeError>::failure(TypeError{
            TypeErrorCode::InvalidElement,
            "embedded field must name a type or a pointer to a non-interface named type"});
      }
      const SemanticType *base = type(underlying(name_id));
      if (base != nullptr &&
          (base->kind == TypeKind::Pointer || (pointer && base->kind == TypeKind::Interface))) {
        return Result<TypeID, TypeError>::failure(
            TypeError{TypeErrorCode::InvalidElement,
                      "embedded field cannot name a pointer or point to an interface"});
      }
      if (field.name.empty()) {
        field.name = written->name;
      } else if (field.name != written->name) {
        return Result<TypeID, TypeError>::failure(TypeError{
            TypeErrorCode::InvalidElement, "embedded field name does not match its named type"});
      }
      if (!isExportedIdentifier(field.name) && field.package_path.empty()) {
        field.package_path = written->package_path;
      }
    }
    field.type = unalias(field.type);
    if (field.name.empty()) {
      return Result<TypeID, TypeError>::failure(
          TypeError{TypeErrorCode::InvalidElement, "struct field name is empty"});
    }
    if (!field.name.empty() && field.name != "_" && !names.insert(field.name).second) {
      return Result<TypeID, TypeError>::failure(
          TypeError{TypeErrorCode::DuplicateField, "duplicate struct field " + field.name});
    }
    field.exported = isExportedIdentifier(field.name);
    key << ':';
    appendKeyPart(key, field.name);
    key << ':' << field.type.value() << ':';
    appendKeyPart(key, field.tag);
    key << ':' << field.embedded << ':';
    appendKeyPart(key, field.exported ? std::string_view{} : field.package_path);
  }
  SemanticType result;
  result.kind = TypeKind::Struct;
  result.fields = std::move(fields);
  return Result<TypeID, TypeError>::success(intern(key.str(), std::move(result)));
}

TypeID TypeContext::tuple(std::vector<TypeID> elements) {
  for (TypeID &element : elements) {
    element = unalias(element);
    if (type(element) == nullptr || element == invalid_type_) {
      return invalid_type_;
    }
  }
  SemanticType result;
  result.kind = TypeKind::Tuple;
  result.elements = elements;
  return intern(typeListKey("tuple", ArrayRef<TypeID>(elements.data(), elements.size())),
                std::move(result));
}

TypeID TypeContext::signature(std::vector<TypeID> parameters, std::vector<TypeID> results,
                              bool variadic) {
  for (TypeID &parameter : parameters) {
    parameter = unalias(parameter);
  }
  for (TypeID &result : results) {
    result = unalias(result);
  }
  if ((variadic && parameters.empty()) ||
      std::any_of(parameters.begin(), parameters.end(),
                  [this](TypeID id) { return type(id) == nullptr || id == invalid_type_; }) ||
      std::any_of(results.begin(), results.end(),
                  [this](TypeID id) { return type(id) == nullptr || id == invalid_type_; })) {
    return invalid_type_;
  }
  if (variadic) {
    const SemanticType *last = type(underlying(parameters.back()));
    if (last == nullptr || last->kind != TypeKind::Slice) {
      return invalid_type_;
    }
  }
  std::vector<TypeID> all = parameters;
  all.insert(all.end(), results.begin(), results.end());
  SemanticType result;
  result.kind = TypeKind::Signature;
  result.elements = all;
  result.element = results.size() > 1U ? tuple(results)
                   : results.empty()   ? TypeID{}
                                       : results.front();
  result.result_count = static_cast<std::uint32_t>(results.size());
  result.variadic = variadic;
  std::ostringstream key;
  key << typeListKey("signature", ArrayRef<TypeID>(all.data(), all.size())) << ":r"
      << results.size() << ":v" << variadic;
  return intern(key.str(), std::move(result));
}

TypeID TypeContext::interfaceType(std::vector<Method> methods) {
  const auto identity_package = [](const Method &method) -> std::string_view {
    return isExportedIdentifier(method.name) ? std::string_view{} : method.package_path;
  };
  for (const Method &method : methods) {
    const SemanticType *signature_type = type(method.signature);
    if (method.name.empty() || method.name == "_" || method.pointer_receiver ||
        signature_type == nullptr || signature_type->kind != TypeKind::Signature) {
      return invalid_type_;
    }
  }
  std::sort(methods.begin(), methods.end(), [&](const Method &left, const Method &right) {
    if (left.name != right.name) {
      return left.name < right.name;
    }
    return identity_package(left) < identity_package(right);
  });
  std::ostringstream key;
  key << "interface";
  for (std::size_t index = 0; index < methods.size(); ++index) {
    const Method &method = methods[index];
    if (index != 0 && method.name == methods[index - 1U].name &&
        identity_package(method) == identity_package(methods[index - 1U])) {
      return invalid_type_;
    }
    key << ':';
    appendKeyPart(key, identity_package(method));
    key << ':';
    appendKeyPart(key, method.name);
    key << ':' << method.signature.value();
  }
  SemanticType result;
  result.kind = TypeKind::Interface;
  result.methods = std::move(methods);
  return intern(key.str(), std::move(result));
}

TypeID TypeContext::typeParameter(std::string name, TypeID constraint) {
  if (type(constraint) == nullptr || constraint == invalid_type_) {
    return invalid_type_;
  }
  SemanticType result;
  result.kind = TypeKind::TypeParameter;
  result.name = std::move(name);
  result.underlying = constraint;
  return addType(std::move(result));
}

Result<bool, TypeError> TypeContext::setTypeParameterConstraint(TypeID parameter,
                                                                TypeID constraint, TypeID core) {
  SemanticType *type_parameter = type(parameter);
  const SemanticType *constraint_type = type(constraint);
  if (type_parameter == nullptr || type_parameter->kind != TypeKind::TypeParameter ||
      constraint_type == nullptr || constraint_type->kind != TypeKind::Interface ||
      (core.isValid() && (type(core) == nullptr || core == invalid_type_))) {
    return Result<bool, TypeError>::failure(
        TypeError{TypeErrorCode::InvalidType,
                  "type parameter constraint must be an interface type"});
  }
  type_parameter->underlying = constraint;
  type_parameter->element = core;
  return Result<bool, TypeError>::success(true);
}

TypeID TypeContext::named(std::string package_path, std::string name) {
  SemanticType result;
  result.kind = TypeKind::Named;
  result.name = std::move(name);
  result.package_path = std::move(package_path);
  result.underlying = invalid_type_;
  result.complete = false;
  return addType(std::move(result));
}

TypeID TypeContext::alias(std::string package_path, std::string name, TypeID target) {
  if (type(target) == nullptr || target == invalid_type_) {
    return invalid_type_;
  }
  SemanticType result;
  result.kind = TypeKind::Alias;
  result.name = std::move(name);
  result.package_path = std::move(package_path);
  result.underlying = target;
  return addType(std::move(result));
}

Result<bool, TypeError> TypeContext::setNamedUnderlying(TypeID named_id, TypeID underlying_id) {
  SemanticType *named_type = type(named_id);
  if (named_type == nullptr || named_type->kind != TypeKind::Named) {
    return Result<bool, TypeError>::failure(
        TypeError{TypeErrorCode::InvalidType, "underlying type owner is not a named type"});
  }
  if (named_type->complete) {
    return Result<bool, TypeError>::failure(TypeError{
        TypeErrorCode::AlreadyCompleted, "named type underlying type is already complete"});
  }
  if (type(underlying_id) == nullptr || underlying_id == named_id) {
    return Result<bool, TypeError>::failure(TypeError{
        TypeErrorCode::InvalidUnderlying, "named type has an invalid direct underlying type"});
  }
  const SemanticType *candidate = type(underlying(underlying_id));
  if (candidate != nullptr && candidate->kind == TypeKind::Struct) {
    for (const Method &method : named_type->methods) {
      if (std::any_of(candidate->fields.begin(), candidate->fields.end(),
                      [&method](const StructField &field) {
                        return field.name == method.name &&
                               (isExportedIdentifier(method.name) ||
                                field.package_path == method.package_path);
                      })) {
        return Result<bool, TypeError>::failure(
            TypeError{TypeErrorCode::DuplicateField, "method conflicts with field " + method.name});
      }
    }
  }
  named_type->underlying = underlying_id;
  named_type->complete = true;
  if (auto recursive = validateNamedRecursion(named_id); !recursive) {
    named_type->underlying = invalid_type_;
    named_type->complete = false;
    return recursive;
  }
  return Result<bool, TypeError>::success(true);
}

Result<bool, TypeError> TypeContext::validateNamedRecursion(TypeID named_id) const {
  const SemanticType *named_type = type(unalias(named_id));
  if (named_type == nullptr || named_type->kind != TypeKind::Named || !named_type->complete) {
    return Result<bool, TypeError>::success(true);
  }
  std::unordered_set<std::uint32_t> active;
  std::unordered_set<std::uint32_t> complete;
  std::function<bool(TypeID)> has_value_cycle = [&](TypeID candidate) {
    candidate = unalias(candidate);
    if (!candidate.isValid() || candidate == invalid_type_) {
      return false;
    }
    if (complete.count(candidate.value()) != 0) {
      return false;
    }
    if (!active.insert(candidate.value()).second) {
      return true;
    }
    const SemanticType *current = type(candidate);
    bool recursive = false;
    if (current != nullptr) {
      switch (current->kind) {
      case TypeKind::Named:
        recursive = current->complete && has_value_cycle(current->underlying);
        break;
      case TypeKind::Array:
        recursive = has_value_cycle(current->element);
        break;
      case TypeKind::Struct:
        for (const StructField &field : current->fields) {
          recursive = recursive || has_value_cycle(field.type);
        }
        break;
      case TypeKind::Invalid:
      case TypeKind::Basic:
      case TypeKind::Pointer:
      case TypeKind::Slice:
      case TypeKind::Map:
      case TypeKind::Channel:
      case TypeKind::Tuple:
      case TypeKind::Signature:
      case TypeKind::Interface:
      case TypeKind::TypeParameter:
      case TypeKind::Alias:
        break;
      }
    }
    active.erase(candidate.value());
    if (!recursive) {
      complete.insert(candidate.value());
    }
    return recursive;
  };
  if (has_value_cycle(named_id)) {
    return Result<bool, TypeError>::failure(
        TypeError{TypeErrorCode::InvalidUnderlying, "invalid recursive type"});
  }
  return Result<bool, TypeError>::success(true);
}

Result<bool, TypeError> TypeContext::addMethod(TypeID named_id, Method method) {
  SemanticType *named_type = type(named_id);
  const SemanticType *signature_type = type(method.signature);
  if (named_type == nullptr || named_type->kind != TypeKind::Named || method.name.empty() ||
      method.name == "_" || signature_type == nullptr ||
      signature_type->kind != TypeKind::Signature ||
      (!isExportedIdentifier(method.name) && method.package_path != named_type->package_path)) {
    return Result<bool, TypeError>::failure(
        TypeError{TypeErrorCode::InvalidType, "method requires a named receiver and signature"});
  }
  const auto duplicate = std::find_if(
      named_type->methods.begin(), named_type->methods.end(), [&method](const Method &candidate) {
        return candidate.name == method.name &&
               (isExportedIdentifier(method.name) || candidate.package_path == method.package_path);
      });
  if (duplicate != named_type->methods.end()) {
    return Result<bool, TypeError>::failure(
        TypeError{TypeErrorCode::DuplicateField, "duplicate method " + method.name});
  }
  if (named_type->complete) {
    const SemanticType *underlying_type = type(underlying(named_id));
    if (underlying_type != nullptr && underlying_type->kind == TypeKind::Struct) {
      const auto field = std::find_if(
          underlying_type->fields.begin(), underlying_type->fields.end(),
          [&method](const StructField &candidate) {
            return candidate.name == method.name && (isExportedIdentifier(method.name) ||
                                                     candidate.package_path == method.package_path);
          });
      if (field != underlying_type->fields.end()) {
        return Result<bool, TypeError>::failure(
            TypeError{TypeErrorCode::DuplicateField, "method conflicts with field " + method.name});
      }
    }
  }
  named_type->methods.push_back(std::move(method));
  return Result<bool, TypeError>::success(true);
}

const SemanticType *TypeContext::type(TypeID id) const noexcept {
  return !id.isValid() || id.value() > types_.size() ? nullptr : &types_[id.value() - 1U];
}

SemanticType *TypeContext::type(TypeID id) noexcept {
  return !id.isValid() || id.value() > types_.size() ? nullptr : &types_[id.value() - 1U];
}

TypeID TypeContext::unalias(TypeID id) const noexcept {
  std::size_t remaining = types_.size() + 1U;
  while (const SemanticType *current = type(id)) {
    if (current->kind != TypeKind::Alias) {
      return id;
    }
    if (remaining-- == 0U) {
      return invalid_type_;
    }
    id = current->underlying;
  }
  return invalid_type_;
}

TypeID TypeContext::underlying(TypeID id) const noexcept {
  id = unalias(id);
  std::size_t remaining = types_.size() + 1U;
  while (const SemanticType *current = type(id)) {
    if (current->kind != TypeKind::Named && current->kind != TypeKind::TypeParameter) {
      return id;
    }
    if (!current->complete || remaining-- == 0U) {
      return invalid_type_;
    }
    id = unalias(current->kind == TypeKind::TypeParameter && current->element.isValid()
                     ? current->element
                     : current->underlying);
  }
  return invalid_type_;
}

bool TypeContext::identical(TypeID left, TypeID right) const noexcept {
  std::unordered_set<std::uint64_t> active;
  std::function<bool(TypeID, TypeID)> compare_types = [&](TypeID lhs, TypeID rhs) {
    lhs = unalias(lhs);
    rhs = unalias(rhs);
    if (lhs == rhs) {
      return true;
    }
    const SemanticType *lhs_type = type(lhs);
    const SemanticType *rhs_type = type(rhs);
    if (lhs_type == nullptr || rhs_type == nullptr || lhs_type->kind != rhs_type->kind ||
        lhs_type->kind == TypeKind::Named || lhs_type->kind == TypeKind::TypeParameter) {
      return false;
    }
    const std::uint64_t pair =
        (static_cast<std::uint64_t>(lhs.value()) << 32U) | rhs.value();
    if (!active.insert(pair).second) {
      return true;
    }
    bool equal = false;
    switch (lhs_type->kind) {
    case TypeKind::Invalid:
      equal = false;
      break;
    case TypeKind::Basic:
      equal = lhs_type->basic == rhs_type->basic;
      break;
    case TypeKind::Pointer:
    case TypeKind::Slice:
      equal = compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Array:
      equal = lhs_type->array_length == rhs_type->array_length &&
              compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Map:
      equal = compare_types(lhs_type->key, rhs_type->key) &&
              compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Channel:
      equal = lhs_type->channel_direction == rhs_type->channel_direction &&
              compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Struct:
      equal = lhs_type->fields.size() == rhs_type->fields.size();
      for (std::size_t index = 0; equal && index < lhs_type->fields.size(); ++index) {
        const StructField &lhs_field = lhs_type->fields[index];
        const StructField &rhs_field = rhs_type->fields[index];
        equal = lhs_field.name == rhs_field.name && lhs_field.tag == rhs_field.tag &&
                lhs_field.embedded == rhs_field.embedded &&
                (lhs_field.exported || lhs_field.package_path == rhs_field.package_path) &&
                compare_types(lhs_field.type, rhs_field.type);
      }
      break;
    case TypeKind::Tuple:
    case TypeKind::Signature:
      equal = lhs_type->result_count == rhs_type->result_count &&
              lhs_type->variadic == rhs_type->variadic &&
              lhs_type->elements.size() == rhs_type->elements.size();
      for (std::size_t index = 0; equal && index < lhs_type->elements.size(); ++index) {
        equal = compare_types(lhs_type->elements[index], rhs_type->elements[index]);
      }
      break;
    case TypeKind::Interface:
      equal = lhs_type->methods.size() == rhs_type->methods.size();
      for (std::size_t index = 0; equal && index < lhs_type->methods.size(); ++index) {
        const Method &lhs_method = lhs_type->methods[index];
        const Method &rhs_method = rhs_type->methods[index];
        equal = lhs_method.name == rhs_method.name &&
                (isExportedIdentifier(lhs_method.name) ||
                 lhs_method.package_path == rhs_method.package_path) &&
                compare_types(lhs_method.signature, rhs_method.signature);
      }
      break;
    case TypeKind::Alias:
    case TypeKind::Named:
    case TypeKind::TypeParameter:
      equal = false;
      break;
    }
    active.erase(pair);
    return equal;
  };
  return compare_types(left, right);
}

bool TypeContext::identicalIgnoringTags(TypeID left, TypeID right) const {
  std::unordered_set<std::uint64_t> active;
  std::function<bool(TypeID, TypeID)> compare_types = [&](TypeID lhs, TypeID rhs) {
    lhs = unalias(lhs);
    rhs = unalias(rhs);
    if (lhs == rhs) {
      return true;
    }
    const SemanticType *lhs_type = type(lhs);
    const SemanticType *rhs_type = type(rhs);
    if (lhs_type == nullptr || rhs_type == nullptr || lhs_type->kind != rhs_type->kind ||
        lhs_type->kind == TypeKind::Named || lhs_type->kind == TypeKind::TypeParameter) {
      return false;
    }
    const std::uint64_t pair = (static_cast<std::uint64_t>(lhs.value()) << 32U) | rhs.value();
    if (!active.insert(pair).second) {
      return true;
    }
    bool equal = false;
    switch (lhs_type->kind) {
    case TypeKind::Invalid:
      equal = false;
      break;
    case TypeKind::Basic:
      equal = lhs_type->basic == rhs_type->basic;
      break;
    case TypeKind::Pointer:
    case TypeKind::Slice:
      equal = compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Array:
      equal = lhs_type->array_length == rhs_type->array_length &&
              compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Map:
      equal = compare_types(lhs_type->key, rhs_type->key) &&
              compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Channel:
      equal = lhs_type->channel_direction == rhs_type->channel_direction &&
              compare_types(lhs_type->element, rhs_type->element);
      break;
    case TypeKind::Struct:
      equal = lhs_type->fields.size() == rhs_type->fields.size();
      for (std::size_t index = 0; equal && index < lhs_type->fields.size(); ++index) {
        const StructField &lhs_field = lhs_type->fields[index];
        const StructField &rhs_field = rhs_type->fields[index];
        equal = lhs_field.name == rhs_field.name && lhs_field.embedded == rhs_field.embedded &&
                (lhs_field.exported || lhs_field.package_path == rhs_field.package_path) &&
                compare_types(lhs_field.type, rhs_field.type);
      }
      break;
    case TypeKind::Tuple:
    case TypeKind::Signature:
      equal = lhs_type->result_count == rhs_type->result_count &&
              lhs_type->variadic == rhs_type->variadic &&
              lhs_type->elements.size() == rhs_type->elements.size();
      for (std::size_t index = 0; equal && index < lhs_type->elements.size(); ++index) {
        equal = compare_types(lhs_type->elements[index], rhs_type->elements[index]);
      }
      break;
    case TypeKind::Interface:
      equal = lhs_type->methods.size() == rhs_type->methods.size();
      for (std::size_t index = 0; equal && index < lhs_type->methods.size(); ++index) {
        const Method &lhs_method = lhs_type->methods[index];
        const Method &rhs_method = rhs_type->methods[index];
        equal = lhs_method.name == rhs_method.name &&
                (isExportedIdentifier(lhs_method.name) ||
                 lhs_method.package_path == rhs_method.package_path) &&
                compare_types(lhs_method.signature, rhs_method.signature);
      }
      break;
    case TypeKind::Alias:
    case TypeKind::Named:
    case TypeKind::TypeParameter:
      equal = false;
      break;
    }
    active.erase(pair);
    return equal;
  };
  return compare_types(left, right);
}

bool TypeContext::isNamed(TypeID id) const noexcept {
  const SemanticType *candidate = type(unalias(id));
  return candidate != nullptr && candidate->kind == TypeKind::Named;
}

bool TypeContext::isUntyped(TypeID id) const noexcept {
  const SemanticType *candidate = type(unalias(id));
  if (candidate == nullptr || candidate->kind != TypeKind::Basic) {
    return false;
  }
  return candidate->basic >= BasicKind::UntypedBool;
}

bool TypeContext::isInteger(TypeID id) const noexcept {
  const SemanticType *candidate = type(underlying(id));
  if (candidate == nullptr || candidate->kind != TypeKind::Basic) {
    return false;
  }
  return (candidate->basic >= BasicKind::Int && candidate->basic <= BasicKind::Uintptr) ||
         candidate->basic == BasicKind::UntypedInt || candidate->basic == BasicKind::UntypedRune;
}

bool TypeContext::isNumeric(TypeID id) const noexcept {
  const SemanticType *candidate = type(underlying(id));
  if (candidate == nullptr || candidate->kind != TypeKind::Basic) {
    return false;
  }
  return (candidate->basic >= BasicKind::Int && candidate->basic <= BasicKind::Complex128) ||
         (candidate->basic >= BasicKind::UntypedInt &&
          candidate->basic <= BasicKind::UntypedComplex);
}

bool TypeContext::isOrdered(TypeID id) const noexcept {
  const SemanticType *candidate = type(underlying(id));
  if (candidate == nullptr || candidate->kind != TypeKind::Basic) {
    return false;
  }
  return (isNumeric(id) && candidate->basic != BasicKind::Complex64 &&
          candidate->basic != BasicKind::Complex128 &&
          candidate->basic != BasicKind::UntypedComplex) ||
         candidate->basic == BasicKind::String || candidate->basic == BasicKind::UntypedString;
}

bool TypeContext::isBoolean(TypeID id) const noexcept {
  const SemanticType *candidate = type(underlying(id));
  return candidate != nullptr && candidate->kind == TypeKind::Basic &&
         (candidate->basic == BasicKind::Bool || candidate->basic == BasicKind::UntypedBool);
}

bool TypeContext::isString(TypeID id) const noexcept {
  const SemanticType *candidate = type(underlying(id));
  return candidate != nullptr && candidate->kind == TypeKind::Basic &&
         (candidate->basic == BasicKind::String || candidate->basic == BasicKind::UntypedString);
}

bool TypeContext::isComparable(TypeID id) const noexcept {
  id = underlying(id);
  const SemanticType *candidate = type(id);
  if (candidate == nullptr) {
    return false;
  }
  switch (candidate->kind) {
  case TypeKind::Invalid:
  case TypeKind::Slice:
  case TypeKind::Map:
  case TypeKind::Signature:
    return false;
  case TypeKind::Array:
    return isComparable(candidate->element);
  case TypeKind::Struct:
    return std::all_of(candidate->fields.begin(), candidate->fields.end(),
                       [this](const StructField &field) { return isComparable(field.type); });
  case TypeKind::Tuple:
    return false;
  case TypeKind::Named:
  case TypeKind::Alias:
  case TypeKind::TypeParameter:
    return false;
  case TypeKind::Basic:
  case TypeKind::Pointer:
  case TypeKind::Channel:
  case TypeKind::Interface:
    return true;
  }
  return false;
}

bool TypeContext::isStrictlyComparable(TypeID id) const noexcept {
  id = underlying(id);
  const SemanticType *candidate = type(id);
  if (candidate == nullptr) {
    return false;
  }
  switch (candidate->kind) {
  case TypeKind::Basic:
  case TypeKind::Pointer:
  case TypeKind::Channel:
    return true;
  case TypeKind::Array:
    return isStrictlyComparable(candidate->element);
  case TypeKind::Struct:
    return std::all_of(candidate->fields.begin(), candidate->fields.end(),
                       [this](const StructField &field) {
                         return isStrictlyComparable(field.type);
                       });
  case TypeKind::Invalid:
  case TypeKind::Slice:
  case TypeKind::Map:
  case TypeKind::Tuple:
  case TypeKind::Signature:
  case TypeKind::Interface:
  case TypeKind::Named:
  case TypeKind::Alias:
  case TypeKind::TypeParameter:
    return false;
  }
  return false;
}

TypeID TypeContext::defaultType(TypeID id) const noexcept {
  const SemanticType *candidate = type(unalias(id));
  if (candidate == nullptr || candidate->kind != TypeKind::Basic) {
    return id;
  }
  switch (candidate->basic) {
  case BasicKind::UntypedBool:
    return basic(BasicKind::Bool);
  case BasicKind::UntypedInt:
    return basic(BasicKind::Int);
  case BasicKind::UntypedRune:
    return basic(BasicKind::Int32);
  case BasicKind::UntypedFloat:
    return basic(BasicKind::Float64);
  case BasicKind::UntypedComplex:
    return basic(BasicKind::Complex128);
  case BasicKind::UntypedString:
    return basic(BasicKind::String);
  default:
    return id;
  }
}

std::string TypeContext::format(TypeID id) const {
  std::unordered_set<std::uint32_t> active;
  std::function<std::string(TypeID)> render = [&](TypeID current) -> std::string {
    const SemanticType *candidate = type(current);
    if (candidate == nullptr || candidate->kind == TypeKind::Invalid) {
      return "invalid";
    }
    if (!active.insert(current.value()).second) {
      return candidate->name.empty() ? "<recursive>" : candidate->name;
    }
    std::string result;
    switch (candidate->kind) {
    case TypeKind::Invalid:
      result = "invalid";
      break;
    case TypeKind::Basic:
      result = std::string(basicKindName(candidate->basic));
      break;
    case TypeKind::Named:
    case TypeKind::Alias:
    case TypeKind::TypeParameter:
      result = candidate->package_path.empty() ? candidate->name
                                               : candidate->package_path + "." + candidate->name;
      break;
    case TypeKind::Pointer:
      result = "*" + render(candidate->element);
      break;
    case TypeKind::Array:
      result = "[" + std::to_string(candidate->array_length) + "]" + render(candidate->element);
      break;
    case TypeKind::Slice:
      result = "[]" + render(candidate->element);
      break;
    case TypeKind::Map:
      result = "map[" + render(candidate->key) + "]" + render(candidate->element);
      break;
    case TypeKind::Channel:
      result = candidate->channel_direction == ChannelDirection::SendOnly      ? "chan<- "
               : candidate->channel_direction == ChannelDirection::ReceiveOnly ? "<-chan "
                                                                               : "chan ";
      result += render(candidate->element);
      break;
    case TypeKind::Struct: {
      result = "struct{";
      for (std::size_t index = 0; index < candidate->fields.size(); ++index) {
        if (index != 0) {
          result += "; ";
        }
        result += candidate->fields[index].name + " " + render(candidate->fields[index].type);
      }
      result += '}';
      break;
    }
    case TypeKind::Tuple:
    case TypeKind::Signature: {
      result = candidate->kind == TypeKind::Tuple ? "(" : "func(";
      const std::size_t parameter_count = candidate->kind == TypeKind::Signature
                                              ? candidate->elements.size() - candidate->result_count
                                              : candidate->elements.size();
      for (std::size_t index = 0; index < parameter_count; ++index) {
        if (index != 0) {
          result += ", ";
        }
        result += render(candidate->elements[index]);
      }
      result += ')';
      if (candidate->kind == TypeKind::Signature && candidate->result_count != 0) {
        result += ' ';
        if (candidate->result_count == 1U) {
          result += render(candidate->elements[parameter_count]);
        } else {
          result += '(';
          for (std::size_t index = parameter_count; index < candidate->elements.size(); ++index) {
            if (index != parameter_count) {
              result += ", ";
            }
            result += render(candidate->elements[index]);
          }
          result += ')';
        }
      }
      break;
    }
    case TypeKind::Interface:
      result = "interface{" + std::to_string(candidate->methods.size()) + " methods}";
      break;
    }
    active.erase(current.value());
    return result;
  };
  return render(id);
}

void DeclarationGraph::addDeclaration(ObjectID object) {
  if (!object.isValid() || index_.find(object.value()) != index_.end()) {
    return;
  }
  index_.emplace(object.value(), nodes_.size());
  nodes_.push_back(DeclarationNode{object, DeclarationState::Unchecked, {}});
}

void DeclarationGraph::addDependency(ObjectID source, ObjectID target, DependencyKind kind) {
  if (!source.isValid() || !target.isValid()) {
    return;
  }
  addDeclaration(source);
  addDeclaration(target);
  nodes_[index_.at(source.value())].dependencies.push_back({target, kind});
}

const DeclarationNode *DeclarationGraph::node(ObjectID object) const noexcept {
  const auto found = index_.find(object.value());
  return found == index_.end() ? nullptr : &nodes_[found->second];
}

std::vector<DeclarationCycle> DeclarationGraph::checkCycles() {
  std::vector<DeclarationCycle> cycles;
  std::vector<int> discovery(nodes_.size(), -1);
  std::vector<int> low(nodes_.size(), -1);
  std::vector<std::size_t> stack;
  std::vector<bool> on_stack(nodes_.size(), false);
  int next = 0;
  std::function<void(std::size_t)> visit = [&](std::size_t index) {
    discovery[index] = low[index] = next++;
    stack.push_back(index);
    on_stack[index] = true;
    for (const DeclarationDependency &dependency : nodes_[index].dependencies) {
      const auto target_found = index_.find(dependency.target.value());
      if (target_found == index_.end()) {
        continue;
      }
      const std::size_t target = target_found->second;
      if (discovery[target] == -1) {
        visit(target);
        low[index] = std::min(low[index], low[target]);
      } else if (on_stack[target]) {
        low[index] = std::min(low[index], discovery[target]);
      }
    }
    if (low[index] != discovery[index]) {
      return;
    }
    std::vector<std::size_t> component;
    for (;;) {
      const std::size_t member = stack.back();
      stack.pop_back();
      on_stack[member] = false;
      component.push_back(member);
      if (member == index) {
        break;
      }
    }
    bool self_loop = false;
    if (component.size() == 1) {
      const ObjectID object = nodes_[component.front()].object;
      self_loop = std::any_of(nodes_[component.front()].dependencies.begin(),
                              nodes_[component.front()].dependencies.end(),
                              [object](const DeclarationDependency &dependency) {
                                return dependency.target == object;
                              });
    }
    if (component.size() == 1 && !self_loop) {
      nodes_[component.front()].state = DeclarationState::Complete;
      return;
    }
    std::unordered_set<std::size_t> members(component.begin(), component.end());
    bool only_types = true;
    for (const std::size_t member : component) {
      for (const DeclarationDependency &dependency : nodes_[member].dependencies) {
        const auto found = index_.find(dependency.target.value());
        if (found == index_.end() || members.find(found->second) == members.end()) {
          continue;
        }
        only_types = only_types && (dependency.kind == DependencyKind::DirectType ||
                                    dependency.kind == DependencyKind::IndirectType);
      }
    }
    bool direct_cycle = false;
    if (only_types) {
      std::unordered_map<std::size_t, std::uint8_t> colors;
      std::function<void(std::size_t)> visit_direct = [&](std::size_t member) {
        colors[member] = 1;
        for (const DeclarationDependency &dependency : nodes_[member].dependencies) {
          if (dependency.kind != DependencyKind::DirectType) {
            continue;
          }
          const auto found = index_.find(dependency.target.value());
          if (found == index_.end() || members.find(found->second) == members.end()) {
            continue;
          }
          const std::uint8_t color = colors[found->second];
          if (color == 1) {
            direct_cycle = true;
          } else if (color == 0) {
            visit_direct(found->second);
          }
        }
        colors[member] = 2;
      };
      for (const std::size_t member : component) {
        if (colors[member] == 0) {
          visit_direct(member);
        }
      }
    }
    DeclarationCycle cycle;
    cycle.legal_recursive_type = only_types && !direct_cycle;
    std::sort(component.begin(), component.end());
    for (const std::size_t member : component) {
      cycle.objects.push_back(nodes_[member].object);
      nodes_[member].state =
          cycle.legal_recursive_type ? DeclarationState::Complete : DeclarationState::InvalidCycle;
    }
    cycles.push_back(std::move(cycle));
  };
  for (std::size_t index = 0; index < nodes_.size(); ++index) {
    if (discovery[index] == -1) {
      visit(index);
    }
  }
  return cycles;
}

ExpressionID ExpressionTable::record(Operand operand) {
  const ExpressionID id(static_cast<std::uint32_t>(operands_.size() + 1U));
  operand.expression = id;
  operands_.push_back(std::move(operand));
  return id;
}

const Operand *ExpressionTable::lookup(ExpressionID id) const noexcept {
  return !id.isValid() || id.value() > operands_.size() ? nullptr : &operands_[id.value() - 1U];
}

ArrayRef<Operand> ExpressionTable::operands() const noexcept {
  return ArrayRef<Operand>(operands_.data(), operands_.size());
}

void printScopeGraph(const ScopeGraph &graph, std::ostream &stream) {
  for (const SemanticScope &scope : graph.scopes()) {
    stream << "scope " << scope.id.value() << " kind=" << scopeKindName(scope.kind)
           << " parent=" << scope.parent.value() << '\n';
    for (const ObjectID object_id : scope.declarations) {
      const SemanticObject *object = graph.object(object_id);
      if (object != nullptr) {
        stream << "  object " << object->id.value() << " kind=" << objectKindName(object->kind)
               << " name=" << object->name << " type=" << object->type.value()
               << " visible=" << object->visible_from
               << " recovered=" << (object->recovered ? "true" : "false") << '\n';
      }
    }
  }
}

void printTypeContext(const TypeContext &types, std::ostream &stream) {
  for (const SemanticType &type : types.types()) {
    stream << "type " << type.id.value() << " kind=" << semanticTypeKindName(type.kind)
           << " text=" << types.format(type.id) << '\n';
  }
}

} // namespace lions::sema
