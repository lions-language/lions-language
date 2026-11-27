// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/HIR/ExecutableHIR.h"

#include "lions/Basic/SourceManager.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lions::hir::typed {
namespace {

using lex::TokenKind;
using parse::SyntaxKind;

struct FunctionRecord final {
  std::size_t file_index = 0;
  std::uint32_t node_index = 0;
  std::string name;
  std::string stable_name;
  sema::ObjectID object;
  BodyID body;
  ExecutableType result;
  std::vector<ExecutableType> results;
  std::vector<ExecutableType> parameters;
  bool method = false;
  bool init_function = false;
  bool user_main = false;
};

bool contains(SourceSpan outer, SourceSpan inner) noexcept {
  return outer.isValid() && inner.isValid() && outer.begin().file() == inner.begin().file() &&
         outer.begin().offset() <= inner.begin().offset() &&
         outer.end().offset() >= inner.end().offset();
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

std::optional<std::uint32_t> firstDescendant(ArrayRef<parse::SyntaxNode> nodes,
                                             std::uint32_t parent, SyntaxKind kind) {
  for (std::uint32_t index = parent + 1; index < nodes.size(); ++index) {
    if (!descendantOf(nodes, index, parent)) {
      if (nodes[index].firstToken() >= nodes[parent].tokenEnd()) {
        break;
      }
      continue;
    }
    if (nodes[index].kind() == kind) {
      return index;
    }
  }
  return std::nullopt;
}

std::string tokenSpelling(const sema::SemanticFileInput &file, const SourceManager &sources,
                          std::uint32_t token) {
  auto result = file.tokens->spelling(sources, token);
  return result ? std::string(result.value()) : std::string{};
}

SourceSpan nodeSpan(const sema::SemanticFileInput &file, std::uint32_t node,
                    const SourceManager &sources) {
  auto result = file.syntax->span(file.syntax->nodes()[node], *file.tokens, sources);
  return result ? result.value() : SourceSpan{};
}

ExecutableTypeShape executableShape(sema::TypeID type, const sema::TypeContext &types) {
  const sema::SemanticType *written = types.type(types.unalias(type));
  if (written != nullptr && written->kind == sema::TypeKind::Named &&
      written->package_path == "unsafe" && written->name == "Pointer")
    return ExecutableTypeShape::UnsafePointer;
  const sema::SemanticType *semantic = types.type(types.underlying(type));
  if (semantic == nullptr)
    return ExecutableTypeShape::Invalid;
  if (semantic->kind == sema::TypeKind::Pointer)
    return ExecutableTypeShape::Pointer;
  if (semantic->kind == sema::TypeKind::Channel) {
    const ExecutableTypeShape element = executableShape(semantic->element, types);
    return element == ExecutableTypeShape::Bool || element == ExecutableTypeShape::Int ||
                   element == ExecutableTypeShape::String ||
                   element == ExecutableTypeShape::Pointer ||
                   element == ExecutableTypeShape::UnsafePointer ||
                   element == ExecutableTypeShape::Aggregate ||
                   element == ExecutableTypeShape::Interface
               ? ExecutableTypeShape::Pointer
               : ExecutableTypeShape::Invalid;
  }
  if (semantic->kind == sema::TypeKind::Array) {
    const sema::SemanticType *element_type = types.type(types.underlying(semantic->element));
    const ExecutableTypeShape element = executableShape(semantic->element, types);
    const bool byte_element = element_type != nullptr &&
                              element_type->kind == sema::TypeKind::Basic &&
                              element_type->basic == sema::BasicKind::Uint8;
    return semantic->array_length > 0U && semantic->array_length <= 1024U * 1024U &&
                   (element == ExecutableTypeShape::String || element == ExecutableTypeShape::Int ||
                    byte_element || element == ExecutableTypeShape::Pointer ||
                    element == ExecutableTypeShape::UnsafePointer ||
                    element == ExecutableTypeShape::Aggregate)
               ? ExecutableTypeShape::Array
               : ExecutableTypeShape::Invalid;
  }
  if (semantic->kind == sema::TypeKind::Struct)
    return ExecutableTypeShape::Aggregate;
  if (semantic->kind == sema::TypeKind::Map) {
    const ExecutableTypeShape key = executableShape(semantic->key, types);
    const ExecutableTypeShape element = executableShape(semantic->element, types);
    const bool supported_key =
        key == ExecutableTypeShape::Bool || key == ExecutableTypeShape::Int ||
        key == ExecutableTypeShape::String || key == ExecutableTypeShape::Pointer ||
        key == ExecutableTypeShape::UnsafePointer || key == ExecutableTypeShape::Aggregate ||
        key == ExecutableTypeShape::Interface;
    const bool supported_element =
        element == ExecutableTypeShape::Bool || element == ExecutableTypeShape::Int ||
        element == ExecutableTypeShape::String || element == ExecutableTypeShape::Pointer ||
        element == ExecutableTypeShape::UnsafePointer ||
        element == ExecutableTypeShape::Aggregate || element == ExecutableTypeShape::Interface ||
        element == ExecutableTypeShape::Slice || element == ExecutableTypeShape::Map;
    return supported_key && supported_element ? ExecutableTypeShape::Map
                                              : ExecutableTypeShape::Invalid;
  }
  if (semantic->kind == sema::TypeKind::Interface)
    return semantic->methods.empty() ? ExecutableTypeShape::Interface
                                     : ExecutableTypeShape::Invalid;
  if (semantic->kind == sema::TypeKind::Slice) {
    const ExecutableTypeShape element = executableShape(semantic->element, types);
    return element == ExecutableTypeShape::Bool || element == ExecutableTypeShape::String ||
                   element == ExecutableTypeShape::Int || element == ExecutableTypeShape::Pointer ||
                   element == ExecutableTypeShape::UnsafePointer ||
                   element == ExecutableTypeShape::Aggregate ||
                   element == ExecutableTypeShape::Interface ||
                   element == ExecutableTypeShape::Slice || element == ExecutableTypeShape::Map
               ? ExecutableTypeShape::Slice
               : ExecutableTypeShape::Invalid;
  }
  if (semantic->kind != sema::TypeKind::Basic)
    return ExecutableTypeShape::Invalid;
  switch (semantic->basic) {
  case sema::BasicKind::Bool:
  case sema::BasicKind::UntypedBool:
    return ExecutableTypeShape::Bool;
  case sema::BasicKind::Int:
  case sema::BasicKind::Int8:
  case sema::BasicKind::Int16:
  case sema::BasicKind::Int32:
  case sema::BasicKind::Int64:
  case sema::BasicKind::Uint:
  case sema::BasicKind::Uint8:
  case sema::BasicKind::Uint16:
  case sema::BasicKind::Uint32:
  case sema::BasicKind::Uint64:
  case sema::BasicKind::Uintptr:
  case sema::BasicKind::UntypedInt:
  case sema::BasicKind::UntypedRune:
    return ExecutableTypeShape::Int;
  case sema::BasicKind::String:
  case sema::BasicKind::UntypedString:
    return ExecutableTypeShape::String;
  default:
    return ExecutableTypeShape::Invalid;
  }
}

ExecutableType executableType(sema::TypeID type, const sema::TypeContext &types,
                              std::size_t depth) {
  ExecutableType result{type, executableShape(type, types)};
  if (depth > 64U) {
    result.shape = ExecutableTypeShape::Invalid;
    return result;
  }
  const sema::SemanticType *semantic = types.type(types.underlying(type));
  if (semantic == nullptr)
    return result;
  if (semantic->kind == sema::TypeKind::Map)
    result.managed_reference = result.shape == ExecutableTypeShape::Map;
  if (semantic->kind == sema::TypeKind::Channel) {
    result.managed_reference = true;
    result.element_semantic_type = semantic->element;
    result.element_shape = executableShape(semantic->element, types);
    const ExecutableType element = executableType(semantic->element, types, depth + 1U);
    result.element_integer_bits = element.integer_bits;
    result.element_integer_signed = element.integer_signed;
    if (result.element_shape == ExecutableTypeShape::Aggregate ||
        result.element_shape == ExecutableTypeShape::Pointer)
      result.element_types.push_back(element);
    return result;
  }
  if (semantic->kind == sema::TypeKind::Basic && result.shape == ExecutableTypeShape::Int) {
    switch (semantic->basic) {
    case sema::BasicKind::Int8:
      result.integer_bits = 8;
      result.integer_signed = true;
      break;
    case sema::BasicKind::Uint8:
      result.integer_bits = 8;
      result.integer_signed = false;
      break;
    case sema::BasicKind::Int16:
      result.integer_bits = 16;
      result.integer_signed = true;
      break;
    case sema::BasicKind::Uint16:
      result.integer_bits = 16;
      result.integer_signed = false;
      break;
    case sema::BasicKind::Int32:
      result.integer_bits = 32;
      result.integer_signed = true;
      break;
    case sema::BasicKind::Uint32:
      result.integer_bits = 32;
      result.integer_signed = false;
      break;
    case sema::BasicKind::Uint:
    case sema::BasicKind::Uint64:
    case sema::BasicKind::Uintptr:
      result.integer_bits = 64;
      result.integer_signed = false;
      break;
    default:
      result.integer_bits = 64;
      result.integer_signed = true;
      break;
    }
  }
  if (semantic->kind == sema::TypeKind::Slice) {
    if (result.shape == ExecutableTypeShape::Slice) {
      result.element_semantic_type = semantic->element;
      result.element_shape = executableShape(semantic->element, types);
      const ExecutableType element = executableType(semantic->element, types, depth + 1U);
      if (result.element_shape == ExecutableTypeShape::Int) {
        result.element_integer_bits = element.integer_bits;
        result.element_integer_signed = element.integer_signed;
      }
      if (result.element_shape == ExecutableTypeShape::Aggregate ||
          result.element_shape == ExecutableTypeShape::Pointer ||
          result.element_shape == ExecutableTypeShape::UnsafePointer ||
          result.element_shape == ExecutableTypeShape::Interface ||
          result.element_shape == ExecutableTypeShape::Slice ||
          result.element_shape == ExecutableTypeShape::Map)
        result.element_types.push_back(element);
    }
    return result;
  }
  if (semantic->kind == sema::TypeKind::Array) {
    if (result.shape == ExecutableTypeShape::Array) {
      result.element_semantic_type = semantic->element;
      result.element_shape = executableShape(semantic->element, types);
      const ExecutableType element = executableType(semantic->element, types, depth + 1U);
      result.element_integer_bits = element.integer_bits;
      result.element_integer_signed = element.integer_signed;
      result.array_length = semantic->array_length;
      result.element_types.push_back(element);
    }
    return result;
  }
  if (semantic->kind == sema::TypeKind::Map) {
    if (result.shape == ExecutableTypeShape::Map) {
      result.key_semantic_type = semantic->key;
      result.key_shape = executableShape(semantic->key, types);
      const ExecutableType key = executableType(semantic->key, types, depth + 1U);
      result.key_integer_bits = key.integer_bits;
      result.key_integer_signed = key.integer_signed;
      result.element_semantic_type = semantic->element;
      result.element_shape = executableShape(semantic->element, types);
      const ExecutableType element = executableType(semantic->element, types, depth + 1U);
      result.element_integer_bits = element.integer_bits;
      result.element_integer_signed = element.integer_signed;
      // A map needs the complete key/value records when either side is wider
      // than a shallow scalar.  These records drive descriptor emission and
      // addressable lookup/range temporaries in MIR.
      if (result.key_shape == ExecutableTypeShape::Aggregate ||
          result.key_shape == ExecutableTypeShape::Interface ||
          result.element_shape == ExecutableTypeShape::Aggregate ||
          result.element_shape == ExecutableTypeShape::Interface ||
          result.element_shape == ExecutableTypeShape::Slice ||
          result.element_shape == ExecutableTypeShape::Map) {
        result.element_types.push_back(key);
        result.element_types.push_back(element);
      }
    }
    return result;
  }
  if (semantic->kind == sema::TypeKind::Pointer) {
    result.element_semantic_type = semantic->element;
    result.element_shape = executableShape(semantic->element, types);
    if (result.element_shape == ExecutableTypeShape::Array) {
      const ExecutableType element = executableType(semantic->element, types, depth + 1U);
      if (element.shape == ExecutableTypeShape::Array)
        result.element_types.push_back(element);
    }
    return result;
  }
  if (semantic->kind == sema::TypeKind::Struct) {
    for (const sema::StructField &field : semantic->fields) {
      ExecutableTypeShape shape = executableShape(field.type, types);
      ExecutableType field_type;
      const sema::SemanticType *field_semantic = types.type(types.underlying(field.type));
      if (shape == ExecutableTypeShape::Invalid && field_semantic != nullptr &&
          field_semantic->kind == sema::TypeKind::Signature) {
        // Go function values occupy one pointer-sized word in aggregate layout.
        // Keep the exact semantic identity while treating the field as an opaque,
        // non-callable machine value until dynamic/function-value calls are lowered.
        shape = ExecutableTypeShape::Pointer;
        field_type = ExecutableType{field.type, shape};
      } else {
        field_type = executableType(field.type, types, depth + 1U);
      }
      if (shape == ExecutableTypeShape::Invalid || shape == ExecutableTypeShape::Void) {
        result.shape = ExecutableTypeShape::Invalid;
        result.field_semantic_types.clear();
        result.field_shapes.clear();
        result.field_types.clear();
        return result;
      }
      result.field_semantic_types.push_back(field.type);
      result.field_shapes.push_back(shape);
      result.field_types.push_back(std::move(field_type));
    }
    if (result.field_shapes.empty())
      result.shape = ExecutableTypeShape::Invalid;
    return result;
  }
  return result;
}

ExecutableType executableType(sema::TypeID type, const sema::TypeContext &types) {
  return executableType(type, types, 0U);
}

ExecutableType voidType(const sema::TypeContext &types) {
  return ExecutableType{types.invalidType(), ExecutableTypeShape::Void};
}

bool scalar(ExecutableType type) noexcept {
  return type.shape == ExecutableTypeShape::Bool || type.shape == ExecutableTypeShape::Int;
}

bool simpleValue(ExecutableType type) noexcept {
  return scalar(type) || type.shape == ExecutableTypeShape::String ||
         type.shape == ExecutableTypeShape::Slice || type.shape == ExecutableTypeShape::Map ||
         type.shape == ExecutableTypeShape::Array || type.shape == ExecutableTypeShape::Interface ||
         type.shape == ExecutableTypeShape::Pointer ||
         type.shape == ExecutableTypeShape::UnsafePointer ||
         type.shape == ExecutableTypeShape::Aggregate;
}

std::optional<std::int64_t> integerConstant(const sema::ConstantValue &constant) {
  if (constant.kind != sema::ConstantKind::Integer || constant.real_denominator != "1") {
    return std::nullopt;
  }
  std::int64_t value = 0;
  const char *begin = constant.real_numerator.data();
  const char *end = begin + constant.real_numerator.size();
  const auto converted = std::from_chars(begin, end, value);
  return converted.ec == std::errc{} && converted.ptr == end ? std::optional<std::int64_t>(value)
                                                             : std::nullopt;
}

class Projection final {
public:
  Projection(Package &package, const sema::PackageSemanticArtifact &artifact,
             ArrayRef<sema::SemanticFileInput> files, const SourceManager &sources)
      : package_(package), model_(*artifact.model()), files_(files), sources_(sources) {}

  void run() {
    collectPackageValues();
    collectFunctions();
    for (const FunctionRecord &function : functions_) {
      projectFunction(function);
    }
    markLanguageFrameManagedBodies();
    package_.executable_projection_complete =
        package_.executable_issues.empty() &&
        package_.executable_bodies.size() == functions_.size();
  }

private:
  void markLanguageFrameManagedBodies() {
    std::set<std::string, std::less<>> managed;
    for (const ExecutableBody &body : package_.executable_bodies) {
      // Language-frame state exists to carry defer/recover ownership across
      // ordinary calls. A copying-stack channel operation also needs a stable
      // callee-saved frame anchor when it may park. Non-parking channel make,
      // measure, and close leaves do not acquire a language frame merely
      // because they cross a Runtime ABI boundary.
      const bool owns_unwind_statement = std::any_of(
          body.statements.begin(), body.statements.end(), [](const ExecutableStatement &statement) {
            return statement.kind == ExecutableStatementKind::DeferCall ||
                   statement.kind == ExecutableStatementKind::Panic ||
                   statement.kind == ExecutableStatementKind::ChannelSend ||
                   statement.kind == ExecutableStatementKind::ChannelSelect;
          });
      const bool owns_recovery_expression =
          std::any_of(body.expressions.begin(), body.expressions.end(),
                      [](const ExecutableExpression &expression) {
                        return expression.kind == ExecutableExpressionKind::Recover ||
                               expression.kind == ExecutableExpressionKind::ChannelReceive ||
                               expression.kind == ExecutableExpressionKind::ChannelReceiveOk;
                      });
      if (owns_unwind_statement || owns_recovery_expression)
        managed.insert(body.stable_name);
    }
    bool changed = true;
    while (changed) {
      changed = false;
      for (const ExecutableBody &body : package_.executable_bodies) {
        if (managed.find(body.stable_name) != managed.end())
          continue;
        const bool calls_managed =
            std::any_of(body.expressions.begin(), body.expressions.end(),
                        [&](const ExecutableExpression &expression) {
                          return expression.kind == ExecutableExpressionKind::Call &&
                                 managed.find(expression.callee) != managed.end();
                        });
        if (calls_managed) {
          managed.insert(body.stable_name);
          changed = true;
        }
      }
    }
    for (ExecutableBody &body : package_.executable_bodies)
      body.language_frame_managed = managed.find(body.stable_name) != managed.end();
  }

  struct PackageGlobalInitializer final {
    ExecutableGlobal::InitializerKind kind = ExecutableGlobal::InitializerKind::Zero;
    sema::ConstantValue scalar;
    std::vector<std::string> string_slice;
    ExecutableConstant aggregate;
  };

  struct ExpressionResult final {
    ExecutableExpressionID id;
    ExecutableType type;
    std::string callee;
  };

  void issue(std::string message) {
    if (std::find(package_.executable_issues.begin(), package_.executable_issues.end(), message) ==
        package_.executable_issues.end()) {
      package_.executable_issues.push_back(std::move(message));
    }
  }

  SourceInfoID sourceFor(SourceSpan span, SourceInfoID parent = {}) {
    for (const SourceInfo &source : package_.source_infos) {
      if (source.span == span && source.parent == parent) {
        return source.id;
      }
    }
    SourceInfo result;
    result.id = SourceInfoID(static_cast<std::uint32_t>(package_.source_infos.size() + 1));
    result.span = span;
    result.origin = SourceOrigin::User;
    result.parent = parent;
    package_.source_infos.push_back(result);
    return result.id;
  }

  std::string sourceName(std::size_t file_index) const {
    auto buffer = sources_.getBuffer(files_[file_index].tokens->file());
    if (!buffer) {
      return "<unknown-source>";
    }
    std::string_view name = buffer.value().get().name();
    const std::size_t slash = name.find_last_of("/\\");
    if (slash != std::string_view::npos) {
      name.remove_prefix(slash + 1);
    }
    return std::string(name);
  }

  sema::ObjectID packageObject(std::string_view name) const {
    return model_.scopeGraph().lookupLocal(model_.scopeGraph().packageScope(), name);
  }

  const sema::SemanticObject *object(sema::ObjectID id) const {
    return model_.scopeGraph().object(id);
  }

  sema::ScopeID lexicalScopeAt(std::size_t file_index, SourceLocation location) const {
    const auto file_scopes = model_.fileScopes();
    sema::ScopeID result =
        file_index < file_scopes.size() ? file_scopes[file_index] : sema::ScopeID{};
    std::uint32_t best_width = std::numeric_limits<std::uint32_t>::max();
    for (const sema::SemanticScope &scope : model_.scopeGraph().scopes()) {
      if (scope.kind == sema::ScopeKind::Universe || scope.kind == sema::ScopeKind::Package ||
          scope.kind == sema::ScopeKind::File || scope.kind == sema::ScopeKind::Label ||
          !scope.extent.isValid() || scope.extent.begin().file() != location.file() ||
          scope.extent.begin().offset() > location.offset() ||
          scope.extent.end().offset() < location.offset()) {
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

  std::optional<std::vector<std::string>>
  keyedStringSliceInitializer(std::size_t file_index, std::uint32_t variable_specification,
                              sema::TypeID variable_type) const {
    if (executableType(variable_type, model_.typeContext()).shape != ExecutableTypeShape::Slice) {
      return std::nullopt;
    }
    const auto nodes = files_[file_index].syntax->nodes();
    const auto literal =
        firstDescendant(nodes, variable_specification, SyntaxKind::CompositeLiteralExpr);
    if (!literal)
      return std::nullopt;
    const std::vector<std::uint32_t> elements = children(nodes, *literal);
    std::vector<std::string> values;
    for (std::size_t index = 0; index < elements.size();) {
      if (index + 1U >= elements.size() ||
          nodes[elements[index]].kind() != SyntaxKind::Expression ||
          nodes[elements[index + 1U]].kind() != SyntaxKind::KeyValueExpr) {
        return std::nullopt;
      }
      const sema::Operand *key =
          model_.expression(files_[file_index].tokens->file(), elements[index]);
      const auto key_value = key == nullptr ? std::nullopt : integerConstant(key->constant);
      const auto value_expression =
          firstDescendant(nodes, elements[index + 1U], SyntaxKind::Expression);
      const sema::Operand *value =
          value_expression ? model_.expression(files_[file_index].tokens->file(), *value_expression)
                           : nullptr;
      if (!key_value || *key_value < 0 || static_cast<std::uint64_t>(*key_value) != values.size() ||
          value == nullptr || value->constant.kind != sema::ConstantKind::String) {
        return std::nullopt;
      }
      values.push_back(value->constant.text);
      index += 2U;
    }
    return values.empty() ? std::nullopt
                          : std::optional<std::vector<std::string>>(std::move(values));
  }

  std::optional<ExecutableConstant> scalarInitializer(sema::TypeID type,
                                                      const sema::ConstantValue &value) const {
    ExecutableConstant result;
    result.type = executableType(type, model_.typeContext());
    if (result.type.shape == ExecutableTypeShape::String &&
        value.kind == sema::ConstantKind::String) {
      result.kind = ExecutableConstantKind::String;
      result.string = value.text;
      return result;
    }
    if (result.type.shape == ExecutableTypeShape::Bool && value.kind == sema::ConstantKind::Bool) {
      result.kind = ExecutableConstantKind::Boolean;
      result.boolean = value.boolean;
      return result;
    }
    if (result.type.shape == ExecutableTypeShape::Int) {
      const auto integer = integerConstant(value);
      if (integer) {
        result.kind = ExecutableConstantKind::Integer;
        result.integer = *integer;
        return result;
      }
    }
    return std::nullopt;
  }

  std::optional<ExecutableConstant> arrayInitializer(std::size_t file_index,
                                                     std::uint32_t variable_specification,
                                                     sema::TypeID variable_type,
                                                     std::string &failure) const {
    const auto reject = [&](std::string reason) -> std::optional<ExecutableConstant> {
      failure = std::move(reason);
      return std::nullopt;
    };
    const sema::SemanticType *array =
        model_.typeContext().type(model_.typeContext().underlying(variable_type));
    const ExecutableType array_type = executableType(variable_type, model_.typeContext());
    if (array == nullptr || array->kind != sema::TypeKind::Array)
      return std::nullopt;
    if (array_type.shape != ExecutableTypeShape::Array || array->array_length == 0U ||
        array->array_length > 1024U * 1024U)
      return reject("initializer type is not a representable checked array");

    sema::ConstantValue zero;
    if (array_type.element_shape == ExecutableTypeShape::String)
      zero = sema::ConstantValue::string("");
    else if (array_type.element_shape == ExecutableTypeShape::Bool)
      zero = sema::ConstantValue::booleanValue(false);
    else if (array_type.element_shape == ExecutableTypeShape::Int)
      zero = sema::ConstantValue::integer("0");
    else
      return reject("array initializer element is not a supported scalar constant");
    auto zero_element = scalarInitializer(array->element, zero);
    if (!zero_element)
      return reject("array initializer zero element is not representable");

    const auto nodes = files_[file_index].syntax->nodes();
    const auto literal =
        firstDescendant(nodes, variable_specification, SyntaxKind::CompositeLiteralExpr);
    if (!literal)
      return reject("array initializer has no composite literal");
    ExecutableConstant result;
    result.kind = ExecutableConstantKind::Aggregate;
    result.type = array_type;
    result.elements.assign(static_cast<std::size_t>(array->array_length), *zero_element);
    std::vector<bool> initialized(result.elements.size(), false);
    const std::vector<std::uint32_t> elements = children(nodes, *literal);
    std::uint64_t next_index = 0;
    for (std::size_t cursor = 0; cursor < elements.size();) {
      if (nodes[elements[cursor]].kind() != SyntaxKind::Expression)
        return reject("array initializer contains an unsupported element node");
      std::uint32_t value_node = elements[cursor];
      if (cursor + 1U < elements.size() &&
          nodes[elements[cursor + 1U]].kind() == SyntaxKind::KeyValueExpr) {
        const sema::Operand *key =
            model_.expression(files_[file_index].tokens->file(), elements[cursor]);
        const auto explicit_index = key == nullptr ? std::nullopt : integerConstant(key->constant);
        const auto value = firstDescendant(nodes, elements[cursor + 1U], SyntaxKind::Expression);
        if (!explicit_index || *explicit_index < 0 || !value)
          return reject("array initializer has an invalid explicit index or value");
        next_index = static_cast<std::uint64_t>(*explicit_index);
        value_node = *value;
        cursor += 2U;
      } else {
        ++cursor;
      }
      if (next_index >= result.elements.size() || initialized[next_index])
        return reject("array initializer index is outside the array or repeated");
      const sema::Operand *checked =
          model_.expression(files_[file_index].tokens->file(), value_node);
      for (const SyntaxKind kind : {SyntaxKind::BasicLiteralExpr, SyntaxKind::IdentifierExpr}) {
        if (checked != nullptr && checked->constant.isValid())
          break;
        const auto descendant = firstDescendant(nodes, value_node, kind);
        if (descendant)
          checked = model_.expression(files_[file_index].tokens->file(), *descendant);
      }
      auto lowered = checked == nullptr ? std::optional<ExecutableConstant>{}
                                        : scalarInitializer(array->element, checked->constant);
      if (!lowered)
        return reject("array initializer element is not an exact scalar constant");
      initialized[next_index] = true;
      result.elements[next_index] = std::move(*lowered);
      ++next_index;
    }
    return result;
  }

  std::optional<ExecutableConstant> structSliceInitializer(std::size_t file_index,
                                                           std::uint32_t variable_specification,
                                                           sema::TypeID variable_type,
                                                           std::string &failure) const {
    const auto reject = [&](std::string reason) -> std::optional<ExecutableConstant> {
      failure = std::move(reason);
      return std::nullopt;
    };
    const sema::SemanticType *slice =
        model_.typeContext().type(model_.typeContext().underlying(variable_type));
    if (slice == nullptr || slice->kind != sema::TypeKind::Slice)
      return reject("initializer type is not a checked slice");
    const sema::SemanticType *structure =
        model_.typeContext().type(model_.typeContext().underlying(slice->element));
    const ExecutableType aggregate_type = executableType(slice->element, model_.typeContext());
    const ExecutableType slice_type = executableType(variable_type, model_.typeContext());
    if (structure == nullptr || structure->kind != sema::TypeKind::Struct ||
        structure->fields.empty() || aggregate_type.shape != ExecutableTypeShape::Aggregate ||
        slice_type.shape != ExecutableTypeShape::Slice ||
        slice_type.element_shape != ExecutableTypeShape::Aggregate)
      return reject("slice element is not a representable checked struct");

    const auto nodes = files_[file_index].syntax->nodes();
    const auto literal =
        firstDescendant(nodes, variable_specification, SyntaxKind::CompositeLiteralExpr);
    if (!literal)
      return reject("slice initializer has no composite literal");
    const std::vector<std::uint32_t> elements = children(nodes, *literal);
    if (elements.empty() || elements.size() > 1000000U)
      return reject("slice initializer is empty or exceeds the element bound");

    ExecutableConstant result;
    result.kind = ExecutableConstantKind::Aggregate;
    result.type = slice_type;
    result.elements.reserve(elements.size());
    for (const std::uint32_t element_node : elements) {
      if (nodes[element_node].kind() != SyntaxKind::CompositeLiteralExpr)
        return reject("slice initializer contains a non-struct element");
      ExecutableConstant element;
      element.kind = ExecutableConstantKind::Aggregate;
      element.type = aggregate_type;
      element.elements.resize(structure->fields.size());
      std::vector<bool> initialized(structure->fields.size(), false);
      for (std::size_t field_index = 0; field_index < structure->fields.size(); ++field_index) {
        const sema::StructField &field = structure->fields[field_index];
        sema::ConstantValue zero;
        const ExecutableType field_type = executableType(field.type, model_.typeContext());
        if (field_type.shape == ExecutableTypeShape::String)
          zero = sema::ConstantValue::string("");
        else if (field_type.shape == ExecutableTypeShape::Bool)
          zero = sema::ConstantValue::booleanValue(false);
        else if (field_type.shape == ExecutableTypeShape::Int)
          zero = sema::ConstantValue::integer("0");
        else
          return reject("struct initializer has a non-scalar field");
        auto lowered = scalarInitializer(field.type, zero);
        if (!lowered)
          return reject("struct field zero is not representable");
        element.elements[field_index] = std::move(*lowered);
      }

      const std::vector<std::uint32_t> fields = children(nodes, element_node);
      for (std::size_t index = 0; index < fields.size();) {
        if (index + 1U >= fields.size() || nodes[fields[index]].kind() != SyntaxKind::Expression ||
            nodes[fields[index + 1U]].kind() != SyntaxKind::KeyValueExpr)
          return reject("struct initializer is not canonically keyed");
        const auto key = firstDescendant(nodes, fields[index], SyntaxKind::IdentifierExpr);
        const auto value = firstDescendant(nodes, fields[index + 1U], SyntaxKind::Expression);
        if (!key || !value)
          return reject("struct initializer key/value is incomplete");
        const std::string field_name =
            tokenSpelling(files_[file_index], sources_, nodes[*key].firstToken());
        const auto field = std::find_if(
            structure->fields.begin(), structure->fields.end(),
            [&](const sema::StructField &candidate) { return candidate.name == field_name; });
        if (field == structure->fields.end())
          return reject("struct initializer names an unknown field");
        const std::size_t field_index =
            static_cast<std::size_t>(std::distance(structure->fields.begin(), field));
        const sema::Operand *checked = model_.expression(files_[file_index].tokens->file(), *value);
        for (const SyntaxKind kind : {SyntaxKind::BasicLiteralExpr, SyntaxKind::IdentifierExpr}) {
          if (checked != nullptr && checked->constant.isValid())
            break;
          const auto descendant = firstDescendant(nodes, *value, kind);
          if (descendant)
            checked = model_.expression(files_[file_index].tokens->file(), *descendant);
        }
        auto lowered = checked == nullptr ? std::optional<ExecutableConstant>{}
                                          : scalarInitializer(field->type, checked->constant);
        if (initialized[field_index] || !lowered)
          return reject("struct initializer field is duplicate or non-constant: " + field_name +
                        " constant-kind=" +
                        std::to_string(checked == nullptr
                                           ? 255U
                                           : static_cast<unsigned>(checked->constant.kind)));
        initialized[field_index] = true;
        element.elements[field_index] = std::move(*lowered);
        index += 2U;
      }
      result.elements.push_back(std::move(element));
    }
    return result;
  }

  void collectPackageValues() {
    for (const sema::SemanticObject &candidate : model_.scopeGraph().objects()) {
      if (candidate.parent_scope != model_.scopeGraph().packageScope()) {
        continue;
      }
      if (candidate.kind == sema::ObjectKind::Constant) {
        if (const sema::ConstantValue *value = model_.constant(candidate.id)) {
          package_constants_.emplace(candidate.name, *value);
        }
      }
    }
    for (std::size_t file_index = 0; file_index < files_.size(); ++file_index) {
      const auto nodes = files_[file_index].syntax->nodes();
      for (std::uint32_t index = 0; index < nodes.size(); ++index) {
        if (nodes[index].kind() != SyntaxKind::VarSpec ||
            nodes[index].parentIndex() == UINT32_MAX ||
            nodes[nodes[index].parentIndex()].kind() != SyntaxKind::VarDecl ||
            nodes[nodes[index].parentIndex()].parentIndex() != 0U) {
          continue;
        }
        const SourceSpan specification_span = nodeSpan(files_[file_index], index, sources_);
        std::vector<const sema::SemanticObject *> variables;
        for (const sema::SemanticObject &candidate : model_.scopeGraph().objects()) {
          if (candidate.parent_scope == model_.scopeGraph().packageScope() &&
              candidate.kind == sema::ObjectKind::Variable &&
              contains(specification_span, candidate.declaration)) {
            variables.push_back(&candidate);
          }
        }
        std::sort(variables.begin(), variables.end(), [](const auto *left, const auto *right) {
          return left->declaration.begin().offset() < right->declaration.begin().offset();
        });
        const auto expression = firstDescendant(nodes, index, SyntaxKind::Expression);
        if (!expression) {
          continue;
        }
        if (variables.size() != 1) {
          std::string names;
          for (const sema::SemanticObject *variable : variables)
            names += (names.empty() ? "" : ",") + variable->name;
          issue("executable HIR does not yet represent multi-value package initialization " +
                sourceName(file_index) + ":" + (names.empty() ? std::string("<none>") : names));
          continue;
        }
        const sema::Operand *operand =
            model_.expression(files_[file_index].tokens->file(), *expression);
        if (operand == nullptr || !operand->constant.isValid()) {
          std::string array_failure;
          auto array = arrayInitializer(file_index, index, variables.front()->type, array_failure);
          auto string_slice =
              array ? std::optional<std::vector<std::string>>{}
                    : keyedStringSliceInitializer(file_index, index, variables.front()->type);
          std::string aggregate_failure;
          auto aggregate_slice =
              array || string_slice
                  ? std::optional<ExecutableConstant>{}
                  : structSliceInitializer(file_index, index, variables.front()->type,
                                           aggregate_failure);
          if (!array && !string_slice && !aggregate_slice) {
            issue("executable HIR does not yet represent dynamic package initializer for " +
                  variables.front()->name + ": " +
                  (array_failure.empty() ? aggregate_failure : array_failure));
            continue;
          }
          PackageGlobalInitializer initializer;
          if (array) {
            initializer.kind = ExecutableGlobal::InitializerKind::Aggregate;
            initializer.aggregate = std::move(*array);
          } else if (string_slice) {
            initializer.kind = ExecutableGlobal::InitializerKind::StringSlice;
            initializer.string_slice = std::move(*string_slice);
          } else {
            initializer.kind = ExecutableGlobal::InitializerKind::Aggregate;
            initializer.aggregate = std::move(*aggregate_slice);
          }
          package_global_initializers_.insert_or_assign(variables.front()->name,
                                                        std::move(initializer));
          continue;
        }
        PackageGlobalInitializer initializer;
        initializer.scalar = operand->constant;
        initializer.kind = operand->constant.kind == sema::ConstantKind::Bool
                               ? ExecutableGlobal::InitializerKind::Boolean
                               : ExecutableGlobal::InitializerKind::Integer;
        package_global_initializers_.insert_or_assign(variables.front()->name,
                                                      std::move(initializer));
      }
    }
    for (const sema::SemanticObject &candidate : model_.scopeGraph().objects()) {
      if (candidate.parent_scope != model_.scopeGraph().packageScope() ||
          candidate.kind != sema::ObjectKind::Variable) {
        continue;
      }
      ExecutableType type = executableType(candidate.type, model_.typeContext());
      if (!scalar(type) && type.shape != ExecutableTypeShape::Pointer &&
          type.shape != ExecutableTypeShape::UnsafePointer &&
          type.shape != ExecutableTypeShape::Slice && type.shape != ExecutableTypeShape::Array &&
          type.shape != ExecutableTypeShape::Map && type.shape != ExecutableTypeShape::Interface &&
          type.shape != ExecutableTypeShape::Aggregate) {
        issue("executable HIR scalar backend cannot represent package global " + candidate.name);
        continue;
      }
      ExecutableGlobal global;
      global.id =
          ExecutableGlobalID(static_cast<std::uint32_t>(package_.executable_globals.size() + 1));
      global.semantic_object = candidate.id;
      global.name = candidate.name;
      global.stable_name = package_.package_path + "." + candidate.name;
      global.type = type;
      global.source = sourceFor(candidate.declaration);
      const auto initializer = package_global_initializers_.find(candidate.name);
      if (initializer != package_global_initializers_.end()) {
        global.initializer_kind = initializer->second.kind;
        if (type.shape == ExecutableTypeShape::Bool &&
            initializer->second.scalar.kind == sema::ConstantKind::Bool) {
          global.boolean_initializer = initializer->second.scalar.boolean;
        } else if (type.shape == ExecutableTypeShape::Int) {
          const auto integer = integerConstant(initializer->second.scalar);
          if (!integer) {
            issue("executable HIR package global initializer is not an exact int: " +
                  candidate.name);
            continue;
          }
          global.integer_initializer = *integer;
        } else if (type.shape == ExecutableTypeShape::Slice &&
                   initializer->second.kind == ExecutableGlobal::InitializerKind::StringSlice) {
          global.string_slice_initializer = initializer->second.string_slice;
        } else if ((type.shape == ExecutableTypeShape::Slice ||
                    type.shape == ExecutableTypeShape::Array) &&
                   initializer->second.kind == ExecutableGlobal::InitializerKind::Aggregate) {
          global.aggregate_initializer = initializer->second.aggregate;
        } else {
          issue("executable HIR package global initializer type mismatch: " + candidate.name);
          continue;
        }
      }
      package_globals_.emplace(global.name, global.id);
      package_.executable_globals.push_back(std::move(global));
    }
  }

  BodyID bodyFor(SourceSpan span, std::uint32_t fallback) const {
    for (const Body &body : package_.bodies) {
      const SourceInfo *source = package_.sourceInfo(body.source);
      if (source != nullptr && source->span == span) {
        return body.id;
      }
    }
    return BodyID(DefID(package_.owner, 0x80000000U + fallback), 1);
  }

  void collectFunctions() {
    std::map<std::string, std::string, std::less<>> stable_names;
    for (std::size_t file_index = 0; file_index < files_.size(); ++file_index) {
      std::uint32_t init_ordinal = 0;
      const auto nodes = files_[file_index].syntax->nodes();
      for (std::uint32_t index = 0; index < nodes.size(); ++index) {
        const bool method = nodes[index].kind() == SyntaxKind::MethodDecl;
        if ((!method && nodes[index].kind() != SyntaxKind::FuncDecl) ||
            nodes[index].parentIndex() != 0) {
          continue;
        }
        std::string name;
        std::uint32_t name_begin = nodes[index].firstToken();
        if (method) {
          const auto receiver = firstDescendant(nodes, index, SyntaxKind::Receiver);
          if (!receiver) {
            issue("executable HIR found a method without a receiver");
            continue;
          }
          name_begin = nodes[*receiver].tokenEnd();
        }
        for (std::uint32_t token = name_begin; token < nodes[index].tokenEnd(); ++token) {
          if (files_[file_index].tokens->tokens()[token].kind() == TokenKind::Identifier) {
            name = tokenSpelling(files_[file_index], sources_, token);
            break;
          }
        }
        if (name.empty()) {
          issue("executable HIR found a function without a source name");
          continue;
        }
        // A top-level declaration without a block contributes checked/exported
        // type information but has no Go body to lower.  This is how compiler
        // intrinsics (notably package unsafe) and later native providers expose
        // their signatures.  Emitting a scalar definition here both invents a
        // body and rejects otherwise valid non-scalar signatures.
        if (!firstDescendant(nodes, index, SyntaxKind::BlockStmt)) {
          continue;
        }
        FunctionRecord function;
        function.file_index = file_index;
        function.node_index = index;
        function.name = name;
        function.method = method;
        function.init_function = name == "init";
        function.user_main = package_.package_name == "main" && name == "main";
        function.object = function.init_function || method ? sema::ObjectID{} : packageObject(name);
        // Generic declarations are canonical portable templates in export
        // metadata.  Only importer-created concrete instances have a machine
        // ABI; projecting the uninstantiated TypeParameter signature here
        // would either invent an erased ABI or duplicate monomorphization.
        if (!function.init_function && !method &&
            model_.genericFunction(function.object) != nullptr) {
          continue;
        }
        function.stable_name = package_.package_path + "." + name;
        if (function.init_function) {
          function.stable_name +=
              "$" + sourceName(file_index) + "$" + std::to_string(init_ordinal++);
        }
        const SourceSpan function_span = nodeSpan(files_[file_index], index, sources_);
        function.body = bodyFor(function_span, static_cast<std::uint32_t>(functions_.size() + 1));
        function.result = voidType(model_.typeContext());
        if (method) {
          const auto receiver_node = firstDescendant(nodes, index, SyntaxKind::Receiver);
          std::string receiver_name;
          if (receiver_node) {
            for (std::uint32_t token = nodes[*receiver_node].firstToken();
                 token < nodes[*receiver_node].tokenEnd(); ++token) {
              if (files_[file_index].tokens->tokens()[token].kind() == TokenKind::Identifier) {
                receiver_name = tokenSpelling(files_[file_index], sources_, token);
                break;
              }
            }
          }
          const auto receiver_id = localObject(receiver_name, function_span);
          const sema::SemanticObject *receiver = receiver_id ? object(*receiver_id) : nullptr;
          const sema::SemanticType *receiver_type =
              receiver == nullptr
                  ? nullptr
                  : model_.typeContext().type(model_.typeContext().unalias(receiver->type));
          const bool pointer_receiver =
              receiver_type != nullptr && receiver_type->kind == sema::TypeKind::Pointer;
          const sema::TypeID named_id =
              pointer_receiver ? receiver_type->element
                               : (receiver == nullptr ? sema::TypeID{} : receiver->type);
          const sema::SemanticType *named =
              model_.typeContext().type(model_.typeContext().unalias(named_id));
          const auto checked_method =
              named == nullptr
                  ? std::vector<sema::Method>::const_iterator{}
                  : std::find_if(named->methods.begin(), named->methods.end(),
                                 [&](const sema::Method &candidate) {
                                   return candidate.name == name &&
                                          candidate.pointer_receiver == pointer_receiver;
                                 });
          const sema::SemanticType *signature =
              named == nullptr || checked_method == named->methods.end()
                  ? nullptr
                  : model_.typeContext().type(
                        model_.typeContext().underlying(checked_method->signature));
          if (receiver == nullptr || named == nullptr || named->kind != sema::TypeKind::Named ||
              signature == nullptr || signature->kind != sema::TypeKind::Signature) {
            issue("executable HIR has no checked receiver/signature for method " + name);
            continue;
          }
          function.stable_name = package_.package_path + ".(" + (pointer_receiver ? "*" : "") +
                                 named->name + ")." + name;
          function.parameters.push_back(executableType(receiver->type, model_.typeContext()));
          const std::size_t parameter_count = signature->elements.size() - signature->result_count;
          for (std::size_t parameter = 0; parameter < parameter_count; ++parameter) {
            function.parameters.push_back(
                executableType(signature->elements[parameter], model_.typeContext()));
          }
          for (std::size_t result = parameter_count; result < signature->elements.size();
               ++result) {
            function.results.push_back(
                executableType(signature->elements[result], model_.typeContext()));
          }
          if (function.results.size() == 1U)
            function.result = function.results.front();
        } else if (!function.init_function) {
          const sema::SemanticObject *declaration = object(function.object);
          const sema::SemanticType *signature =
              declaration == nullptr
                  ? nullptr
                  : model_.typeContext().type(model_.typeContext().underlying(declaration->type));
          if (signature == nullptr || signature->kind != sema::TypeKind::Signature) {
            issue("executable HIR has no checked signature for " + name);
            continue;
          }
          const std::size_t parameter_count = signature->elements.size() - signature->result_count;
          for (std::size_t parameter = 0; parameter < parameter_count; ++parameter) {
            function.parameters.push_back(
                executableType(signature->elements[parameter], model_.typeContext()));
          }
          for (std::size_t result = parameter_count; result < signature->elements.size();
               ++result) {
            function.results.push_back(
                executableType(signature->elements[result], model_.typeContext()));
          }
          if (function.results.size() == 1U)
            function.result = function.results.front();
        }
        if (function.results.size() > 8U ||
            std::any_of(function.results.begin(), function.results.end(),
                        [](ExecutableType type) { return !simpleValue(type); }) ||
            std::any_of(function.parameters.begin(), function.parameters.end(),
                        [](ExecutableType type) { return !simpleValue(type); })) {
          issue("executable HIR scalar backend cannot represent signature for " + name);
          continue;
        }
        if (!function.init_function &&
            !stable_names.emplace(function.stable_name, function.stable_name).second) {
          issue("executable HIR found a duplicate function name " + name);
          continue;
        }
        functions_.push_back(std::move(function));
      }
    }
    for (const FunctionRecord &function : functions_) {
      if (!function.init_function && !function.method) {
        function_names_.emplace(function.name, function.stable_name);
        function_results_.emplace(function.name, function.results.size() <= 1U ? function.result
                                                                               : ExecutableType{});
      }
    }
  }

  std::optional<sema::ObjectID> localObject(std::string_view name, SourceSpan function_span) const {
    const sema::SemanticObject *best = nullptr;
    for (const sema::SemanticObject &candidate : model_.scopeGraph().objects()) {
      if (candidate.name != name ||
          (candidate.kind != sema::ObjectKind::Variable &&
           candidate.kind != sema::ObjectKind::Constant) ||
          candidate.parent_scope == model_.scopeGraph().packageScope() ||
          !contains(function_span, candidate.declaration)) {
        continue;
      }
      if (best == nullptr ||
          candidate.declaration.begin().offset() > best->declaration.begin().offset()) {
        best = &candidate;
      }
    }
    return best == nullptr ? std::nullopt : std::optional<sema::ObjectID>(best->id);
  }

  void collectLocals(const FunctionRecord &record, ExecutableBody &body, std::uint32_t block_node) {
    const SourceSpan function_span =
        nodeSpan(files_[record.file_index], record.node_index, sources_);
    const SourceSpan block_span = nodeSpan(files_[record.file_index], block_node, sources_);
    std::vector<const sema::SemanticObject *> locals;
    for (const sema::SemanticObject &candidate : model_.scopeGraph().objects()) {
      if (candidate.kind == sema::ObjectKind::Variable &&
          candidate.parent_scope != model_.scopeGraph().packageScope() &&
          contains(function_span, candidate.declaration)) {
        locals.push_back(&candidate);
      }
    }
    std::sort(locals.begin(), locals.end(), [](const auto *left, const auto *right) {
      return std::make_tuple(left->declaration.begin().offset(), left->name, left->id.value()) <
             std::make_tuple(right->declaration.begin().offset(), right->name, right->id.value());
    });
    std::size_t signature_local = 0;
    for (const sema::SemanticObject *candidate : locals) {
      ExecutableType type = executableType(candidate->type, model_.typeContext());
      if (!simpleValue(type)) {
        issue("executable HIR scalar backend cannot represent local " + candidate->name);
        continue;
      }
      ExecutableLocal local;
      local.id = ExecutableLocalID(static_cast<std::uint32_t>(body.locals.size() + 1));
      local.semantic_object = candidate->id;
      local.name = candidate->name;
      local.type = type;
      local.source = sourceFor(candidate->declaration, body.source);
      const bool before_body =
          candidate->declaration.begin().offset() < block_span.begin().offset();
      local.parameter = before_body && signature_local < record.parameters.size();
      local.result = before_body && signature_local >= record.parameters.size();
      if (before_body)
        ++signature_local;
      body.locals.push_back(local);
      locals_by_name_.insert_or_assign(local.name, local.id);
      locals_by_object_.insert_or_assign(candidate->id.value(), local.id);
      if (local.parameter) {
        body.parameters.push_back(local.id);
      } else if (local.result) {
        body.result_locals.push_back(local.id);
      }
    }
    std::stable_sort(body.parameters.begin(), body.parameters.end(),
                     [&](ExecutableLocalID left, ExecutableLocalID right) {
                       return body.local(left)->source.value() < body.local(right)->source.value();
                     });
    if (body.parameters.size() != record.parameters.size()) {
      issue("executable HIR parameter projection mismatch for " + record.name);
    }
    if (!body.result_locals.empty() && body.result_locals.size() != record.results.size()) {
      issue("executable HIR named-result projection mismatch for " + record.name);
    }
  }

  ExecutableExpressionID addExpression(ExecutableBody &body, ExecutableExpression expression) {
    expression.id = ExecutableExpressionID(static_cast<std::uint32_t>(body.expressions.size() + 1));
    body.expressions.push_back(std::move(expression));
    return body.expressions.back().id;
  }

  ExecutableBlockID addBlock(ExecutableBody &body) {
    ++body.block_count;
    return ExecutableBlockID(body.block_count);
  }

  void appendStatement(ExecutableBody &body, ExecutableBlockID block,
                       ExecutableStatement statement) {
    statement.block = block;
    body.statements.push_back(std::move(statement));
  }

  const sema::Operand *checkedOperand(const sema::SemanticFileInput &file,
                                      std::uint32_t node_index) const {
    const auto nodes = file.syntax->nodes();
    for (std::uint32_t current = node_index; current < nodes.size();) {
      if (const sema::Operand *operand = model_.expression(file.tokens->file(), current)) {
        return operand;
      }
      const std::uint32_t parent = nodes[current].parentIndex();
      if (parent == UINT32_MAX || parent >= nodes.size()) {
        break;
      }
      current = parent;
    }
    return nullptr;
  }

  ExpressionResult lowerConstant(ExecutableBody &body, const sema::ConstantValue &constant,
                                 ExecutableType type, SourceInfoID source) {
    ExecutableExpression expression;
    expression.source = source;
    expression.type = type;
    if (constant.kind == sema::ConstantKind::Bool) {
      expression.kind = ExecutableExpressionKind::Boolean;
      expression.boolean = constant.boolean;
    } else if (constant.kind == sema::ConstantKind::String &&
               type.shape == ExecutableTypeShape::String) {
      expression.kind = ExecutableExpressionKind::String;
      expression.string = constant.text;
    } else if (auto value = integerConstant(constant)) {
      expression.kind = ExecutableExpressionKind::Integer;
      expression.integer = *value;
    } else if (constant.kind == sema::ConstantKind::Integer && constant.real_denominator == "1" &&
               type.shape == ExecutableTypeShape::Int) {
      const sema::SemanticType *semantic =
          model_.typeContext().type(model_.typeContext().underlying(type.semantic_type));
      const bool unsigned_or_untyped =
          !type.integer_signed || (semantic != nullptr && semantic->kind == sema::TypeKind::Basic &&
                                   (semantic->basic == sema::BasicKind::UntypedInt ||
                                    semantic->basic == sema::BasicKind::UntypedRune));
      std::uint64_t value = 0;
      const char *begin = constant.real_numerator.data();
      const char *end = begin + constant.real_numerator.size();
      const auto converted = std::from_chars(begin, end, value);
      const std::uint64_t maximum =
          type.integer_bits == 64U ? UINT64_MAX
                                   : ((std::uint64_t{1} << type.integer_bits) - std::uint64_t{1});
      if (!unsigned_or_untyped || converted.ec != std::errc{} || converted.ptr != end ||
          value > maximum) {
        issue("executable HIR non-negative constant is not representable in its checked type");
        return {};
      }
      expression.kind = ExecutableExpressionKind::Integer;
      expression.integer = static_cast<std::int64_t>(value);
    } else {
      issue("executable HIR only supports exact int/bool/string constants "
            "(kind=" +
            std::string(sema::constantKindName(constant.kind)) + ", value=" + constant.format() +
            ", shape=" + std::to_string(static_cast<unsigned>(type.shape)) +
            ", bits=" + std::to_string(type.integer_bits) +
            ", signed=" + std::to_string(type.integer_signed ? 1U : 0U) + ")");
      return {};
    }
    return {addExpression(body, std::move(expression)), type, {}};
  }

  ExpressionResult lowerStructLiteral(const FunctionRecord &record, ExecutableBody &body,
                                      std::uint32_t composite_node, sema::TypeID semantic_type,
                                      SourceInfoID source) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    ExecutableType result_type = executableType(semantic_type, model_.typeContext());
    const sema::SemanticType *structure =
        model_.typeContext().type(model_.typeContext().underlying(semantic_type));
    if (result_type.shape != ExecutableTypeShape::Aggregate || structure == nullptr ||
        structure->kind != sema::TypeKind::Struct || structure->fields.empty()) {
      issue("executable HIR composite literal is not a representable checked struct");
      return {};
    }
    std::vector<std::optional<ExecutableExpressionID>> fields(structure->fields.size());
    const std::vector<std::uint32_t> elements = children(nodes, composite_node);
    for (std::size_t index = 0; index < elements.size();) {
      if (index + 1U >= elements.size() ||
          nodes[elements[index]].kind() != SyntaxKind::Expression ||
          nodes[elements[index + 1U]].kind() != SyntaxKind::KeyValueExpr) {
        issue("executable HIR only supports keyed checked struct literals");
        return {};
      }
      const auto key = firstDescendant(nodes, elements[index], SyntaxKind::IdentifierExpr);
      const auto value = firstDescendant(nodes, elements[index + 1U], SyntaxKind::Expression);
      const std::string field_name =
          key ? tokenSpelling(file, sources_, nodes[*key].firstToken()) : std::string{};
      const auto field = std::find_if(
          structure->fields.begin(), structure->fields.end(),
          [&](const sema::StructField &candidate) { return candidate.name == field_name; });
      if (!value || field == structure->fields.end()) {
        issue("executable HIR keyed struct literal has an unknown or missing field value");
        return {};
      }
      const std::size_t field_index =
          static_cast<std::size_t>(std::distance(structure->fields.begin(), field));
      ExpressionResult lowered = lowerNode(record, body, *value);
      const ExecutableType field_type = executableType(field->type, model_.typeContext());
      if (fields[field_index].has_value() || !lowered.id.isValid() ||
          lowered.type.semantic_type != field_type.semantic_type ||
          lowered.type.shape != field_type.shape) {
        issue("executable HIR keyed struct literal field is duplicated or has the wrong type");
        return {};
      }
      fields[field_index] = lowered.id;
      index += 2U;
    }
    ExecutableExpression aggregate;
    aggregate.kind = ExecutableExpressionKind::Aggregate;
    aggregate.type = result_type;
    aggregate.source = source;
    for (std::size_t index = 0; index < fields.size(); ++index) {
      if (!fields[index]) {
        ExecutableExpression zero;
        zero.kind = ExecutableExpressionKind::Zero;
        zero.type = executableType(structure->fields[index].type, model_.typeContext());
        zero.source = source;
        fields[index] = addExpression(body, std::move(zero));
      }
      aggregate.operands.push_back(*fields[index]);
    }
    return {addExpression(body, std::move(aggregate)), result_type, {}};
  }

  bool isCheckedUnsafeSlice(const FunctionRecord &record, std::uint32_t selector_node) const {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    if (selector_node >= nodes.size() || nodes[selector_node].kind() != SyntaxKind::SelectorExpr ||
        tokenSpelling(file, sources_, nodes[selector_node].firstToken()) != "Slice")
      return false;
    const sema::Operand *selected = model_.expression(file.tokens->file(), selector_node);
    if (selected == nullptr || selected->mode != sema::OperandMode::Builtin)
      return false;
    std::optional<std::string> qualifier;
    for (std::uint32_t sibling = nodes[selector_node].parentIndex(); sibling < nodes.size();) {
      for (const std::uint32_t child : children(nodes, sibling)) {
        if (nodes[child].kind() == SyntaxKind::IdentifierExpr &&
            nodes[child].tokenEnd() <= nodes[selector_node].firstToken()) {
          qualifier = tokenSpelling(file, sources_, nodes[child].firstToken());
        }
      }
      break;
    }
    if (!qualifier)
      return false;
    return std::any_of(
        model_.imports().begin(), model_.imports().end(), [&](const sema::ImportSpec &import) {
          return import.file == file.tokens->file() && !import.blank && !import.dot &&
                 import.local_name == *qualifier && import.path == "unsafe";
        });
  }

  ExpressionResult lowerUnsafeSliceCall(const FunctionRecord &record, ExecutableBody &body,
                                        std::uint32_t call_node, ExecutableType result_type) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    ExecutableExpression call;
    call.kind = ExecutableExpressionKind::UnsafeSlice;
    call.type = result_type;
    call.source = sourceFor(nodeSpan(file, call_node, sources_), body.source);
    if (const auto list = firstDescendant(nodes, call_node, SyntaxKind::ExpressionList)) {
      for (const std::uint32_t argument : children(nodes, *list)) {
        if (nodes[argument].kind() != SyntaxKind::Expression)
          continue;
        ExpressionResult value = lowerNode(record, body, argument);
        if (!value.id.isValid())
          return {};
        call.operands.push_back(value.id);
      }
    }
    const ExecutableExpression *pointer =
        call.operands.size() == 2U ? body.expression(call.operands[0]) : nullptr;
    const ExecutableExpression *length =
        call.operands.size() == 2U ? body.expression(call.operands[1]) : nullptr;
    if (call.type.shape != ExecutableTypeShape::Slice || pointer == nullptr || length == nullptr ||
        pointer->type.shape != ExecutableTypeShape::Pointer ||
        length->type.shape != ExecutableTypeShape::Int ||
        pointer->type.element_semantic_type != call.type.element_semantic_type ||
        pointer->type.element_shape != call.type.element_shape) {
      issue("executable HIR unsafe.Slice requires one checked pointer, one integer length, and "
            "an exact representable result element type in " +
            record.name);
      return {};
    }
    const ExecutableType type = call.type;
    return {addExpression(body, std::move(call)), type, {}};
  }

  ExpressionResult lowerConversionCall(const FunctionRecord &record, ExecutableBody &body,
                                       std::uint32_t call_node, ExecutableType result_type) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    ExecutableExpression conversion;
    conversion.kind = ExecutableExpressionKind::Convert;
    conversion.type = result_type;
    conversion.source = sourceFor(nodeSpan(file, call_node, sources_), body.source);
    if (const auto list = firstDescendant(nodes, call_node, SyntaxKind::ExpressionList)) {
      for (const std::uint32_t argument : children(nodes, *list)) {
        if (nodes[argument].kind() != SyntaxKind::Expression)
          continue;
        ExpressionResult value = lowerNode(record, body, argument);
        if (!value.id.isValid())
          return {};
        conversion.operands.push_back(value.id);
      }
    }
    if (conversion.operands.size() != 1U || !simpleValue(conversion.type)) {
      issue("executable HIR checked conversion prefix requires one value in " + record.name);
      return {};
    }
    const ExecutableType type = conversion.type;
    return {addExpression(body, std::move(conversion)), type, {}};
  }

  bool bindDirectMethod(const FunctionRecord &record, ExecutableBody &body,
                        std::uint32_t selector_node, const sema::Selection &selection,
                        ExpressionResult &current,
                        std::vector<ExecutableType> *multiple_results = nullptr) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    const ExecutableExpression *receiver = body.expression(current.id);
    sema::TypeID named_id = receiver == nullptr ? sema::TypeID{} : receiver->type.semantic_type;
    const sema::SemanticType *written =
        model_.typeContext().type(model_.typeContext().unalias(named_id));
    if (written != nullptr && written->kind == sema::TypeKind::Pointer) {
      named_id = written->element;
      written = model_.typeContext().type(model_.typeContext().unalias(named_id));
    }
    const std::uint32_t method_index =
        selection.index_path.size() == 1U ? selection.index_path.front() : UINT32_MAX;
    const sema::Method *method = written != nullptr && written->kind == sema::TypeKind::Named &&
                                         method_index < written->methods.size()
                                     ? &written->methods[method_index]
                                     : nullptr;
    const sema::SemanticType *signature =
        method == nullptr
            ? nullptr
            : model_.typeContext().type(model_.typeContext().underlying(method->signature));
    const bool exact_receiver =
        receiver != nullptr && method != nullptr &&
        (method->pointer_receiver
             ? receiver->type.shape == ExecutableTypeShape::Pointer &&
                   model_.typeContext().unalias(receiver->type.element_semantic_type) ==
                       model_.typeContext().unalias(named_id)
             : receiver->type.shape != ExecutableTypeShape::Pointer &&
                   model_.typeContext().unalias(receiver->type.semantic_type) ==
                       model_.typeContext().unalias(named_id));
    if (method == nullptr ||
        method->name != tokenSpelling(file, sources_, nodes[selector_node].firstToken()) ||
        signature == nullptr || signature->kind != sema::TypeKind::Signature ||
        signature->result_count > 8U || !exact_receiver) {
      issue("executable HIR only supports direct checked method calls with an exact receiver in " +
            record.name);
      return false;
    }
    const std::size_t parameter_count = signature->elements.size() - signature->result_count;
    for (std::size_t parameter = 0; parameter < parameter_count; ++parameter) {
      if (!simpleValue(executableType(signature->elements[parameter], model_.typeContext()))) {
        issue("executable HIR direct method call has an unrepresentable parameter in " +
              record.name);
        return false;
      }
    }
    std::vector<ExecutableType> results;
    results.reserve(signature->result_count);
    for (std::size_t result = parameter_count; result < signature->elements.size(); ++result) {
      ExecutableType lowered = executableType(signature->elements[result], model_.typeContext());
      if (!simpleValue(lowered)) {
        issue("executable HIR direct method call has an unrepresentable result in " + record.name);
        return false;
      }
      results.push_back(std::move(lowered));
    }
    if (results.size() > 1U && multiple_results == nullptr) {
      issue("executable HIR direct method call requires a multi-result destination in " +
            record.name);
      return false;
    }
    current.type = results.size() == 1U ? results.front() : voidType(model_.typeContext());
    if (multiple_results != nullptr)
      *multiple_results = results;
    current.callee = written->package_path + ".(" + (method->pointer_receiver ? "*" : "") +
                     written->name + ")." + method->name;
    return true;
  }

  ExpressionResult lowerNode(const FunctionRecord &record, ExecutableBody &body,
                             std::uint32_t node_index) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    const parse::SyntaxNode &node = nodes[node_index];
    const SourceSpan span = nodeSpan(file, node_index, sources_);
    const SourceInfoID source = sourceFor(span, body.source);
    if (node.kind() == SyntaxKind::BinaryExpr) {
      std::optional<std::uint32_t> embedded_index;
      std::optional<std::uint32_t> embedded_slice;
      for (const std::uint32_t child : children(nodes, node_index)) {
        if (nodes[child].kind() == SyntaxKind::IndexExpr) {
          embedded_index = child;
          break;
        }
        if (nodes[child].kind() == SyntaxKind::SliceExpr)
          embedded_slice = child;
      }
      if (embedded_slice) {
        std::optional<std::uint32_t> base_node;
        std::optional<std::uint32_t> low_node;
        std::optional<std::uint32_t> high_node;
        std::vector<std::uint32_t> colons;
        for (std::uint32_t token = nodes[*embedded_slice].firstToken();
             token < nodes[*embedded_slice].tokenEnd(); ++token) {
          if (file.tokens->tokens()[token].kind() == TokenKind::Colon)
            colons.push_back(token);
        }
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (child != *embedded_slice &&
              nodes[child].tokenEnd() <= nodes[*embedded_slice].firstToken())
            base_node = child;
          if (nodes[child].kind() == SyntaxKind::Expression &&
              nodes[child].firstToken() > nodes[*embedded_slice].firstToken() &&
              nodes[child].tokenEnd() < nodes[*embedded_slice].tokenEnd() && colons.size() == 1U) {
            if (nodes[child].firstToken() < colons.front())
              low_node = child;
            else
              high_node = child;
          }
        }
        ExpressionResult base =
            base_node ? lowerNode(record, body, *base_node) : ExpressionResult{};
        ExpressionResult low = low_node ? lowerNode(record, body, *low_node) : ExpressionResult{};
        ExpressionResult high =
            high_node ? lowerNode(record, body, *high_node) : ExpressionResult{};
        if (colons.size() != 1U || !base.id.isValid() ||
            base.type.shape != ExecutableTypeShape::String ||
            (low_node && (!low.id.isValid() || low.type.shape != ExecutableTypeShape::Int)) ||
            (high_node && (!high.id.isValid() || high.type.shape != ExecutableTypeShape::Int))) {
          issue("executable HIR embedded string slice is not representable in " + record.name);
          return {};
        }
        ExecutableExpression sliced;
        sliced.kind = ExecutableExpressionKind::Slice;
        sliced.type = base.type;
        sliced.source = source;
        sliced.operands = {base.id};
        sliced.slice_has_low = low_node.has_value();
        sliced.slice_has_high = high_node.has_value();
        if (low_node)
          sliced.operands.push_back(low.id);
        if (high_node)
          sliced.operands.push_back(high.id);
        return {addExpression(body, std::move(sliced)), base.type, {}};
      }
      if (embedded_index) {
        std::optional<std::uint32_t> base_node;
        std::optional<std::uint32_t> subscript_node;
        std::optional<std::uint32_t> trailing_binary;
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (child != *embedded_index &&
              nodes[child].tokenEnd() <= nodes[*embedded_index].firstToken())
            base_node = child;
          if (nodes[child].kind() == SyntaxKind::Expression &&
              nodes[child].firstToken() > nodes[*embedded_index].firstToken() &&
              nodes[child].tokenEnd() < nodes[*embedded_index].tokenEnd())
            subscript_node = child;
          if (!trailing_binary && nodes[child].kind() == SyntaxKind::BinaryExpr &&
              nodes[child].firstToken() >= nodes[*embedded_index].tokenEnd())
            trailing_binary = child;
        }
        ExpressionResult base =
            base_node ? lowerNode(record, body, *base_node) : ExpressionResult{};
        ExpressionResult subscript =
            subscript_node ? lowerNode(record, body, *subscript_node) : ExpressionResult{};
        ExecutableType result_type =
            base.type.shape == ExecutableTypeShape::String
                ? executableType(model_.typeContext().basic(sema::BasicKind::Uint8),
                                 model_.typeContext())
                : executableType(base.type.element_semantic_type, model_.typeContext());
        const bool sequence_index = (base.type.shape == ExecutableTypeShape::Slice ||
                                     base.type.shape == ExecutableTypeShape::Array) &&
                                    result_type.shape == base.type.element_shape &&
                                    result_type.semantic_type == base.type.element_semantic_type;
        const bool string_index = base.type.shape == ExecutableTypeShape::String &&
                                  result_type.shape == ExecutableTypeShape::Int &&
                                  result_type.integer_bits == 8U && !result_type.integer_signed;
        if (!base.id.isValid() || !subscript.id.isValid() ||
            subscript.type.shape != ExecutableTypeShape::Int ||
            (!sequence_index && !string_index)) {
          issue("executable HIR trailing indexed binary operand is not representable in " +
                record.name);
          return {};
        }
        ExecutableExpression indexed;
        indexed.kind = ExecutableExpressionKind::Index;
        indexed.type = result_type;
        indexed.source = source;
        indexed.operands = {base.id, subscript.id};
        ExpressionResult indexed_result{addExpression(body, std::move(indexed)), result_type, {}};
        if (!trailing_binary)
          return indexed_result;
        ExpressionResult right = lowerNode(record, body, *trailing_binary);
        if (!right.id.isValid() || right.type.shape != indexed_result.type.shape) {
          issue("executable HIR indexed binary suffix is not representable in " + record.name);
          return {};
        }
        if (right.type.semantic_type != indexed_result.type.semantic_type &&
            model_.typeContext().isUntyped(right.type.semantic_type)) {
          ExecutableExpression converted;
          converted.kind = ExecutableExpressionKind::Convert;
          converted.type = indexed_result.type;
          converted.source = source;
          converted.operands = {right.id};
          right.id = addExpression(body, std::move(converted));
          right.type = indexed_result.type;
        }
        if (right.type.semantic_type != indexed_result.type.semantic_type) {
          issue("executable HIR indexed binary suffix differs from its checked element type in " +
                record.name);
          return {};
        }
        ExecutableExpression combined;
        combined.kind = ExecutableExpressionKind::Binary;
        combined.source = source;
        combined.operation = file.tokens->tokens()[nodes[*trailing_binary].firstToken()].kind();
        combined.operands = {indexed_result.id, right.id};
        combined.type = indexed_result.type;
        switch (combined.operation) {
        case TokenKind::EqualEqual:
        case TokenKind::BangEqual:
        case TokenKind::Less:
        case TokenKind::LessEqual:
        case TokenKind::Greater:
        case TokenKind::GreaterEqual:
          combined.type = executableType(model_.typeContext().basic(sema::BasicKind::Bool),
                                         model_.typeContext());
          break;
        default:
          break;
        }
        const ExecutableType combined_type = combined.type;
        return {addExpression(body, std::move(combined)), combined_type, {}};
      }
    }
    if (node.kind() == SyntaxKind::Expression) {
      if (const sema::Operand *operand = model_.expression(file.tokens->file(), node_index);
          operand != nullptr && operand->mode == sema::OperandMode::Type) {
        ExecutableType target = executableType(operand->type, model_.typeContext());
        if (!simpleValue(target)) {
          issue("executable HIR checked type conversion target is not representable");
          return {};
        }
        return {{}, std::move(target), "$checked-conversion"};
      }
      std::optional<std::uint32_t> index_node;
      std::optional<std::uint32_t> slice_node;
      std::optional<std::uint32_t> composite_node;
      for (const std::uint32_t child : children(nodes, node_index)) {
        if (nodes[child].kind() == SyntaxKind::IndexExpr) {
          index_node = child;
          break;
        }
        if (nodes[child].kind() == SyntaxKind::SliceExpr)
          slice_node = child;
        if (nodes[child].kind() == SyntaxKind::CompositeLiteralExpr)
          composite_node = child;
      }
      if (slice_node) {
        std::optional<std::uint32_t> base_node;
        std::optional<std::uint32_t> low_node;
        std::optional<std::uint32_t> high_node;
        std::optional<std::uint32_t> max_node;
        std::vector<std::uint32_t> colons;
        for (std::uint32_t token = nodes[*slice_node].firstToken();
             token < nodes[*slice_node].tokenEnd(); ++token) {
          if (file.tokens->tokens()[token].kind() == TokenKind::Colon)
            colons.push_back(token);
        }
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (child != *slice_node && !base_node &&
              nodes[child].tokenEnd() <= nodes[*slice_node].firstToken())
            base_node = child;
          if (nodes[child].kind() == SyntaxKind::Expression &&
              nodes[child].firstToken() > nodes[*slice_node].firstToken() &&
              nodes[child].tokenEnd() < nodes[*slice_node].tokenEnd() &&
              (colons.size() == 1U || colons.size() == 2U)) {
            if (nodes[child].firstToken() < colons.front())
              low_node = child;
            else if (colons.size() == 1U || nodes[child].firstToken() < colons[1])
              high_node = child;
            else
              max_node = child;
          }
        }
        const sema::Operand *checked = model_.expression(file.tokens->file(), node_index);
        ExecutableType result_type = checked == nullptr
                                         ? ExecutableType{}
                                         : executableType(checked->type, model_.typeContext());
        std::optional<std::uint32_t> prefix_call;
        std::optional<std::uint32_t> prefix_selector;
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (nodes[child].tokenEnd() > nodes[*slice_node].firstToken())
            continue;
          if (nodes[child].kind() == SyntaxKind::CallExpr)
            prefix_call = child;
          else if (nodes[child].kind() == SyntaxKind::SelectorExpr)
            prefix_selector = child;
        }
        ExpressionResult base =
            prefix_call && prefix_selector && isCheckedUnsafeSlice(record, *prefix_selector)
                ? lowerUnsafeSliceCall(record, body, *prefix_call, result_type)
            : base_node ? lowerNode(record, body, *base_node)
                        : ExpressionResult{};
        if (prefix_call && !base.id.isValid() && base.callee == "$checked-conversion")
          base = lowerConversionCall(record, body, *prefix_call, base.type);
        if (prefix_selector && !prefix_call) {
          const sema::Selection *selection =
              model_.selection(file.tokens->file(), *prefix_selector);
          if (selection != nullptr && selection->kind == sema::SelectionKind::FieldValue &&
              selection->indirect && selection->index_path.size() == 1U &&
              base.type.shape == ExecutableTypeShape::Pointer) {
            ExecutableType aggregate =
                executableType(base.type.element_semantic_type, model_.typeContext());
            if (aggregate.shape != ExecutableTypeShape::Aggregate) {
              issue("executable HIR slice selector has no representable aggregate base");
              return {};
            }
            ExecutableExpression dereference;
            dereference.kind = ExecutableExpressionKind::Dereference;
            dereference.type = aggregate;
            dereference.source = sourceFor(nodeSpan(file, *prefix_selector, sources_), body.source);
            dereference.operands = {base.id};
            base = {addExpression(body, std::move(dereference)), aggregate, {}};
          }
          if (selection == nullptr || selection->kind != sema::SelectionKind::FieldValue ||
              selection->index_path.size() != 1U ||
              base.type.shape != ExecutableTypeShape::Aggregate ||
              selection->index_path.front() >= base.type.field_shapes.size()) {
            issue("executable HIR slice base has an unsupported checked selector in " +
                  record.name);
            return {};
          }
          ExecutableExpression field;
          field.kind = ExecutableExpressionKind::Field;
          field.type = executableType(selection->type, model_.typeContext());
          field.source = sourceFor(nodeSpan(file, *prefix_selector, sources_), body.source);
          field.operands = {base.id};
          field.projection_indices = selection->index_path;
          base = {addExpression(body, std::move(field)), field.type, {}};
        }
        const ExecutableType *array_type =
            base.type.shape == ExecutableTypeShape::Array ? &base.type
            : base.type.shape == ExecutableTypeShape::Pointer &&
                    base.type.element_shape == ExecutableTypeShape::Array &&
                    base.type.element_types.size() == 1U
                ? &base.type.element_types.front()
                : nullptr;
        const ExecutableType *sequence_type = array_type != nullptr ? array_type
                                              : base.type.shape == ExecutableTypeShape::Slice
                                                  ? &base.type
                                                  : nullptr;
        const bool string_sequence = base.type.shape == ExecutableTypeShape::String &&
                                     result_type.shape == ExecutableTypeShape::String &&
                                     colons.size() == 1U && !max_node;
        const bool valid_three_index =
            colons.size() != 2U || (high_node.has_value() && max_node.has_value());
        if ((colons.size() != 1U && colons.size() != 2U) || !valid_three_index ||
            !base.id.isValid() ||
            (!string_sequence &&
             (sequence_type == nullptr || result_type.shape != ExecutableTypeShape::Slice ||
              result_type.element_semantic_type != sequence_type->element_semantic_type ||
              result_type.element_shape != sequence_type->element_shape))) {
          issue("executable HIR only supports checked slices with a representable exact element "
                "type in " +
                record.name + " (base=" + std::to_string(static_cast<unsigned>(base.type.shape)) +
                ", result=" + std::to_string(static_cast<unsigned>(result_type.shape)) +
                ", element=" + std::to_string(result_type.element_semantic_type.value()) +
                ", base-element-shape=" +
                std::to_string(static_cast<unsigned>(base.type.element_shape)) +
                ", base-element-records=" + std::to_string(base.type.element_types.size()) +
                ", sequence-element=" +
                std::to_string(
                    sequence_type == nullptr ? 0U : sequence_type->element_semantic_type.value()) +
                ", sequence-shape=" +
                std::to_string(sequence_type == nullptr
                                   ? 0U
                                   : static_cast<unsigned>(sequence_type->element_shape)) +
                ", base-valid=" + (base.id.isValid() ? "true" : "false") + ", colons=" +
                std::to_string(colons.size()) + ", high=" + (high_node ? "true" : "false") +
                ", max=" + (max_node ? "true" : "false") + ")");
          return {};
        }
        ExpressionResult low = low_node ? lowerNode(record, body, *low_node) : ExpressionResult{};
        ExpressionResult high =
            high_node ? lowerNode(record, body, *high_node) : ExpressionResult{};
        ExpressionResult maximum =
            max_node ? lowerNode(record, body, *max_node) : ExpressionResult{};
        if ((low_node && (!low.id.isValid() || low.type.shape != ExecutableTypeShape::Int)) ||
            (high_node && (!high.id.isValid() || high.type.shape != ExecutableTypeShape::Int)) ||
            (max_node &&
             (!maximum.id.isValid() || maximum.type.shape != ExecutableTypeShape::Int))) {
          issue("executable HIR slice bounds must be checked integers");
          return {};
        }
        ExecutableExpression sliced;
        sliced.type = result_type;
        sliced.source = source;
        sliced.operands = {base.id};
        if (array_type != nullptr) {
          sliced.kind = ExecutableExpressionKind::FullSlice;
          base = {addExpression(body, std::move(sliced)), result_type, {}};
          if (!low_node && !high_node && !max_node)
            return base;
          sliced = {};
          sliced.type = result_type;
          sliced.source = source;
          sliced.operands = {base.id};
        }
        sliced.kind = ExecutableExpressionKind::Slice;
        sliced.slice_has_low = low_node.has_value();
        sliced.slice_has_high = high_node.has_value();
        sliced.slice_has_max = max_node.has_value();
        if (low_node)
          sliced.operands.push_back(low.id);
        if (high_node)
          sliced.operands.push_back(high.id);
        if (max_node)
          sliced.operands.push_back(maximum.id);
        return {addExpression(body, std::move(sliced)), result_type, {}};
      }
      if (index_node) {
        std::optional<std::uint32_t> base_node;
        std::optional<std::uint32_t> subscript_node;
        std::optional<std::uint32_t> prefix_call;
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (child == *index_node)
            continue;
          if (nodes[child].kind() == SyntaxKind::CallExpr &&
              nodes[child].tokenEnd() <= nodes[*index_node].firstToken()) {
            if (prefix_call) {
              issue("executable HIR index prefix contains multiple calls in " + record.name);
              return {};
            }
            prefix_call = child;
          }
          if (nodes[child].kind() == SyntaxKind::Expression &&
              nodes[child].firstToken() > nodes[*index_node].firstToken() &&
              nodes[child].tokenEnd() < nodes[*index_node].tokenEnd()) {
            subscript_node = child;
          } else if (!base_node && nodes[child].tokenEnd() <= nodes[*index_node].firstToken()) {
            base_node = child;
          }
        }
        if (!base_node || !subscript_node) {
          issue("executable HIR checked index expression is structurally incomplete");
          return {};
        }
        ExpressionResult base = lowerNode(record, body, *base_node);
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (nodes[child].kind() != SyntaxKind::SelectorExpr ||
              nodes[child].tokenEnd() > nodes[*index_node].firstToken()) {
            continue;
          }
          const sema::Selection *selection = model_.selection(file.tokens->file(), child);
          if (selection != nullptr && selection->kind == sema::SelectionKind::MethodValue) {
            if (!prefix_call || !bindDirectMethod(record, body, child, *selection, base))
              return {};
            ExecutableExpression call;
            call.kind = ExecutableExpressionKind::Call;
            call.type = base.type;
            call.source = sourceFor(nodeSpan(file, *prefix_call, sources_), body.source);
            call.callee = base.callee;
            call.operands = {base.id};
            if (const auto list =
                    firstDescendant(nodes, *prefix_call, SyntaxKind::ExpressionList)) {
              for (const std::uint32_t argument : children(nodes, *list)) {
                if (nodes[argument].kind() != SyntaxKind::Expression)
                  continue;
                ExpressionResult value = lowerNode(record, body, argument);
                if (!value.id.isValid())
                  return {};
                call.operands.push_back(value.id);
              }
            }
            const ExecutableType result_type = call.type;
            base = {addExpression(body, std::move(call)), result_type, {}};
            continue;
          }
          if (selection != nullptr && selection->kind == sema::SelectionKind::FieldValue &&
              selection->indirect && selection->index_path.size() == 1U &&
              base.type.shape == ExecutableTypeShape::Pointer) {
            ExecutableType aggregate =
                executableType(base.type.element_semantic_type, model_.typeContext());
            if (aggregate.shape != ExecutableTypeShape::Aggregate) {
              issue("executable HIR indexed selector has no representable aggregate base");
              return {};
            }
            ExecutableExpression dereference;
            dereference.kind = ExecutableExpressionKind::Dereference;
            dereference.type = aggregate;
            dereference.source = sourceFor(nodeSpan(file, child, sources_), body.source);
            dereference.operands = {base.id};
            base = {addExpression(body, std::move(dereference)), aggregate, {}};
          }
          if (selection == nullptr || selection->kind != sema::SelectionKind::FieldValue ||
              selection->index_path.size() != 1U ||
              base.type.shape != ExecutableTypeShape::Aggregate ||
              selection->index_path.front() >= base.type.field_shapes.size()) {
            issue(
                "executable HIR index base has an unsupported checked selector in " + record.name +
                " (kind=" +
                std::to_string(selection == nullptr ? 0U : static_cast<unsigned>(selection->kind)) +
                ", path=" +
                std::to_string(selection == nullptr ? 0U : selection->index_path.size()) +
                ", base=" + std::to_string(static_cast<unsigned>(base.type.shape)) + ")");
            return {};
          }
          ExecutableExpression field;
          field.kind = ExecutableExpressionKind::Field;
          field.type = executableType(selection->type, model_.typeContext());
          field.source = sourceFor(nodeSpan(file, child, sources_), body.source);
          field.operands = {base.id};
          field.projection_indices = selection->index_path;
          base = {addExpression(body, std::move(field)), field.type, {}};
        }
        if (base.type.shape == ExecutableTypeShape::Pointer &&
            base.type.element_shape == ExecutableTypeShape::Array &&
            base.type.element_types.size() == 1U) {
          ExecutableExpression dereference;
          dereference.kind = ExecutableExpressionKind::Dereference;
          dereference.type = base.type.element_types.front();
          dereference.source = source;
          dereference.operands = {base.id};
          const ExecutableType array_type = dereference.type;
          base = {addExpression(body, std::move(dereference)), array_type, {}};
        }
        ExpressionResult subscript = lowerNode(record, body, *subscript_node);
        if (base.type.shape == ExecutableTypeShape::Map && subscript.id.isValid() &&
            subscript.type.semantic_type != base.type.key_semantic_type &&
            subscript.type.shape == base.type.key_shape &&
            model_.typeContext().isUntyped(subscript.type.semantic_type)) {
          // The semantic checker has already proved that an untyped constant is
          // assignable to the map key.  Materialize that implicit conversion in
          // executable HIR so MIR observes the map's exact key identity instead
          // of the universe untyped-integer identity.
          const ExecutableType key_type =
              executableType(base.type.key_semantic_type, model_.typeContext());
          ExecutableExpression converted;
          converted.kind = ExecutableExpressionKind::Convert;
          converted.type = key_type;
          converted.source = source;
          converted.operands = {subscript.id};
          subscript.id = addExpression(body, std::move(converted));
          subscript.type = key_type;
        }
        ExecutableType result_type =
            base.type.shape == ExecutableTypeShape::String
                ? executableType(model_.typeContext().basic(sema::BasicKind::Uint8),
                                 model_.typeContext())
                : executableType(base.type.element_semantic_type, model_.typeContext());
        const bool sequence_index = (base.type.shape == ExecutableTypeShape::Slice ||
                                     base.type.shape == ExecutableTypeShape::Array) &&
                                    result_type.shape == base.type.element_shape &&
                                    result_type.semantic_type == base.type.element_semantic_type;
        const bool string_index = base.type.shape == ExecutableTypeShape::String &&
                                  result_type.shape == ExecutableTypeShape::Int &&
                                  result_type.integer_bits == 8U && !result_type.integer_signed;
        const bool map_index = base.type.shape == ExecutableTypeShape::Map &&
                               subscript.type.shape == base.type.key_shape &&
                               subscript.type.semantic_type == base.type.key_semantic_type &&
                               result_type.shape == base.type.element_shape &&
                               result_type.semantic_type == base.type.element_semantic_type;
        if (!base.id.isValid() || !subscript.id.isValid() ||
            (!map_index && subscript.type.shape != ExecutableTypeShape::Int) ||
            (!sequence_index && !string_index && !map_index)) {
          issue("executable HIR only supports checked string/slice/array/map index values "
                "(base=" +
                std::to_string(static_cast<unsigned>(base.type.shape)) +
                ", key=" + std::to_string(base.type.key_semantic_type.value()) +
                ", subscript=" + std::to_string(subscript.type.semantic_type.value()) +
                ", element=" + std::to_string(base.type.element_semantic_type.value()) +
                ", result=" + std::to_string(result_type.semantic_type.value()) +
                ", function=" + record.name + ")");
          return {};
        }
        ExecutableExpression indexed;
        indexed.kind =
            map_index ? ExecutableExpressionKind::MapLookup : ExecutableExpressionKind::Index;
        indexed.type = result_type;
        indexed.source = source;
        indexed.operands = {base.id, subscript.id};
        if (map_index)
          indexed.boolean_work_type = executableType(
              model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
        ExpressionResult result{addExpression(body, std::move(indexed)), result_type, {}};
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (nodes[child].kind() != SyntaxKind::SelectorExpr ||
              nodes[child].firstToken() < nodes[*index_node].tokenEnd())
            continue;
          const sema::Selection *selection = model_.selection(file.tokens->file(), child);
          if (selection == nullptr || selection->kind != sema::SelectionKind::FieldValue ||
              selection->indirect || selection->index_path.size() != 1U ||
              result.type.shape != ExecutableTypeShape::Aggregate ||
              selection->index_path.front() >= result.type.field_shapes.size()) {
            issue("executable HIR indexed value has an unsupported selector");
            return {};
          }
          ExecutableExpression field;
          field.kind = ExecutableExpressionKind::Field;
          field.type = executableType(selection->type, model_.typeContext());
          field.source = sourceFor(nodeSpan(file, child, sources_), body.source);
          field.operands = {result.id};
          field.projection_indices = selection->index_path;
          result = {addExpression(body, std::move(field)), field.type, {}};
        }
        // In the lossless syntax tree an index is a postfix sibling of its base,
        // while binary operators that consume the indexed value are later sibling
        // nodes of the same expression. Preserve that tail instead of returning the
        // indexed operand early (for example, b[i/8] & mask != 0).
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (nodes[child].kind() != SyntaxKind::BinaryExpr ||
              nodes[child].firstToken() < nodes[*index_node].tokenEnd())
            continue;
          ExpressionResult right = lowerNode(record, body, child);
          if (!result.id.isValid() || !right.id.isValid() ||
              result.type.shape != ExecutableTypeShape::Int ||
              right.type.shape != ExecutableTypeShape::Int) {
            issue("executable HIR indexed binary tail requires checked integer operands in " +
                  record.name);
            return {};
          }
          if (result.type.semantic_type != right.type.semantic_type) {
            const bool left_untyped = model_.typeContext().isUntyped(result.type.semantic_type);
            const bool right_untyped = model_.typeContext().isUntyped(right.type.semantic_type);
            const ExecutableType common = left_untyped && !right_untyped ? right.type : result.type;
            const auto normalize = [&](ExpressionResult &operand) {
              if (operand.type.semantic_type == common.semantic_type)
                return;
              ExecutableExpression converted;
              converted.kind = ExecutableExpressionKind::Convert;
              converted.type = common;
              converted.source = sourceFor(nodeSpan(file, child, sources_), body.source);
              converted.operands = {operand.id};
              operand.id = addExpression(body, std::move(converted));
              operand.type = common;
            };
            normalize(result);
            normalize(right);
          }
          ExecutableExpression binary;
          binary.kind = ExecutableExpressionKind::Binary;
          binary.type = result.type;
          binary.source = sourceFor(nodeSpan(file, child, sources_), body.source);
          binary.operation = file.tokens->tokens()[nodes[child].firstToken()].kind();
          binary.operands = {result.id, right.id};
          switch (binary.operation) {
          case TokenKind::EqualEqual:
          case TokenKind::BangEqual:
          case TokenKind::Less:
          case TokenKind::LessEqual:
          case TokenKind::Greater:
          case TokenKind::GreaterEqual:
            binary.type = {model_.typeContext().basic(sema::BasicKind::Bool),
                           ExecutableTypeShape::Bool};
            break;
          default:
            break;
          }
          const ExecutableType binary_type = binary.type;
          result = {addExpression(body, std::move(binary)), binary_type, {}};
        }
        return result;
      }
      if (composite_node) {
        const sema::Operand *checked = model_.expression(file.tokens->file(), node_index);
        return checked == nullptr
                   ? ExpressionResult{}
                   : lowerStructLiteral(record, body, *composite_node, checked->type, source);
      }
    }
    if (node.kind() == SyntaxKind::UnaryExpr) {
      const auto composite_node =
          firstDescendant(nodes, node_index, SyntaxKind::CompositeLiteralExpr);
      const TokenKind unary_operation = file.tokens->tokens()[node.firstToken()].kind();
      if (unary_operation == TokenKind::Ampersand && composite_node) {
        const sema::Operand *checked = checkedOperand(file, node_index);
        const sema::SemanticType *pointer =
            checked == nullptr
                ? nullptr
                : model_.typeContext().type(model_.typeContext().underlying(checked->type));
        if (pointer == nullptr || pointer->kind != sema::TypeKind::Pointer) {
          issue("executable HIR addressed composite literal has no checked pointer type");
          return {};
        }
        ExpressionResult initializer =
            lowerStructLiteral(record, body, *composite_node, pointer->element, source);
        ExecutableType result = executableType(checked->type, model_.typeContext());
        if (!initializer.id.isValid() || initializer.type.semantic_type != pointer->element ||
            result.shape != ExecutableTypeShape::Pointer ||
            result.element_semantic_type != pointer->element || !result.element_types.empty()) {
          issue("executable HIR addressed composite literal has no exact element layout");
          return {};
        }
        result.element_types.push_back(initializer.type);
        ExecutableExpression allocation;
        allocation.kind = ExecutableExpressionKind::NewObject;
        allocation.type = result;
        allocation.integer_work_type =
            executableType(model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
        allocation.source = source;
        allocation.operands = {initializer.id};
        return {addExpression(body, std::move(allocation)), result, {}};
      }
      const auto index_node = firstDescendant(nodes, node_index, SyntaxKind::IndexExpr);
      if (unary_operation == TokenKind::Ampersand && index_node) {
        std::optional<std::uint32_t> base_node;
        std::optional<std::uint32_t> subscript_node;
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (nodes[child].kind() == SyntaxKind::Expression &&
              nodes[child].firstToken() > nodes[*index_node].firstToken() &&
              nodes[child].tokenEnd() < nodes[*index_node].tokenEnd()) {
            subscript_node = child;
          } else if (!base_node && nodes[child].tokenEnd() <= nodes[*index_node].firstToken() &&
                     nodes[child].kind() != SyntaxKind::IndexExpr) {
            base_node = child;
          }
        }
        const sema::Operand *unary_checked = checkedOperand(file, node_index);
        ExpressionResult base =
            base_node ? lowerNode(record, body, *base_node) : ExpressionResult{};
        for (const std::uint32_t child : children(nodes, node_index)) {
          if (nodes[child].kind() != SyntaxKind::SelectorExpr ||
              nodes[child].tokenEnd() > nodes[*index_node].firstToken()) {
            continue;
          }
          const sema::Selection *selection = model_.selection(file.tokens->file(), child);
          if (selection != nullptr && selection->kind == sema::SelectionKind::FieldValue &&
              selection->indirect && selection->index_path.size() == 1U &&
              base.type.shape == ExecutableTypeShape::Pointer) {
            ExecutableType aggregate =
                executableType(base.type.element_semantic_type, model_.typeContext());
            if (aggregate.shape != ExecutableTypeShape::Aggregate) {
              issue("executable HIR address-of indexed selector has no aggregate base");
              return {};
            }
            ExecutableExpression dereference;
            dereference.kind = ExecutableExpressionKind::Dereference;
            dereference.type = aggregate;
            dereference.source = sourceFor(nodeSpan(file, child, sources_), body.source);
            dereference.operands = {base.id};
            base = {addExpression(body, std::move(dereference)), aggregate, {}};
          }
          if (selection == nullptr || selection->kind != sema::SelectionKind::FieldValue ||
              selection->index_path.size() != 1U ||
              base.type.shape != ExecutableTypeShape::Aggregate ||
              selection->index_path.front() >= base.type.field_shapes.size()) {
            issue("executable HIR address-of index base has an unsupported checked selector");
            return {};
          }
          ExecutableExpression field;
          field.kind = ExecutableExpressionKind::Field;
          field.type = executableType(selection->type, model_.typeContext());
          field.source = sourceFor(nodeSpan(file, child, sources_), body.source);
          field.operands = {base.id};
          field.projection_indices = selection->index_path;
          const ExecutableType field_type = field.type;
          base = {addExpression(body, std::move(field)), field_type, {}};
        }
        if (base.type.shape == ExecutableTypeShape::Pointer &&
            base.type.element_shape == ExecutableTypeShape::Array &&
            base.type.element_types.size() == 1U) {
          ExecutableExpression dereference;
          dereference.kind = ExecutableExpressionKind::Dereference;
          dereference.type = base.type.element_types.front();
          dereference.source = source;
          dereference.operands = {base.id};
          const ExecutableType array_type = dereference.type;
          base = {addExpression(body, std::move(dereference)), array_type, {}};
        }
        ExpressionResult subscript =
            subscript_node ? lowerNode(record, body, *subscript_node) : ExpressionResult{};
        ExecutableType indexed_type =
            executableType(base.type.element_semantic_type, model_.typeContext());
        ExecutableType result_type =
            unary_checked == nullptr ? ExecutableType{}
                                     : executableType(unary_checked->type, model_.typeContext());
        if (file.tokens->tokens()[node.firstToken()].kind() != TokenKind::Ampersand ||
            !base.id.isValid() || !subscript.id.isValid() ||
            (base.type.shape != ExecutableTypeShape::Slice &&
             base.type.shape != ExecutableTypeShape::Array) ||
            subscript.type.shape != ExecutableTypeShape::Int ||
            indexed_type.semantic_type != base.type.element_semantic_type ||
            result_type.shape != ExecutableTypeShape::Pointer) {
          issue("executable HIR only supports address-of for a checked array/slice index place");
          return {};
        }
        ExecutableExpression indexed;
        indexed.kind = ExecutableExpressionKind::Index;
        indexed.type = indexed_type;
        indexed.source = source;
        indexed.operands = {base.id, subscript.id};
        ExecutableExpression address;
        address.kind = ExecutableExpressionKind::AddressOf;
        address.type = result_type;
        address.source = source;
        address.operation = TokenKind::Ampersand;
        address.operands = {addExpression(body, std::move(indexed))};
        return {addExpression(body, std::move(address)), result_type, {}};
      }
    }
    if (node.kind() == SyntaxKind::BasicLiteralExpr) {
      const TokenKind kind = file.tokens->tokens()[node.firstToken()].kind();
      if (kind == TokenKind::StringLiteral) {
        const sema::Operand *checked = model_.expression(file.tokens->file(), node_index);
        ExecutableType type =
            checked == nullptr ? ExecutableType{model_.typeContext().basic(sema::BasicKind::String),
                                                ExecutableTypeShape::String}
                               : executableType(checked->type, model_.typeContext());
        if (type.shape != ExecutableTypeShape::String) {
          issue("executable HIR string literal has no checked string type");
          return {};
        }
        return lowerConstant(body,
                             sema::ConstantValue::string(
                                 std::string(file.tokens->normalizedValue(node.firstToken()))),
                             type, source);
      }
      if (kind == TokenKind::RuneLiteral) {
        return lowerConstant(
            body, sema::ConstantValue::rune(file.tokens->normalizedValue(node.firstToken())),
            executableType(model_.typeContext().basic(sema::BasicKind::UntypedRune),
                           model_.typeContext()),
            source);
      }
      if (kind != TokenKind::IntegerLiteral) {
        issue("executable HIR only supports integer, boolean, and string literals");
        return {};
      }
      sema::ConstantValue constant =
          sema::ConstantValue::integer(file.tokens->normalizedValue(node.firstToken()));
      return lowerConstant(body, constant,
                           ExecutableType{model_.typeContext().basic(sema::BasicKind::Int),
                                          ExecutableTypeShape::Int},
                           source);
    }
    if (node.kind() == SyntaxKind::IdentifierExpr) {
      const std::string name = tokenSpelling(file, sources_, node.firstToken());
      if (name == "true" || name == "false") {
        return lowerConstant(body, sema::ConstantValue::booleanValue(name == "true"),
                             ExecutableType{model_.typeContext().basic(sema::BasicKind::Bool),
                                            ExecutableTypeShape::Bool},
                             source);
      }
      if (name == "nil") {
        ExecutableType type;
        const auto nilable = [](ExecutableTypeShape shape) {
          return shape == ExecutableTypeShape::Pointer ||
                 shape == ExecutableTypeShape::UnsafePointer ||
                 shape == ExecutableTypeShape::Interface || shape == ExecutableTypeShape::Slice ||
                 shape == ExecutableTypeShape::Map;
        };
        for (std::uint32_t current = node_index; current < nodes.size();) {
          if (const sema::Operand *operand = model_.expression(file.tokens->file(), current)) {
            const ExecutableType candidate = executableType(operand->type, model_.typeContext());
            if (nilable(candidate.shape)) {
              type = candidate;
              break;
            }
          }
          const std::uint32_t parent = nodes[current].parentIndex();
          if (parent == UINT32_MAX || parent >= nodes.size())
            break;
          current = parent;
        }
        if (type.shape == ExecutableTypeShape::Invalid) {
          std::uint32_t expression_parent = nodes[node_index].parentIndex();
          while (expression_parent != UINT32_MAX && expression_parent < nodes.size() &&
                 nodes[expression_parent].kind() != SyntaxKind::Expression)
            expression_parent = nodes[expression_parent].parentIndex();
          if (expression_parent != UINT32_MAX && expression_parent < nodes.size()) {
            for (std::uint32_t prior = expression_parent + 1U; prior < node_index; ++prior) {
              if (!descendantOf(nodes, prior, expression_parent))
                continue;
              const sema::Operand *operand = model_.expression(file.tokens->file(), prior);
              if (operand == nullptr)
                continue;
              const ExecutableType candidate = executableType(operand->type, model_.typeContext());
              if (nilable(candidate.shape))
                type = candidate;
            }
          }
        }
        bool return_context = false;
        for (std::uint32_t parent = nodes[node_index].parentIndex();
             parent != UINT32_MAX && parent < nodes.size(); parent = nodes[parent].parentIndex()) {
          if (nodes[parent].kind() == SyntaxKind::ReturnStmt) {
            return_context = true;
            break;
          }
          if (nodes[parent].kind() == SyntaxKind::IfStmt ||
              nodes[parent].kind() == SyntaxKind::ForStmt ||
              nodes[parent].kind() == SyntaxKind::SwitchStmt)
            break;
        }
        if (type.shape == ExecutableTypeShape::Invalid && return_context &&
            record.results.size() == 1U) {
          const ExecutableType result = record.results.front();
          if (nilable(result.shape))
            type = result;
        }
        if (type.shape == ExecutableTypeShape::Invalid) {
          return {{}, {}, "$checked-nil"};
        }
        ExecutableExpression zero;
        zero.kind = ExecutableExpressionKind::Zero;
        zero.type = type;
        zero.source = source;
        return {addExpression(body, std::move(zero)), type, {}};
      }
      const sema::Operand *checked_identifier = model_.expression(file.tokens->file(), node_index);
      sema::ObjectID resolved_object =
          checked_identifier != nullptr && checked_identifier->object.isValid()
              ? checked_identifier->object
              : sema::ObjectID{};
      if (!resolved_object.isValid()) {
        const sema::ScopeID lexical_scope = lexicalScopeAt(record.file_index, span.begin());
        resolved_object = model_.scopeGraph().lookup(lexical_scope, name, span.begin().offset());
      }
      const auto local_by_object = resolved_object.isValid()
                                       ? locals_by_object_.find(resolved_object.value())
                                       : locals_by_object_.end();
      const auto local = local_by_object != locals_by_object_.end() ? locals_by_name_.end()
                                                                    : locals_by_name_.find(name);
      if (local_by_object != locals_by_object_.end()) {
        const ExecutableLocal *declaration = body.local(local_by_object->second);
        if (declaration == nullptr) {
          issue("executable HIR checked identifier has a dangling local object");
          return {};
        }
        ExecutableExpression expression;
        expression.kind = ExecutableExpressionKind::Local;
        expression.local = declaration->id;
        expression.type = declaration->type;
        expression.source = source;
        return {addExpression(body, std::move(expression)), declaration->type, {}};
      }
      if (local != locals_by_name_.end()) {
        ExecutableExpression expression;
        expression.kind = ExecutableExpressionKind::Local;
        expression.local = local->second;
        expression.type = body.local(local->second)->type;
        expression.source = source;
        const ExecutableType type = expression.type;
        return {addExpression(body, std::move(expression)), type, {}};
      }
      const auto constant = package_constants_.find(name);
      const SourceSpan function_span =
          nodeSpan(files_[record.file_index], record.node_index, sources_);
      const auto local_constant_id = localObject(name, function_span);
      const sema::SemanticObject *local_constant =
          local_constant_id ? object(*local_constant_id) : nullptr;
      if (local_constant != nullptr && local_constant->kind == sema::ObjectKind::Constant) {
        const sema::ConstantValue *value = model_.constant(local_constant->id);
        const ExecutableType type = executableType(local_constant->type, model_.typeContext());
        if (value == nullptr || !simpleValue(type)) {
          issue("executable HIR local constant has no representable checked value in " +
                record.name);
          return {};
        }
        ExpressionResult lowered = lowerConstant(body, *value, type, source);
        if (lowered.id.isValid())
          body.expressions[lowered.id.value() - 1U].kind =
              ExecutableExpressionKind::PackageConstant;
        return lowered;
      }
      if (constant != package_constants_.end()) {
        const sema::SemanticObject *declaration = object(packageObject(name));
        ExecutableType type = declaration == nullptr
                                  ? ExecutableType{}
                                  : executableType(declaration->type, model_.typeContext());
        if (!simpleValue(type)) {
          issue("executable HIR package constant has no representable checked type");
          return {};
        }
        ExpressionResult lowered = lowerConstant(body, constant->second, type, source);
        if (lowered.id.isValid()) {
          body.expressions[lowered.id.value() - 1].kind = ExecutableExpressionKind::PackageConstant;
        }
        return lowered;
      }
      const auto global = package_globals_.find(name);
      if (global != package_globals_.end()) {
        const ExecutableGlobal &declaration =
            package_.executable_globals[global->second.value() - 1];
        ExecutableExpression expression;
        expression.kind = ExecutableExpressionKind::PackageGlobal;
        expression.global = declaration.id;
        expression.type = declaration.type;
        expression.source = source;
        return {addExpression(body, std::move(expression)), declaration.type, {}};
      }
      const auto function = function_names_.find(name);
      if (function != function_names_.end()) {
        return {{}, function_results_.at(name), function->second};
      }
      const sema::ObjectID builtin_id =
          model_.scopeGraph().lookupLocal(model_.scopeGraph().universeScope(), name);
      const sema::SemanticObject *builtin = object(builtin_id);
      if (builtin != nullptr && builtin->kind == sema::ObjectKind::Builtin) {
        if (name == "len" || name == "cap" || name == "copy") {
          return {{},
                  ExecutableType{model_.typeContext().basic(sema::BasicKind::Int),
                                 ExecutableTypeShape::Int},
                  name == "len"   ? "$checked-len"
                  : name == "cap" ? "$checked-cap"
                                  : "$checked-copy"};
        }
        if (name == "make")
          return {{}, {}, "$checked-make"};
        if (name == "new")
          return {{}, {}, "$checked-new"};
        if (name == "append")
          return {{}, {}, "$checked-append"};
        if (name == "recover")
          return {{}, {}, "$checked-recover"};
      }
      sema::ObjectID type_name =
          model_.scopeGraph().lookupLocal(model_.scopeGraph().packageScope(), name);
      const sema::SemanticObject *type_object = object(type_name);
      if (type_object == nullptr || type_object->kind != sema::ObjectKind::TypeName) {
        type_name = model_.scopeGraph().lookupLocal(model_.scopeGraph().universeScope(), name);
        type_object = object(type_name);
      }
      if (type_object != nullptr && type_object->kind == sema::ObjectKind::TypeName) {
        ExecutableType target = executableType(type_object->type, model_.typeContext());
        if (!simpleValue(target)) {
          issue("executable HIR conversion target is not representable");
          return {};
        }
        return {{}, target, "$checked-conversion"};
      }
      for (const sema::ImportSpec &import : model_.imports()) {
        if (import.file == file.tokens->file() && !import.blank && !import.dot &&
            import.local_name == name) {
          return {{}, {}, "package:" + import.path};
        }
      }
      issue("executable HIR cannot resolve identifier " + name + " in " + record.name);
      return {};
    }
    if (node.kind() == SyntaxKind::ParenExpr) {
      const auto nested = firstDescendant(nodes, node_index, SyntaxKind::Expression);
      return nested ? lowerNode(record, body, *nested) : ExpressionResult{};
    }
    if (node.kind() == SyntaxKind::Expression || node.kind() == SyntaxKind::BinaryExpr ||
        node.kind() == SyntaxKind::UnaryExpr) {
      ExpressionResult current;
      const bool unary = node.kind() == SyntaxKind::UnaryExpr;
      for (const std::uint32_t child : children(nodes, node_index)) {
        const SyntaxKind kind = nodes[child].kind();
        if (kind == SyntaxKind::ExpressionList && node.kind() != SyntaxKind::CallExpr) {
          continue;
        }
        if (kind == SyntaxKind::CallExpr) {
          if (current.callee.empty()) {
            issue("executable HIR call target is not a package function");
            return {};
          }
          if (current.callee == "$checked-unsafe-slice") {
            current = lowerUnsafeSliceCall(record, body, child, current.type);
            if (!current.id.isValid())
              return {};
            continue;
          }
          ExecutableExpression call;
          call.kind = current.callee == "$checked-conversion" ? ExecutableExpressionKind::Convert
                      : current.callee == "$checked-len"      ? ExecutableExpressionKind::Length
                      : current.callee == "$checked-cap"      ? ExecutableExpressionKind::Capacity
                      : current.callee == "$checked-new"      ? ExecutableExpressionKind::NewObject
                      : current.callee == "$checked-make"     ? ExecutableExpressionKind::MakeSlice
                      : current.callee == "$checked-copy"     ? ExecutableExpressionKind::CopyBytes
                      : current.callee == "$checked-append"  ? ExecutableExpressionKind::AppendSlice
                      : current.callee == "$checked-recover" ? ExecutableExpressionKind::Recover
                                                             : ExecutableExpressionKind::Call;
          const sema::Operand *checked_call = model_.expression(file.tokens->file(), node_index);
          call.type = (call.kind == ExecutableExpressionKind::MakeSlice ||
                       call.kind == ExecutableExpressionKind::AppendSlice ||
                       call.kind == ExecutableExpressionKind::Recover) &&
                              checked_call != nullptr
                          ? executableType(checked_call->type, model_.typeContext())
                          : current.type;
          if (call.kind == ExecutableExpressionKind::AppendSlice) {
            call.integer_work_type = executableType(
                model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
            call.boolean_work_type = executableType(
                model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
            for (std::uint32_t token = nodes[child].firstToken(); token < nodes[child].tokenEnd();
                 ++token) {
              call.append_ellipsis = call.append_ellipsis ||
                                     file.tokens->tokens()[token].kind() == TokenKind::Ellipsis;
            }
          }
          call.source = sourceFor(nodeSpan(file, child, sources_), body.source);
          if (call.kind == ExecutableExpressionKind::Call)
            call.callee = current.callee;
          if (call.kind == ExecutableExpressionKind::Call && current.id.isValid())
            call.operands.push_back(current.id);
          if (const auto list = firstDescendant(nodes, child, SyntaxKind::ExpressionList)) {
            for (const std::uint32_t argument : children(nodes, *list)) {
              if (nodes[argument].kind() != SyntaxKind::Expression) {
                continue;
              }
              const sema::Operand *checked_argument =
                  model_.expression(file.tokens->file(), argument);
              if (call.kind == ExecutableExpressionKind::NewObject && checked_argument != nullptr &&
                  checked_argument->mode == sema::OperandMode::Type) {
                ExecutableType element =
                    executableType(checked_argument->type, model_.typeContext());
                ExecutableType result =
                    checked_call == nullptr
                        ? ExecutableType{}
                        : executableType(checked_call->type, model_.typeContext());
                if (!simpleValue(element) || result.shape != ExecutableTypeShape::Pointer ||
                    result.element_semantic_type != checked_argument->type ||
                    !result.element_types.empty()) {
                  issue("executable HIR new requires one representable checked element type");
                  return {};
                }
                result.element_types.push_back(std::move(element));
                call.type = std::move(result);
                call.integer_work_type = executableType(
                    model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
                continue;
              }
              if (call.kind == ExecutableExpressionKind::MakeSlice && checked_argument != nullptr &&
                  checked_argument->mode == sema::OperandMode::Type) {
                const ExecutableType made =
                    executableType(checked_argument->type, model_.typeContext());
                if (made.shape == ExecutableTypeShape::Map) {
                  call.kind = ExecutableExpressionKind::MakeMap;
                  call.type = made;
                } else if (made.shape == ExecutableTypeShape::Pointer) {
                  const sema::SemanticType *made_semantic = model_.typeContext().type(
                      model_.typeContext().underlying(checked_argument->type));
                  if (made_semantic != nullptr && made_semantic->kind == sema::TypeKind::Channel) {
                    call.kind = ExecutableExpressionKind::MakeChannel;
                    call.type = made;
                  } else {
                    issue("executable HIR make pointer operand is not a checked channel");
                    return {};
                  }
                } else if (made.shape != ExecutableTypeShape::Slice) {
                  issue("executable HIR make requires a representable slice, map, or channel");
                  return {};
                }
                continue;
              }
              ExpressionResult value = lowerNode(record, body, argument);
              if (!value.id.isValid()) {
                return {};
              }
              call.operands.push_back(value.id);
            }
          }
          if (call.kind == ExecutableExpressionKind::Convert && call.operands.size() != 1U) {
            issue("executable HIR checked conversion does not have one operand");
            return {};
          }
          if (call.kind == ExecutableExpressionKind::Recover &&
              (!call.operands.empty() || call.type.shape != ExecutableTypeShape::Interface)) {
            issue("executable HIR checked recover requires no operands and an interface result");
            return {};
          }
          if (call.kind == ExecutableExpressionKind::NewObject &&
              (call.type.shape != ExecutableTypeShape::Pointer ||
               call.type.element_types.size() != 1U || !call.operands.empty() ||
               call.integer_work_type.shape != ExecutableTypeShape::Int)) {
            issue("executable HIR checked new requires one type and no value operands");
            return {};
          }
          if (call.kind == ExecutableExpressionKind::Convert &&
              call.type.shape == ExecutableTypeShape::String) {
            const ExecutableExpression *operand =
                call.operands.size() == 1U ? body.expression(call.operands.front()) : nullptr;
            if (operand != nullptr && operand->type.shape == ExecutableTypeShape::Slice &&
                operand->type.element_shape == ExecutableTypeShape::Int &&
                operand->type.element_integer_bits == 8U && !operand->type.element_integer_signed) {
              call.integer_work_type = executableType(
                  model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
            }
          }
          if ((call.kind == ExecutableExpressionKind::Length ||
               call.kind == ExecutableExpressionKind::Capacity) &&
              call.operands.size() != 1U) {
            issue("executable HIR checked len/cap does not have one operand");
            return {};
          }
          if ((call.kind == ExecutableExpressionKind::Length ||
               call.kind == ExecutableExpressionKind::Capacity) &&
              call.operands.size() == 1U) {
            const ExecutableExpression *operand = body.expression(call.operands.front());
            const sema::SemanticType *semantic =
                operand == nullptr ? nullptr
                                   : model_.typeContext().type(model_.typeContext().underlying(
                                         operand->type.semantic_type));
            if (semantic != nullptr && semantic->kind == sema::TypeKind::Channel) {
              call.kind = call.kind == ExecutableExpressionKind::Length
                              ? ExecutableExpressionKind::ChannelLength
                              : ExecutableExpressionKind::ChannelCapacity;
            }
          }
          if (call.kind == ExecutableExpressionKind::MakeSlice &&
              (call.type.shape != ExecutableTypeShape::Slice ||
               !call.type.element_semantic_type.isValid() ||
               (call.operands.size() != 1U && call.operands.size() != 2U) ||
               std::any_of(
                   call.operands.begin(), call.operands.end(), [&](ExecutableExpressionID id) {
                     const ExecutableExpression *operand = body.expression(id);
                     return operand == nullptr || operand->type.shape != ExecutableTypeShape::Int;
                   }))) {
            issue(
                "executable HIR checked slice make requires integer length and optional capacity");
            return {};
          }
          if (call.kind == ExecutableExpressionKind::MakeMap &&
              (call.type.shape != ExecutableTypeShape::Map || call.operands.size() > 1U ||
               (!call.operands.empty() && (body.expression(call.operands.front()) == nullptr ||
                                           body.expression(call.operands.front())->type.shape !=
                                               ExecutableTypeShape::Int)))) {
            issue("executable HIR checked map make requires an optional integer hint");
            return {};
          }
          if (call.kind == ExecutableExpressionKind::MakeChannel &&
              (call.type.shape != ExecutableTypeShape::Pointer ||
               !call.type.element_semantic_type.isValid() || call.operands.size() > 1U ||
               (!call.operands.empty() && (body.expression(call.operands.front()) == nullptr ||
                                           body.expression(call.operands.front())->type.shape !=
                                               ExecutableTypeShape::Int)))) {
            issue("executable HIR checked channel make requires an optional integer capacity");
            return {};
          }
          if (call.kind == ExecutableExpressionKind::MakeChannel ||
              call.kind == ExecutableExpressionKind::MakeMap) {
            call.integer_work_type = executableType(
                model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
          }
          if (call.kind == ExecutableExpressionKind::CopyBytes &&
              (call.type.shape != ExecutableTypeShape::Int || call.operands.size() != 2U)) {
            issue("executable HIR checked copy requires two byte-sequence operands");
            return {};
          }
          if (call.kind == ExecutableExpressionKind::AppendSlice) {
            const bool scalar_element =
                call.type.element_shape == ExecutableTypeShape::Int &&
                (call.type.element_integer_bits == 8U || call.type.element_integer_bits == 16U ||
                 call.type.element_integer_bits == 32U || call.type.element_integer_bits == 64U);
            const bool aggregate_element =
                call.type.element_shape == ExecutableTypeShape::Aggregate &&
                call.type.element_types.size() == 1U;
            const bool pointer_element =
                (call.type.element_shape == ExecutableTypeShape::Pointer ||
                 call.type.element_shape == ExecutableTypeShape::UnsafePointer) &&
                call.type.element_types.size() == 1U;
            if (call.type.shape != ExecutableTypeShape::Slice ||
                (!scalar_element && !aggregate_element && !pointer_element) ||
                call.operands.size() < 2U || call.operands.size() > 1025U ||
                (call.append_ellipsis && call.operands.size() != 2U) ||
                call.integer_work_type.shape != ExecutableTypeShape::Int ||
                call.boolean_work_type.shape != ExecutableTypeShape::Bool) {
              issue(
                  "executable HIR checked append requires a supported slice and 1..1024 elements");
              return {};
            }
            const ExecutableExpression *base = body.expression(call.operands.front());
            if (base == nullptr || base->type.semantic_type != call.type.semantic_type) {
              issue("executable HIR checked append must preserve the exact slice type");
              return {};
            }
            if (call.append_ellipsis) {
              const ExecutableExpression *source = body.expression(call.operands[1]);
              const bool slice_source =
                  source != nullptr && source->type.shape == ExecutableTypeShape::Slice &&
                  source->type.element_semantic_type == call.type.element_semantic_type &&
                  source->type.element_shape == call.type.element_shape &&
                  source->type.element_integer_bits == call.type.element_integer_bits &&
                  source->type.element_integer_signed == call.type.element_integer_signed;
              const bool string_source = source != nullptr &&
                                         source->type.shape == ExecutableTypeShape::String &&
                                         scalar_element && call.type.element_integer_bits == 8U &&
                                         !call.type.element_integer_signed;
              if ((!scalar_element && !aggregate_element && !pointer_element) ||
                  (!slice_source && !string_source)) {
                issue("executable HIR checked variadic append requires an exact supported "
                      "slice or byte string source");
                return {};
              }
            } else {
              for (auto operand = call.operands.begin() + 1; operand != call.operands.end();
                   ++operand) {
                const ExecutableExpression *element = body.expression(*operand);
                if (element == nullptr ||
                    (scalar_element
                         ? element->type.shape != ExecutableTypeShape::Int
                         : element->type.semantic_type != call.type.element_semantic_type)) {
                  issue("executable HIR checked append element does not match its slice element "
                        "type");
                  return {};
                }
              }
            }
          }
          current.id = addExpression(body, std::move(call));
          current.type = body.expressions[current.id.value() - 1U].type;
          current.callee.clear();
          continue;
        }
        if (kind == SyntaxKind::SelectorExpr && current.callee.rfind("package:", 0) == 0) {
          const std::string selected = tokenSpelling(file, sources_, nodes[child].firstToken());
          if (selected.empty()) {
            issue("executable HIR imported selector has no member name");
            return {};
          }
          current.callee.erase(0, std::string("package:").size());
          current.callee += "." + selected;
          const sema::Operand *selected_operand = model_.expression(file.tokens->file(), child);
          if (selected_operand != nullptr && selected_operand->mode == sema::OperandMode::Builtin &&
              current.callee == "unsafe.Slice" && isCheckedUnsafeSlice(record, child)) {
            const sema::Operand *call_result = checkedOperand(file, node_index);
            current.type = call_result == nullptr
                               ? ExecutableType{}
                               : executableType(call_result->type, model_.typeContext());
            current.callee = "$checked-unsafe-slice";
            continue;
          }
          if (selected_operand != nullptr && selected_operand->constant.isValid()) {
            ExecutableType type = executableType(selected_operand->type, model_.typeContext());
            ExpressionResult constant =
                lowerConstant(body, selected_operand->constant, type,
                              sourceFor(nodeSpan(file, child, sources_), body.source));
            if (constant.id.isValid()) {
              body.expressions[constant.id.value() - 1U].kind =
                  ExecutableExpressionKind::PackageConstant;
            }
            current = std::move(constant);
            continue;
          }
          if (selected_operand != nullptr && selected_operand->mode == sema::OperandMode::Type) {
            current.type = executableType(selected_operand->type, model_.typeContext());
            if (!simpleValue(current.type)) {
              issue("executable HIR qualified conversion target is not representable");
              return {};
            }
            current.callee = "$checked-conversion";
            continue;
          }
          if (const sema::Operand *operand = checkedOperand(file, node_index)) {
            current.type = executableType(operand->type, model_.typeContext());
            if (operand->mode == sema::OperandMode::NoValue) {
              current.type = voidType(model_.typeContext());
            }
            const sema::SemanticType *written =
                model_.typeContext().type(model_.typeContext().unalias(operand->type));
            if (written != nullptr && written->kind == sema::TypeKind::Named &&
                current.callee == written->package_path + "." + written->name) {
              if (!simpleValue(current.type)) {
                issue("executable HIR qualified conversion target is not representable");
                return {};
              }
              current.callee = "$checked-conversion";
            }
          }
          continue;
        }
        if (kind == SyntaxKind::SelectorExpr && current.id.isValid()) {
          const sema::Selection *selection = model_.selection(file.tokens->file(), child);
          if (selection != nullptr && selection->kind == sema::SelectionKind::MethodValue) {
            if (!bindDirectMethod(record, body, child, *selection, current))
              return {};
            continue;
          }
          if (selection != nullptr && selection->kind == sema::SelectionKind::FieldValue &&
              selection->indirect && !selection->index_path.empty() &&
              current.type.shape == ExecutableTypeShape::Pointer) {
            ExecutableType aggregate =
                executableType(current.type.element_semantic_type, model_.typeContext());
            if (aggregate.shape != ExecutableTypeShape::Aggregate) {
              issue("executable HIR indirect selector has no representable aggregate base in " +
                    record.name + " (pointer-element=" +
                    std::to_string(current.type.element_semantic_type.value()) +
                    ", shape=" + std::to_string(static_cast<unsigned>(aggregate.shape)) + ")");
              return {};
            }
            ExecutableExpression dereference;
            dereference.kind = ExecutableExpressionKind::Dereference;
            dereference.type = aggregate;
            dereference.source = sourceFor(nodeSpan(file, child, sources_), body.source);
            dereference.operands = {current.id};
            current = {addExpression(body, std::move(dereference)), aggregate, {}};
          }
          if (selection == nullptr || selection->kind != sema::SelectionKind::FieldValue ||
              selection->index_path.empty()) {
            issue(
                "executable HIR only supports one checked aggregate field projection in " +
                record.name +
                " (base=" + std::to_string(static_cast<unsigned>(current.type.shape)) + ", path=" +
                std::to_string(selection == nullptr ? 0U : selection->index_path.size()) +
                ", indirect=" + (selection != nullptr && selection->indirect ? "true" : "false") +
                ", kind=" +
                std::to_string(selection == nullptr ? 0U : static_cast<unsigned>(selection->kind)) +
                ", index=" +
                std::to_string(selection == nullptr || selection->index_path.empty()
                                   ? UINT32_MAX
                                   : selection->index_path.front()) +
                ", fields=" + std::to_string(current.type.field_shapes.size()) +
                ", semantic=" + std::to_string(current.type.semantic_type.value()) + "/" +
                model_.typeContext().format(current.type.semantic_type) + ", selected=" +
                (selection == nullptr ? std::string{"<none>"}
                                      : model_.typeContext().format(selection->type)) +
                ")");
            return {};
          }
          for (std::size_t path_index = 0; path_index < selection->index_path.size();
               ++path_index) {
            if (current.type.shape == ExecutableTypeShape::Pointer) {
              ExecutableType aggregate =
                  executableType(current.type.element_semantic_type, model_.typeContext());
              if (aggregate.shape != ExecutableTypeShape::Aggregate) {
                issue("executable HIR promoted selector has no aggregate pointer target in " +
                      record.name);
                return {};
              }
              ExecutableExpression dereference;
              dereference.kind = ExecutableExpressionKind::Dereference;
              dereference.type = aggregate;
              dereference.source = sourceFor(nodeSpan(file, child, sources_), body.source);
              dereference.operands = {current.id};
              current = {addExpression(body, std::move(dereference)), aggregate, {}};
            }
            const std::uint32_t field_index = selection->index_path[path_index];
            if (current.type.shape != ExecutableTypeShape::Aggregate ||
                field_index >= current.type.field_types.size()) {
              issue("executable HIR checked aggregate field path is outside its exact layout in " +
                    record.name + " (segment=" + std::to_string(path_index) +
                    ", index=" + std::to_string(field_index) +
                    ", fields=" + std::to_string(current.type.field_types.size()) + ")");
              return {};
            }
            ExecutableExpression field;
            field.kind = ExecutableExpressionKind::Field;
            field.type = current.type.field_types[field_index];
            field.source = sourceFor(nodeSpan(file, child, sources_), body.source);
            field.operands = {current.id};
            field.projection_indices = {field_index};
            const ExecutableType field_type = field.type;
            current = {addExpression(body, std::move(field)), field_type, {}};
          }
          if (current.type.semantic_type != selection->type) {
            issue("executable HIR checked promoted field result differs from its selection in " +
                  record.name);
            return {};
          }
          continue;
        }
        ExpressionResult right = lowerNode(record, body, child);
        if (!right.id.isValid() && right.callee.empty()) {
          return {};
        }
        if (!current.id.isValid() && current.callee.empty()) {
          current = std::move(right);
          continue;
        }
        if (kind == SyntaxKind::BinaryExpr) {
          const auto materialize_nil = [&](ExpressionResult &nil, const ExpressionResult &other) {
            if (nil.callee != "$checked-nil")
              return;
            const bool supported = other.type.shape == ExecutableTypeShape::Pointer ||
                                   other.type.shape == ExecutableTypeShape::UnsafePointer ||
                                   other.type.shape == ExecutableTypeShape::Interface ||
                                   other.type.shape == ExecutableTypeShape::Slice ||
                                   other.type.shape == ExecutableTypeShape::Map;
            if (!supported)
              return;
            ExecutableExpression zero;
            zero.kind = ExecutableExpressionKind::Zero;
            zero.type = other.type;
            zero.source = sourceFor(nodeSpan(file, child, sources_), body.source);
            nil = {addExpression(body, std::move(zero)), other.type, {}};
          };
          materialize_nil(right, current);
          materialize_nil(current, right);
          if (!current.id.isValid() || !right.id.isValid()) {
            issue("executable HIR binary operand is not a scalar value in " + record.name);
            return {};
          }
          ExecutableExpression binary;
          binary.kind = ExecutableExpressionKind::Binary;
          binary.source = sourceFor(nodeSpan(file, child, sources_), body.source);
          binary.operation = file.tokens->tokens()[nodes[child].firstToken()].kind();
          if (current.type.shape == right.type.shape &&
              current.type.semantic_type != right.type.semantic_type) {
            // Preserve the identity of addressable local/global expressions.
            // The semantic checker has already accepted the pair, so project
            // its untyped-to-typed normalization as an explicit value
            // conversion instead of mutating either operand node in place.
            const bool left_untyped = model_.typeContext().isUntyped(current.type.semantic_type);
            const bool right_untyped = model_.typeContext().isUntyped(right.type.semantic_type);
            const ExecutableType common = left_untyped && !right_untyped   ? right.type
                                          : !left_untyped && right_untyped ? current.type
                                                                           : current.type;
            const auto normalize = [&](ExpressionResult &operand) {
              if (operand.type.semantic_type == common.semantic_type)
                return;
              ExecutableExpression converted;
              converted.kind = ExecutableExpressionKind::Convert;
              converted.type = common;
              converted.source = binary.source;
              converted.operands = {operand.id};
              operand.id = addExpression(body, std::move(converted));
              operand.type = common;
            };
            normalize(current);
            normalize(right);
          }
          binary.operands = {current.id, right.id};
          binary.type = current.type;
          switch (binary.operation) {
          case TokenKind::EqualEqual:
          case TokenKind::BangEqual:
          case TokenKind::Less:
          case TokenKind::LessEqual:
          case TokenKind::Greater:
          case TokenKind::GreaterEqual:
            binary.type = {model_.typeContext().basic(sema::BasicKind::Bool),
                           ExecutableTypeShape::Bool};
            break;
          default:
            break;
          }
          if (binary.operation == TokenKind::Plus &&
              binary.type.shape == ExecutableTypeShape::String) {
            binary.integer_work_type = executableType(
                model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
            for (const sema::SemanticType &candidate : model_.typeContext().types()) {
              const sema::SemanticType *element =
                  candidate.kind == sema::TypeKind::Slice
                      ? model_.typeContext().type(
                            model_.typeContext().underlying(candidate.element))
                      : nullptr;
              if (element != nullptr && element->kind == sema::TypeKind::Basic &&
                  element->basic == sema::BasicKind::Uint8) {
                binary.byte_slice_work_type = executableType(candidate.id, model_.typeContext());
                break;
              }
            }
            if (binary.byte_slice_work_type.shape != ExecutableTypeShape::Slice) {
              issue("executable HIR string concatenation has no checked byte-slice work type");
              return {};
            }
          }
          current = {addExpression(body, std::move(binary)), binary.type, {}};
        } else if (current.callee.empty()) {
          issue("executable HIR expression contains multiple uncombined values in " + record.name +
                " (tokens=" + std::to_string(node.firstToken()) + ".." +
                std::to_string(node.tokenEnd()) + ")");
          return {};
        }
      }
      if (unary && current.id.isValid()) {
        ExecutableExpression expression;
        const TokenKind operation = file.tokens->tokens()[node.firstToken()].kind();
        const sema::SemanticType *channel =
            operation == TokenKind::Arrow
                ? model_.typeContext().type(
                      model_.typeContext().underlying(current.type.semantic_type))
                : nullptr;
        expression.kind = operation == TokenKind::Arrow ? ExecutableExpressionKind::ChannelReceive
                          : operation == TokenKind::Ampersand ? ExecutableExpressionKind::AddressOf
                          : operation == TokenKind::Star ? ExecutableExpressionKind::Dereference
                                                         : ExecutableExpressionKind::Unary;
        // Dereference changes *T to T; arithmetic/logical unary operators keep
        // the operand representation. Looking through parent expressions can
        // bind a nested `-1` to the surrounding comparison's bool result when
        // the semantic side table has no fact on the UnaryExpr node itself.
        expression.type =
            operation == TokenKind::Arrow && channel != nullptr &&
                    channel->kind == sema::TypeKind::Channel
                ? executableType(channel->element, model_.typeContext())
            : operation == TokenKind::Star && current.type.shape == ExecutableTypeShape::Pointer
                ? executableType(current.type.element_semantic_type, model_.typeContext())
                : current.type;
        if (operation == TokenKind::Arrow &&
            (channel == nullptr || channel->kind != sema::TypeKind::Channel ||
             !simpleValue(expression.type))) {
          issue("executable HIR receive requires a checked representable channel");
          return {};
        }
        if (operation == TokenKind::Ampersand) {
          const sema::Operand *checked_address = model_.expression(file.tokens->file(), node_index);
          ExecutableType address_type =
              checked_address == nullptr
                  ? ExecutableType{}
                  : executableType(checked_address->type, model_.typeContext());
          if (address_type.shape != ExecutableTypeShape::Pointer) {
            for (const sema::SemanticType &candidate : model_.typeContext().types()) {
              if (candidate.kind == sema::TypeKind::Pointer &&
                  candidate.element == current.type.semantic_type) {
                address_type = executableType(candidate.id, model_.typeContext());
                break;
              }
            }
          }
          if (address_type.shape != ExecutableTypeShape::Pointer &&
              address_type.shape != ExecutableTypeShape::UnsafePointer) {
            issue("executable HIR address-of has no checked pointer result in " + record.name);
            return {};
          }
          expression.type = std::move(address_type);
        }
        expression.source = source;
        expression.operation = operation;
        expression.operands = {current.id};
        if (operation == TokenKind::Arrow) {
          expression.integer_work_type = executableType(
              model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
          expression.boolean_work_type = executableType(
              model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
        }
        current.id = addExpression(body, std::move(expression));
        current.type = body.expressions[current.id.value() - 1U].type;
      }
      if (node.kind() == SyntaxKind::Expression) {
        if (const sema::Operand *operand = model_.expression(file.tokens->file(), node_index)) {
          ExecutableType checked = executableType(operand->type, model_.typeContext());
          if (current.id.isValid() && simpleValue(checked)) {
            ExecutableType &projected = body.expressions[current.id.value() - 1].type;
            // Preserve exact element/field layout attached by checked builtin
            // lowering (for example new(T)).  The semantic side table exposes
            // the same result identity but intentionally reconstructs only the
            // ordinary shallow pointer shape here.
            if (projected.semantic_type != checked.semantic_type ||
                projected.shape != checked.shape) {
              projected = std::move(checked);
            }
            current.type = projected;
          } else if (operand->mode == sema::OperandMode::NoValue) {
            current.type = voidType(model_.typeContext());
            if (current.id.isValid()) {
              body.expressions[current.id.value() - 1].type = current.type;
            }
          }
        }
      }
      return current;
    }
    issue("executable HIR does not lower " + std::string(parse::syntaxKindName(node.kind())));
    return {};
  }

  std::optional<std::uint32_t> expressionInList(ArrayRef<parse::SyntaxNode> nodes,
                                                std::uint32_t list) const {
    for (const std::uint32_t child : children(nodes, list)) {
      if (nodes[child].kind() == SyntaxKind::Expression) {
        return child;
      }
    }
    return std::nullopt;
  }

  std::vector<std::uint32_t> expressionsInList(ArrayRef<parse::SyntaxNode> nodes,
                                               std::uint32_t list) const {
    std::vector<std::uint32_t> result;
    for (const std::uint32_t child : children(nodes, list)) {
      if (nodes[child].kind() == SyntaxKind::Expression)
        result.push_back(child);
    }
    return result;
  }

  std::optional<std::uint32_t> associatedLeft(ArrayRef<parse::SyntaxNode> nodes,
                                              std::uint32_t statement) const {
    const std::uint32_t parent = nodes[statement].parentIndex();
    std::optional<std::uint32_t> result;
    for (const std::uint32_t sibling : children(nodes, parent)) {
      if (nodes[sibling].kind() != SyntaxKind::ExpressionList) {
        continue;
      }
      if (nodes[sibling].tokenEnd() == nodes[statement].firstToken() ||
          (nodes[sibling].firstToken() == nodes[statement].firstToken() &&
           nodes[sibling].tokenEnd() == nodes[statement].tokenEnd())) {
        result = sibling;
      }
    }
    return result;
  }

  std::optional<TokenKind> assignmentOperation(TokenKind operation) const {
    switch (operation) {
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
    case TokenKind::ShiftRightAssign:
      return TokenKind::ShiftRight;
    case TokenKind::ShiftLeftAssign:
      return TokenKind::ShiftLeft;
    default:
      return std::nullopt;
    }
  }

  bool setAssignmentDestination(ExecutableBody &body, ExpressionResult target,
                                ExecutableStatement &statement) {
    const ExecutableExpression *expression = body.expression(target.id);
    if (expression == nullptr)
      return false;
    if (expression->kind == ExecutableExpressionKind::Local) {
      statement.local = expression->local;
      return true;
    }
    if (expression->kind == ExecutableExpressionKind::PackageGlobal) {
      statement.global = expression->global;
      return true;
    }
    if (expression->kind == ExecutableExpressionKind::Index ||
        expression->kind == ExecutableExpressionKind::Dereference ||
        expression->kind == ExecutableExpressionKind::Field) {
      statement.destination = target.id;
      return true;
    }
    return false;
  }

  ExpressionResult lowerAssignmentTarget(const FunctionRecord &record, ExecutableBody &body,
                                         std::uint32_t statement_node, SyntaxKind statement_kind,
                                         std::uint32_t expression_node) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    if (statement_kind == SyntaxKind::ShortVarDeclStmt) {
      const auto identifier = firstDescendant(nodes, expression_node, SyntaxKind::IdentifierExpr);
      const std::string name = identifier
                                   ? tokenSpelling(file, sources_, nodes[*identifier].firstToken())
                                   : std::string{};
      if (!name.empty() && name != "_") {
        const SourceLocation location =
            file.tokens->tokens()[nodes[statement_node].firstToken()].span().begin();
        const sema::ScopeID scope = lexicalScopeAt(record.file_index, location);
        const sema::ObjectID semantic_object = model_.scopeGraph().lookup(scope, name);
        const auto local = locals_by_object_.find(semantic_object.value());
        const ExecutableLocal *declaration =
            local == locals_by_object_.end() ? nullptr : body.local(local->second);
        if (declaration != nullptr) {
          ExecutableExpression value;
          value.kind = ExecutableExpressionKind::Local;
          value.type = declaration->type;
          value.source = sourceFor(nodeSpan(file, expression_node, sources_), body.source);
          value.local = declaration->id;
          return {addExpression(body, std::move(value)), declaration->type, {}};
        }
      }
    }
    return lowerNode(record, body, expression_node);
  }

  bool lowerSimpleStatement(const FunctionRecord &record, ExecutableBody &body,
                            std::uint32_t statement_node, ExecutableBlockID block) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    const SyntaxKind kind = nodes[statement_node].kind();
    ExecutableStatement lowered;
    lowered.source = sourceFor(nodeSpan(file, statement_node, sources_), body.source);
    if (kind == SyntaxKind::ExprStmt) {
      const auto left = associatedLeft(nodes, statement_node);
      const auto expression = left ? expressionInList(nodes, *left) : std::nullopt;
      const auto callee = expression
                              ? firstDescendant(nodes, *expression, SyntaxKind::IdentifierExpr)
                              : std::nullopt;
      const std::string callee_name =
          callee ? tokenSpelling(file, sources_, nodes[*callee].firstToken()) : std::string{};
      const sema::ObjectID builtin_id =
          model_.scopeGraph().lookupLocal(model_.scopeGraph().universeScope(), callee_name);
      const sema::SemanticObject *builtin = object(builtin_id);
      if (callee_name == "close" && builtin != nullptr &&
          builtin->kind == sema::ObjectKind::Builtin) {
        const auto call =
            expression ? firstDescendant(nodes, *expression, SyntaxKind::CallExpr) : std::nullopt;
        const auto arguments =
            call ? firstDescendant(nodes, *call, SyntaxKind::ExpressionList) : std::nullopt;
        const std::vector<std::uint32_t> argument_nodes =
            arguments ? expressionsInList(nodes, *arguments) : std::vector<std::uint32_t>{};
        ExpressionResult channel = argument_nodes.size() == 1U
                                       ? lowerNode(record, body, argument_nodes.front())
                                       : ExpressionResult{};
        const sema::SemanticType *semantic =
            !channel.id.isValid() ? nullptr
                                  : model_.typeContext().type(model_.typeContext().underlying(
                                        channel.type.semantic_type));
        if (semantic == nullptr || semantic->kind != sema::TypeKind::Channel) {
          issue("executable HIR checked close requires one representable channel in " +
                record.name);
          return false;
        }
        lowered.kind = ExecutableStatementKind::ChannelClose;
        lowered.expressions.push_back(channel.id);
        lowered.call_result_types.push_back(
            executableType(model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext()));
        appendStatement(body, block, std::move(lowered));
        return true;
      }
      if ((callee_name == "delete" || callee_name == "clear") && builtin != nullptr &&
          builtin->kind == sema::ObjectKind::Builtin) {
        const auto call =
            expression ? firstDescendant(nodes, *expression, SyntaxKind::CallExpr) : std::nullopt;
        const auto arguments =
            call ? firstDescendant(nodes, *call, SyntaxKind::ExpressionList) : std::nullopt;
        const std::vector<std::uint32_t> argument_nodes =
            arguments ? expressionsInList(nodes, *arguments) : std::vector<std::uint32_t>{};
        const std::size_t expected = callee_name == "delete" ? 2U : 1U;
        if (argument_nodes.size() != expected) {
          issue("executable HIR checked " + callee_name + " has an invalid argument count in " +
                record.name);
          return false;
        }
        for (std::uint32_t argument : argument_nodes) {
          ExpressionResult value = lowerNode(record, body, argument);
          if (!value.id.isValid())
            return false;
          lowered.expressions.push_back(value.id);
        }
        ExecutableExpression *container =
            body.expression(lowered.expressions.front()) == nullptr
                ? nullptr
                : &body.expressions[lowered.expressions.front().value() - 1U];
        const bool map_operand =
            container != nullptr && container->type.shape == ExecutableTypeShape::Map;
        const bool slice_operand =
            container != nullptr && container->type.shape == ExecutableTypeShape::Slice;
        if ((!map_operand && callee_name == "delete") ||
            (!map_operand && !slice_operand && callee_name == "clear")) {
          issue("executable HIR checked " + callee_name +
                " requires a representable map/slice operand in " + record.name);
          return false;
        }
        if (callee_name == "delete") {
          ExecutableExpression *key = body.expression(lowered.expressions[1]) == nullptr
                                          ? nullptr
                                          : &body.expressions[lowered.expressions[1].value() - 1U];
          if (key == nullptr) {
            issue("executable HIR checked delete has no key in " + record.name);
            return false;
          }
          if (key->type.semantic_type != container->type.key_semantic_type) {
            const ExecutableType key_type =
                executableType(container->type.key_semantic_type, model_.typeContext());
            if (key_type.shape != key->type.shape ||
                (key_type.shape != ExecutableTypeShape::Int &&
                 !model_.typeContext().isUntyped(key->type.semantic_type))) {
              issue("executable HIR checked delete key does not match its map in " + record.name);
              return false;
            }
            ExecutableExpression converted;
            converted.kind = ExecutableExpressionKind::Convert;
            converted.type = key_type;
            converted.source = lowered.source;
            converted.operands = {lowered.expressions[1]};
            lowered.expressions[1] = addExpression(body, std::move(converted));
          }
          lowered.kind = ExecutableStatementKind::MapDelete;
        } else {
          lowered.kind =
              map_operand ? ExecutableStatementKind::MapClear : ExecutableStatementKind::SliceClear;
        }
        appendStatement(body, block, std::move(lowered));
        return true;
      }
      if ((callee_name == "print" || callee_name == "println") && builtin != nullptr &&
          builtin->kind == sema::ObjectKind::Builtin) {
        lowered.kind = ExecutableStatementKind::Print;
        lowered.print_newline = callee_name == "println";
        const auto call =
            expression ? firstDescendant(nodes, *expression, SyntaxKind::CallExpr) : std::nullopt;
        const auto arguments =
            call ? firstDescendant(nodes, *call, SyntaxKind::ExpressionList) : std::nullopt;
        if (arguments) {
          for (const std::uint32_t argument : expressionsInList(nodes, *arguments)) {
            ExpressionResult value = lowerNode(record, body, argument);
            const bool supported = value.type.shape == ExecutableTypeShape::Bool ||
                                   value.type.shape == ExecutableTypeShape::Int ||
                                   value.type.shape == ExecutableTypeShape::String ||
                                   value.type.shape == ExecutableTypeShape::Pointer ||
                                   value.type.shape == ExecutableTypeShape::UnsafePointer;
            if (!value.id.isValid() || !supported) {
              issue("executable HIR print argument has no v1 scalar encoding in " + record.name);
              return false;
            }
            lowered.expressions.push_back(value.id);
          }
        }
        if (lowered.expressions.empty() && !lowered.print_newline) {
          issue("executable HIR print requires at least one checked argument");
          return false;
        }
        appendStatement(body, block, std::move(lowered));
        return true;
      }
      if (!expression) {
        issue("executable HIR expression statement has no value in " + record.name);
        return false;
      }
      const ExpressionResult value = lowerNode(record, body, *expression);
      if (!value.id.isValid())
        return false;
      lowered.kind = ExecutableStatementKind::Evaluate;
      lowered.expression = value.id;
      appendStatement(body, block, std::move(lowered));
      return true;
    }
    if (kind == SyntaxKind::SendStmt) {
      const auto left = associatedLeft(nodes, statement_node);
      const auto channel_node = left ? expressionInList(nodes, *left) : std::nullopt;
      std::optional<std::uint32_t> value_node;
      for (const std::uint32_t child : children(nodes, statement_node)) {
        if (nodes[child].kind() == SyntaxKind::Expression) {
          value_node = child;
          break;
        }
      }
      ExpressionResult channel =
          channel_node ? lowerNode(record, body, *channel_node) : ExpressionResult{};
      ExpressionResult value =
          value_node ? lowerNode(record, body, *value_node) : ExpressionResult{};
      const sema::SemanticType *semantic =
          !channel.id.isValid() ? nullptr
                                : model_.typeContext().type(
                                      model_.typeContext().underlying(channel.type.semantic_type));
      if (semantic == nullptr || semantic->kind != sema::TypeKind::Channel || !value.id.isValid()) {
        issue("executable HIR send requires a checked channel and value in " + record.name);
        return false;
      }
      const ExecutableType element = executableType(semantic->element, model_.typeContext());
      if (value.type.semantic_type != semantic->element) {
        if (element.shape != ExecutableTypeShape::Int ||
            value.type.shape != ExecutableTypeShape::Int) {
          issue("executable HIR send value does not match its channel element in " + record.name);
          return false;
        }
        ExecutableExpression converted;
        converted.kind = ExecutableExpressionKind::Convert;
        converted.type = element;
        converted.source = lowered.source;
        converted.operands = {value.id};
        value = {addExpression(body, std::move(converted)), element, {}};
      }
      lowered.kind = ExecutableStatementKind::ChannelSend;
      lowered.expressions = {channel.id, value.id};
      lowered.call_result_types.push_back(
          executableType(model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext()));
      appendStatement(body, block, std::move(lowered));
      return true;
    }
    if (kind == SyntaxKind::IncDecStmt) {
      const auto left = associatedLeft(nodes, statement_node);
      const auto left_expression = left ? expressionInList(nodes, *left) : std::nullopt;
      ExpressionResult target =
          left_expression ? lowerNode(record, body, *left_expression) : ExpressionResult{};
      if (!target.id.isValid() || target.type.shape != ExecutableTypeShape::Int ||
          !setAssignmentDestination(body, target, lowered)) {
        issue("executable HIR increment requires one checked integer place in " + record.name);
        return false;
      }
      ExecutableExpression one;
      one.kind = ExecutableExpressionKind::Integer;
      one.type = target.type;
      one.source = lowered.source;
      one.integer = 1;
      const ExecutableExpressionID one_id = addExpression(body, std::move(one));
      ExecutableExpression binary;
      binary.kind = ExecutableExpressionKind::Binary;
      binary.type = target.type;
      binary.source = lowered.source;
      binary.operation =
          file.tokens->tokens()[nodes[statement_node].firstToken()].kind() == TokenKind::MinusMinus
              ? TokenKind::Minus
              : TokenKind::Plus;
      binary.operands = {target.id, one_id};
      lowered.kind = ExecutableStatementKind::Assign;
      lowered.expression = addExpression(body, std::move(binary));
      appendStatement(body, block, std::move(lowered));
      return true;
    }
    if (kind != SyntaxKind::AssignmentStmt && kind != SyntaxKind::ShortVarDeclStmt) {
      issue("executable HIR expected a simple statement in " + record.name);
      return false;
    }
    const auto left = associatedLeft(nodes, statement_node);
    const auto right = firstDescendant(nodes, statement_node, SyntaxKind::ExpressionList);
    const std::vector<std::uint32_t> left_expressions =
        left ? expressionsInList(nodes, *left) : std::vector<std::uint32_t>{};
    const std::vector<std::uint32_t> right_expressions =
        right ? expressionsInList(nodes, *right) : std::vector<std::uint32_t>{};
    const auto left_expression = left ? expressionInList(nodes, *left) : std::nullopt;
    const auto right_expression = right ? expressionInList(nodes, *right) : std::nullopt;
    const TokenKind operation = file.tokens->tokens()[nodes[statement_node].firstToken()].kind();
    const auto left_identifier =
        left_expression ? firstDescendant(nodes, *left_expression, SyntaxKind::IdentifierExpr)
                        : std::nullopt;
    const bool blank_destination =
        left_identifier &&
        tokenSpelling(file, sources_, nodes[*left_identifier].firstToken()) == "_";
    const auto assignmentTarget = [&](std::uint32_t expression_node) {
      return lowerAssignmentTarget(record, body, statement_node, kind, expression_node);
    };
    if ((kind == SyntaxKind::ShortVarDeclStmt ||
         (kind == SyntaxKind::AssignmentStmt && operation == TokenKind::Assign)) &&
        left_expressions.size() >= 2U && left_expressions.size() == right_expressions.size()) {
      // Go evaluates every right-hand operand before assigning any left-hand
      // place.  Materialize the checked values in synthetic locals so swaps and
      // for-clause parallel assignments cannot observe an earlier destination
      // write.  Multi-result calls remain on their dedicated path below.
      std::vector<ExecutableLocalID> temporaries;
      std::vector<ExecutableType> value_types;
      temporaries.reserve(right_expressions.size());
      value_types.reserve(right_expressions.size());
      for (std::size_t index = 0; index < right_expressions.size(); ++index) {
        ExpressionResult value = lowerNode(record, body, right_expressions[index]);
        if (!value.id.isValid() || !simpleValue(value.type)) {
          issue("executable HIR parallel assignment right-hand value is not representable in " +
                record.name);
          return false;
        }
        ExecutableLocal temporary;
        temporary.id = ExecutableLocalID(static_cast<std::uint32_t>(body.locals.size() + 1U));
        temporary.name =
            "$parallel." + std::to_string(statement_node) + "." + std::to_string(index);
        temporary.type = value.type;
        temporary.source = lowered.source;
        body.locals.push_back(temporary);
        ExecutableStatement save;
        save.kind = ExecutableStatementKind::Assign;
        save.source = lowered.source;
        save.local = temporary.id;
        save.expression = value.id;
        appendStatement(body, block, std::move(save));
        temporaries.push_back(temporary.id);
        value_types.push_back(value.type);
      }
      for (std::size_t index = 0; index < left_expressions.size(); ++index) {
        const auto identifier =
            firstDescendant(nodes, left_expressions[index], SyntaxKind::IdentifierExpr);
        if (identifier && tokenSpelling(file, sources_, nodes[*identifier].firstToken()) == "_")
          continue;
        ExpressionResult target = assignmentTarget(left_expressions[index]);
        if (!target.id.isValid()) {
          issue("executable HIR parallel assignment destination is not a checked place in " +
                record.name);
          return false;
        }
        ExecutableExpression value;
        value.kind = ExecutableExpressionKind::Local;
        value.type = value_types[index];
        value.source = lowered.source;
        value.local = temporaries[index];
        ExpressionResult assigned{addExpression(body, std::move(value)), value_types[index], {}};
        if (target.type.semantic_type != assigned.type.semantic_type) {
          const bool scalar_conversion = (target.type.shape == ExecutableTypeShape::Int &&
                                          assigned.type.shape == ExecutableTypeShape::Int) ||
                                         (target.type.shape == ExecutableTypeShape::Bool &&
                                          assigned.type.shape == ExecutableTypeShape::Bool);
          if (!scalar_conversion) {
            issue("executable HIR parallel assignment values do not have exact checked types in " +
                  record.name);
            return false;
          }
          ExecutableExpression converted;
          converted.kind = ExecutableExpressionKind::Convert;
          converted.type = target.type;
          converted.source = lowered.source;
          converted.operands = {assigned.id};
          assigned = {addExpression(body, std::move(converted)), target.type, {}};
        }
        ExecutableStatement assign;
        assign.kind = ExecutableStatementKind::Assign;
        assign.source = lowered.source;
        assign.expression = assigned.id;
        if (!setAssignmentDestination(body, target, assign)) {
          issue("executable HIR parallel assignment destination is not assignable in " +
                record.name);
          return false;
        }
        appendStatement(body, block, std::move(assign));
      }
      return true;
    }
    if ((kind == SyntaxKind::ShortVarDeclStmt || kind == SyntaxKind::AssignmentStmt) &&
        left_expressions.size() >= 2U && right_expressions.size() == 1U) {
      const std::uint32_t call_expression = right_expressions.front();
      std::optional<std::uint32_t> method_selector;
      std::optional<std::uint32_t> method_call;
      std::optional<std::uint32_t> method_base;
      for (const std::uint32_t child : children(nodes, call_expression)) {
        if (!method_selector && nodes[child].kind() == SyntaxKind::SelectorExpr) {
          const sema::Selection *candidate = model_.selection(file.tokens->file(), child);
          if (candidate != nullptr && candidate->kind == sema::SelectionKind::MethodValue)
            method_selector = child;
        }
        if (!method_call && nodes[child].kind() == SyntaxKind::CallExpr)
          method_call = child;
      }
      if (method_selector) {
        for (const std::uint32_t child : children(nodes, call_expression)) {
          if (!method_base && child != *method_selector &&
              nodes[child].tokenEnd() <= nodes[*method_selector].firstToken())
            method_base = child;
        }
      }
      if (method_selector && method_call && method_base) {
        const sema::Selection *selection = model_.selection(file.tokens->file(), *method_selector);
        ExpressionResult method = lowerNode(record, body, *method_base);
        std::vector<ExecutableType> result_types;
        if (selection == nullptr || !method.id.isValid() ||
            !bindDirectMethod(record, body, *method_selector, *selection, method, &result_types))
          return false;
        if (result_types.size() != left_expressions.size()) {
          issue("executable HIR multi-result method call arity differs from its destinations in " +
                record.name);
          return false;
        }
        ExecutableStatement call;
        call.kind = ExecutableStatementKind::Call;
        call.source = lowered.source;
        call.callee = method.callee;
        call.expressions.push_back(method.id);
        call.call_result_types = result_types;
        call.call_destinations.reserve(left_expressions.size());
        for (std::size_t index = 0; index < left_expressions.size(); ++index) {
          const auto identifier =
              firstDescendant(nodes, left_expressions[index], SyntaxKind::IdentifierExpr);
          const std::string destination_name =
              identifier ? tokenSpelling(file, sources_, nodes[*identifier].firstToken())
                         : std::string{};
          if (destination_name == "_") {
            call.call_destinations.push_back({});
            continue;
          }
          ExpressionResult destination = assignmentTarget(left_expressions[index]);
          const ExecutableExpression *place = body.expression(destination.id);
          if (place == nullptr || place->kind != ExecutableExpressionKind::Local ||
              destination.type.shape != result_types[index].shape ||
              (destination.type.shape == ExecutableTypeShape::Int &&
               (destination.type.integer_bits != result_types[index].integer_bits ||
                destination.type.integer_signed != result_types[index].integer_signed))) {
            issue("executable HIR multi-result method destination is not an exact local in " +
                  record.name);
            return false;
          }
          call.call_destinations.push_back(place->local);
        }
        if (const auto arguments =
                firstDescendant(nodes, *method_call, SyntaxKind::ExpressionList)) {
          for (const std::uint32_t argument : expressionsInList(nodes, *arguments)) {
            ExpressionResult value = lowerNode(record, body, argument);
            if (!value.id.isValid())
              return false;
            call.expressions.push_back(value.id);
          }
        }
        appendStatement(body, block, std::move(call));
        return true;
      }
    }
    if ((kind == SyntaxKind::ShortVarDeclStmt || kind == SyntaxKind::AssignmentStmt) &&
        left_expressions.size() == 2U && right_expressions.size() == 1U && blank_destination) {
      ExpressionResult target = assignmentTarget(left_expressions[1]);
      ExpressionResult lookup = lowerNode(record, body, right_expressions.front());
      ExecutableExpression *lookup_expression =
          body.expressions.size() >= lookup.id.value() && lookup.id.isValid()
              ? &body.expressions[lookup.id.value() - 1U]
              : nullptr;
      const bool map_lookup = lookup_expression != nullptr &&
                              lookup_expression->kind == ExecutableExpressionKind::MapLookup;
      const bool channel_receive =
          lookup_expression != nullptr &&
          lookup_expression->kind == ExecutableExpressionKind::ChannelReceive;
      if (!target.id.isValid() || target.type.shape != ExecutableTypeShape::Bool ||
          (!map_lookup && !channel_receive) || !setAssignmentDestination(body, target, lowered)) {
        issue(
            "executable HIR comma-ok assignment requires _, bool and one map/channel receive in " +
            record.name);
        return false;
      }
      lookup_expression->kind = map_lookup ? ExecutableExpressionKind::MapLookupOk
                                           : ExecutableExpressionKind::ChannelReceiveOk;
      lookup_expression->type = target.type;
      lowered.kind = ExecutableStatementKind::Assign;
      lowered.expression = lookup.id;
      appendStatement(body, block, std::move(lowered));
      return true;
    }
    if (blank_destination) {
      ExpressionResult value =
          right_expression ? lowerNode(record, body, *right_expression) : ExpressionResult{};
      if (operation != TokenKind::Assign || !value.id.isValid()) {
        issue("executable HIR only supports checked single-value blank assignment in " +
              record.name);
        return false;
      }
      lowered.kind = ExecutableStatementKind::Evaluate;
      lowered.expression = value.id;
      appendStatement(body, block, std::move(lowered));
      return true;
    }
    ExpressionResult target =
        left_expression ? assignmentTarget(*left_expression) : ExpressionResult{};
    ExpressionResult value =
        right_expression ? lowerNode(record, body, *right_expression) : ExpressionResult{};
    if (!value.id.isValid() && value.callee == "$checked-nil") {
      const bool nilable = target.type.shape == ExecutableTypeShape::Pointer ||
                           target.type.shape == ExecutableTypeShape::UnsafePointer ||
                           target.type.shape == ExecutableTypeShape::Interface ||
                           target.type.shape == ExecutableTypeShape::Slice ||
                           target.type.shape == ExecutableTypeShape::Map;
      if (target.id.isValid() && nilable) {
        ExecutableExpression zero;
        zero.kind = ExecutableExpressionKind::Zero;
        zero.type = target.type;
        zero.source = lowered.source;
        value = {addExpression(body, std::move(zero)), target.type, {}};
      }
    }
    const ExecutableExpression *target_expression = body.expression(target.id);
    if (operation == TokenKind::Assign && target_expression != nullptr &&
        target_expression->kind == ExecutableExpressionKind::MapLookup && value.id.isValid()) {
      if (target.type.semantic_type != value.type.semantic_type &&
          target.type.shape == ExecutableTypeShape::Int &&
          value.type.shape == ExecutableTypeShape::Int) {
        ExecutableExpression converted;
        converted.kind = ExecutableExpressionKind::Convert;
        converted.type = target.type;
        converted.source = lowered.source;
        converted.operands = {value.id};
        value.id = addExpression(body, std::move(converted));
        value.type = target.type;
      }
      if (target.type.semantic_type != value.type.semantic_type) {
        issue("executable HIR map assignment value does not match the exact element type in " +
              record.name);
        return false;
      }
      lowered.kind = ExecutableStatementKind::MapInsert;
      lowered.destination = target.id;
      lowered.expression = value.id;
      appendStatement(body, block, std::move(lowered));
      return true;
    }
    if (!target.id.isValid() || !value.id.isValid() ||
        !setAssignmentDestination(body, target, lowered)) {
      issue("executable HIR only supports one checked place assignment in " + record.name +
            " (target=" + std::to_string(target.id.value()) +
            ", value=" + std::to_string(value.id.value()) + ", target-kind=" +
            std::to_string(target_expression == nullptr
                               ? 0U
                               : static_cast<unsigned>(target_expression->kind)) +
            ", tokens=" + std::to_string(nodes[statement_node].firstToken()) + ".." +
            std::to_string(nodes[statement_node].tokenEnd()) + ")");
      return false;
    }
    if (operation != TokenKind::Assign && operation != TokenKind::Define) {
      const auto binary_operation = assignmentOperation(operation);
      if (!binary_operation || target.type.shape != ExecutableTypeShape::Int ||
          value.type.shape != ExecutableTypeShape::Int) {
        issue("executable HIR compound assignment operator is not representable in " + record.name);
        return false;
      }
      if (target.type.semantic_type != value.type.semantic_type) {
        ExecutableExpression converted;
        converted.kind = ExecutableExpressionKind::Convert;
        converted.type = target.type;
        converted.source = lowered.source;
        converted.operands = {value.id};
        value.id = addExpression(body, std::move(converted));
        value.type = target.type;
      }
      ExecutableExpression binary;
      binary.kind = ExecutableExpressionKind::Binary;
      binary.type = target.type;
      binary.source = lowered.source;
      binary.operation = *binary_operation;
      binary.operands = {target.id, value.id};
      value.id = addExpression(body, std::move(binary));
    } else if (target.type.shape == ExecutableTypeShape::Bool &&
               value.type.shape == ExecutableTypeShape::Bool &&
               target.type.semantic_type != value.type.semantic_type) {
      ExecutableExpression converted;
      converted.kind = ExecutableExpressionKind::Convert;
      converted.type = target.type;
      converted.source = lowered.source;
      converted.operands = {value.id};
      value.id = addExpression(body, std::move(converted));
      value.type = target.type;
    } else if (target.type.shape == ExecutableTypeShape::Int &&
               value.type.shape == ExecutableTypeShape::Int &&
               target.type.semantic_type != value.type.semantic_type) {
      ExecutableExpression converted;
      converted.kind = ExecutableExpressionKind::Convert;
      converted.type = target.type;
      converted.source = lowered.source;
      converted.operands = {value.id};
      value.id = addExpression(body, std::move(converted));
      value.type = target.type;
    } else if (target.type.shape == ExecutableTypeShape::Interface &&
               target.type.semantic_type != value.type.semantic_type &&
               (value.type.shape == ExecutableTypeShape::Bool ||
                value.type.shape == ExecutableTypeShape::Int ||
                value.type.shape == ExecutableTypeShape::Pointer)) {
      // Preserve the concrete source identity for Descriptor ABI emission.
      // MIR lowers this assignment through InterfaceBox instead of pretending
      // that the concrete value and the two-word interface shell are layout
      // compatible.
      lowered.callee = model_.typeContext().format(value.type.semantic_type);
    }
    lowered.kind = ExecutableStatementKind::Assign;
    lowered.expression = value.id;
    appendStatement(body, block, std::move(lowered));
    return true;
  }

  std::optional<ExecutableBlockID>
  lowerRangeStatement(const FunctionRecord &record, ExecutableBody &body,
                      std::uint32_t for_statement, std::uint32_t clause_statement,
                      std::uint32_t range_clause, std::uint32_t loop_block,
                      ExecutableBlockID current_block) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    const SourceInfoID source = sourceFor(nodeSpan(file, for_statement, sources_), body.source);
    const auto ranged_node = firstDescendant(nodes, range_clause, SyntaxKind::Expression);
    const auto left = associatedLeft(nodes, clause_statement);
    const std::vector<std::uint32_t> bindings =
        left ? expressionsInList(nodes, *left) : std::vector<std::uint32_t>{};
    if (!ranged_node || bindings.empty() || bindings.size() > 2U) {
      issue("executable HIR range requires one checked source and one or two bindings in " +
            record.name);
      return std::nullopt;
    }

    ExpressionResult ranged = lowerNode(record, body, *ranged_node);
    const bool pointer_array = ranged.type.shape == ExecutableTypeShape::Pointer &&
                               ranged.type.element_shape == ExecutableTypeShape::Array &&
                               ranged.type.element_types.size() == 1U;
    if (!ranged.id.isValid() || (ranged.type.shape != ExecutableTypeShape::Array &&
                                 ranged.type.shape != ExecutableTypeShape::Slice &&
                                 ranged.type.shape != ExecutableTypeShape::Map && !pointer_array)) {
      issue("executable HIR range only supports checked array, pointer-to-array, slice, or map "
            "sources in " +
            record.name);
      return std::nullopt;
    }

    // Evaluate the range expression exactly once. Arrays intentionally copy here,
    // while slices copy only their header and pointer-to-array sources preserve the
    // evaluated pointer, matching the source-language range boundary.
    ExecutableLocal source_local;
    source_local.id = ExecutableLocalID(static_cast<std::uint32_t>(body.locals.size() + 1U));
    source_local.name = "$range.source." + std::to_string(for_statement);
    source_local.type = ranged.type;
    source_local.source = source;
    body.locals.push_back(source_local);
    ExecutableStatement save_source;
    save_source.kind = ExecutableStatementKind::Assign;
    save_source.source = source;
    save_source.local = source_local.id;
    save_source.expression = ranged.id;
    appendStatement(body, current_block, std::move(save_source));

    ExecutableExpression saved_source;
    saved_source.kind = ExecutableExpressionKind::Local;
    saved_source.type = source_local.type;
    saved_source.source = source;
    saved_source.local = source_local.id;
    ranged = {addExpression(body, std::move(saved_source)), source_local.type, {}};
    if (pointer_array) {
      ExecutableExpression dereference;
      dereference.kind = ExecutableExpressionKind::Dereference;
      dereference.type = source_local.type.element_types.front();
      dereference.source = source;
      dereference.operands = {ranged.id};
      ranged = {addExpression(body, std::move(dereference)), dereference.type, {}};
    }

    if (ranged.type.shape == ExecutableTypeShape::Map) {
      const ExecutableType key_type =
          executableType(ranged.type.key_semantic_type, model_.typeContext());
      const ExecutableType value_type =
          executableType(ranged.type.element_semantic_type, model_.typeContext());
      const ExecutableType integer_type =
          executableType(model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
      const ExecutableType boolean_type =
          executableType(model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
      if (key_type.shape != ranged.type.key_shape ||
          value_type.shape != ranged.type.element_shape ||
          integer_type.shape != ExecutableTypeShape::Int ||
          boolean_type.shape != ExecutableTypeShape::Bool) {
        issue("executable HIR map range has no exact key/value/cursor representation in " +
              record.name);
        return std::nullopt;
      }

      const auto addRangeLocal = [&](std::string name, ExecutableType type) {
        ExecutableLocal local;
        local.id = ExecutableLocalID(static_cast<std::uint32_t>(body.locals.size() + 1U));
        local.name = std::move(name);
        local.type = type;
        local.source = source;
        body.locals.push_back(local);
        return local.id;
      };
      const ExecutableLocalID cursor_local =
          addRangeLocal("$map.range.cursor." + std::to_string(for_statement), integer_type);
      const ExecutableLocalID key_local =
          addRangeLocal("$map.range.key." + std::to_string(for_statement), key_type);
      const ExecutableLocalID value_local =
          addRangeLocal("$map.range.value." + std::to_string(for_statement), value_type);

      ExecutableExpression zero;
      zero.kind = ExecutableExpressionKind::Integer;
      zero.type = integer_type;
      zero.source = source;
      zero.integer = 0;
      ExecutableStatement initialize_cursor;
      initialize_cursor.kind = ExecutableStatementKind::Assign;
      initialize_cursor.source = source;
      initialize_cursor.local = cursor_local;
      initialize_cursor.expression = addExpression(body, std::move(zero));
      appendStatement(body, current_block, std::move(initialize_cursor));

      ExecutableExpression next;
      next.kind = ExecutableExpressionKind::MapRangeNext;
      next.type = boolean_type;
      next.source = source;
      next.operands = {ranged.id};
      next.map_range_cursor = cursor_local;
      next.map_range_key = key_local;
      next.map_range_value = value_local;
      const ExecutableExpressionID next_id = addExpression(body, std::move(next));

      const ExecutableBlockID header_block = addBlock(body);
      const ExecutableBlockID body_block = addBlock(body);
      const ExecutableBlockID post_block = addBlock(body);
      const ExecutableBlockID exit_block = addBlock(body);
      ExecutableStatement enter;
      enter.kind = ExecutableStatementKind::Goto;
      enter.source = source;
      enter.target = header_block;
      appendStatement(body, current_block, std::move(enter));
      ExecutableStatement branch;
      branch.kind = ExecutableStatementKind::Branch;
      branch.source = source;
      branch.expression = next_id;
      branch.true_target = body_block;
      branch.false_target = exit_block;
      appendStatement(body, header_block, std::move(branch));

      std::string binding_failure;
      const auto localValue = [&](ExecutableLocalID local, ExecutableType type) {
        ExecutableExpression value;
        value.kind = ExecutableExpressionKind::Local;
        value.type = type;
        value.source = source;
        value.local = local;
        return addExpression(body, std::move(value));
      };
      const auto bind = [&](std::uint32_t binding, ExecutableExpressionID value,
                            ExecutableType expected) -> bool {
        const auto identifier = firstDescendant(nodes, binding, SyntaxKind::IdentifierExpr);
        if (!identifier) {
          binding_failure = "missing identifier";
          return false;
        }
        const std::string name = tokenSpelling(file, sources_, nodes[*identifier].firstToken());
        if (name == "_")
          return true;
        ExpressionResult target;
        const SourceSpan binding_span = nodeSpan(file, binding, sources_);
        const sema::ScopeID binding_scope = lexicalScopeAt(
            record.file_index,
            file.tokens->tokens()[nodes[clause_statement].firstToken()].span().begin());
        const sema::ObjectID binding_object = model_.scopeGraph().lookupLocal(binding_scope, name);
        const auto local = locals_by_object_.find(binding_object.value());
        const ExecutableLocal *declaration =
            local == locals_by_object_.end() ? nullptr : body.local(local->second);
        if (declaration != nullptr) {
          ExecutableExpression expression;
          expression.kind = ExecutableExpressionKind::Local;
          expression.type = declaration->type;
          expression.source = sourceFor(binding_span, body.source);
          expression.local = declaration->id;
          target = {addExpression(body, std::move(expression)), declaration->type, {}};
        }
        if (!target.id.isValid())
          target = lowerNode(record, body, binding);
        if (!target.id.isValid()) {
          binding_failure = "unresolved binding " + name;
          return false;
        }
        if (target.type.semantic_type != expected.semantic_type) {
          if (target.type.shape != expected.shape ||
              (target.type.shape != ExecutableTypeShape::Int &&
               target.type.shape != ExecutableTypeShape::Bool)) {
            binding_failure = "binding " + name + " does not match map range value";
            return false;
          }
          ExecutableExpression converted;
          converted.kind = ExecutableExpressionKind::Convert;
          converted.type = target.type;
          converted.source = source;
          converted.operands = {value};
          value = addExpression(body, std::move(converted));
        }
        ExecutableStatement assignment;
        assignment.kind = ExecutableStatementKind::Assign;
        assignment.source = source;
        assignment.expression = value;
        if (!setAssignmentDestination(body, target, assignment)) {
          binding_failure = "binding " + name + " is not an assignable place";
          return false;
        }
        appendStatement(body, body_block, std::move(assignment));
        return true;
      };

      if (!bind(bindings.front(), localValue(key_local, key_type), key_type)) {
        issue("executable HIR map range key binding is invalid in " + record.name + ": " +
              binding_failure);
        return std::nullopt;
      }
      if (bindings.size() == 2U &&
          !bind(bindings.back(), localValue(value_local, value_type), value_type)) {
        issue("executable HIR map range value binding is invalid in " + record.name + ": " +
              binding_failure);
        return std::nullopt;
      }

      break_targets_.push_back(exit_block);
      continue_targets_.push_back(post_block);
      const auto loop_exit = lowerStatements(record, body, loop_block, body_block);
      continue_targets_.pop_back();
      break_targets_.pop_back();
      if (loop_exit) {
        ExecutableStatement next_iteration;
        next_iteration.kind = ExecutableStatementKind::Goto;
        next_iteration.source = source;
        next_iteration.target = post_block;
        appendStatement(body, *loop_exit, std::move(next_iteration));
      }
      ExecutableStatement repeat;
      repeat.kind = ExecutableStatementKind::Goto;
      repeat.source = source;
      repeat.target = header_block;
      appendStatement(body, post_block, std::move(repeat));
      return exit_block;
    }

    const ExecutableType sequence_type = ranged.type;
    ExecutableType element_type =
        !sequence_type.element_types.empty()
            ? sequence_type.element_types.front()
            : executableType(sequence_type.element_semantic_type, model_.typeContext());
    const ExecutableType integer_type =
        executableType(model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext());
    const ExecutableType boolean_type =
        executableType(model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
    if ((sequence_type.shape != ExecutableTypeShape::Array &&
         sequence_type.shape != ExecutableTypeShape::Slice) ||
        sequence_type.element_shape != element_type.shape ||
        sequence_type.element_semantic_type != element_type.semantic_type ||
        integer_type.shape != ExecutableTypeShape::Int ||
        boolean_type.shape != ExecutableTypeShape::Bool ||
        (sequence_type.shape == ExecutableTypeShape::Array &&
         sequence_type.array_length > static_cast<std::uint64_t>(INT64_MAX))) {
      issue("executable HIR range source has no exact element/length representation in " +
            record.name);
      return std::nullopt;
    }

    ExecutableLocal index_local;
    index_local.id = ExecutableLocalID(static_cast<std::uint32_t>(body.locals.size() + 1U));
    index_local.name = "$range.index." + std::to_string(for_statement);
    index_local.type = integer_type;
    index_local.source = source;
    body.locals.push_back(index_local);

    ExecutableExpression zero;
    zero.kind = ExecutableExpressionKind::Integer;
    zero.type = integer_type;
    zero.source = source;
    zero.integer = 0;
    ExecutableStatement initialize_index;
    initialize_index.kind = ExecutableStatementKind::Assign;
    initialize_index.source = source;
    initialize_index.local = index_local.id;
    initialize_index.expression = addExpression(body, std::move(zero));
    appendStatement(body, current_block, std::move(initialize_index));

    const auto indexValue = [&]() {
      ExecutableExpression index;
      index.kind = ExecutableExpressionKind::Local;
      index.type = integer_type;
      index.source = source;
      index.local = index_local.id;
      return addExpression(body, std::move(index));
    };
    const ExecutableExpressionID condition_index = indexValue();
    ExecutableExpressionID length_id;
    if (sequence_type.shape == ExecutableTypeShape::Array) {
      ExecutableExpression length;
      length.kind = ExecutableExpressionKind::Integer;
      length.type = integer_type;
      length.source = source;
      length.integer = static_cast<std::int64_t>(sequence_type.array_length);
      length_id = addExpression(body, std::move(length));
    } else {
      ExecutableExpression length;
      length.kind = ExecutableExpressionKind::Length;
      length.type = integer_type;
      length.source = source;
      length.operands = {ranged.id};
      length_id = addExpression(body, std::move(length));
    }
    ExecutableExpression condition;
    condition.kind = ExecutableExpressionKind::Binary;
    condition.type = boolean_type;
    condition.source = source;
    condition.operation = TokenKind::Less;
    condition.operands = {condition_index, length_id};
    const ExecutableExpressionID condition_id = addExpression(body, std::move(condition));

    const ExecutableBlockID header_block = addBlock(body);
    const ExecutableBlockID body_block = addBlock(body);
    const ExecutableBlockID post_block = addBlock(body);
    const ExecutableBlockID exit_block = addBlock(body);
    ExecutableStatement enter;
    enter.kind = ExecutableStatementKind::Goto;
    enter.source = source;
    enter.target = header_block;
    appendStatement(body, current_block, std::move(enter));
    ExecutableStatement branch;
    branch.kind = ExecutableStatementKind::Branch;
    branch.source = source;
    branch.expression = condition_id;
    branch.true_target = body_block;
    branch.false_target = exit_block;
    appendStatement(body, header_block, std::move(branch));

    std::string binding_failure;
    const auto bind = [&](std::uint32_t binding, ExecutableExpressionID value,
                          ExecutableType expected) -> bool {
      const auto identifier = firstDescendant(nodes, binding, SyntaxKind::IdentifierExpr);
      if (!identifier) {
        binding_failure = "missing identifier";
        return false;
      }
      const std::string name = tokenSpelling(file, sources_, nodes[*identifier].firstToken());
      if (name == "_")
        return true;
      ExpressionResult target;
      const SourceSpan binding_span = nodeSpan(file, binding, sources_);
      const sema::ScopeID binding_scope = lexicalScopeAt(
          record.file_index,
          file.tokens->tokens()[nodes[clause_statement].firstToken()].span().begin());
      const sema::ObjectID binding_object = model_.scopeGraph().lookupLocal(binding_scope, name);
      const auto local = locals_by_object_.find(binding_object.value());
      const ExecutableLocal *declaration =
          local == locals_by_object_.end() ? nullptr : body.local(local->second);
      if (declaration != nullptr) {
        ExecutableExpression expression;
        expression.kind = ExecutableExpressionKind::Local;
        expression.type = declaration->type;
        expression.source = sourceFor(binding_span, body.source);
        expression.local = declaration->id;
        target = {addExpression(body, std::move(expression)), declaration->type, {}};
      }
      if (!target.id.isValid())
        target = lowerNode(record, body, binding);
      if (!target.id.isValid()) {
        binding_failure = "unresolved binding " + name;
        return false;
      }
      if (target.type.semantic_type != expected.semantic_type) {
        if (target.type.shape != expected.shape ||
            (target.type.shape != ExecutableTypeShape::Int &&
             target.type.shape != ExecutableTypeShape::Bool)) {
          binding_failure =
              "binding " + name + " has type " + std::to_string(target.type.semantic_type.value()) +
              ":" + std::to_string(static_cast<unsigned>(target.type.shape)) +
              " but range value has type " + std::to_string(expected.semantic_type.value()) + ":" +
              std::to_string(static_cast<unsigned>(expected.shape));
          return false;
        }
        ExecutableExpression converted;
        converted.kind = ExecutableExpressionKind::Convert;
        converted.type = target.type;
        converted.source = source;
        converted.operands = {value};
        value = addExpression(body, std::move(converted));
      }
      ExecutableStatement assignment;
      assignment.kind = ExecutableStatementKind::Assign;
      assignment.source = source;
      assignment.expression = value;
      if (!setAssignmentDestination(body, target, assignment)) {
        binding_failure = "binding " + name + " is not an assignable place";
        return false;
      }
      appendStatement(body, body_block, std::move(assignment));
      return true;
    };

    if (!bind(bindings.front(), indexValue(), integer_type)) {
      issue("executable HIR range key binding is not a checked assignable integer in " +
            record.name + ": " + binding_failure);
      return std::nullopt;
    }
    if (bindings.size() == 2U) {
      ExecutableExpression indexed;
      indexed.kind = ExecutableExpressionKind::Index;
      indexed.type = element_type;
      indexed.source = source;
      indexed.operands = {ranged.id, indexValue()};
      if (!bind(bindings.back(), addExpression(body, std::move(indexed)), element_type)) {
        issue("executable HIR range value binding does not match the exact element type in " +
              record.name + ": " + binding_failure);
        return std::nullopt;
      }
    }

    break_targets_.push_back(exit_block);
    continue_targets_.push_back(post_block);
    const auto loop_exit = lowerStatements(record, body, loop_block, body_block);
    continue_targets_.pop_back();
    break_targets_.pop_back();
    if (loop_exit) {
      ExecutableStatement next;
      next.kind = ExecutableStatementKind::Goto;
      next.source = source;
      next.target = post_block;
      appendStatement(body, *loop_exit, std::move(next));
    }

    const ExecutableExpressionID post_index = indexValue();
    ExecutableExpression one;
    one.kind = ExecutableExpressionKind::Integer;
    one.type = integer_type;
    one.source = source;
    one.integer = 1;
    ExecutableExpression increment;
    increment.kind = ExecutableExpressionKind::Binary;
    increment.type = integer_type;
    increment.source = source;
    increment.operation = TokenKind::Plus;
    increment.operands = {post_index, addExpression(body, std::move(one))};
    ExecutableStatement advance;
    advance.kind = ExecutableStatementKind::Assign;
    advance.source = source;
    advance.local = index_local.id;
    advance.expression = addExpression(body, std::move(increment));
    appendStatement(body, post_block, std::move(advance));
    ExecutableStatement repeat;
    repeat.kind = ExecutableStatementKind::Goto;
    repeat.source = source;
    repeat.target = header_block;
    appendStatement(body, post_block, std::move(repeat));
    return exit_block;
  }

  std::optional<ExecutableBlockID> lowerStatements(const FunctionRecord &record,
                                                   ExecutableBody &body, std::uint32_t block_node,
                                                   ExecutableBlockID current_block) {
    const auto &file = files_[record.file_index];
    const auto nodes = file.syntax->nodes();
    for (const std::uint32_t statement : children(nodes, block_node)) {
      if (ignored_statement_nodes_.find(statement) != ignored_statement_nodes_.end())
        continue;
      const SyntaxKind kind = nodes[statement].kind();
      if (kind == SyntaxKind::ExpressionList) {
        continue;
      }
      if (kind == SyntaxKind::ExprStmt) {
        const auto left = associatedLeft(nodes, statement);
        const auto expression = left ? expressionInList(nodes, *left) : std::nullopt;
        const auto callee = expression
                                ? firstDescendant(nodes, *expression, SyntaxKind::IdentifierExpr)
                                : std::nullopt;
        const std::string name =
            callee ? tokenSpelling(file, sources_, nodes[*callee].firstToken()) : std::string{};
        const sema::ObjectID builtin_id =
            model_.scopeGraph().lookupLocal(model_.scopeGraph().universeScope(), name);
        const sema::SemanticObject *builtin = object(builtin_id);
        if (name == "panic" && builtin != nullptr && builtin->kind == sema::ObjectKind::Builtin) {
          const auto call =
              expression ? firstDescendant(nodes, *expression, SyntaxKind::CallExpr) : std::nullopt;
          const auto arguments =
              call ? firstDescendant(nodes, *call, SyntaxKind::ExpressionList) : std::nullopt;
          const std::vector<std::uint32_t> argument_nodes =
              arguments ? expressionsInList(nodes, *arguments) : std::vector<std::uint32_t>{};
          if (argument_nodes.size() != 1U) {
            issue("executable HIR checked panic has an invalid argument count in " + record.name);
            return std::nullopt;
          }
          ExpressionResult payload = lowerNode(record, body, argument_nodes.front());
          if (!payload.id.isValid() && payload.callee == "$checked-nil") {
            const sema::ObjectID any_id =
                model_.scopeGraph().lookupLocal(model_.scopeGraph().universeScope(), "any");
            const sema::SemanticObject *any_object = object(any_id);
            const ExecutableType any_type =
                any_object == nullptr ? ExecutableType{}
                                      : executableType(any_object->type, model_.typeContext());
            if (any_object != nullptr && any_object->kind == sema::ObjectKind::TypeName &&
                any_type.shape == ExecutableTypeShape::Interface) {
              ExecutableExpression nil_interface;
              nil_interface.kind = ExecutableExpressionKind::Zero;
              nil_interface.type = any_type;
              nil_interface.source =
                  sourceFor(nodeSpan(file, argument_nodes.front(), sources_), body.source);
              payload = {addExpression(body, std::move(nil_interface)), any_type, {}};
            }
          }
          const bool supported = payload.type.shape == ExecutableTypeShape::Bool ||
                                 payload.type.shape == ExecutableTypeShape::Int ||
                                 payload.type.shape == ExecutableTypeShape::String ||
                                 payload.type.shape == ExecutableTypeShape::Pointer ||
                                 payload.type.shape == ExecutableTypeShape::UnsafePointer ||
                                 payload.type.shape == ExecutableTypeShape::Interface;
          if (!payload.id.isValid() || !supported) {
            issue("executable HIR panic payload has no production interface encoding in " +
                  record.name);
            return std::nullopt;
          }
          ExecutableStatement panic;
          panic.kind = ExecutableStatementKind::Panic;
          panic.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
          panic.expression = payload.id;
          panic.callee = model_.typeContext().format(payload.type.semantic_type);
          appendStatement(body, current_block, std::move(panic));
          return std::nullopt;
        }
      }
      if (kind == SyntaxKind::BranchStmt) {
        const TokenKind branch = file.tokens->tokens()[nodes[statement].firstToken()].kind();
        const bool is_break = branch == TokenKind::KeywordBreak;
        const bool is_continue = branch == TokenKind::KeywordContinue;
        if ((!is_break && !is_continue) ||
            nodes[statement].tokenEnd() != nodes[statement].firstToken() + 1U) {
          issue("executable HIR only supports unlabeled break/continue branches in " + record.name);
          return std::nullopt;
        }
        const auto &targets = is_break ? break_targets_ : continue_targets_;
        if (targets.empty()) {
          issue("executable HIR found " + std::string(is_break ? "break" : "continue") +
                " outside a representable loop in " + record.name);
          return std::nullopt;
        }
        ExecutableStatement jump;
        jump.kind = ExecutableStatementKind::Goto;
        jump.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        jump.target = targets.back();
        appendStatement(body, current_block, std::move(jump));
        return std::nullopt;
      }
      if (kind == SyntaxKind::DeferStmt) {
        const auto deferred_expression = firstDescendant(nodes, statement, SyntaxKind::Expression);
        ExpressionResult deferred = deferred_expression
                                        ? lowerNode(record, body, *deferred_expression)
                                        : ExpressionResult{};
        const ExecutableExpression *call = body.expression(deferred.id);
        if (call == nullptr || call->kind != ExecutableExpressionKind::Call ||
            call->callee.empty() || call->type.shape != ExecutableTypeShape::Void) {
          issue("executable HIR defer requires a direct void package function call in " +
                record.name);
          continue;
        }
        ExecutableStatement lowered;
        lowered.kind = ExecutableStatementKind::DeferCall;
        lowered.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        lowered.callee = call->callee;
        lowered.expressions = call->operands;
        appendStatement(body, current_block, std::move(lowered));
        continue;
      }
      if (kind == SyntaxKind::DeclStmt) {
        if (const auto constant_specification =
                firstDescendant(nodes, statement, SyntaxKind::ConstSpec)) {
          std::string constant_name;
          for (std::uint32_t token = nodes[*constant_specification].firstToken();
               token < nodes[*constant_specification].tokenEnd(); ++token) {
            if (file.tokens->tokens()[token].kind() == TokenKind::Identifier) {
              constant_name = tokenSpelling(file, sources_, token);
              break;
            }
          }
          const SourceSpan function_span =
              nodeSpan(files_[record.file_index], record.node_index, sources_);
          const auto constant_id = localObject(constant_name, function_span);
          const sema::SemanticObject *constant = constant_id ? object(*constant_id) : nullptr;
          if (constant == nullptr || constant->kind != sema::ObjectKind::Constant ||
              model_.constant(constant->id) == nullptr ||
              !simpleValue(executableType(constant->type, model_.typeContext()))) {
            issue("executable HIR local constant declaration is not representable in " +
                  record.name);
          }
          continue;
        }
        // Local type declarations are compile-time-only. Their checked type is
        // consumed at each use (for example, an unsafe.Pointer conversion in a
        // switch case), so there is no executable statement to emit here.
        if (firstDescendant(nodes, statement, SyntaxKind::TypeSpec))
          continue;
        const auto specification = firstDescendant(nodes, statement, SyntaxKind::VarSpec);
        std::string name;
        bool initialized = false;
        if (specification) {
          for (std::uint32_t token = nodes[*specification].firstToken();
               token < nodes[*specification].tokenEnd(); ++token) {
            const TokenKind token_kind = file.tokens->tokens()[token].kind();
            if (name.empty() && token_kind == TokenKind::Identifier)
              name = tokenSpelling(file, sources_, token);
            if (token_kind == TokenKind::Assign)
              initialized = true;
          }
        }
        const auto local = locals_by_name_.find(name);
        const ExecutableLocal *declaration =
            local == locals_by_name_.end() ? nullptr : body.local(local->second);
        if (!specification || initialized || declaration == nullptr ||
            !simpleValue(declaration->type)) {
          issue("executable HIR only supports one zero-initialized representable declaration in " +
                record.name);
          continue;
        }
        ExecutableExpression zero;
        zero.kind = ExecutableExpressionKind::Zero;
        zero.type = declaration->type;
        zero.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        ExecutableStatement assignment;
        assignment.kind = ExecutableStatementKind::Assign;
        assignment.source = zero.source;
        assignment.local = declaration->id;
        assignment.expression = addExpression(body, std::move(zero));
        appendStatement(body, current_block, std::move(assignment));
        continue;
      }
      if (kind == SyntaxKind::IfStmt) {
        std::optional<std::uint32_t> initializer;
        std::optional<std::uint32_t> direct_condition;
        for (const std::uint32_t child : children(nodes, statement)) {
          if (nodes[child].kind() == SyntaxKind::ShortVarDeclStmt ||
              nodes[child].kind() == SyntaxKind::AssignmentStmt)
            initializer = child;
          else if (nodes[child].kind() == SyntaxKind::Expression)
            direct_condition = child;
        }
        if (initializer && !lowerSimpleStatement(record, body, *initializer, current_block))
          return std::nullopt;
        const auto condition_list =
            initializer ? std::optional<std::uint32_t>{}
                        : firstDescendant(nodes, statement, SyntaxKind::ExpressionList);
        const auto condition = direct_condition ? direct_condition
                               : condition_list ? expressionInList(nodes, *condition_list)
                                                : std::nullopt;
        const sema::Operand *checked =
            condition ? model_.expression(file.tokens->file(), *condition) : nullptr;
        std::vector<std::uint32_t> nested_blocks;
        for (const std::uint32_t child : children(nodes, statement)) {
          if (nodes[child].kind() == SyntaxKind::BlockStmt)
            nested_blocks.push_back(child);
        }
        if (nested_blocks.empty() || nested_blocks.size() > 2U) {
          issue("executable HIR if has an unsupported body/else shape in " + record.name);
          continue;
        }
        if (checked != nullptr && checked->constant.kind == sema::ConstantKind::Bool) {
          if (!checked->constant.boolean && nested_blocks.size() == 1U)
            continue;
          const std::uint32_t selected = nested_blocks[checked->constant.boolean ? 0U : 1U];
          const auto exit = lowerStatements(record, body, selected, current_block);
          if (!exit)
            return std::nullopt;
          current_block = *exit;
          continue;
        }
        ExpressionResult condition_value =
            condition ? lowerNode(record, body, *condition) : ExpressionResult{};
        if (!condition_value.id.isValid() ||
            condition_value.type.shape != ExecutableTypeShape::Bool) {
          issue("executable HIR dynamic if requires one checked bool condition in " + record.name);
          continue;
        }
        const ExecutableBlockID true_block = addBlock(body);
        const ExecutableBlockID false_block = addBlock(body);
        ExecutableStatement branch;
        branch.kind = ExecutableStatementKind::Branch;
        branch.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        branch.expression = condition_value.id;
        branch.true_target = true_block;
        branch.false_target = false_block;
        appendStatement(body, current_block, std::move(branch));
        const auto true_exit = lowerStatements(record, body, nested_blocks.front(), true_block);
        if (nested_blocks.size() == 1U) {
          if (true_exit) {
            ExecutableStatement jump;
            jump.kind = ExecutableStatementKind::Goto;
            jump.source = sourceFor(nodeSpan(file, nested_blocks.front(), sources_), body.source);
            jump.target = false_block;
            appendStatement(body, *true_exit, std::move(jump));
          }
          current_block = false_block;
          continue;
        }
        const auto false_exit = lowerStatements(record, body, nested_blocks.back(), false_block);
        if (!true_exit && !false_exit)
          return std::nullopt;
        const ExecutableBlockID merge_block = addBlock(body);
        if (true_exit) {
          ExecutableStatement jump;
          jump.kind = ExecutableStatementKind::Goto;
          jump.source = sourceFor(nodeSpan(file, nested_blocks.front(), sources_), body.source);
          jump.target = merge_block;
          appendStatement(body, *true_exit, std::move(jump));
        }
        if (false_exit) {
          ExecutableStatement jump;
          jump.kind = ExecutableStatementKind::Goto;
          jump.source = sourceFor(nodeSpan(file, nested_blocks.back(), sources_), body.source);
          jump.target = merge_block;
          appendStatement(body, *false_exit, std::move(jump));
        }
        current_block = merge_block;
        continue;
      }
      if (kind == SyntaxKind::ForStmt) {
        std::vector<std::uint32_t> clause_statements;
        std::optional<std::uint32_t> loop_block;
        std::optional<std::uint32_t> direct_condition;
        for (const std::uint32_t child : children(nodes, statement)) {
          if (nodes[child].kind() == SyntaxKind::BlockStmt)
            loop_block = child;
          else if (nodes[child].kind() == SyntaxKind::Expression)
            direct_condition = child;
          else if (nodes[child].kind() == SyntaxKind::AssignmentStmt ||
                   nodes[child].kind() == SyntaxKind::ShortVarDeclStmt ||
                   nodes[child].kind() == SyntaxKind::IncDecStmt ||
                   nodes[child].kind() == SyntaxKind::ExprStmt)
            clause_statements.push_back(child);
        }
        if (loop_block && clause_statements.size() == 1U) {
          const auto range_clause =
              firstDescendant(nodes, clause_statements.front(), SyntaxKind::RangeClause);
          if (range_clause) {
            const auto range_exit =
                lowerRangeStatement(record, body, statement, clause_statements.front(),
                                    *range_clause, *loop_block, current_block);
            if (!range_exit)
              return std::nullopt;
            current_block = *range_exit;
            continue;
          }
        }
        bool has_unlabeled_break = false;
        if (loop_block) {
          for (std::uint32_t candidate = *loop_block + 1U; candidate < nodes.size(); ++candidate) {
            if (!descendantOf(nodes, candidate, *loop_block)) {
              if (nodes[candidate].firstToken() >= nodes[*loop_block].tokenEnd())
                break;
              continue;
            }
            bool nested_loop = false;
            for (std::uint32_t parent = nodes[candidate].parentIndex();
                 parent != *loop_block && parent < nodes.size();
                 parent = nodes[parent].parentIndex()) {
              if (nodes[parent].kind() == SyntaxKind::ForStmt) {
                nested_loop = true;
                break;
              }
            }
            if (!nested_loop && nodes[candidate].kind() == SyntaxKind::BranchStmt &&
                file.tokens->tokens()[nodes[candidate].firstToken()].kind() ==
                    TokenKind::KeywordBreak &&
                nodes[candidate].tokenEnd() == nodes[candidate].firstToken() + 1U) {
              has_unlabeled_break = true;
              break;
            }
          }
        }
        if (loop_block && clause_statements.empty() && has_unlabeled_break) {
          const ExecutableBlockID body_block = addBlock(body);
          const ExecutableBlockID exit_block = addBlock(body);
          ExecutableStatement enter;
          enter.kind = ExecutableStatementKind::Goto;
          enter.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
          enter.target = body_block;
          appendStatement(body, current_block, std::move(enter));
          break_targets_.push_back(exit_block);
          continue_targets_.push_back(body_block);
          const auto loop_exit = lowerStatements(record, body, *loop_block, body_block);
          continue_targets_.pop_back();
          break_targets_.pop_back();
          if (loop_exit) {
            ExecutableStatement repeat;
            repeat.kind = ExecutableStatementKind::Goto;
            repeat.source = sourceFor(nodeSpan(file, *loop_block, sources_), body.source);
            repeat.target = body_block;
            appendStatement(body, *loop_exit, std::move(repeat));
          }
          current_block = exit_block;
          continue;
        }
        if (loop_block && clause_statements.size() == 1U &&
            nodes[clause_statements.front()].kind() == SyntaxKind::ExprStmt) {
          const auto condition_list = firstDescendant(nodes, statement, SyntaxKind::ExpressionList);
          const auto condition =
              condition_list ? expressionInList(nodes, *condition_list) : std::nullopt;
          ExpressionResult condition_value =
              condition ? lowerNode(record, body, *condition) : ExpressionResult{};
          if (!condition_value.id.isValid() ||
              condition_value.type.shape != ExecutableTypeShape::Bool) {
            issue("executable HIR condition-only for loop requires one checked bool in " +
                  record.name);
            continue;
          }
          const ExecutableBlockID header_block = addBlock(body);
          const ExecutableBlockID body_block = addBlock(body);
          const ExecutableBlockID exit_block = addBlock(body);
          ExecutableStatement enter;
          enter.kind = ExecutableStatementKind::Goto;
          enter.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
          enter.target = header_block;
          appendStatement(body, current_block, std::move(enter));
          ExecutableStatement branch;
          branch.kind = ExecutableStatementKind::Branch;
          branch.source = sourceFor(nodeSpan(file, *condition, sources_), body.source);
          branch.expression = condition_value.id;
          branch.true_target = body_block;
          branch.false_target = exit_block;
          appendStatement(body, header_block, std::move(branch));
          break_targets_.push_back(exit_block);
          continue_targets_.push_back(header_block);
          const auto loop_exit = lowerStatements(record, body, *loop_block, body_block);
          continue_targets_.pop_back();
          break_targets_.pop_back();
          if (loop_exit) {
            ExecutableStatement repeat;
            repeat.kind = ExecutableStatementKind::Goto;
            repeat.source = sourceFor(nodeSpan(file, *loop_block, sources_), body.source);
            repeat.target = header_block;
            appendStatement(body, *loop_exit, std::move(repeat));
          }
          current_block = exit_block;
          continue;
        }
        const bool supported_init =
            clause_statements.size() == 2U &&
            (nodes[clause_statements.front()].kind() == SyntaxKind::ShortVarDeclStmt ||
             nodes[clause_statements.front()].kind() == SyntaxKind::AssignmentStmt ||
             nodes[clause_statements.front()].kind() == SyntaxKind::IncDecStmt ||
             nodes[clause_statements.front()].kind() == SyntaxKind::ExprStmt);
        const bool supported_post =
            clause_statements.size() == 2U &&
            (nodes[clause_statements.back()].kind() == SyntaxKind::AssignmentStmt ||
             nodes[clause_statements.back()].kind() == SyntaxKind::IncDecStmt ||
             nodes[clause_statements.back()].kind() == SyntaxKind::ExprStmt);
        if (!loop_block || !supported_init || !supported_post ||
            !lowerSimpleStatement(record, body, clause_statements.front(), current_block)) {
          issue("executable HIR only supports checked three-clause for loops in " + record.name);
          continue;
        }
        ExpressionResult condition;
        if (direct_condition) {
          condition = lowerNode(record, body, *direct_condition);
          if (!condition.id.isValid() || condition.type.shape != ExecutableTypeShape::Bool) {
            issue("executable HIR three-clause for condition is not a checked bool in " +
                  record.name);
            continue;
          }
        }
        const ExecutableBlockID header_block = addBlock(body);
        const ExecutableBlockID body_block = addBlock(body);
        const ExecutableBlockID post_block = addBlock(body);
        const ExecutableBlockID exit_block = addBlock(body);
        ExecutableStatement enter;
        enter.kind = ExecutableStatementKind::Goto;
        enter.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        enter.target = header_block;
        appendStatement(body, current_block, std::move(enter));
        ExecutableStatement test;
        test.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        if (condition.id.isValid()) {
          test.kind = ExecutableStatementKind::Branch;
          test.expression = condition.id;
          test.true_target = body_block;
          test.false_target = exit_block;
        } else {
          test.kind = ExecutableStatementKind::Goto;
          test.target = body_block;
        }
        appendStatement(body, header_block, std::move(test));
        break_targets_.push_back(exit_block);
        continue_targets_.push_back(post_block);
        const auto loop_exit = lowerStatements(record, body, *loop_block, body_block);
        continue_targets_.pop_back();
        break_targets_.pop_back();
        if (loop_exit) {
          ExecutableStatement next;
          next.kind = ExecutableStatementKind::Goto;
          next.source = sourceFor(nodeSpan(file, *loop_block, sources_), body.source);
          next.target = post_block;
          appendStatement(body, *loop_exit, std::move(next));
        }
        if (!lowerSimpleStatement(record, body, clause_statements.back(), post_block))
          return std::nullopt;
        ExecutableStatement repeat;
        repeat.kind = ExecutableStatementKind::Goto;
        repeat.source = sourceFor(nodeSpan(file, clause_statements.back(), sources_), body.source);
        repeat.target = header_block;
        appendStatement(body, post_block, std::move(repeat));
        if (!condition.id.isValid() && !has_unlabeled_break) {
          ExecutableStatement unreachable;
          unreachable.kind = ExecutableStatementKind::Unreachable;
          unreachable.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
          appendStatement(body, exit_block, std::move(unreachable));
          return std::nullopt;
        }
        current_block = exit_block;
        continue;
      }
      if (kind == SyntaxKind::SelectStmt) {
        std::vector<std::uint32_t> clauses;
        for (const std::uint32_t child : children(nodes, statement)) {
          if (nodes[child].kind() == SyntaxKind::CommClause)
            clauses.push_back(child);
        }
        if (clauses.size() > 65536U) {
          issue("executable HIR select exceeds the Channel ABI v1 case limit in " + record.name);
          return std::nullopt;
        }

        ExecutableStatement lowered_select;
        lowered_select.kind = ExecutableStatementKind::ChannelSelect;
        lowered_select.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        lowered_select.call_result_types = {
            executableType(model_.typeContext().basic(sema::BasicKind::Uint64),
                           model_.typeContext()),
            executableType(model_.typeContext().basic(sema::BasicKind::Int), model_.typeContext()),
        };

        // An empty select has no normal successor.  It is still a valid Go
        // construct and the Runtime provider owns its permanent park.
        const ExecutableBlockID exit_block = clauses.empty() ? ExecutableBlockID{} : addBlock(body);
        bool exit_reachable = false;
        std::size_t synthetic_ordinal = 0;
        const auto syntheticLocal = [&](ExecutableType type, std::string_view role,
                                        SourceInfoID source) {
          ExecutableLocal local;
          local.id = ExecutableLocalID(static_cast<std::uint32_t>(body.locals.size() + 1U));
          local.name = "$select." + std::to_string(statement) + "." +
                       std::to_string(synthetic_ordinal++) + "." + std::string(role);
          local.type = type;
          local.source = source;
          body.locals.push_back(local);
          ExecutableExpression expression;
          expression.kind = ExecutableExpressionKind::Local;
          expression.type = type;
          expression.source = source;
          expression.local = local.id;
          return ExpressionResult{addExpression(body, std::move(expression)), type, {}};
        };
        const auto isBlank = [&](std::uint32_t expression_node) {
          const auto identifier =
              firstDescendant(nodes, expression_node, SyntaxKind::IdentifierExpr);
          return identifier &&
                 tokenSpelling(file, sources_, nodes[*identifier].firstToken()) == "_";
        };
        const auto appendSelectedAssignment =
            [&](std::uint32_t header, SyntaxKind header_kind, std::uint32_t destination_node,
                ExpressionResult value, ExecutableBlockID case_block) {
              if (isBlank(destination_node))
                return true;
              ExpressionResult destination =
                  lowerAssignmentTarget(record, body, header, header_kind, destination_node);
              ExecutableStatement assignment;
              assignment.kind = ExecutableStatementKind::Assign;
              assignment.source =
                  sourceFor(nodeSpan(file, destination_node, sources_), lowered_select.source);
              assignment.expression = value.id;
              if (!destination.id.isValid() ||
                  destination.type.semantic_type != value.type.semantic_type ||
                  !setAssignmentDestination(body, destination, assignment)) {
                issue("executable HIR select receive destination does not exactly match its "
                      "channel result in " +
                      record.name);
                return false;
              }
              appendStatement(body, case_block, std::move(assignment));
              return true;
            };

        bool valid_select = true;
        for (const std::uint32_t clause : clauses) {
          std::uint32_t colon = nodes[clause].tokenEnd();
          for (std::uint32_t token = nodes[clause].firstToken(); token < nodes[clause].tokenEnd();
               ++token) {
            if (file.tokens->tokens()[token].kind() == TokenKind::Colon) {
              colon = token;
              break;
            }
          }
          const bool default_clause =
              file.tokens->tokens()[nodes[clause].firstToken()].kind() == TokenKind::KeywordDefault;
          std::optional<std::uint32_t> header;
          if (!default_clause) {
            for (const std::uint32_t child : children(nodes, clause)) {
              const SyntaxKind child_kind = nodes[child].kind();
              if (nodes[child].firstToken() < colon &&
                  (child_kind == SyntaxKind::SendStmt || child_kind == SyntaxKind::AssignmentStmt ||
                   child_kind == SyntaxKind::ShortVarDeclStmt ||
                   child_kind == SyntaxKind::ExprStmt)) {
                header = child;
                break;
              }
            }
          }
          if ((!default_clause && !header) ||
              (default_clause && lowered_select.select_has_default)) {
            issue("executable HIR select has an invalid or duplicate communication clause in " +
                  record.name);
            valid_select = false;
            break;
          }

          const ExecutableBlockID case_block = addBlock(body);
          if (default_clause) {
            lowered_select.select_has_default = true;
            lowered_select.select_default_target = case_block;
          } else {
            const SyntaxKind header_kind = nodes[*header].kind();
            ExecutableSelectCase select_case;
            select_case.target = case_block;
            if (header_kind == SyntaxKind::SendStmt) {
              const auto left = associatedLeft(nodes, *header);
              const auto channel_node = left ? expressionInList(nodes, *left) : std::nullopt;
              std::optional<std::uint32_t> value_node;
              for (const std::uint32_t child : children(nodes, *header)) {
                if (nodes[child].kind() == SyntaxKind::Expression) {
                  value_node = child;
                  break;
                }
              }
              ExpressionResult channel =
                  channel_node ? lowerNode(record, body, *channel_node) : ExpressionResult{};
              ExpressionResult value =
                  value_node ? lowerNode(record, body, *value_node) : ExpressionResult{};
              const sema::SemanticType *semantic =
                  !channel.id.isValid() ? nullptr
                                        : model_.typeContext().type(model_.typeContext().underlying(
                                              channel.type.semantic_type));
              if (semantic == nullptr || semantic->kind != sema::TypeKind::Channel ||
                  !value.id.isValid()) {
                issue("executable HIR select send requires a checked channel and value in " +
                      record.name);
                valid_select = false;
                break;
              }
              const ExecutableType element =
                  executableType(semantic->element, model_.typeContext());
              if (value.type.semantic_type != semantic->element) {
                if (element.shape != ExecutableTypeShape::Int ||
                    value.type.shape != ExecutableTypeShape::Int) {
                  issue("executable HIR select send value does not match its channel in " +
                        record.name);
                  valid_select = false;
                  break;
                }
                ExecutableExpression converted;
                converted.kind = ExecutableExpressionKind::Convert;
                converted.type = element;
                converted.source = lowered_select.source;
                converted.operands = {value.id};
                value = {addExpression(body, std::move(converted)), element, {}};
              }
              select_case.operation = ExecutableSelectCaseOperation::Send;
              select_case.channel = channel.id;
              select_case.send_value = value.id;
            } else {
              const auto right_list =
                  header_kind == SyntaxKind::ExprStmt
                      ? associatedLeft(nodes, *header)
                      : firstDescendant(nodes, *header, SyntaxKind::ExpressionList);
              const auto receive_node =
                  right_list ? expressionInList(nodes, *right_list) : std::nullopt;
              ExpressionResult receive =
                  receive_node ? lowerNode(record, body, *receive_node) : ExpressionResult{};
              const ExecutableExpression *receive_expression = body.expression(receive.id);
              if (receive_expression == nullptr ||
                  receive_expression->kind != ExecutableExpressionKind::ChannelReceive ||
                  receive_expression->operands.size() != 1U ||
                  !simpleValue(receive_expression->type)) {
                issue("executable HIR select receive requires one checked channel receive in " +
                      record.name);
                valid_select = false;
                break;
              }
              const ExecutableExpression *channel_expression =
                  body.expression(receive_expression->operands.front());
              if (channel_expression == nullptr ||
                  channel_expression->type.shape != ExecutableTypeShape::Pointer) {
                issue("executable HIR select receive has no representable channel in " +
                      record.name);
                valid_select = false;
                break;
              }
              // addExpression may reallocate body.expressions, so retain values
              // rather than pointers before creating the two receive slots.
              const ExecutableExpressionID receive_channel = receive_expression->operands.front();
              const ExecutableType receive_type = receive_expression->type;
              const ExecutableType boolean_type = executableType(
                  model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
              const SourceInfoID clause_source =
                  sourceFor(nodeSpan(file, clause, sources_), lowered_select.source);
              ExpressionResult received_value =
                  syntheticLocal(receive_type, "receive.value", clause_source);
              ExpressionResult received_ok =
                  syntheticLocal(boolean_type, "receive.ok", clause_source);
              select_case.operation = ExecutableSelectCaseOperation::Receive;
              select_case.channel = receive_channel;
              select_case.receive_value = received_value.id;
              select_case.receive_ok = received_ok.id;

              if (header_kind == SyntaxKind::AssignmentStmt ||
                  header_kind == SyntaxKind::ShortVarDeclStmt) {
                const auto left = associatedLeft(nodes, *header);
                const std::vector<std::uint32_t> destinations =
                    left ? expressionsInList(nodes, *left) : std::vector<std::uint32_t>{};
                if (destinations.empty() || destinations.size() > 2U ||
                    !appendSelectedAssignment(*header, header_kind, destinations.front(),
                                              received_value, case_block) ||
                    (destinations.size() == 2U &&
                     !appendSelectedAssignment(*header, header_kind, destinations.back(),
                                               received_ok, case_block))) {
                  valid_select = false;
                  break;
                }
              }
            }
            lowered_select.select_cases.push_back(std::move(select_case));
          }

          if (header)
            ignored_statement_nodes_.insert(*header);
          break_targets_.push_back(exit_block);
          const std::size_t body_statement_begin = body.statements.size();
          const auto clause_exit = lowerStatements(record, body, clause, case_block);
          break_targets_.pop_back();
          if (header)
            ignored_statement_nodes_.erase(*header);
          if (clause_exit) {
            ExecutableStatement leave;
            leave.kind = ExecutableStatementKind::Goto;
            leave.source = sourceFor(nodeSpan(file, clause, sources_), lowered_select.source);
            leave.target = exit_block;
            appendStatement(body, *clause_exit, std::move(leave));
            exit_reachable = true;
          } else {
            exit_reachable =
                exit_reachable ||
                std::any_of(body.statements.begin() +
                                static_cast<std::ptrdiff_t>(body_statement_begin),
                            body.statements.end(), [&](const ExecutableStatement &candidate) {
                              return candidate.kind == ExecutableStatementKind::Goto &&
                                     candidate.target == exit_block;
                            });
          }
        }
        if (!valid_select)
          return std::nullopt;
        appendStatement(body, current_block, std::move(lowered_select));
        if (clauses.empty())
          return std::nullopt;
        if (!exit_reachable) {
          ExecutableStatement unreachable;
          unreachable.kind = ExecutableStatementKind::Unreachable;
          unreachable.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
          appendStatement(body, exit_block, std::move(unreachable));
          return std::nullopt;
        }
        current_block = exit_block;
        continue;
      }
      if (kind == SyntaxKind::SwitchStmt) {
        bool header_semicolon = false;
        for (std::uint32_t token = nodes[statement].firstToken();
             token < nodes[statement].tokenEnd(); ++token) {
          if (file.tokens->tokens()[token].kind() == TokenKind::LeftBrace)
            break;
          header_semicolon =
              header_semicolon || file.tokens->tokens()[token].kind() == TokenKind::Semicolon;
        }
        std::optional<std::uint32_t> initializer;
        std::optional<std::uint32_t> tag_expression;
        std::vector<std::uint32_t> clauses;
        for (const std::uint32_t child : children(nodes, statement)) {
          if (header_semicolon && !initializer &&
              (nodes[child].kind() == SyntaxKind::ShortVarDeclStmt ||
               nodes[child].kind() == SyntaxKind::AssignmentStmt ||
               nodes[child].kind() == SyntaxKind::IncDecStmt ||
               nodes[child].kind() == SyntaxKind::ExprStmt))
            initializer = child;
          if (nodes[child].kind() == SyntaxKind::CaseClause)
            clauses.push_back(child);
        }
        for (const std::uint32_t child : children(nodes, statement)) {
          if (!tag_expression && nodes[child].kind() == SyntaxKind::ExpressionList &&
              (!initializer || nodes[child].firstToken() >= nodes[*initializer].tokenEnd()))
            tag_expression = expressionInList(nodes, child);
        }
        if (initializer && !lowerSimpleStatement(record, body, *initializer, current_block))
          return std::nullopt;
        ExpressionResult tag =
            tag_expression ? lowerNode(record, body, *tag_expression) : ExpressionResult{};
        const auto clauseValues = [&](std::uint32_t clause) {
          std::uint32_t header_end = nodes[clause].tokenEnd();
          for (std::uint32_t token = nodes[clause].firstToken(); token < nodes[clause].tokenEnd();
               ++token) {
            if (file.tokens->tokens()[token].kind() == TokenKind::Colon) {
              header_end = token;
              break;
            }
          }
          for (const std::uint32_t child : children(nodes, clause)) {
            if (nodes[child].kind() == SyntaxKind::ExpressionList &&
                nodes[child].firstToken() < header_end)
              return std::optional<std::uint32_t>{child};
          }
          return std::optional<std::uint32_t>{};
        };
        if (!tag_expression) {
          struct BooleanClause final {
            std::uint32_t node = 0;
            std::vector<std::uint32_t> values;
          };
          std::vector<BooleanClause> boolean_clauses;
          std::optional<std::uint32_t> default_clause;
          std::size_t total_values = 0;
          bool valid_boolean_switch = true;
          for (const std::uint32_t clause : clauses) {
            const std::optional<std::uint32_t> values = clauseValues(clause);
            if (!values) {
              if (default_clause) {
                valid_boolean_switch = false;
                break;
              }
              default_clause = clause;
              continue;
            }
            BooleanClause lowered_clause;
            lowered_clause.node = clause;
            for (const std::uint32_t value_expression : children(nodes, *values)) {
              if (nodes[value_expression].kind() != SyntaxKind::Expression)
                continue;
              const sema::Operand *checked =
                  model_.expression(file.tokens->file(), value_expression);
              const ExecutableType condition_type =
                  checked == nullptr ? ExecutableType{}
                                     : executableType(checked->type, model_.typeContext());
              if (condition_type.shape != ExecutableTypeShape::Bool) {
                valid_boolean_switch = false;
                break;
              }
              lowered_clause.values.push_back(value_expression);
            }
            if (!valid_boolean_switch || lowered_clause.values.empty())
              break;
            total_values += lowered_clause.values.size();
            boolean_clauses.push_back(std::move(lowered_clause));
          }
          if (!valid_boolean_switch || boolean_clauses.empty() || total_values > 1024U) {
            issue("executable HIR only supports bounded checked boolean switch cases in " +
                  record.name);
            continue;
          }

          const ExecutableBlockID exit_block = addBlock(body);
          ExecutableBlockID test_block = current_block;
          bool exit_reachable = !default_clause.has_value();
          const auto clauseEndsInReturn = [&](std::uint32_t clause) {
            SyntaxKind last = SyntaxKind::Error;
            for (const std::uint32_t child : children(nodes, clause)) {
              if (nodes[child].kind() != SyntaxKind::ExpressionList)
                last = nodes[child].kind();
            }
            return last == SyntaxKind::ReturnStmt;
          };
          const auto lower_clause = [&](std::uint32_t clause, ExecutableBlockID entry) {
            break_targets_.push_back(exit_block);
            const auto clause_exit = lowerStatements(record, body, clause, entry);
            break_targets_.pop_back();
            if (clause_exit) {
              ExecutableStatement leave;
              leave.kind = ExecutableStatementKind::Goto;
              leave.source = sourceFor(nodeSpan(file, clause, sources_), body.source);
              leave.target = exit_block;
              appendStatement(body, *clause_exit, std::move(leave));
              exit_reachable = true;
            } else if (!clauseEndsInReturn(clause)) {
              exit_reachable = true;
            }
          };

          for (const BooleanClause &clause : boolean_clauses) {
            const ExecutableBlockID case_block = addBlock(body);
            for (const std::uint32_t value_expression : clause.values) {
              ExpressionResult condition = lowerNode(record, body, value_expression);
              if (!condition.id.isValid() || condition.type.shape != ExecutableTypeShape::Bool) {
                issue("executable HIR boolean switch condition is not representable in " +
                      record.name);
                return std::nullopt;
              }
              const ExecutableBlockID next_test = addBlock(body);
              ExecutableStatement branch;
              branch.kind = ExecutableStatementKind::Branch;
              branch.source = sourceFor(nodeSpan(file, value_expression, sources_), body.source);
              branch.expression = condition.id;
              branch.true_target = case_block;
              branch.false_target = next_test;
              appendStatement(body, test_block, std::move(branch));
              test_block = next_test;
            }
            lower_clause(clause.node, case_block);
          }
          if (default_clause) {
            lower_clause(*default_clause, test_block);
          } else {
            ExecutableStatement leave;
            leave.kind = ExecutableStatementKind::Goto;
            leave.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
            leave.target = exit_block;
            appendStatement(body, test_block, std::move(leave));
          }
          if (!exit_reachable) {
            ExecutableStatement unreachable;
            unreachable.kind = ExecutableStatementKind::Unreachable;
            unreachable.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
            appendStatement(body, exit_block, std::move(unreachable));
            return std::nullopt;
          }
          current_block = exit_block;
          continue;
        }
        if (tag.id.isValid() && tag.type.shape == ExecutableTypeShape::Int) {
          struct IntegerClause final {
            std::uint32_t node = 0;
            std::vector<std::int64_t> values;
          };
          std::vector<IntegerClause> integer_clauses;
          std::optional<std::uint32_t> default_clause;
          std::size_t total_values = 0;
          bool valid_integer_switch = true;
          for (const std::uint32_t clause : clauses) {
            const std::optional<std::uint32_t> values = clauseValues(clause);
            if (!values) {
              if (default_clause) {
                valid_integer_switch = false;
                break;
              }
              default_clause = clause;
              continue;
            }
            IntegerClause lowered_clause;
            lowered_clause.node = clause;
            for (const std::uint32_t value_expression : children(nodes, *values)) {
              if (nodes[value_expression].kind() != SyntaxKind::Expression)
                continue;
              const sema::Operand *checked =
                  model_.expression(file.tokens->file(), value_expression);
              const auto value =
                  checked == nullptr ? std::nullopt : integerConstant(checked->constant);
              if (!value) {
                valid_integer_switch = false;
                break;
              }
              lowered_clause.values.push_back(*value);
            }
            if (!valid_integer_switch || lowered_clause.values.empty())
              break;
            total_values += lowered_clause.values.size();
            integer_clauses.push_back(std::move(lowered_clause));
          }
          if (!valid_integer_switch || integer_clauses.empty() || total_values > 1024U) {
            issue("executable HIR only supports bounded constant integer switch cases in " +
                  record.name);
            continue;
          }

          const ExecutableType boolean_type = executableType(
              model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
          const ExecutableBlockID exit_block = addBlock(body);
          ExecutableBlockID test_block = current_block;
          bool exit_reachable = !default_clause.has_value();
          const auto clauseEndsInReturn = [&](std::uint32_t clause) {
            SyntaxKind last = SyntaxKind::Error;
            for (const std::uint32_t child : children(nodes, clause)) {
              if (nodes[child].kind() != SyntaxKind::ExpressionList)
                last = nodes[child].kind();
            }
            return last == SyntaxKind::ReturnStmt;
          };
          const auto lower_clause = [&](std::uint32_t clause, ExecutableBlockID entry) {
            break_targets_.push_back(exit_block);
            const auto clause_exit = lowerStatements(record, body, clause, entry);
            break_targets_.pop_back();
            if (clause_exit) {
              ExecutableStatement leave;
              leave.kind = ExecutableStatementKind::Goto;
              leave.source = sourceFor(nodeSpan(file, clause, sources_), body.source);
              leave.target = exit_block;
              appendStatement(body, *clause_exit, std::move(leave));
              exit_reachable = true;
            } else if (!clauseEndsInReturn(clause)) {
              exit_reachable = true;
            }
          };

          for (const IntegerClause &clause : integer_clauses) {
            const ExecutableBlockID case_block = addBlock(body);
            const ExecutableBlockID next_test = addBlock(body);
            ExecutableExpressionID matches;
            for (const std::int64_t value : clause.values) {
              ExecutableExpression constant;
              constant.kind = ExecutableExpressionKind::Integer;
              constant.type = tag.type;
              constant.source = sourceFor(nodeSpan(file, clause.node, sources_), body.source);
              constant.integer = value;
              ExecutableExpression equal;
              equal.kind = ExecutableExpressionKind::Binary;
              equal.type = boolean_type;
              equal.source = constant.source;
              equal.operation = TokenKind::EqualEqual;
              equal.operands = {tag.id, addExpression(body, std::move(constant))};
              const ExecutableExpressionID comparison = addExpression(body, std::move(equal));
              if (!matches.isValid()) {
                matches = comparison;
              } else {
                ExecutableExpression either;
                either.kind = ExecutableExpressionKind::Binary;
                either.type = boolean_type;
                either.source = sourceFor(nodeSpan(file, clause.node, sources_), body.source);
                either.operation = TokenKind::OrOr;
                either.operands = {matches, comparison};
                matches = addExpression(body, std::move(either));
              }
            }
            ExecutableStatement branch;
            branch.kind = ExecutableStatementKind::Branch;
            branch.source = sourceFor(nodeSpan(file, clause.node, sources_), body.source);
            branch.expression = matches;
            branch.true_target = case_block;
            branch.false_target = next_test;
            appendStatement(body, test_block, std::move(branch));
            lower_clause(clause.node, case_block);
            test_block = next_test;
          }
          if (default_clause) {
            lower_clause(*default_clause, test_block);
          } else {
            ExecutableStatement leave;
            leave.kind = ExecutableStatementKind::Goto;
            leave.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
            leave.target = exit_block;
            appendStatement(body, test_block, std::move(leave));
          }
          if (!exit_reachable) {
            ExecutableStatement unreachable;
            unreachable.kind = ExecutableStatementKind::Unreachable;
            unreachable.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
            appendStatement(body, exit_block, std::move(unreachable));
            return std::nullopt;
          }
          current_block = exit_block;
          continue;
        }
        if (tag.id.isValid() && tag.type.shape == ExecutableTypeShape::String) {
          struct StringClause final {
            std::uint32_t node = 0;
            std::vector<std::string> values;
          };
          std::vector<StringClause> string_clauses;
          std::optional<std::uint32_t> default_clause;
          std::size_t total_values = 0;
          std::size_t total_bytes = 0;
          bool valid_string_switch = true;
          for (const std::uint32_t clause : clauses) {
            const std::optional<std::uint32_t> values = clauseValues(clause);
            if (!values) {
              if (default_clause) {
                valid_string_switch = false;
                break;
              }
              default_clause = clause;
              continue;
            }
            StringClause lowered_clause;
            lowered_clause.node = clause;
            for (const std::uint32_t value_expression : children(nodes, *values)) {
              if (nodes[value_expression].kind() != SyntaxKind::Expression)
                continue;
              const sema::Operand *checked =
                  model_.expression(file.tokens->file(), value_expression);
              if (checked == nullptr || checked->constant.kind != sema::ConstantKind::String) {
                valid_string_switch = false;
                break;
              }
              total_bytes += checked->constant.text.size();
              lowered_clause.values.push_back(checked->constant.text);
            }
            if (!valid_string_switch || lowered_clause.values.empty())
              break;
            total_values += lowered_clause.values.size();
            string_clauses.push_back(std::move(lowered_clause));
          }
          if (!valid_string_switch || string_clauses.empty() || total_values > 1024U ||
              total_bytes > 1024U * 1024U) {
            issue("executable HIR only supports bounded constant string switch cases in " +
                  record.name);
            continue;
          }

          const ExecutableType boolean_type = executableType(
              model_.typeContext().basic(sema::BasicKind::Bool), model_.typeContext());
          const ExecutableBlockID exit_block = addBlock(body);
          ExecutableBlockID test_block = current_block;
          bool exit_reachable = !default_clause.has_value();
          const auto clauseEndsInReturn = [&](std::uint32_t clause) {
            SyntaxKind last = SyntaxKind::Error;
            for (const std::uint32_t child : children(nodes, clause)) {
              if (nodes[child].kind() != SyntaxKind::ExpressionList)
                last = nodes[child].kind();
            }
            return last == SyntaxKind::ReturnStmt;
          };
          const auto lower_clause = [&](std::uint32_t clause, ExecutableBlockID entry) {
            break_targets_.push_back(exit_block);
            const auto clause_exit = lowerStatements(record, body, clause, entry);
            break_targets_.pop_back();
            if (clause_exit) {
              ExecutableStatement leave;
              leave.kind = ExecutableStatementKind::Goto;
              leave.source = sourceFor(nodeSpan(file, clause, sources_), body.source);
              leave.target = exit_block;
              appendStatement(body, *clause_exit, std::move(leave));
              exit_reachable = true;
            } else if (!clauseEndsInReturn(clause)) {
              exit_reachable = true;
            }
          };

          for (const StringClause &clause : string_clauses) {
            const ExecutableBlockID case_block = addBlock(body);
            const ExecutableBlockID next_test = addBlock(body);
            ExecutableExpressionID matches;
            for (const std::string &value : clause.values) {
              ExecutableExpression constant;
              constant.kind = ExecutableExpressionKind::String;
              constant.type = tag.type;
              constant.source = sourceFor(nodeSpan(file, clause.node, sources_), body.source);
              constant.string = value;
              ExecutableExpression equal;
              equal.kind = ExecutableExpressionKind::Binary;
              equal.type = boolean_type;
              equal.source = constant.source;
              equal.operation = TokenKind::EqualEqual;
              equal.operands = {tag.id, addExpression(body, std::move(constant))};
              const ExecutableExpressionID comparison = addExpression(body, std::move(equal));
              if (!matches.isValid()) {
                matches = comparison;
              } else {
                ExecutableExpression either;
                either.kind = ExecutableExpressionKind::Binary;
                either.type = boolean_type;
                either.source = sourceFor(nodeSpan(file, clause.node, sources_), body.source);
                either.operation = TokenKind::OrOr;
                either.operands = {matches, comparison};
                matches = addExpression(body, std::move(either));
              }
            }
            ExecutableStatement branch;
            branch.kind = ExecutableStatementKind::Branch;
            branch.source = sourceFor(nodeSpan(file, clause.node, sources_), body.source);
            branch.expression = matches;
            branch.true_target = case_block;
            branch.false_target = next_test;
            appendStatement(body, test_block, std::move(branch));
            lower_clause(clause.node, case_block);
            test_block = next_test;
          }
          if (default_clause) {
            lower_clause(*default_clause, test_block);
          } else {
            ExecutableStatement leave;
            leave.kind = ExecutableStatementKind::Goto;
            leave.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
            leave.target = exit_block;
            appendStatement(body, test_block, std::move(leave));
          }
          if (!exit_reachable) {
            ExecutableStatement unreachable;
            unreachable.kind = ExecutableStatementKind::Unreachable;
            unreachable.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
            appendStatement(body, exit_block, std::move(unreachable));
            return std::nullopt;
          }
          current_block = exit_block;
          continue;
        }
        std::vector<std::string> cases;
        std::optional<bool> case_result;
        std::optional<bool> default_result;
        std::size_t total_case_bytes = 0;
        bool valid_switch = true;
        for (const std::uint32_t clause : clauses) {
          std::optional<std::uint32_t> values = clauseValues(clause);
          std::optional<std::uint32_t> returned;
          for (const std::uint32_t child : children(nodes, clause)) {
            if (nodes[child].kind() == SyntaxKind::ReturnStmt)
              returned = child;
          }
          const auto returned_list =
              returned ? firstDescendant(nodes, *returned, SyntaxKind::ExpressionList)
                       : std::nullopt;
          const auto returned_expression =
              returned_list ? expressionInList(nodes, *returned_list) : std::nullopt;
          const sema::Operand *returned_value =
              returned_expression ? model_.expression(file.tokens->file(), *returned_expression)
                                  : nullptr;
          if (returned_value == nullptr ||
              returned_value->constant.kind != sema::ConstantKind::Bool) {
            valid_switch = false;
            break;
          }
          const bool result = returned_value->constant.boolean;
          if (!values) {
            if (default_result)
              default_result.reset();
            else
              default_result = result;
            continue;
          }
          if (case_result && *case_result != result) {
            valid_switch = false;
            break;
          }
          case_result = result;
          for (const std::uint32_t value_expression : children(nodes, *values)) {
            if (nodes[value_expression].kind() != SyntaxKind::Expression)
              continue;
            const sema::Operand *value = model_.expression(file.tokens->file(), value_expression);
            if (value == nullptr || value->constant.kind != sema::ConstantKind::String) {
              valid_switch = false;
              break;
            }
            total_case_bytes += value->constant.text.size();
            cases.push_back(value->constant.text);
          }
          if (!valid_switch)
            break;
        }
        if (!tag.id.isValid() || tag.type.shape != ExecutableTypeShape::String || cases.empty() ||
            cases.size() > 1024U || total_case_bytes > 1024U * 1024U || !case_result ||
            !default_result || !valid_switch) {
          issue("executable HIR only supports bounded string switch clauses returning bool in " +
                record.name);
          continue;
        }
        ExecutableExpression switch_value;
        switch_value.kind = ExecutableExpressionKind::StringSwitchBool;
        switch_value.type = {model_.typeContext().basic(sema::BasicKind::Bool),
                             ExecutableTypeShape::Bool};
        switch_value.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
        switch_value.operands = {tag.id};
        switch_value.string_cases = std::move(cases);
        switch_value.string_case_result = *case_result;
        switch_value.string_default_result = *default_result;
        ExecutableStatement lowered;
        lowered.kind = ExecutableStatementKind::Return;
        lowered.source = switch_value.source;
        lowered.expression = addExpression(body, std::move(switch_value));
        appendStatement(body, current_block, std::move(lowered));
        return std::nullopt;
      }
      ExecutableStatement lowered;
      lowered.source = sourceFor(nodeSpan(file, statement, sources_), body.source);
      if (kind == SyntaxKind::ReturnStmt) {
        lowered.kind = ExecutableStatementKind::Return;
        if (const auto list = firstDescendant(nodes, statement, SyntaxKind::ExpressionList)) {
          for (const std::uint32_t expression : expressionsInList(nodes, *list)) {
            ExpressionResult value = lowerNode(record, body, expression);
            if (!value.id.isValid())
              break;
            lowered.expressions.push_back(value.id);
          }
        } else if (!body.results.empty()) {
          for (ExecutableLocalID result_local : body.result_locals) {
            const ExecutableLocal *local = body.local(result_local);
            if (local == nullptr)
              break;
            ExecutableExpression value;
            value.kind = ExecutableExpressionKind::Local;
            value.type = local->type;
            value.source = lowered.source;
            value.local = result_local;
            lowered.expressions.push_back(addExpression(body, std::move(value)));
          }
        }
      } else if (kind == SyntaxKind::ExprStmt || kind == SyntaxKind::SendStmt ||
                 kind == SyntaxKind::AssignmentStmt || kind == SyntaxKind::ShortVarDeclStmt ||
                 kind == SyntaxKind::IncDecStmt) {
        static_cast<void>(lowerSimpleStatement(record, body, statement, current_block));
        continue;
      } else if (kind == SyntaxKind::EmptyStmt) {
        continue;
      } else {
        issue("executable HIR scalar backend does not lower statement " +
              std::string(parse::syntaxKindName(kind)) + " in " + record.name);
        continue;
      }
      if (lowered.kind == ExecutableStatementKind::Return) {
        if (lowered.expressions.size() != body.results.size()) {
          issue("executable HIR return arity does not match checked signature in " + record.name);
          continue;
        }
        bool compatible = true;
        for (std::size_t result = 0; result < body.results.size(); ++result) {
          ExecutableExpression *value =
              lowered.expressions[result].isValid() &&
                      lowered.expressions[result].value() <= body.expressions.size()
                  ? &body.expressions[lowered.expressions[result].value() - 1U]
                  : nullptr;
          if (value != nullptr && value->type.shape == body.results[result].shape &&
              value->type.semantic_type != body.results[result].semantic_type &&
              (value->type.shape == ExecutableTypeShape::Bool ||
               value->type.shape == ExecutableTypeShape::Int ||
               value->type.shape == ExecutableTypeShape::String)) {
            ExecutableExpression converted;
            converted.kind = ExecutableExpressionKind::Convert;
            converted.type = body.results[result];
            converted.source = value->source;
            converted.operands = {lowered.expressions[result]};
            lowered.expressions[result] = addExpression(body, std::move(converted));
            value = &body.expressions[lowered.expressions[result].value() - 1U];
          }
          if (value == nullptr || value->type.shape != body.results[result].shape ||
              (value->type.shape == ExecutableTypeShape::Int &&
               (value->type.integer_bits != body.results[result].integer_bits ||
                value->type.integer_signed != body.results[result].integer_signed))) {
            compatible = false;
            break;
          }
        }
        if (!compatible) {
          std::string detail;
          if (!lowered.expressions.empty() && lowered.expressions.front().isValid() &&
              lowered.expressions.front().value() <= body.expressions.size()) {
            const ExecutableType &actual =
                body.expressions[lowered.expressions.front().value() - 1U].type;
            detail = " (actual=" + std::to_string(static_cast<unsigned>(actual.shape)) + "/" +
                     std::to_string(actual.semantic_type.value()) + "/" +
                     std::to_string(actual.integer_bits) +
                     (actual.integer_signed ? "/signed" : "/unsigned") + ", expected=" +
                     std::to_string(static_cast<unsigned>(body.results.front().shape)) + "/" +
                     std::to_string(body.results.front().semantic_type.value()) + "/" +
                     std::to_string(body.results.front().integer_bits) +
                     (body.results.front().integer_signed ? "/signed" : "/unsigned") + ")";
          }
          issue("executable HIR return type does not match checked signature in " + record.name +
                detail);
          continue;
        }
        if (lowered.expressions.size() == 1U)
          lowered.expression = lowered.expressions.front();
      }
      appendStatement(body, current_block, std::move(lowered));
      if (lowered.kind == ExecutableStatementKind::Return)
        return std::nullopt;
    }
    return current_block;
  }

  void projectFunction(const FunctionRecord &record) {
    const auto nodes = files_[record.file_index].syntax->nodes();
    const auto block = firstDescendant(nodes, record.node_index, SyntaxKind::BlockStmt);
    if (!block) {
      issue("executable HIR function has no body: " + record.name);
      return;
    }
    ExecutableBody body;
    body.id = record.body;
    body.stable_name = record.stable_name;
    body.source_name = sourceName(record.file_index);
    body.result = record.result;
    body.results = record.results;
    body.source = sourceFor(nodeSpan(files_[record.file_index], record.node_index, sources_));
    body.init_function = record.init_function;
    body.user_main = record.user_main;
    locals_by_name_.clear();
    locals_by_object_.clear();
    collectLocals(record, body, *block);
    body.entry = addBlock(body);
    const auto exit = lowerStatements(record, body, *block, body.entry);
    if (exit) {
      if (body.results.empty()) {
        ExecutableStatement returned;
        returned.kind = ExecutableStatementKind::Return;
        returned.source = body.source;
        appendStatement(body, *exit, std::move(returned));
      } else {
        issue("executable HIR non-void function does not end in return: " + record.name);
      }
    }
    package_.executable_bodies.push_back(std::move(body));
  }

  Package &package_;
  const sema::SemanticPackageModel &model_;
  ArrayRef<sema::SemanticFileInput> files_;
  const SourceManager &sources_;
  std::vector<FunctionRecord> functions_;
  std::map<std::string, std::string, std::less<>> function_names_;
  std::map<std::string, ExecutableType, std::less<>> function_results_;
  std::map<std::string, sema::ConstantValue, std::less<>> package_constants_;
  std::map<std::string, PackageGlobalInitializer, std::less<>> package_global_initializers_;
  std::map<std::string, ExecutableGlobalID, std::less<>> package_globals_;
  std::map<std::string, ExecutableLocalID, std::less<>> locals_by_name_;
  std::map<std::uint32_t, ExecutableLocalID> locals_by_object_;
  std::vector<ExecutableBlockID> break_targets_;
  std::vector<ExecutableBlockID> continue_targets_;
  std::set<std::uint32_t> ignored_statement_nodes_;
};

} // namespace

void projectExecutablePackage(Package &package, const sema::PackageSemanticArtifact &artifact,
                              ArrayRef<sema::SemanticFileInput> files,
                              const SourceManager &sources) {
  if (artifact.model() == nullptr) {
    package.executable_issues.push_back("executable HIR requires an owned semantic package model");
    return;
  }
  Projection(package, artifact, files, sources).run();
}

} // namespace lions::hir::typed
