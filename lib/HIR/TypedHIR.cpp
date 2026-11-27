// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/HIR/TypedHIR.h"

#include "lions/HIR/ExecutableHIR.h"

#include "lions/Basic/SourceManager.h"

#include <algorithm>
#include <array>
#include <iomanip>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>

namespace lions::hir::typed {

namespace {

constexpr std::uint64_t kFNVOffset = 1469598103934665603ULL;
constexpr std::uint64_t kFNVPrime = 1099511628211ULL;

void hashBytes(std::uint64_t &hash, std::string_view value) noexcept {
  for (const unsigned char byte : value) {
    hash ^= byte;
    hash *= kFNVPrime;
  }
  hash ^= 0xffU;
  hash *= kFNVPrime;
}

void hashInteger(std::uint64_t &hash, std::uint64_t value) noexcept {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    hash ^= static_cast<unsigned char>(value >> shift);
    hash *= kFNVPrime;
  }
}

void hashExecutableType(std::uint64_t &hash, const ExecutableType &type) noexcept {
  hashInteger(hash, type.semantic_type.value());
  hashInteger(hash, static_cast<std::uint8_t>(type.shape));
  hashInteger(hash, type.managed_reference);
  hashInteger(hash, type.integer_bits);
  hashInteger(hash, type.integer_signed);
  hashInteger(hash, type.element_semantic_type.value());
  hashInteger(hash, static_cast<std::uint8_t>(type.element_shape));
  hashInteger(hash, type.element_integer_bits);
  hashInteger(hash, type.element_integer_signed);
  hashInteger(hash, type.key_semantic_type.value());
  hashInteger(hash, static_cast<std::uint8_t>(type.key_shape));
  hashInteger(hash, type.key_integer_bits);
  hashInteger(hash, type.key_integer_signed);
  hashInteger(hash, type.array_length);
  hashInteger(hash, type.field_semantic_types.size());
  for (std::size_t index = 0; index < type.field_semantic_types.size(); ++index) {
    hashInteger(hash, type.field_semantic_types[index].value());
    hashInteger(hash, static_cast<std::uint8_t>(type.field_shapes[index]));
  }
  if (!type.element_types.empty()) {
    hashInteger(hash, type.element_types.size());
    for (const ExecutableType &element : type.element_types)
      hashExecutableType(hash, element);
  }
  if (!type.field_types.empty()) {
    hashInteger(hash, type.field_types.size());
    for (const ExecutableType &field : type.field_types)
      hashExecutableType(hash, field);
  }
}

void hashExecutableConstant(std::uint64_t &hash, const ExecutableConstant &constant) noexcept {
  hashInteger(hash, static_cast<std::uint8_t>(constant.kind));
  hashExecutableType(hash, constant.type);
  hashInteger(hash, static_cast<std::uint64_t>(constant.integer));
  hashInteger(hash, constant.boolean);
  hashBytes(hash, constant.string);
  hashInteger(hash, constant.elements.size());
  for (const ExecutableConstant &element : constant.elements)
    hashExecutableConstant(hash, element);
}

PackageOwner ownerFor(const sema::PackageQueryKey &key) noexcept {
  std::uint64_t hash = kFNVOffset;
  hashBytes(hash, key.packagePath());
  for (FileID file : key.files()) {
    hashInteger(hash, file.value());
  }
  return PackageOwner(hash == 0 ? 1 : hash);
}

bool isExpression(parse::SyntaxKind kind) noexcept {
  switch (kind) {
  case parse::SyntaxKind::Expression:
  case parse::SyntaxKind::UnaryExpr:
  case parse::SyntaxKind::BinaryExpr:
  case parse::SyntaxKind::IdentifierExpr:
  case parse::SyntaxKind::BasicLiteralExpr:
  case parse::SyntaxKind::ParenExpr:
  case parse::SyntaxKind::SelectorExpr:
  case parse::SyntaxKind::IndexExpr:
  case parse::SyntaxKind::SliceExpr:
  case parse::SyntaxKind::TypeAssertionExpr:
  case parse::SyntaxKind::CallExpr:
  case parse::SyntaxKind::CompositeLiteralExpr:
  case parse::SyntaxKind::FunctionLiteralExpr:
  case parse::SyntaxKind::KeyValueExpr:
  case parse::SyntaxKind::ExpressionList:
    return true;
  default:
    return false;
  }
}

bool isDeclaration(parse::SyntaxKind kind) noexcept {
  switch (kind) {
  case parse::SyntaxKind::ConstDecl:
  case parse::SyntaxKind::ConstSpec:
  case parse::SyntaxKind::TypeDecl:
  case parse::SyntaxKind::TypeSpec:
  case parse::SyntaxKind::VarDecl:
  case parse::SyntaxKind::VarSpec:
  case parse::SyntaxKind::FuncDecl:
  case parse::SyntaxKind::MethodDecl:
  case parse::SyntaxKind::ParameterDecl:
    return true;
  default:
    return false;
  }
}

bool isStructured(parse::SyntaxKind kind) noexcept {
  switch (kind) {
  case parse::SyntaxKind::IfStmt:
  case parse::SyntaxKind::ForStmt:
  case parse::SyntaxKind::RangeClause:
  case parse::SyntaxKind::SwitchStmt:
  case parse::SyntaxKind::TypeSwitchStmt:
  case parse::SyntaxKind::SelectStmt:
  case parse::SyntaxKind::GoStmt:
  case parse::SyntaxKind::DeferStmt:
    return true;
  default:
    return false;
  }
}

DefinitionKind definitionKind(const sema::SemanticObject &object) noexcept {
  switch (object.kind) {
  case sema::ObjectKind::Constant:
    return DefinitionKind::Constant;
  case sema::ObjectKind::TypeName:
    return DefinitionKind::Type;
  case sema::ObjectKind::Function:
    return DefinitionKind::Function;
  case sema::ObjectKind::Label:
    return DefinitionKind::Label;
  default:
    return DefinitionKind::Variable;
  }
}

bool sourceObject(const sema::SemanticObject &object) noexcept {
  switch (object.kind) {
  case sema::ObjectKind::Constant:
  case sema::ObjectKind::TypeName:
  case sema::ObjectKind::Variable:
  case sema::ObjectKind::Function:
  case sema::ObjectKind::Label:
    return object.declaration.isValid() && !object.recovered;
  default:
    return false;
  }
}

std::string stableKey(const sema::SemanticObject &object, std::string_view package_path) {
  std::ostringstream stream;
  stream << package_path << "::" << object.name << '@' << object.declaration.begin().file().value()
         << ':' << object.declaration.begin().offset();
  return stream.str();
}

VerificationResult failure(VerificationErrorCode code, std::string message) {
  return VerificationResult::failure(VerificationError{code, std::move(message)});
}

std::string_view definitionKindName(DefinitionKind kind) noexcept {
  switch (kind) {
  case DefinitionKind::Constant:
    return "constant";
  case DefinitionKind::Type:
    return "type";
  case DefinitionKind::Variable:
    return "variable";
  case DefinitionKind::Function:
    return "function";
  case DefinitionKind::Method:
    return "method";
  case DefinitionKind::Label:
    return "label";
  }
  return "invalid";
}

} // namespace

const Node *Body::node(NodeID id) const noexcept {
  return !id.isValid() || id.value() > nodes.size() ? nullptr : &nodes[id.value() - 1];
}

const ExecutableLocal *ExecutableBody::local(ExecutableLocalID id) const noexcept {
  return !id.isValid() || id.value() > locals.size() ? nullptr : &locals[id.value() - 1];
}

const ExecutableExpression *ExecutableBody::expression(ExecutableExpressionID id) const noexcept {
  return !id.isValid() || id.value() > expressions.size() ? nullptr : &expressions[id.value() - 1];
}

const SourceInfo *Package::sourceInfo(SourceInfoID id) const noexcept {
  return !id.isValid() || id.value() > source_infos.size() ? nullptr
                                                           : &source_infos[id.value() - 1];
}

const Definition *Package::definition(DefID id) const noexcept {
  return id.owner() != owner || !id.isValid() || id.index() > definitions.size()
             ? nullptr
             : &definitions[id.index() - 1];
}

const Body *Package::body(BodyID id) const noexcept {
  if (!id.isValid() || id.owner().owner() != owner) {
    return nullptr;
  }
  const auto found = std::find_if(bodies.begin(), bodies.end(),
                                  [id](const Body &candidate) { return candidate.id == id; });
  return found == bodies.end() ? nullptr : &*found;
}

LoweringResult Lowering::lower(const sema::PackageSemanticArtifact &artifact,
                               ArrayRef<sema::SemanticFileInput> files,
                               const SourceManager &sources) {
  if (!artifact.analysisComplete() || artifact.model() == nullptr) {
    return LoweringResult::failure(
        LoweringError{LoweringErrorCode::InvalidArtifact,
                      "typed HIR requires a finalized semantic artifact with an owned model"});
  }
  if (!artifact.isValidForLowering() || artifact.model()->hadErrors()) {
    return LoweringResult::failure(
        LoweringError{LoweringErrorCode::RecoveryArtifact,
                      "typed HIR rejects semantic errors and recovery values"});
  }
  const auto expected_files = artifact.key().files();
  if (files.size() != expected_files.size() || artifact.model()->key() != artifact.key()) {
    return LoweringResult::failure(
        LoweringError{LoweringErrorCode::InputIdentityMismatch,
                      "typed HIR input set does not match the semantic query owner"});
  }
  for (std::size_t index = 0; index < files.size(); ++index) {
    if (files[index].tokens == nullptr || files[index].syntax == nullptr ||
        files[index].tokens->file() != expected_files[index] ||
        files[index].syntax->file() != expected_files[index] ||
        files[index].syntax->root() == nullptr || files[index].syntax->root()->hasError() ||
        !sources.getBuffer(expected_files[index])) {
      return LoweringResult::failure(
          LoweringError{LoweringErrorCode::InputIdentityMismatch,
                        "typed HIR requires complete token/tree inputs in query-key order"});
    }
  }

  Package package;
  package.owner = ownerFor(artifact.key());
  package.package_path = artifact.key().packagePath();
  package.package_name = artifact.model()->packageName();

  const auto addSource = [&](SourceSpan span, SourceOrigin origin,
                             SourceInfoID parent) -> SourceInfoID {
    SourceInfo info;
    info.id = SourceInfoID(static_cast<std::uint32_t>(package.source_infos.size() + 1));
    info.span = span;
    info.origin = origin;
    info.parent = parent;
    package.source_infos.push_back(info);
    return info.id;
  };

  std::vector<const sema::SemanticObject *> source_objects;
  for (const sema::SemanticObject &object : artifact.model()->scopeGraph().objects()) {
    if (sourceObject(object)) {
      source_objects.push_back(&object);
    }
  }
  std::stable_sort(source_objects.begin(), source_objects.end(),
                   [](const sema::SemanticObject *left, const sema::SemanticObject *right) {
                     return std::make_tuple(left->declaration.begin().file().value(),
                                            left->declaration.begin().offset()) <
                            std::make_tuple(right->declaration.begin().file().value(),
                                            right->declaration.begin().offset());
                   });
  for (const sema::SemanticObject *object : source_objects) {
    Definition definition;
    definition.id =
        DefID(package.owner, static_cast<std::uint32_t>(package.definitions.size() + 1));
    definition.kind = definitionKind(*object);
    definition.semantic_object = object->id;
    definition.type = object->type;
    definition.name = object->name;
    definition.stable_key = stableKey(*object, package.package_path);
    definition.source = addSource(object->declaration, SourceOrigin::User, {});
    package.definitions.push_back(std::move(definition));
  }

  std::vector<const Definition *> functions;
  for (const Definition &definition : package.definitions) {
    if (definition.kind == DefinitionKind::Function || definition.kind == DefinitionKind::Method) {
      functions.push_back(&definition);
    }
  }

  std::size_t next_function = 0;
  std::map<DefID, std::uint32_t> body_counts;
  for (const sema::SemanticFileInput &input : files) {
    const auto nodes = input.syntax->nodes();
    std::vector<DefID> syntax_body_owners(nodes.size());
    for (std::uint32_t index = 0; index < nodes.size(); ++index) {
      const parse::SyntaxNode &syntax = nodes[index];
      if (syntax.kind() != parse::SyntaxKind::FuncDecl &&
          syntax.kind() != parse::SyntaxKind::MethodDecl &&
          syntax.kind() != parse::SyntaxKind::FunctionLiteralExpr) {
        continue;
      }
      DefID owner;
      std::string name = "<closure>";
      if (syntax.kind() != parse::SyntaxKind::FunctionLiteralExpr &&
          next_function < functions.size()) {
        owner = functions[next_function]->id;
        name = functions[next_function]->name;
        ++next_function;
      } else if (syntax.kind() == parse::SyntaxKind::FunctionLiteralExpr) {
        std::uint32_t parent = syntax.parentIndex();
        while (parent != UINT32_MAX) {
          if (syntax_body_owners[parent].isValid()) {
            owner = syntax_body_owners[parent];
            break;
          }
          parent = nodes[parent].parentIndex();
        }
      }
      if (!owner.isValid()) {
        const Definition *fallback =
            package.definitions.empty() ? nullptr : &package.definitions[0];
        if (fallback == nullptr) {
          continue;
        }
        owner = fallback->id;
      }
      syntax_body_owners[index] = owner;
      const auto body_span = input.syntax->span(syntax, *input.tokens, sources);
      if (!body_span) {
        return LoweringResult::failure(
            LoweringError{LoweringErrorCode::InvalidSource,
                          "typed HIR could not recover a function source span"});
      }
      Body body;
      std::uint32_t &body_count = body_counts[owner];
      ++body_count;
      body.id = BodyID(owner, body_count);
      body.name = std::move(name);
      body.source = addSource(body_span.value(), SourceOrigin::User, {});
      const auto descendants = input.syntax->descendants(index);
      for (const parse::SyntaxNode &child : descendants) {
        // Parentheses carry no semantic identity after Book 3.  The child
        // expression keeps the source span needed for diagnostics.
        if (child.kind() == parse::SyntaxKind::ParenExpr) {
          continue;
        }
        const std::uint32_t child_index = static_cast<std::uint32_t>(&child - nodes.data());
        std::uint32_t parent = child.parentIndex();
        bool belongs_to_nested_body = false;
        while (parent != UINT32_MAX && parent != index) {
          if (nodes[parent].kind() == parse::SyntaxKind::FuncDecl ||
              nodes[parent].kind() == parse::SyntaxKind::MethodDecl ||
              nodes[parent].kind() == parse::SyntaxKind::FunctionLiteralExpr) {
            belongs_to_nested_body = true;
            break;
          }
          parent = nodes[parent].parentIndex();
        }
        if (belongs_to_nested_body) {
          continue;
        }
        Node node;
        node.id = NodeID(static_cast<std::uint32_t>(body.nodes.size() + 1));
        node.syntax_kind = child.kind();
        node.node_class = isExpression(child.kind())
                              ? NodeClass::Expression
                              : (isDeclaration(child.kind())
                                     ? NodeClass::Declaration
                                     : (isStructured(child.kind()) ? NodeClass::StructuredControl
                                                                   : NodeClass::Statement));
        const auto child_span = input.syntax->span(child, *input.tokens, sources);
        if (!child_span) {
          return LoweringResult::failure(LoweringError{LoweringErrorCode::InvalidSource,
                                                       "typed HIR node has no source-backed span"});
        }
        node.source = addSource(child_span.value(), SourceOrigin::User, body.source);
        if (const sema::Operand *operand =
                artifact.model()->expression(input.syntax->file(), child_index)) {
          node.type = operand->type;
          node.mode = operand->mode;
          node.object = operand->object;
          node.constant = operand->constant;
        }
        if (const sema::Selection *selection =
                artifact.model()->selection(input.syntax->file(), child_index)) {
          node.has_selection = true;
          node.selection = *selection;
        }
        const auto arguments =
            artifact.model()->instanceArguments(input.syntax->file(), child_index);
        node.instance_arguments.assign(arguments.begin(), arguments.end());
        body.nodes.push_back(std::move(node));
      }
      package.bodies.push_back(std::move(body));
    }
  }

  auto verified = Verifier::verify(package);
  if (!verified) {
    return LoweringResult::failure(
        LoweringError{LoweringErrorCode::MissingSemanticFact, verified.error().message});
  }
  projectExecutablePackage(package, artifact, files, sources);
  return LoweringResult::success(std::move(package));
}

VerificationResult Verifier::verify(const Package &package) {
  if (!package.owner.isValid() || package.package_path.empty() || package.package_name.empty()) {
    return failure(VerificationErrorCode::InvalidOwner,
                   "typed HIR package owner, path, and name must be valid");
  }
  for (std::size_t index = 0; index < package.source_infos.size(); ++index) {
    const SourceInfo &source = package.source_infos[index];
    if (!source.id.isValid() || source.id.value() != index + 1 || !source.span.isValid() ||
        (source.parent.isValid() && source.parent.value() >= source.id.value())) {
      return failure(VerificationErrorCode::InvalidProvenance,
                     "typed HIR source identities must be dense and parent-before-child");
    }
  }
  for (std::size_t index = 0; index < package.definitions.size(); ++index) {
    const Definition &definition = package.definitions[index];
    if (!definition.id.isValid() || definition.id.owner() != package.owner ||
        definition.id.index() != index + 1 || !definition.semantic_object.isValid() ||
        definition.name.empty() || definition.stable_key.empty()) {
      return failure(VerificationErrorCode::InvalidIdentity,
                     "typed HIR definitions must have dense owner-qualified identities");
    }
    if (definition.kind != DefinitionKind::Label && !definition.type.isValid()) {
      return failure(VerificationErrorCode::InvalidType,
                     "typed HIR value/type definitions require a semantic TypeID");
    }
    if (package.sourceInfo(definition.source) == nullptr) {
      return failure(VerificationErrorCode::InvalidProvenance,
                     "typed HIR definition source is dangling");
    }
  }
  std::set<BodyID> body_ids;
  for (const Body &body : package.bodies) {
    if (!body.id.isValid() || body.id.owner().owner() != package.owner ||
        package.definition(body.id.owner()) == nullptr || body.name.empty() ||
        package.sourceInfo(body.source) == nullptr || !body_ids.insert(body.id).second) {
      return failure(VerificationErrorCode::InvalidIdentity,
                     "typed HIR body has an invalid owner or provenance");
    }
    for (std::size_t index = 0; index < body.nodes.size(); ++index) {
      const Node &node = body.nodes[index];
      if (!node.id.isValid() || node.id.value() != index + 1 ||
          node.syntax_kind == parse::SyntaxKind::Error ||
          package.sourceInfo(node.source) == nullptr) {
        return failure(VerificationErrorCode::InvalidIdentity,
                       "typed HIR nodes must be dense, source-backed, and non-recovery");
      }
      if (node.node_class == NodeClass::Expression && node.mode == sema::OperandMode::Invalid) {
        return failure(VerificationErrorCode::InvalidSemanticFact,
                       "typed HIR expression cannot contain an invalid operand");
      }
      for (sema::TypeID argument : node.instance_arguments) {
        if (!argument.isValid()) {
          return failure(VerificationErrorCode::InvalidType,
                         "typed HIR generic instance contains an invalid TypeID");
        }
      }
    }
  }
  return VerificationResult::success(true);
}

std::uint64_t semanticHash(const Package &package) noexcept {
  std::uint64_t hash = kFNVOffset;
  hashBytes(hash, package.package_path);
  hashBytes(hash, package.package_name);
  for (const Definition &definition : package.definitions) {
    hashInteger(hash, static_cast<std::uint8_t>(definition.kind));
    hashBytes(hash, definition.stable_key);
    hashInteger(hash, definition.type.value());
  }
  for (const Body &body : package.bodies) {
    hashInteger(hash, body.id.owner().index());
    hashInteger(hash, body.id.index());
    for (const Node &node : body.nodes) {
      hashInteger(hash, static_cast<std::uint8_t>(node.node_class));
      hashInteger(hash, static_cast<std::uint8_t>(node.syntax_kind));
      hashInteger(hash, node.type.value());
      hashInteger(hash, static_cast<std::uint8_t>(node.mode));
      hashInteger(hash, node.object.value());
      hashInteger(hash, static_cast<std::uint8_t>(node.constant.kind));
      hashBytes(hash, node.constant.real_numerator);
      hashBytes(hash, node.constant.real_denominator);
      hashBytes(hash, node.constant.imaginary_numerator);
      hashBytes(hash, node.constant.imaginary_denominator);
      hashBytes(hash, node.constant.text);
      hashInteger(hash, node.constant.boolean);
      for (sema::TypeID argument : node.instance_arguments) {
        hashInteger(hash, argument.value());
      }
    }
  }
  for (const ExecutableGlobal &global : package.executable_globals) {
    hashBytes(hash, global.stable_name);
    hashInteger(hash, global.type.semantic_type.value());
    hashInteger(hash, static_cast<std::uint8_t>(global.type.shape));
    hashInteger(hash, global.type.managed_reference);
    hashInteger(hash, global.type.integer_bits);
    hashInteger(hash, global.type.integer_signed);
    hashInteger(hash, global.type.element_semantic_type.value());
    hashInteger(hash, static_cast<std::uint8_t>(global.type.element_shape));
    hashInteger(hash, global.type.element_integer_bits);
    hashInteger(hash, global.type.element_integer_signed);
    hashInteger(hash, global.type.key_semantic_type.value());
    hashInteger(hash, static_cast<std::uint8_t>(global.type.key_shape));
    hashInteger(hash, global.type.key_integer_bits);
    hashInteger(hash, global.type.key_integer_signed);
    hashInteger(hash, global.type.array_length);
    for (std::size_t index = 0; index < global.type.field_semantic_types.size(); ++index) {
      hashInteger(hash, global.type.field_semantic_types[index].value());
      hashInteger(hash, static_cast<std::uint8_t>(global.type.field_shapes[index]));
    }
    for (const ExecutableType &element : global.type.element_types)
      hashExecutableType(hash, element);
    for (const ExecutableType &field : global.type.field_types)
      hashExecutableType(hash, field);
    hashInteger(hash, static_cast<std::uint8_t>(global.initializer_kind));
    hashInteger(hash, static_cast<std::uint64_t>(global.integer_initializer));
    hashInteger(hash, global.boolean_initializer);
    hashInteger(hash, global.string_slice_initializer.size());
    for (const std::string &value : global.string_slice_initializer)
      hashBytes(hash, value);
    hashExecutableConstant(hash, global.aggregate_initializer);
  }
  for (const ExecutableBody &body : package.executable_bodies) {
    hashBytes(hash, body.stable_name);
    hashInteger(hash, body.result.semantic_type.value());
    hashInteger(hash, static_cast<std::uint8_t>(body.result.shape));
    hashInteger(hash, body.result.managed_reference);
    hashInteger(hash, body.result.integer_bits);
    hashInteger(hash, body.result.integer_signed);
    hashInteger(hash, body.result.element_semantic_type.value());
    hashInteger(hash, static_cast<std::uint8_t>(body.result.element_shape));
    hashInteger(hash, body.result.element_integer_bits);
    hashInteger(hash, body.result.element_integer_signed);
    hashInteger(hash, body.result.key_semantic_type.value());
    hashInteger(hash, static_cast<std::uint8_t>(body.result.key_shape));
    hashInteger(hash, body.result.key_integer_bits);
    hashInteger(hash, body.result.key_integer_signed);
    hashInteger(hash, body.result.array_length);
    for (const ExecutableType &element : body.result.element_types)
      hashExecutableType(hash, element);
    for (const ExecutableType &field : body.result.field_types)
      hashExecutableType(hash, field);
    hashInteger(hash, body.results.size());
    for (const ExecutableType &result : body.results) {
      hashInteger(hash, result.semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(result.shape));
      hashInteger(hash, result.managed_reference);
      hashInteger(hash, result.integer_bits);
      hashInteger(hash, result.integer_signed);
      hashInteger(hash, result.element_semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(result.element_shape));
      hashInteger(hash, result.element_integer_bits);
      hashInteger(hash, result.element_integer_signed);
      hashInteger(hash, result.key_semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(result.key_shape));
      hashInteger(hash, result.key_integer_bits);
      hashInteger(hash, result.key_integer_signed);
      hashInteger(hash, result.array_length);
      for (const ExecutableType &element : result.element_types)
        hashExecutableType(hash, element);
      for (const ExecutableType &field : result.field_types)
        hashExecutableType(hash, field);
    }
    hashInteger(hash, body.entry.value());
    hashInteger(hash, body.block_count);
    hashInteger(hash, body.init_function);
    hashInteger(hash, body.user_main);
    hashInteger(hash, body.language_frame_managed);
    for (const ExecutableLocal &local : body.locals) {
      hashInteger(hash, local.semantic_object.value());
      hashInteger(hash, local.type.semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(local.type.shape));
      hashInteger(hash, local.type.managed_reference);
      hashInteger(hash, local.type.integer_bits);
      hashInteger(hash, local.type.integer_signed);
      hashInteger(hash, local.type.element_semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(local.type.element_shape));
      hashInteger(hash, local.type.element_integer_bits);
      hashInteger(hash, local.type.element_integer_signed);
      hashInteger(hash, local.type.key_semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(local.type.key_shape));
      hashInteger(hash, local.type.key_integer_bits);
      hashInteger(hash, local.type.key_integer_signed);
      hashInteger(hash, local.type.array_length);
      for (std::size_t index = 0; index < local.type.field_semantic_types.size(); ++index) {
        hashInteger(hash, local.type.field_semantic_types[index].value());
        hashInteger(hash, static_cast<std::uint8_t>(local.type.field_shapes[index]));
      }
      for (const ExecutableType &element : local.type.element_types)
        hashExecutableType(hash, element);
      for (const ExecutableType &field : local.type.field_types)
        hashExecutableType(hash, field);
      hashInteger(hash, local.parameter);
      hashInteger(hash, local.result);
    }
    for (const ExecutableExpression &expression : body.expressions) {
      hashInteger(hash, static_cast<std::uint8_t>(expression.kind));
      hashInteger(hash, expression.type.semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(expression.type.shape));
      hashInteger(hash, expression.type.managed_reference);
      hashInteger(hash, expression.type.integer_bits);
      hashInteger(hash, expression.type.integer_signed);
      hashInteger(hash, expression.type.element_semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(expression.type.element_shape));
      hashInteger(hash, expression.type.element_integer_bits);
      hashInteger(hash, expression.type.element_integer_signed);
      hashInteger(hash, expression.type.key_semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(expression.type.key_shape));
      hashInteger(hash, expression.type.key_integer_bits);
      hashInteger(hash, expression.type.key_integer_signed);
      hashInteger(hash, expression.type.array_length);
      for (const ExecutableType &element : expression.type.element_types)
        hashExecutableType(hash, element);
      for (const ExecutableType &field : expression.type.field_types)
        hashExecutableType(hash, field);
      hashInteger(hash, expression.integer_work_type.semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(expression.integer_work_type.shape));
      hashInteger(hash, expression.integer_work_type.managed_reference);
      hashInteger(hash, expression.integer_work_type.integer_bits);
      hashInteger(hash, expression.integer_work_type.integer_signed);
      hashInteger(hash, expression.boolean_work_type.semantic_type.value());
      hashInteger(hash, static_cast<std::uint8_t>(expression.boolean_work_type.shape));
      hashInteger(hash, expression.boolean_work_type.managed_reference);
      hashInteger(hash, static_cast<std::uint64_t>(expression.integer));
      hashInteger(hash, expression.boolean);
      hashInteger(hash, expression.local.value());
      hashInteger(hash, expression.global.value());
      hashInteger(hash, static_cast<std::uint16_t>(expression.operation));
      hashBytes(hash, expression.callee);
      hashInteger(hash, expression.string_case_result);
      hashInteger(hash, expression.string_default_result);
      hashInteger(hash, expression.slice_has_low);
      hashInteger(hash, expression.slice_has_high);
      hashInteger(hash, expression.slice_has_max);
      hashInteger(hash, expression.append_ellipsis);
      hashInteger(hash, expression.map_range_cursor.value());
      hashInteger(hash, expression.map_range_key.value());
      hashInteger(hash, expression.map_range_value.value());
      for (const std::string &candidate : expression.string_cases)
        hashBytes(hash, candidate);
      for (ExecutableExpressionID operand : expression.operands)
        hashInteger(hash, operand.value());
      for (std::uint32_t index : expression.projection_indices)
        hashInteger(hash, index);
    }
    for (const ExecutableStatement &statement : body.statements) {
      hashInteger(hash, static_cast<std::uint8_t>(statement.kind));
      hashInteger(hash, statement.block.value());
      hashInteger(hash, statement.local.value());
      hashInteger(hash, statement.global.value());
      hashInteger(hash, statement.destination.value());
      hashInteger(hash, statement.expression.value());
      hashInteger(hash, statement.expressions.size());
      for (ExecutableExpressionID expression : statement.expressions)
        hashInteger(hash, expression.value());
      hashBytes(hash, statement.callee);
      for (ExecutableLocalID destination : statement.call_destinations)
        hashInteger(hash, destination.value());
      for (const ExecutableType &result : statement.call_result_types)
        hashExecutableType(hash, result);
      hashInteger(hash, statement.print_newline);
      hashInteger(hash, statement.target.value());
      hashInteger(hash, statement.true_target.value());
      hashInteger(hash, statement.false_target.value());
      hashInteger(hash, statement.select_cases.size());
      for (const ExecutableSelectCase &select_case : statement.select_cases) {
        hashInteger(hash, static_cast<std::uint8_t>(select_case.operation));
        hashInteger(hash, select_case.channel.value());
        hashInteger(hash, select_case.send_value.value());
        hashInteger(hash, select_case.receive_value.value());
        hashInteger(hash, select_case.receive_ok.value());
        hashInteger(hash, select_case.target.value());
      }
      hashInteger(hash, statement.select_has_default);
      hashInteger(hash, statement.select_default_target.value());
    }
  }
  return hash;
}

void printPackage(const Package &package, std::ostream &stream) {
  stream << "typed-hir-v1 package=\"" << package.package_path << "\" owner=" << std::hex
         << package.owner.value() << std::dec << " definitions=" << package.definitions.size()
         << " bodies=" << package.bodies.size() << '\n';
  for (const Definition &definition : package.definitions) {
    stream << "def @" << definition.id.index() << ' ' << definitionKindName(definition.kind)
           << " \"" << definition.name << "\" type=" << definition.type.value() << " key=\""
           << definition.stable_key << "\" source=%" << definition.source.value() << '\n';
  }
  for (const ExecutableGlobal &global : package.executable_globals) {
    stream << "executable-global @" << global.id.value() << " \"" << global.stable_name
           << "\" shape=" << static_cast<unsigned>(global.type.shape)
           << " managed=" << global.type.managed_reference
           << " initializer=" << static_cast<unsigned>(global.initializer_kind) << " elements="
           << (global.initializer_kind == ExecutableGlobal::InitializerKind::Aggregate
                   ? global.aggregate_initializer.elements.size()
                   : global.string_slice_initializer.size())
           << '\n';
  }
  for (const Body &body : package.bodies) {
    stream << "body @" << body.id.owner().index() << '.' << body.id.index() << " \"" << body.name
           << "\" nodes=" << body.nodes.size() << '\n';
    for (const Node &node : body.nodes) {
      stream << "  node %" << node.id.value() << ' ' << parse::syntaxKindName(node.syntax_kind)
             << " type=" << node.type.value() << " mode=" << sema::operandModeName(node.mode)
             << " source=%" << node.source.value();
      if (node.object.isValid()) {
        stream << " object=" << node.object.value();
      }
      if (node.has_selection) {
        stream << " selection";
      }
      if (!node.instance_arguments.empty()) {
        stream << " instance=[";
        for (std::size_t index = 0; index < node.instance_arguments.size(); ++index) {
          stream << (index == 0 ? "" : ",") << node.instance_arguments[index].value();
        }
        stream << ']';
      }
      stream << '\n';
    }
  }
  stream << "semantic-hash=" << std::hex << std::setw(16) << std::setfill('0')
         << semanticHash(package) << std::dec << '\n';
}

} // namespace lions::hir::typed
