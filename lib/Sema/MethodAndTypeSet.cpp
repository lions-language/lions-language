// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/AdvancedSemantics.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace lions::sema {
namespace {

std::string memberKey(std::string_view package_path, std::string_view name) {
  const std::string_view identity_package =
      isExportedIdentifier(name) ? std::string_view{} : package_path;
  return std::to_string(identity_package.size()) + ':' + std::string(identity_package) + ':' +
         std::string(name);
}

std::string memberKey(const Method &method) { return memberKey(method.package_path, method.name); }

std::string memberKey(const StructField &field) {
  return memberKey(field.package_path, field.name);
}

const SemanticType *underlyingType(TypeID type, const TypeContext &types) {
  return types.type(types.underlying(type));
}

struct EmbeddedCandidate final {
  TypeID type;
  std::vector<std::uint32_t> path;
  bool indirect = false;
  bool multiples = false;
};

struct MemberCandidate final {
  std::optional<Method> method;
  std::vector<std::uint32_t> path;
  bool indirect = false;
  bool multiples = false;
};

TypeID normalizedEmbeddedIdentity(TypeID type, const TypeContext &types) {
  type = types.unalias(type);
  const SemanticType *candidate = types.type(type);
  if (candidate != nullptr && candidate->kind == TypeKind::Pointer) {
    return types.unalias(candidate->element);
  }
  return type;
}

std::vector<EmbeddedCandidate> consolidateEmbedded(std::vector<EmbeddedCandidate> candidates,
                                                   const TypeContext &types) {
  std::vector<EmbeddedCandidate> result;
  std::unordered_map<std::uint32_t, std::size_t> positions;
  for (EmbeddedCandidate &candidate : candidates) {
    const TypeID identity = normalizedEmbeddedIdentity(candidate.type, types);
    const auto found = positions.find(identity.value());
    if (found == positions.end()) {
      positions.emplace(identity.value(), result.size());
      result.push_back(std::move(candidate));
      continue;
    }
    result[found->second].multiples = true;
  }
  return result;
}

bool methodListsCompatible(const Method &left, const Method &right, const TypeContext &types) {
  return memberKey(left) == memberKey(right) && types.identical(left.signature, right.signature);
}

bool termOverlap(const TypeTerm &left, const TypeTerm &right, const TypeContext &types) {
  if (!left.approximation && !right.approximation) {
    return types.identical(left.type, right.type);
  }
  if (left.approximation && right.approximation) {
    return types.identical(types.underlying(left.type), types.underlying(right.type));
  }
  const TypeTerm &approximation = left.approximation ? left : right;
  const TypeTerm &exact = left.approximation ? right : left;
  return types.identical(types.underlying(approximation.type), types.underlying(exact.type));
}

std::optional<TypeTerm> intersectTerms(const TypeTerm &left, const TypeTerm &right,
                                       const TypeContext &types) {
  if (!termOverlap(left, right, types)) {
    return std::nullopt;
  }
  if (!left.approximation) {
    return left;
  }
  if (!right.approximation) {
    return right;
  }
  return left;
}

void canonicalizeTerms(std::vector<TypeTerm> &terms, const TypeContext &types) {
  std::sort(terms.begin(), terms.end(), [&](const TypeTerm &left, const TypeTerm &right) {
    const TypeID left_base = left.approximation ? types.underlying(left.type) : left.type;
    const TypeID right_base = right.approximation ? types.underlying(right.type) : right.type;
    if (left_base.value() != right_base.value()) {
      return left_base.value() < right_base.value();
    }
    return left.approximation < right.approximation;
  });
  terms.erase(std::unique(terms.begin(), terms.end(),
                          [&](const TypeTerm &left, const TypeTerm &right) {
                            return left.approximation == right.approximation &&
                                   types.identical(left.type, right.type);
                          }),
              terms.end());
}

bool satisfiesMethods(TypeID value, ArrayRef<Method> required, const TypeContext &types) {
  const MethodSet available = buildMethodSet(value, types);
  for (const Method &method : required) {
    const MethodSetEntry *found = available.lookup(method.package_path, method.name);
    if (found == nullptr || !types.identical(found->method.signature, method.signature)) {
      return false;
    }
  }
  return true;
}

} // namespace

const MethodSetEntry *MethodSet::lookup(std::string_view package_path,
                                        std::string_view name) const noexcept {
  const std::string key = memberKey(package_path, name);
  const auto found = std::lower_bound(methods_.begin(), methods_.end(), key,
                                      [](const MethodSetEntry &entry, const std::string &wanted) {
                                        return memberKey(entry.method) < wanted;
                                      });
  return found != methods_.end() && memberKey(found->method) == key ? &*found : nullptr;
}

MethodSet buildMethodSet(TypeID receiver, const TypeContext &types) {
  MethodSet result;
  if (types.type(receiver) == nullptr || receiver == types.invalidType()) {
    return result;
  }

  bool root_indirect = false;
  TypeID root = types.unalias(receiver);
  const SemanticType *root_type = types.type(root);
  if (root_type != nullptr && root_type->kind == TypeKind::Pointer) {
    root_indirect = true;
    root = types.unalias(root_type->element);
    root_type = types.type(root);
    // A pointer to an interface has an empty method set.
    if (root_type != nullptr && underlyingType(root, types) != nullptr &&
        underlyingType(root, types)->kind == TypeKind::Interface) {
      return result;
    }
  }

  std::vector<EmbeddedCandidate> current{{root, {}, root_indirect, false}};
  std::unordered_set<std::uint32_t> seen_named;
  std::unordered_set<std::string> settled;
  while (!current.empty()) {
    std::map<std::string, std::vector<MemberCandidate>, std::less<>> members;
    std::vector<EmbeddedCandidate> next;
    for (const EmbeddedCandidate &candidate : current) {
      TypeID current_id = types.unalias(candidate.type);
      bool indirect = candidate.indirect;
      const SemanticType *raw = types.type(current_id);
      if (raw != nullptr && raw->kind == TypeKind::Pointer) {
        indirect = true;
        current_id = types.unalias(raw->element);
        raw = types.type(current_id);
      }
      if (raw == nullptr) {
        continue;
      }
      if (raw->kind == TypeKind::Named) {
        if (!seen_named.insert(current_id.value()).second) {
          continue;
        }
        for (std::size_t method_index = 0; method_index < raw->methods.size(); ++method_index) {
          const Method &method = raw->methods[method_index];
          if (method.pointer_receiver && !indirect) {
            continue;
          }
          std::vector<std::uint32_t> method_path = candidate.path;
          method_path.push_back(static_cast<std::uint32_t>(method_index));
          members[memberKey(method)].push_back(MemberCandidate{method, std::move(method_path),
                                                               indirect || method.pointer_receiver,
                                                               candidate.multiples});
          if (candidate.multiples) {
            members[memberKey(method)].push_back(MemberCandidate{});
          }
        }
      }
      if (raw->kind == TypeKind::TypeParameter) {
        const SemanticType *constraint = types.type(raw->underlying);
        if (constraint != nullptr && constraint->kind == TypeKind::Interface) {
          for (std::size_t method_index = 0; method_index < constraint->methods.size();
               ++method_index) {
            const Method &method = constraint->methods[method_index];
            std::vector<std::uint32_t> method_path = candidate.path;
            method_path.push_back(static_cast<std::uint32_t>(method_index));
            members[memberKey(method)].push_back(
                MemberCandidate{method, std::move(method_path), indirect, candidate.multiples});
          }
        }
        // Without a core type, underlying(type-parameter) is this same
        // carrier interface. Walking it again would add every method twice
        // and incorrectly make the method ambiguous.
        if (!raw->element.isValid()) {
          continue;
        }
      }

      const SemanticType *base = underlyingType(current_id, types);
      if (base == nullptr) {
        continue;
      }
      if (base->kind == TypeKind::Interface) {
        for (std::size_t method_index = 0; method_index < base->methods.size(); ++method_index) {
          const Method &method = base->methods[method_index];
          std::vector<std::uint32_t> method_path = candidate.path;
          method_path.push_back(static_cast<std::uint32_t>(method_index));
          members[memberKey(method)].push_back(
              MemberCandidate{method, std::move(method_path), indirect, candidate.multiples});
          if (candidate.multiples) {
            members[memberKey(method)].push_back(MemberCandidate{});
          }
        }
        continue;
      }
      if (base->kind != TypeKind::Struct) {
        continue;
      }
      for (std::size_t index = 0; index < base->fields.size(); ++index) {
        const StructField &field = base->fields[index];
        std::vector<std::uint32_t> path = candidate.path;
        path.push_back(static_cast<std::uint32_t>(index));
        members[memberKey(field)].push_back(
            MemberCandidate{std::nullopt, path, indirect, candidate.multiples});
        if (candidate.multiples) {
          members[memberKey(field)].push_back(MemberCandidate{});
        }
        if (field.embedded) {
          next.push_back(
              EmbeddedCandidate{field.type, std::move(path), indirect, candidate.multiples});
        }
      }
    }

    for (auto &[key, matches] : members) {
      if (!settled.insert(key).second || matches.size() != 1U || !matches.front().method) {
        continue;
      }
      result.methods_.push_back(MethodSetEntry{
          *matches.front().method, std::move(matches.front().path), matches.front().indirect});
    }
    current = consolidateEmbedded(std::move(next), types);
  }

  std::sort(result.methods_.begin(), result.methods_.end(),
            [](const MethodSetEntry &left, const MethodSetEntry &right) {
              return memberKey(left.method) < memberKey(right.method);
            });
  return result;
}

std::optional<MissingMethodResult> missingMethod(TypeID value, TypeID interface_type,
                                                 const TypeContext &types,
                                                 bool static_interface_check) {
  const SemanticType *required_interface = underlyingType(interface_type, types);
  if (required_interface == nullptr || required_interface->kind != TypeKind::Interface) {
    return MissingMethodResult{Method{}, std::nullopt, MissingMethodReason::Absent,
                               "destination is not an interface type"};
  }
  const MethodSet available = buildMethodSet(value, types);
  const SemanticType *value_base = underlyingType(value, types);
  for (const Method &required : required_interface->methods) {
    const MethodSetEntry *found = available.lookup(required.package_path, required.name);
    if (found == nullptr) {
      if (value_base != nullptr && value_base->kind == TypeKind::Interface &&
          !static_interface_check) {
        continue;
      }
      const SemanticType *raw = types.type(types.unalias(value));
      if (raw != nullptr && raw->kind == TypeKind::Named) {
        const auto pointer_method =
            std::find_if(raw->methods.begin(), raw->methods.end(), [&](const Method &candidate) {
              return candidate.pointer_receiver && memberKey(candidate) == memberKey(required);
            });
        if (pointer_method != raw->methods.end()) {
          return MissingMethodResult{required, *pointer_method,
                                     MissingMethodReason::PointerReceiver,
                                     "method " + required.name + " has a pointer receiver"};
        }
      }
      return MissingMethodResult{required, std::nullopt, MissingMethodReason::Absent,
                                 "missing method " + required.name};
    }
    if (!types.identical(found->method.signature, required.signature)) {
      return MissingMethodResult{required, found->method, MissingMethodReason::WrongSignature,
                                 "method " + required.name + " has the wrong signature"};
    }
  }
  return std::nullopt;
}

bool implements(TypeID value, TypeID interface_type, const TypeContext &types) {
  return !missingMethod(value, interface_type, types, true).has_value();
}

Result<TypeAssertionResult, DynamicTypeError> checkTypeAssertion(TypeID source_interface,
                                                                 TypeID asserted_type,
                                                                 bool comma_ok,
                                                                 const TypeContext &types) {
  const SemanticType *source = underlyingType(source_interface, types);
  if (source == nullptr || source->kind != TypeKind::Interface) {
    return Result<TypeAssertionResult, DynamicTypeError>::failure(
        DynamicTypeError{DynamicTypeErrorCode::SourceNotInterface,
                         "type assertion source must have interface type", std::nullopt});
  }
  const SemanticType *asserted = underlyingType(asserted_type, types);
  if (asserted == nullptr || asserted_type == types.invalidType()) {
    return Result<TypeAssertionResult, DynamicTypeError>::failure(DynamicTypeError{
        DynamicTypeErrorCode::InvalidCase, "type assertion target is invalid", std::nullopt});
  }
  bool possible = true;
  if (asserted->kind == TypeKind::Interface) {
    const MethodSet left = buildMethodSet(source_interface, types);
    const MethodSet right = buildMethodSet(asserted_type, types);
    for (const MethodSetEntry &method : left.methods()) {
      const MethodSetEntry *other = right.lookup(method.method.package_path, method.method.name);
      if (other != nullptr && !types.identical(method.method.signature, other->method.signature)) {
        possible = false;
        break;
      }
    }
  } else {
    possible = implements(asserted_type, source_interface, types);
  }
  if (!possible) {
    return Result<TypeAssertionResult, DynamicTypeError>::failure(DynamicTypeError{
        DynamicTypeErrorCode::ImpossibleAssertion,
        "asserted type cannot be a dynamic type of the source interface", std::nullopt});
  }
  Operand result;
  result.mode = comma_ok ? OperandMode::CommaOk : OperandMode::Value;
  result.type = asserted_type;
  return Result<TypeAssertionResult, DynamicTypeError>::success(
      TypeAssertionResult{std::move(result), comma_ok});
}

Result<std::vector<TypeSwitchClauseResult>, DynamicTypeError>
checkTypeSwitch(TypeID source_interface, ArrayRef<TypeSwitchClause> clauses,
                const TypeContext &types) {
  const SemanticType *source = underlyingType(source_interface, types);
  if (source == nullptr || source->kind != TypeKind::Interface) {
    return Result<std::vector<TypeSwitchClauseResult>, DynamicTypeError>::failure(
        DynamicTypeError{DynamicTypeErrorCode::SourceNotInterface,
                         "type switch expression must have interface type", std::nullopt});
  }
  std::vector<TypeID> seen;
  std::vector<std::size_t> seen_at;
  bool saw_nil = false;
  std::size_t nil_at = 0;
  std::vector<TypeSwitchClauseResult> result;
  result.reserve(clauses.size());
  for (std::size_t clause_index = 0; clause_index < clauses.size(); ++clause_index) {
    const TypeSwitchClause &clause = clauses[clause_index];
    for (const TypeID case_type : clause.cases) {
      if (!case_type.isValid()) {
        if (saw_nil) {
          return Result<std::vector<TypeSwitchClauseResult>, DynamicTypeError>::failure(
              DynamicTypeError{DynamicTypeErrorCode::DuplicateCase,
                               "duplicate nil case in type switch", nil_at});
        }
        saw_nil = true;
        nil_at = clause_index;
        continue;
      }
      for (std::size_t index = 0; index < seen.size(); ++index) {
        if (types.identical(seen[index], case_type)) {
          return Result<std::vector<TypeSwitchClauseResult>, DynamicTypeError>::failure(
              DynamicTypeError{DynamicTypeErrorCode::DuplicateCase,
                               "duplicate case " + types.format(case_type) + " in type switch",
                               seen_at[index]});
        }
      }
      auto assertion = checkTypeAssertion(source_interface, case_type, false, types);
      if (!assertion) {
        return Result<std::vector<TypeSwitchClauseResult>, DynamicTypeError>::failure(
            DynamicTypeError{DynamicTypeErrorCode::ImpossibleAssertion, assertion.error().message,
                             std::nullopt});
      }
      seen.push_back(case_type);
      seen_at.push_back(clause_index);
    }
    TypeID variable_type = source_interface;
    if (clause.cases.size() == 1U && clause.cases.front().isValid()) {
      variable_type = clause.cases.front();
    }
    result.push_back(TypeSwitchClauseResult{variable_type});
  }
  return Result<std::vector<TypeSwitchClauseResult>, DynamicTypeError>::success(std::move(result));
}

Result<TypeSet, ConstraintError> normalizeConstraint(ConstraintSpec specification,
                                                     const TypeContext &types) {
  TypeSet result;
  result.comparable = specification.comparable;
  std::map<std::string, Method, std::less<>> methods;
  const auto add_method = [&](const Method &method) -> std::optional<ConstraintError> {
    const SemanticType *signature = types.type(method.signature);
    if (method.name.empty() || method.name == "_" || method.pointer_receiver ||
        signature == nullptr || signature->kind != TypeKind::Signature) {
      return ConstraintError{ConstraintErrorCode::InvalidMethod,
                             "constraint method must have a name and function signature",
                             {}};
    }
    const std::string key = memberKey(method);
    const auto found = methods.find(key);
    if (found != methods.end() && !methodListsCompatible(found->second, method, types)) {
      return ConstraintError{ConstraintErrorCode::DuplicateMethod,
                             "embedded constraint methods named " + method.name +
                                 " have different signatures",
                             {}};
    }
    methods.try_emplace(key, method);
    return std::nullopt;
  };
  for (const Method &method : specification.methods) {
    if (const auto error = add_method(method)) {
      return Result<TypeSet, ConstraintError>::failure(*error);
    }
  }

  std::vector<TypeTerm> terms = std::move(specification.union_terms);
  if (!terms.empty()) {
    result.all_types = false;
    if (terms.size() > 100U) {
      return Result<TypeSet, ConstraintError>::failure(
          ConstraintError{ConstraintErrorCode::InvalidTerm,
                          "constraint union cannot contain more than 100 terms",
                          {}});
    }
    for (std::size_t index = 0; index < terms.size(); ++index) {
      const TypeTerm &term = terms[index];
      const SemanticType *type = types.type(term.type);
      if (type == nullptr || term.type == types.invalidType() ||
          underlyingType(term.type, types) == nullptr ||
          underlyingType(term.type, types)->kind == TypeKind::Interface ||
          (term.approximation && !types.identical(types.underlying(term.type), term.type))) {
        return Result<TypeSet, ConstraintError>::failure(
            ConstraintError{ConstraintErrorCode::InvalidTerm,
                            "constraint contains an invalid exact or approximation term",
                            {}});
      }
      for (std::size_t previous = 0; previous < index; ++previous) {
        if (termOverlap(terms[previous], term, types)) {
          return Result<TypeSet, ConstraintError>::failure(
              ConstraintError{ConstraintErrorCode::OverlappingTerm,
                              "constraint union contains overlapping terms",
                              {}});
        }
      }
    }
    canonicalizeTerms(terms, types);
  }

  for (const TypeSet &embedded : specification.embedded) {
    for (const Method &method : embedded.methods) {
      if (const auto error = add_method(method)) {
        return Result<TypeSet, ConstraintError>::failure(*error);
      }
    }
    result.comparable = result.comparable || embedded.comparable;
    if (embedded.empty) {
      result.empty = true;
      terms.clear();
      result.all_types = false;
      break;
    }
    if (embedded.all_types) {
      continue;
    }
    if (result.all_types) {
      terms = embedded.terms;
      result.all_types = false;
      continue;
    }
    std::vector<TypeTerm> intersection;
    for (const TypeTerm &left : terms) {
      for (const TypeTerm &right : embedded.terms) {
        if (auto term = intersectTerms(left, right, types)) {
          intersection.push_back(*term);
        }
      }
    }
    canonicalizeTerms(intersection, types);
    terms = std::move(intersection);
    if (terms.empty()) {
      result.empty = true;
      break;
    }
  }

  if (result.comparable && !result.all_types && !result.empty) {
    terms.erase(
        std::remove_if(terms.begin(), terms.end(),
                       [&](const TypeTerm &term) {
                         return !types.isStrictlyComparable(term.type);
                       }),
        terms.end());
    if (terms.empty()) {
      result.empty = true;
    } else {
      // A finite term list has already absorbed the comparable restriction.
      result.comparable = false;
    }
  }
  for (auto &[key, method] : methods) {
    static_cast<void>(key);
    result.methods.push_back(std::move(method));
  }
  result.terms = std::move(terms);
  return Result<TypeSet, ConstraintError>::success(std::move(result));
}

bool typeInSet(TypeID type, const TypeSet &set, const TypeContext &types) {
  if (set.empty || types.type(type) == nullptr || type == types.invalidType()) {
    return false;
  }
  if (set.comparable && !types.isStrictlyComparable(type)) {
    return false;
  }
  if (!set.all_types) {
    bool present = false;
    for (const TypeTerm &term : set.terms) {
      present = term.approximation
                    ? types.identical(types.underlying(type), types.underlying(term.type))
                    : types.identical(type, term.type);
      if (present) {
        break;
      }
    }
    if (!present) {
      return false;
    }
  }
  return satisfiesMethods(type, ArrayRef<Method>(set.methods.data(), set.methods.size()), types);
}

TypeID coreType(const TypeSet &set, const TypeContext &types) noexcept {
  if (set.empty || set.all_types || set.terms.empty()) {
    return types.invalidType();
  }
  TypeID core = types.underlying(set.terms.front().type);
  const SemanticType *core_type = types.type(core);
  if (core_type == nullptr) {
    return types.invalidType();
  }
  for (std::size_t index = 1; index < set.terms.size(); ++index) {
    const TypeID candidate = types.underlying(set.terms[index].type);
    if (types.identical(core, candidate)) {
      continue;
    }
    const SemanticType *candidate_type = types.type(candidate);
    if (core_type->kind != TypeKind::Channel || candidate_type == nullptr ||
        candidate_type->kind != TypeKind::Channel ||
        !types.identical(core_type->element, candidate_type->element) ||
        (core_type->channel_direction != ChannelDirection::SendReceive &&
         candidate_type->channel_direction != ChannelDirection::SendReceive &&
         core_type->channel_direction != candidate_type->channel_direction)) {
      return types.invalidType();
    }
    if (core_type->channel_direction == ChannelDirection::SendReceive) {
      core = candidate;
      core_type = candidate_type;
    }
  }
  return core;
}

Result<std::vector<TypeParameterDecl>, ConstraintError>
checkTypeParameters(ArrayRef<TypeParameterSpec> parameters, TypeContext &types) {
  std::unordered_set<std::string> names;
  std::vector<TypeParameterDecl> result;
  result.reserve(parameters.size());
  for (const TypeParameterSpec &parameter : parameters) {
    if (parameter.name.empty() || parameter.name == "_" || !names.insert(parameter.name).second) {
      return Result<std::vector<TypeParameterDecl>, ConstraintError>::failure(
          ConstraintError{ConstraintErrorCode::DuplicateTypeParameter,
                          "type parameter names must be non-blank and unique",
                          {}});
    }
    if (parameter.constraint.empty) {
      return Result<std::vector<TypeParameterDecl>, ConstraintError>::failure(
          ConstraintError{ConstraintErrorCode::EmptyTypeSet,
                          "type parameter " + parameter.name + " has an empty type set",
                          {}});
    }
    const TypeID carrier = types.interfaceType(parameter.constraint.methods);
    if (carrier == types.invalidType()) {
      return Result<std::vector<TypeParameterDecl>, ConstraintError>::failure(ConstraintError{
          ConstraintErrorCode::InvalidMethod, "type parameter constraint has invalid methods", {}});
    }
    const TypeID parameter_type = types.typeParameter(parameter.name, carrier);
    const TypeID resolved_core = coreType(parameter.constraint, types);
    static_cast<void>(types.setTypeParameterConstraint(
        parameter_type, carrier,
        resolved_core == types.invalidType() ? TypeID{} : resolved_core));
    result.push_back(TypeParameterDecl{parameter_type, parameter.constraint});
  }
  return Result<std::vector<TypeParameterDecl>, ConstraintError>::success(std::move(result));
}

Result<std::vector<TypeParameterBinding>, ConstraintError>
checkTypeParameterScope(ArrayRef<TypeParameterSpec> parameters, TypeContext &types,
                        ScopeGraph &scopes, ScopeID scope, SourceSpan declaration,
                        std::uint32_t visible_from) {
  if (scopes.scope(scope) == nullptr) {
    return Result<std::vector<TypeParameterBinding>, ConstraintError>::failure(
        ConstraintError{ConstraintErrorCode::DuplicateTypeParameter,
                        "type parameters require a valid declaration scope",
                        {}});
  }
  for (const TypeParameterSpec &parameter : parameters) {
    if (scopes.lookupLocal(scope, parameter.name).isValid()) {
      return Result<std::vector<TypeParameterBinding>, ConstraintError>::failure(ConstraintError{
          ConstraintErrorCode::DuplicateTypeParameter,
          "type parameter " + parameter.name + " conflicts with an existing declaration",
          {}});
    }
  }
  auto declarations = checkTypeParameters(parameters, types);
  if (!declarations) {
    return Result<std::vector<TypeParameterBinding>, ConstraintError>::failure(
        declarations.error());
  }
  std::vector<TypeParameterBinding> result;
  result.reserve(parameters.size());
  for (std::size_t index = 0; index < parameters.size(); ++index) {
    auto object = scopes.declareObject(scope, ObjectKind::TypeName, parameters[index].name,
                                       declarations.value()[index].type, declaration, visible_from);
    if (!object) {
      return Result<std::vector<TypeParameterBinding>, ConstraintError>::failure(
          ConstraintError{ConstraintErrorCode::DuplicateTypeParameter, object.error().message, {}});
    }
    result.push_back(TypeParameterBinding{declarations.value()[index], object.value()});
  }
  return Result<std::vector<TypeParameterBinding>, ConstraintError>::success(std::move(result));
}

} // namespace lions::sema
