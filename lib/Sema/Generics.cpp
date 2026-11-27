// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/AdvancedSemantics.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace lions::sema {
namespace {

ConstraintError inferenceError(ConstraintErrorCode code, std::string message,
                               std::vector<std::string> trace = {}) {
  return ConstraintError{code, std::move(message), std::move(trace)};
}

std::string instanceKey(ObjectID origin, ArrayRef<TypeID> arguments) {
  std::ostringstream stream;
  stream << origin.value();
  for (const TypeID argument : arguments) {
    stream << ':' << argument.value();
  }
  return stream.str();
}

TypeID inferenceArgumentType(const Operand &argument, const TypeContext &types) {
  return types.isUntyped(argument.type) ? types.defaultType(argument.type) : argument.type;
}

} // namespace

Result<TypeID, ConstraintError>
GenericInstanceCache::substitute(TypeID original,
                                 const std::unordered_map<std::uint32_t, TypeID> &arguments,
                                 std::unordered_set<std::uint32_t> &active,
                                 const GenericNamedTypeSubstituter &named_type_substituter) {
  original = types_.unalias(original);
  const auto replacement = arguments.find(original.value());
  if (replacement != arguments.end()) {
    return Result<TypeID, ConstraintError>::success(replacement->second);
  }
  const SemanticType *stored_type = types_.type(original);
  if (stored_type == nullptr || original == types_.invalidType()) {
    return Result<TypeID, ConstraintError>::failure(
        inferenceError(ConstraintErrorCode::RecursiveInstantiation,
                       "generic substitution reached an invalid type"));
  }
  const SemanticType &type = *stored_type;
  if (type.kind == TypeKind::Named && named_type_substituter) {
    const TypeID substituted = named_type_substituter(original, arguments);
    if (substituted != original && substituted != types_.invalidType()) {
      return Result<TypeID, ConstraintError>::success(substituted);
    }
  }
  if (!active.insert(original.value()).second) {
    return Result<TypeID, ConstraintError>::failure(
        inferenceError(ConstraintErrorCode::RecursiveInstantiation,
                       "generic substitution expands recursively through an unnamed type"));
  }
  const auto finish = [&](TypeID value) {
    active.erase(original.value());
    return Result<TypeID, ConstraintError>::success(value);
  };
  const auto fail = [&](ConstraintError error) {
    active.erase(original.value());
    return Result<TypeID, ConstraintError>::failure(std::move(error));
  };
  switch (type.kind) {
  case TypeKind::Invalid:
    return fail(inferenceError(ConstraintErrorCode::RecursiveInstantiation,
                               "cannot instantiate an invalid type"));
  case TypeKind::Basic:
  case TypeKind::Named:
  case TypeKind::TypeParameter:
    return finish(original);
  case TypeKind::Alias: // unalias above makes this unreachable, but keep the switch exhaustive.
    return finish(original);
  case TypeKind::Pointer: {
    auto element = substitute(type.element, arguments, active, named_type_substituter);
    return element ? finish(types_.pointerTo(element.value())) : fail(element.error());
  }
  case TypeKind::Array: {
    auto element = substitute(type.element, arguments, active, named_type_substituter);
    return element ? finish(types_.arrayOf(type.array_length, element.value()))
                   : fail(element.error());
  }
  case TypeKind::Slice: {
    auto element = substitute(type.element, arguments, active, named_type_substituter);
    return element ? finish(types_.sliceOf(element.value())) : fail(element.error());
  }
  case TypeKind::Map: {
    auto key = substitute(type.key, arguments, active, named_type_substituter);
    if (!key) {
      return fail(key.error());
    }
    auto element = substitute(type.element, arguments, active, named_type_substituter);
    return element ? finish(types_.mapOf(key.value(), element.value())) : fail(element.error());
  }
  case TypeKind::Channel: {
    auto element = substitute(type.element, arguments, active, named_type_substituter);
    return element ? finish(types_.channelOf(type.channel_direction, element.value()))
                   : fail(element.error());
  }
  case TypeKind::Struct: {
    std::vector<StructField> fields = type.fields;
    for (StructField &field : fields) {
      auto field_type = substitute(field.type, arguments, active, named_type_substituter);
      if (!field_type) {
        return fail(field_type.error());
      }
      field.type = field_type.value();
    }
    auto structure = types_.structure(std::move(fields));
    if (!structure) {
      return fail(
          inferenceError(ConstraintErrorCode::UnsatisfiedConstraint, structure.error().message));
    }
    return finish(structure.value());
  }
  case TypeKind::Tuple: {
    std::vector<TypeID> elements;
    elements.reserve(type.elements.size());
    for (const TypeID element : type.elements) {
      auto substituted = substitute(element, arguments, active, named_type_substituter);
      if (!substituted) {
        return fail(substituted.error());
      }
      elements.push_back(substituted.value());
    }
    return finish(types_.tuple(std::move(elements)));
  }
  case TypeKind::Signature: {
    const std::size_t parameter_count = type.elements.size() - type.result_count;
    std::vector<TypeID> parameters;
    std::vector<TypeID> results;
    parameters.reserve(parameter_count);
    results.reserve(type.result_count);
    for (std::size_t index = 0; index < type.elements.size(); ++index) {
      auto substituted = substitute(type.elements[index], arguments, active,
                                    named_type_substituter);
      if (!substituted) {
        return fail(substituted.error());
      }
      (index < parameter_count ? parameters : results).push_back(substituted.value());
    }
    const TypeID signature =
        types_.signature(std::move(parameters), std::move(results), type.variadic);
    if (signature == types_.invalidType()) {
      return fail(inferenceError(ConstraintErrorCode::UnsatisfiedConstraint,
                                 "substitution produced an invalid function signature"));
    }
    return finish(signature);
  }
  case TypeKind::Interface: {
    std::vector<Method> methods = type.methods;
    for (Method &method : methods) {
      auto signature = substitute(method.signature, arguments, active, named_type_substituter);
      if (!signature) {
        return fail(signature.error());
      }
      method.signature = signature.value();
    }
    const TypeID interface_type = types_.interfaceType(std::move(methods));
    return interface_type == types_.invalidType()
               ? fail(inferenceError(ConstraintErrorCode::UnsatisfiedConstraint,
                                     "substitution produced an invalid interface"))
               : finish(interface_type);
  }
  }
  return fail(inferenceError(ConstraintErrorCode::RecursiveInstantiation,
                             "generic substitution encountered an unknown type form"));
}

Result<GenericInstance, ConstraintError>
GenericInstanceCache::instantiate(const GenericFunction &function,
                                  ArrayRef<TypeID> explicit_arguments,
                                  ArrayRef<Operand> value_arguments, bool has_ellipsis,
                                  const std::unordered_map<std::uint32_t, TypeSet>
                                      *contextual_constraints,
                                  const GenericNamedTypeSubstituter &named_type_substituter,
                                  const GenericNamedTypeMatcher &named_type_matcher,
                                  TypeID contextual_signature) {
  if (!function.origin.isValid() || explicit_arguments.size() > function.type_parameters.size()) {
    return Result<GenericInstance, ConstraintError>::failure(
        inferenceError(ConstraintErrorCode::InvalidTypeArgumentCount,
                       "generic instance has an invalid origin or too many explicit arguments"));
  }
  if ((function.variadic && function.parameters.empty()) ||
      (has_ellipsis &&
       (!function.variadic || value_arguments.size() != function.parameters.size())) ||
      (!has_ellipsis && !function.variadic &&
       value_arguments.size() != function.parameters.size()) ||
      (!has_ellipsis && function.variadic &&
       value_arguments.size() + 1U < function.parameters.size())) {
    return Result<GenericInstance, ConstraintError>::failure(
        inferenceError(ConstraintErrorCode::CannotInfer,
                       "value argument count does not match the generic function parameters"));
  }

  std::unordered_map<std::uint32_t, TypeID> inferred;
  std::vector<std::string> trace;
  for (std::size_t index = 0; index < explicit_arguments.size(); ++index) {
    const TypeID argument = explicit_arguments[index];
    if (types_.type(argument) == nullptr || argument == types_.invalidType()) {
      return Result<GenericInstance, ConstraintError>::failure(
          inferenceError(ConstraintErrorCode::UnsatisfiedConstraint,
                         "explicit type argument is invalid", std::move(trace)));
    }
    const TypeID canonical_argument = types_.unalias(argument);
    inferred.emplace(function.type_parameters[index].type.value(), canonical_argument);
    trace.push_back("explicit " + types_.format(function.type_parameters[index].type) + " = " +
                    types_.format(canonical_argument));
  }

  std::unordered_set<std::uint32_t> parameter_ids;
  for (const TypeParameterDecl &parameter : function.type_parameters) {
    parameter_ids.insert(parameter.type.value());
  }
  const auto constraint_for = [&](TypeID parameter) -> const TypeSet * {
    if (contextual_constraints != nullptr) {
      const auto found = contextual_constraints->find(parameter.value());
      if (found != contextual_constraints->end()) {
        return &found->second;
      }
    }
    for (const TypeParameterDecl &candidate : function.type_parameters) {
      if (candidate.type == parameter) {
        return &candidate.constraint;
      }
    }
    return nullptr;
  };
  std::function<bool(TypeID, std::unordered_set<std::uint32_t> &)> contains_parameter =
      [&](TypeID candidate,
          std::unordered_set<std::uint32_t> &active) -> bool {
    candidate = types_.unalias(candidate);
    if (parameter_ids.count(candidate.value()) != 0) {
      return true;
    }
    if (!active.insert(candidate.value()).second) {
      return false;
    }
    const SemanticType *type = types_.type(candidate);
    bool result = false;
    if (type != nullptr) {
      switch (type->kind) {
      case TypeKind::Named:
        if (named_type_matcher) {
          if (const auto arguments = named_type_matcher(candidate, candidate)) {
            for (const auto &[argument, unused] : *arguments) {
              static_cast<void>(unused);
              result = result || contains_parameter(argument, active);
            }
          }
        }
        result = result ||
                 (type->complete && contains_parameter(type->underlying, active));
        break;
      case TypeKind::TypeParameter:
        result = type->complete && contains_parameter(type->underlying, active);
        break;
      case TypeKind::Pointer:
      case TypeKind::Array:
      case TypeKind::Slice:
      case TypeKind::Channel:
        result = contains_parameter(type->element, active);
        break;
      case TypeKind::Map:
        result = contains_parameter(type->key, active) ||
                 contains_parameter(type->element, active);
        break;
      case TypeKind::Tuple:
      case TypeKind::Signature:
        for (const TypeID element : type->elements) {
          result = result || contains_parameter(element, active);
        }
        break;
      case TypeKind::Struct:
        for (const StructField &field : type->fields) {
          result = result || contains_parameter(field.type, active);
        }
        break;
      case TypeKind::Interface:
        for (const Method &method : type->methods) {
          result = result || contains_parameter(method.signature, active);
        }
        break;
      case TypeKind::Invalid:
      case TypeKind::Basic:
      case TypeKind::Alias:
        break;
      }
    }
    active.erase(candidate.value());
    return result;
  };
  const auto contains_type_parameter = [&](TypeID candidate) {
    std::unordered_set<std::uint32_t> active;
    return contains_parameter(candidate, active);
  };
  std::unordered_set<std::uint64_t> active_unification_pairs;
  std::function<Result<bool, ConstraintError>(TypeID, TypeID)> unify =
      [&](TypeID pattern_id, TypeID actual_id) -> Result<bool, ConstraintError> {
    pattern_id = types_.unalias(pattern_id);
    actual_id = types_.unalias(actual_id);
    if (parameter_ids.find(pattern_id.value()) != parameter_ids.end()) {
      const auto found = inferred.find(pattern_id.value());
      if (found == inferred.end()) {
        if (actual_id == pattern_id) {
          // A recursive call inside a generic function commonly presents the
          // declaration's own type parameter as the actual type (for example
          // f[M map[K]int](m M) calling f(m)).  This is still a useful
          // equation: the instantiated callee argument is the caller's M.
          // Recording the identity binding also lets dependent constraints
          // infer K without expanding the recursive call indefinitely.
          inferred.emplace(pattern_id.value(), actual_id);
          trace.push_back("inferred " + types_.format(pattern_id) + " = " +
                          types_.format(actual_id));
          return Result<bool, ConstraintError>::success(true);
        }
        inferred.emplace(pattern_id.value(), actual_id);
        trace.push_back("inferred " + types_.format(pattern_id) + " = " + types_.format(actual_id));
        return Result<bool, ConstraintError>::success(true);
      }
      if (!types_.identical(found->second, actual_id) &&
          !types_.identical(types_.underlying(found->second),
                            types_.underlying(actual_id))) {
        return Result<bool, ConstraintError>::failure(
            inferenceError(ConstraintErrorCode::ConflictingInference,
                           "type parameter " + types_.format(pattern_id) + " inferred as both " +
                               types_.format(found->second) + " and " + types_.format(actual_id),
                           trace));
      }
      const SemanticType *previous = types_.type(found->second);
      const SemanticType *actual = types_.type(actual_id);
      if (previous != nullptr && actual != nullptr && previous->kind != TypeKind::Named &&
          actual->kind == TypeKind::Named) {
        found->second = actual_id;
      }
      return Result<bool, ConstraintError>::success(true);
    }

    // Recursive named types may bring the same structural equation back to
    // the inference engine (for example F[T] against F[int], where F's
    // underlying signature contains F again). Reaching an equation already
    // being solved contributes no new information; treating it
    // coinductively also prevents unbounded recursion on valid Go types.
    const std::uint64_t pair_key =
        (static_cast<std::uint64_t>(pattern_id.value()) << 32U) | actual_id.value();
    if (!active_unification_pairs.insert(pair_key).second) {
      return Result<bool, ConstraintError>::success(true);
    }
    struct UnificationPairGuard final {
      ~UnificationPairGuard() { active.erase(key); }
      std::unordered_set<std::uint64_t> &active;
      std::uint64_t key;
    } pair_guard{active_unification_pairs, pair_key};

    // Two instantiations of the same generic named type carry direct
    // equations in their type argument lists. Compare those arguments before
    // expanding the named underlyings; recursive interfaces may otherwise
    // circle back to the same method signature without ever exposing T=int.
    if (named_type_matcher) {
      const auto equations = named_type_matcher(pattern_id, actual_id);
      if (equations) {
        for (const auto &[pattern_argument, actual_argument] : *equations) {
          auto equation = unify(pattern_argument, actual_argument);
          if (!equation) {
            return equation;
          }
        }
        return Result<bool, ConstraintError>::success(true);
      }
    }

    const SemanticType *pattern = types_.type(pattern_id);
    const SemanticType *actual = types_.type(actual_id);
    if (pattern == nullptr || actual == nullptr) {
      return Result<bool, ConstraintError>::failure(inferenceError(
          ConstraintErrorCode::CannotInfer, "type inference encountered an invalid type", trace));
    }
    if (pattern->kind == TypeKind::Named) {
      const TypeID underlying = types_.underlying(pattern_id);
      bool depends_on_parameter =
          underlying != types_.invalidType() && contains_type_parameter(underlying);
      if (!depends_on_parameter && named_type_matcher) {
        // A recursive generic instance may only expose its parameter through
        // its instance record: the structural walk stops when its underlying
        // refers back to the same named node.
        if (const auto self_arguments = named_type_matcher(pattern_id, pattern_id)) {
          for (const auto &[argument, unused] : *self_arguments) {
            static_cast<void>(unused);
            depends_on_parameter =
                depends_on_parameter || contains_type_parameter(argument);
          }
        }
      }
      if (underlying != types_.invalidType() && depends_on_parameter) {
        return unify(underlying, actual_id);
      }
      return Result<bool, ConstraintError>::success(true);
    }
    if (pattern->kind == TypeKind::Interface) {
      const MethodSet actual_methods = buildMethodSet(actual_id, types_);
      for (const Method &required : pattern->methods) {
        const MethodSetEntry *found = actual_methods.lookup(required.package_path, required.name);
        if (found == nullptr) {
          return Result<bool, ConstraintError>::failure(inferenceError(
              ConstraintErrorCode::CannotInfer,
              "argument type " + types_.format(actual_id) + " has no method " + required.name,
              trace));
        }
        auto method = unify(required.signature, found->method.signature);
        if (!method) {
          return method;
        }
      }
      return Result<bool, ConstraintError>::success(true);
    }
    // Fixed named/basic parameters contribute no equations. Their ordinary
    // assignment compatibility is checked after type arguments are known.
    if (pattern->kind == TypeKind::Basic) {
      return Result<bool, ConstraintError>::success(true);
    }
    if (actual->kind == TypeKind::TypeParameter) {
      const TypeSet *constraint = constraint_for(actual_id);
      const TypeID core = constraint == nullptr ? types_.invalidType()
                                                : coreType(*constraint, types_);
      if (core != types_.invalidType()) {
        actual_id = core;
        actual = types_.type(actual_id);
      }
    }
    if (actual->kind == TypeKind::Named) {
      actual_id = types_.underlying(actual_id);
      actual = types_.type(actual_id);
      if (actual == nullptr) {
        return Result<bool, ConstraintError>::failure(
            inferenceError(ConstraintErrorCode::CannotInfer,
                           "argument named type has no complete underlying type", trace));
      }
    }
    if (pattern->kind != actual->kind) {
      return Result<bool, ConstraintError>::failure(
          inferenceError(ConstraintErrorCode::CannotInfer,
                         "argument and parameter have different type constructors", trace));
    }
    const auto unify_element = [&](TypeID left, TypeID right) { return unify(left, right); };
    switch (pattern->kind) {
    case TypeKind::Pointer:
    case TypeKind::Slice:
      return unify_element(pattern->element, actual->element);
    case TypeKind::Array:
      if (pattern->array_length != actual->array_length) {
        return Result<bool, ConstraintError>::failure(inferenceError(
            ConstraintErrorCode::CannotInfer, "array lengths differ during type inference", trace));
      }
      return unify_element(pattern->element, actual->element);
    case TypeKind::Map: {
      auto key = unify_element(pattern->key, actual->key);
      return key ? unify_element(pattern->element, actual->element) : key;
    }
    case TypeKind::Channel:
      // Function-argument inference is inexact at the outer channel: infer
      // from the element and let assignment checking enforce direction.
      return unify_element(pattern->element, actual->element);
    case TypeKind::Struct:
      if (pattern->fields.size() != actual->fields.size()) {
        return Result<bool, ConstraintError>::failure(inferenceError(
            ConstraintErrorCode::CannotInfer, "struct shapes differ during type inference", trace));
      }
      for (std::size_t index = 0; index < pattern->fields.size(); ++index) {
        const StructField &left = pattern->fields[index];
        const StructField &right = actual->fields[index];
        if (left.name != right.name || left.tag != right.tag || left.embedded != right.embedded) {
          return Result<bool, ConstraintError>::failure(
              inferenceError(ConstraintErrorCode::CannotInfer,
                             "struct fields differ during type inference", trace));
        }
        auto field = unify_element(left.type, right.type);
        if (!field) {
          return field;
        }
      }
      return Result<bool, ConstraintError>::success(true);
    case TypeKind::Tuple:
    case TypeKind::Signature:
      if (pattern->elements.size() != actual->elements.size() ||
          pattern->result_count != actual->result_count || pattern->variadic != actual->variadic) {
        return Result<bool, ConstraintError>::failure(
            inferenceError(ConstraintErrorCode::CannotInfer,
                           "tuple or signature shapes differ during type inference", trace));
      }
      for (std::size_t index = 0; index < pattern->elements.size(); ++index) {
        auto element = unify_element(pattern->elements[index], actual->elements[index]);
        if (!element) {
          return element;
        }
      }
      return Result<bool, ConstraintError>::success(true);
    case TypeKind::Invalid:
    case TypeKind::Basic:
    case TypeKind::Named:
    case TypeKind::Alias:
    case TypeKind::Interface:
    case TypeKind::TypeParameter:
      break;
    }
    return Result<bool, ConstraintError>::failure(inferenceError(
        ConstraintErrorCode::CannotInfer, "unsupported type form during inference", trace));
  };

  const std::size_t fixed_count =
      function.variadic ? function.parameters.size() - 1U : function.parameters.size();
  const auto infer_argument = [&](std::size_t index) -> Result<bool, ConstraintError> {
    TypeID parameter = function.parameters[std::min(index, fixed_count)];
    if (function.variadic && !has_ellipsis && index >= fixed_count) {
      const SemanticType *slice = types_.type(types_.underlying(parameter));
      if (slice == nullptr || slice->kind != TypeKind::Slice) {
        return Result<bool, ConstraintError>::failure(
            inferenceError(ConstraintErrorCode::CannotInfer,
                           "variadic generic parameter is not a slice", std::move(trace)));
      }
      parameter = slice->element;
    }
    const TypeID normalized_parameter = types_.unalias(parameter);
    if (types_.isUntyped(value_arguments[index].type) &&
        parameter_ids.count(normalized_parameter.value()) != 0 &&
        inferred.count(normalized_parameter.value()) != 0) {
      // Typed arguments are processed first. Once they determine a direct
      // type parameter, an untyped argument contributes only an assignment
      // check (including representability), not a conflicting default type.
      return Result<bool, ConstraintError>::success(true);
    }
    return unify(parameter, inferenceArgumentType(value_arguments[index], types_));
  };
  for (std::size_t index = 0; index < value_arguments.size(); ++index) {
    if (types_.isUntyped(value_arguments[index].type)) {
      continue;
    }
    auto unified = infer_argument(index);
    if (!unified) {
      return Result<GenericInstance, ConstraintError>::failure(unified.error());
    }
  }
  if (contextual_signature.isValid()) {
    const SemanticType *context = types_.type(types_.underlying(contextual_signature));
    if (context == nullptr || context->kind != TypeKind::Signature ||
        context->elements.size() != function.parameters.size() + function.results.size() ||
        context->result_count != function.results.size() || context->variadic != function.variadic) {
      return Result<GenericInstance, ConstraintError>::failure(
          inferenceError(ConstraintErrorCode::CannotInfer,
                         "generic function does not match the contextual function shape", trace));
    }
    for (std::size_t index = 0; index < function.parameters.size(); ++index) {
      auto equation = unify(function.parameters[index], context->elements[index]);
      if (!equation) {
        return Result<GenericInstance, ConstraintError>::failure(equation.error());
      }
    }
    for (std::size_t index = 0; index < function.results.size(); ++index) {
      auto equation = unify(function.results[index],
                            context->elements[function.parameters.size() + index]);
      if (!equation) {
        return Result<GenericInstance, ConstraintError>::failure(equation.error());
      }
    }
  }
  std::optional<ConstraintError> constraint_substitution_error;
  const auto substitute_constraint = [&](const TypeSet &source) -> std::optional<TypeSet> {
    constraint_substitution_error.reset();
    TypeSet result = source;
    for (TypeTerm &term : result.terms) {
      std::unordered_set<std::uint32_t> active;
      auto substituted = substitute(term.type, inferred, active, named_type_substituter);
      if (!substituted) {
        constraint_substitution_error = substituted.error();
        return std::nullopt;
      }
      term.type = substituted.value();
    }
    for (Method &method : result.methods) {
      std::unordered_set<std::uint32_t> active;
      auto substituted = substitute(method.signature, inferred, active,
                                    named_type_substituter);
      if (!substituted) {
        constraint_substitution_error = substituted.error();
        return std::nullopt;
      }
      method.signature = substituted.value();
    }
    return result;
  };

  const auto infer_constraints = [&]() -> std::optional<ConstraintError> {
    // Constraint type inference closes equations such as F ~*Q, M map[K]V,
    // and interface{ M(R) }. Repeat because solving one parameter may expose
    // a singleton constraint for another.
    for (std::size_t iteration = 0; iteration <= function.type_parameters.size(); ++iteration) {
      const std::size_t before = inferred.size();
      for (const TypeParameterDecl &parameter : function.type_parameters) {
        const auto resolved = substitute_constraint(parameter.constraint);
        if (!resolved) {
          continue;
        }
        const auto known = inferred.find(parameter.type.value());
        if (known == inferred.end()) {
          if (!resolved->all_types && resolved->terms.size() == 1U &&
              !resolved->terms.front().approximation &&
              !contains_type_parameter(resolved->terms.front().type)) {
            inferred.emplace(parameter.type.value(), resolved->terms.front().type);
          }
          continue;
        }
        if (!resolved->methods.empty()) {
          const TypeID required = types_.interfaceType(resolved->methods);
          auto method_equations = unify(required, known->second);
          if (!method_equations) {
            return method_equations.error();
          }
        }
        if (resolved->terms.size() == 1U &&
            contains_type_parameter(resolved->terms.front().type)) {
          TypeID actual = known->second;
          if (const TypeSet *actual_constraint = constraint_for(actual)) {
            const TypeID core = coreType(*actual_constraint, types_);
            if (core != types_.invalidType()) {
              actual = core;
            }
          }
          auto term_equations = unify(resolved->terms.front().type, actual);
          if (!term_equations) {
            return term_equations.error();
          }
        }
      }
      if (inferred.size() == before) {
        break;
      }
    }
    return std::nullopt;
  };
  if (const auto constraint_error = infer_constraints()) {
    return Result<GenericInstance, ConstraintError>::failure(*constraint_error);
  }
  for (std::size_t index = 0; index < value_arguments.size(); ++index) {
    if (!types_.isUntyped(value_arguments[index].type)) {
      continue;
    }
    auto unified = infer_argument(index);
    if (!unified) {
      return Result<GenericInstance, ConstraintError>::failure(unified.error());
    }
  }
  if (const auto constraint_error = infer_constraints()) {
    return Result<GenericInstance, ConstraintError>::failure(*constraint_error);
  }

  std::vector<TypeID> type_arguments;
  type_arguments.reserve(function.type_parameters.size());
  for (const TypeParameterDecl &parameter : function.type_parameters) {
    const auto found = inferred.find(parameter.type.value());
    if (found == inferred.end()) {
      return Result<GenericInstance, ConstraintError>::failure(
          inferenceError(ConstraintErrorCode::CannotInfer,
                         "cannot infer type argument for " + types_.format(parameter.type), trace));
    }
    const auto resolved_constraint = substitute_constraint(parameter.constraint);
    if (!resolved_constraint) {
      const std::string detail = constraint_substitution_error
                                     ? ": " + constraint_substitution_error->message
                                     : std::string{};
      return Result<GenericInstance, ConstraintError>::failure(
          inferenceError(ConstraintErrorCode::CannotInfer,
                         "cannot substitute the dependent constraint for " +
                             types_.format(parameter.type) + detail,
                         trace));
    }
    bool satisfies = typeInSet(found->second, *resolved_constraint, types_);
    if (const TypeSet *argument_constraint = constraint_for(found->second)) {
      satisfies = !argument_constraint->empty;
      if (resolved_constraint->comparable && !argument_constraint->comparable) {
        satisfies = !argument_constraint->all_types &&
                    std::all_of(argument_constraint->terms.begin(),
                                argument_constraint->terms.end(), [&](const TypeTerm &term) {
                                  return types_.isStrictlyComparable(term.type);
                                });
      }
      if (satisfies && !resolved_constraint->all_types) {
        for (const TypeTerm &term : argument_constraint->terms) {
          if (!typeInSet(term.type, *resolved_constraint, types_)) {
            satisfies = false;
            break;
          }
        }
      }
    }
    if (!satisfies) {
      trace.push_back(types_.format(found->second) + " is outside the normalized type set for " +
                      types_.format(parameter.type));
      return Result<GenericInstance, ConstraintError>::failure(
          inferenceError(ConstraintErrorCode::UnsatisfiedConstraint,
                         "type argument " + types_.format(found->second) + " does not satisfy " +
                             types_.format(parameter.type),
                         std::move(trace)));
    }
    type_arguments.push_back(found->second);
  }

  const auto validate_arguments =
      [&](ArrayRef<TypeID> instantiated_parameters) -> std::optional<ConstraintError> {
    const std::size_t instantiated_fixed =
        function.variadic ? instantiated_parameters.size() - 1U : instantiated_parameters.size();
    for (std::size_t index = 0; index < value_arguments.size(); ++index) {
      TypeID destination = instantiated_parameters[std::min(index, instantiated_fixed)];
      if (function.variadic && !has_ellipsis && index >= instantiated_fixed) {
        const SemanticType *slice = types_.type(types_.underlying(destination));
        if (slice == nullptr || slice->kind != TypeKind::Slice) {
          return inferenceError(ConstraintErrorCode::CannotInfer,
                                "instantiated variadic parameter is not a slice", trace);
        }
        destination = slice->element;
      }
      if (!assignableTo(value_arguments[index], destination, types_)) {
        return inferenceError(ConstraintErrorCode::CannotInfer,
                              "cannot infer a common type: argument type " +
                                  types_.format(value_arguments[index].type) +
                                  " is not assignable to instantiated parameter " +
                                  types_.format(destination),
                              trace);
      }
    }
    return std::nullopt;
  };

  const std::string key =
      instanceKey(function.origin, ArrayRef<TypeID>(type_arguments.data(), type_arguments.size()));
  const auto cached = cache_.find(key);
  if (cached != cache_.end()) {
    GenericInstance instance = instances_[cached->second];
    const SemanticType *signature = types_.type(instance.signature);
    if (signature == nullptr || signature->kind != TypeKind::Signature) {
      return Result<GenericInstance, ConstraintError>::failure(
          inferenceError(ConstraintErrorCode::CannotInfer,
                         "cached generic instance has an invalid signature", std::move(trace)));
    }
    const std::size_t parameter_count = signature->elements.size() - signature->result_count;
    if (const auto error =
            validate_arguments(ArrayRef<TypeID>(signature->elements.data(), parameter_count))) {
      return Result<GenericInstance, ConstraintError>::failure(*error);
    }
    instance.cache_hit = true;
    return Result<GenericInstance, ConstraintError>::success(std::move(instance));
  }
  if (!active_.insert(key).second) {
    return Result<GenericInstance, ConstraintError>::failure(
        inferenceError(ConstraintErrorCode::RecursiveInstantiation,
                       "recursive generic instance " + key, std::move(trace)));
  }

  std::unordered_set<std::uint32_t> substitution_stack;
  std::vector<TypeID> parameters;
  std::vector<TypeID> results;
  parameters.reserve(function.parameters.size());
  results.reserve(function.results.size());
  for (const TypeID parameter : function.parameters) {
    auto substituted =
        substitute(parameter, inferred, substitution_stack, named_type_substituter);
    if (!substituted) {
      active_.erase(key);
      return Result<GenericInstance, ConstraintError>::failure(substituted.error());
    }
    parameters.push_back(substituted.value());
  }
  for (const TypeID result : function.results) {
    auto substituted =
        substitute(result, inferred, substitution_stack, named_type_substituter);
    if (!substituted) {
      active_.erase(key);
      return Result<GenericInstance, ConstraintError>::failure(substituted.error());
    }
    results.push_back(substituted.value());
  }
  if (const auto error =
          validate_arguments(ArrayRef<TypeID>(parameters.data(), parameters.size()))) {
    active_.erase(key);
    return Result<GenericInstance, ConstraintError>::failure(*error);
  }
  const TypeID signature =
      types_.signature(std::move(parameters), std::move(results), function.variadic);
  active_.erase(key);
  if (signature == types_.invalidType()) {
    return Result<GenericInstance, ConstraintError>::failure(
        inferenceError(ConstraintErrorCode::CannotInfer,
                       "instantiation produced an invalid signature", std::move(trace)));
  }
  GenericInstance instance{function.origin, std::move(type_arguments), signature, false};
  cache_.emplace(key, instances_.size());
  instances_.push_back(instance);
  return Result<GenericInstance, ConstraintError>::success(std::move(instance));
}

} // namespace lions::sema
