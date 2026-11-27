// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/AdvancedSemantics.h"

#include <array>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using lions::ArrayRef;
using namespace lions::sema;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <typename Element, std::size_t Size>
ArrayRef<Element> ref(const std::array<Element, Size> &values) {
  return ArrayRef<Element>(values.data(), values.size());
}

template <typename Element> ArrayRef<Element> ref(const std::vector<Element> &values) {
  return ArrayRef<Element>(values.data(), values.size());
}

Operand value(TypeID type) {
  return Operand{OperandMode::Value, type, {}, {}, {}, false, false, false};
}

TypeID namedWithUnderlying(TypeContext &types, std::string name, TypeID underlying) {
  const TypeID result = types.named("example/p", std::move(name));
  expect(types.setNamedUnderlying(result, underlying).hasValue(),
         "named type fixture receives an underlying type");
  return result;
}

void chapter11() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID string = types.basic(BasicKind::String);
  const TypeID value_signature = types.signature({}, {integer});
  const TypeID wrong_signature = types.signature({}, {string});
  const TypeID value_interface =
      types.interfaceType({Method{"Value", value_signature, false, "example/p"}});
  const TypeID pointer_interface =
      types.interfaceType({Method{"Pointer", value_signature, false, "example/p"}});
  const TypeID item = namedWithUnderlying(types, "Item", integer);
  expect(types.addMethod(item, Method{"Value", value_signature, false, "example/p"}) &&
             types.addMethod(item, Method{"Pointer", value_signature, true, "example/p"}),
         "value and pointer receiver fixtures attach to one named type");
  const TypeID item_pointer = types.pointerTo(item);
  const MethodSet value_set = buildMethodSet(item, types);
  const MethodSet pointer_set = buildMethodSet(item_pointer, types);
  expect(value_set.lookup({}, "Value") != nullptr && value_set.lookup({}, "Pointer") == nullptr &&
             pointer_set.lookup({}, "Value") != nullptr &&
             pointer_set.lookup({}, "Pointer") != nullptr,
         "T and *T have distinct spec method sets");
  const auto pointer_missing = missingMethod(item, pointer_interface, types);
  expect(implements(item, value_interface, types) &&
             implements(item_pointer, pointer_interface, types) &&
             !implements(item, pointer_interface, types) && pointer_missing &&
             pointer_missing->reason == MissingMethodReason::PointerReceiver,
         "interface satisfaction reports a pointer-receiver-specific missing method");
  expect(assignableTo(value(item), value_interface, types) &&
             assignableTo(value(item_pointer), pointer_interface, types) &&
             !assignableTo(value(item), pointer_interface, types),
         "ordinary assignment and call kernels consume interface satisfaction");

  const TypeID wrong = namedWithUnderlying(types, "Wrong", integer);
  expect(types.addMethod(wrong, Method{"Value", wrong_signature, false, "example/p"}).hasValue(),
         "wrong-signature fixture attaches");
  const auto wrong_missing = missingMethod(wrong, value_interface, types);
  expect(wrong_missing && wrong_missing->reason == MissingMethodReason::WrongSignature &&
             wrong_missing->found.has_value(),
         "missingMethod distinguishes absence from a wrong signature");

  auto holder_shape = types.structure({StructField{"Item", item, {}, true, false, {}}});
  const TypeID holder = namedWithUnderlying(types, "Holder", holder_shape.value());
  expect(buildMethodSet(holder, types).lookup({}, "Value") != nullptr &&
             buildMethodSet(holder, types).lookup({}, "Pointer") == nullptr &&
             buildMethodSet(types.pointerTo(holder), types).lookup({}, "Pointer") != nullptr,
         "embedded T promotes value methods to S and pointer methods only to *S");

  const TypeID left = namedWithUnderlying(
      types, "Left", types.structure({StructField{"Item", item, {}, true, false, {}}}).value());
  const TypeID right = namedWithUnderlying(
      types, "Right", types.structure({StructField{"Item", item, {}, true, false, {}}}).value());
  const TypeID ambiguous =
      namedWithUnderlying(types, "Ambiguous",
                          types
                              .structure({StructField{"Left", left, {}, true, false, {}},
                                          StructField{"Right", right, {}, true, false, {}}})
                              .value());
  expect(buildMethodSet(ambiguous, types).lookup({}, "Value") == nullptr,
         "two promoted methods at the same shallowest depth cancel each other");
  const TypeID shadowed =
      namedWithUnderlying(types, "Shadowed",
                          types
                              .structure({StructField{"Value", integer, {}, false, false, {}},
                                          StructField{"Item", item, {}, true, false, {}}})
                              .value());
  expect(buildMethodSet(shadowed, types).lookup({}, "Value") == nullptr,
         "a shallower field shadows a promoted method in the method set");
  expect(buildMethodSet(value_interface, types).lookup({}, "Value") != nullptr &&
             buildMethodSet(types.pointerTo(value_interface), types).methods().empty(),
         "interface method sets are explicit while pointers to interfaces have none");
  auto interface_selection = lookupFieldOrMethod(value_interface, "Value", false, false, types);
  expect(interface_selection &&
             interface_selection.value().index_path == std::vector<std::uint32_t>({0}) &&
             !lookupFieldOrMethod(types.pointerTo(value_interface), "Value", false, false, types),
         "interface selectors expose the method index while pointer-to-interface selectors fail");
}

void chapter12() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID string = types.basic(BasicKind::String);
  const TypeID signature = types.signature({}, {integer});
  const TypeID required = types.interfaceType({Method{"M", signature, false, "example/p"}});
  const TypeID concrete = namedWithUnderlying(types, "Concrete", integer);
  expect(types.addMethod(concrete, Method{"M", signature, false, "example/p"}).hasValue(),
         "assertable concrete fixture implements the interface");
  auto asserted = checkTypeAssertion(required, concrete, true, types);
  expect(asserted && asserted.value().comma_ok &&
             asserted.value().operand.mode == OperandMode::CommaOk &&
             asserted.value().operand.type == concrete,
         "comma-ok assertion preserves asserted type and multi-value mode");
  const TypeID impossible = namedWithUnderlying(types, "Impossible", string);
  expect(!checkTypeAssertion(required, impossible, false, types),
         "a concrete type missing a required method is an impossible assertion");
  expect(!checkTypeAssertion(integer, concrete, false, types),
         "type assertion recovery rejects a non-interface source");

  const TypeID incompatible_interface =
      types.interfaceType({Method{"M", types.signature({}, {string}), false, "example/p"}});
  expect(!checkTypeAssertion(required, incompatible_interface, false, types),
         "interfaces with conflicting common method signatures have empty dynamic intersection");

  const TypeID other = namedWithUnderlying(types, "Other", string);
  expect(types.addMethod(other, Method{"M", signature, false, "example/p"}).hasValue(),
         "second type-switch concrete fixture implements the guard interface");
  const std::vector<TypeSwitchClause> clauses{{{concrete}}, {{TypeID{}, other}}};
  auto checked = checkTypeSwitch(required, ref(clauses), types);
  expect(checked && checked.value()[0].variable_type == concrete &&
             checked.value()[1].variable_type == required,
         "type-switch case variables use the singleton case type and otherwise the guard type");
  const TypeID alias = types.alias("example/p", "ConcreteAlias", concrete);
  const std::vector<TypeSwitchClause> duplicate{{{concrete}}, {{alias}}};
  auto duplicate_result = checkTypeSwitch(required, ref(duplicate), types);
  expect(!duplicate_result &&
             duplicate_result.error().code == DynamicTypeErrorCode::DuplicateCase &&
             duplicate_result.error().previous_case == 0U,
         "type switches reject duplicate cases after alias identity normalization");
  const std::vector<TypeSwitchClause> duplicate_nil{{{TypeID{}}}, {{TypeID{}}}};
  expect(!checkTypeSwitch(required, ref(duplicate_nil), types),
         "type switches reject duplicate nil cases without crashing recovery");
}

TypeSet integerConstraint(TypeContext &types) {
  ConstraintSpec specification;
  specification.union_terms.push_back(TypeTerm{types.basic(BasicKind::Int), true});
  auto normalized = normalizeConstraint(std::move(specification), types);
  expect(normalized.hasValue(), "~int constraint normalizes");
  if (normalized) {
    return std::move(normalized).value();
  }
  TypeSet recovery;
  recovery.all_types = false;
  recovery.empty = true;
  return recovery;
}

void chapter13() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID string = types.basic(BasicKind::String);
  ConstraintSpec specification;
  specification.union_terms = {{integer, true}, {string, false}};
  auto normalized = normalizeConstraint(specification, types);
  const TypeID user_integer = namedWithUnderlying(types, "UserInt", integer);
  expect(normalized && !normalized.value().all_types && normalized.value().terms.size() == 2U &&
             typeInSet(user_integer, normalized.value(), types) &&
             typeInSet(string, normalized.value(), types) &&
             !typeInSet(types.basic(BasicKind::Bool), normalized.value(), types),
         "union and approximation terms form a canonical finite type set");

  ConstraintSpec overlap;
  overlap.union_terms = {{integer, true}, {integer, false}};
  auto overlap_result = normalizeConstraint(std::move(overlap), types);
  expect(!overlap_result && overlap_result.error().code == ConstraintErrorCode::OverlappingTerm,
         "overlapping exact and approximation terms are rejected");

  ConstraintSpec comparable;
  comparable.union_terms = {{integer, false}, {types.sliceOf(integer), false}};
  comparable.comparable = true;
  auto comparable_result = normalizeConstraint(std::move(comparable), types);
  expect(comparable_result && comparable_result.value().terms.size() == 1U &&
             comparable_result.value().terms.front().type == integer &&
             !comparable_result.value().comparable,
         "comparable filters a finite union and is absorbed into its terms");

  ConstraintSpec broad;
  broad.union_terms = {{integer, true}, {string, true}};
  auto broad_set = normalizeConstraint(std::move(broad), types);
  ConstraintSpec narrow;
  narrow.union_terms = {{integer, false}};
  narrow.embedded.push_back(broad_set.value());
  auto intersection = normalizeConstraint(std::move(narrow), types);
  expect(intersection && intersection.value().terms.size() == 1U &&
             intersection.value().terms.front().type == integer &&
             !intersection.value().terms.front().approximation,
         "embedded constraints intersect rather than union their type terms");

  const TypeID send = types.channelOf(ChannelDirection::SendOnly, integer);
  const TypeID both = types.channelOf(ChannelDirection::SendReceive, integer);
  TypeSet channel_set;
  channel_set.all_types = false;
  channel_set.terms = {{send, false}, {both, false}};
  expect(coreType(channel_set, types) == send,
         "channel core type selects the shared restrictive direction");

  const std::vector<TypeParameterSpec> parameters{{"T", integerConstraint(types)},
                                                  {"U", TypeSet{}}};
  auto declared = checkTypeParameters(ref(parameters), types);
  expect(declared && declared.value().size() == 2U &&
             types.type(declared.value()[0].type)->kind == TypeKind::TypeParameter,
         "type parameter declarations receive stable identities and normalized constraints");
  const std::vector<TypeParameterSpec> duplicates{{"T", integerConstraint(types)},
                                                  {"T", integerConstraint(types)}};
  expect(!checkTypeParameters(ref(duplicates), types),
         "duplicate type parameter names are rejected transactionally");
  TypeSet empty;
  empty.all_types = false;
  empty.empty = true;
  const std::vector<TypeParameterSpec> empty_parameter{{"E", empty}};
  expect(!checkTypeParameters(ref(empty_parameter), types),
         "empty constraint type sets produce explicit recovery errors");
  ScopeGraph scopes;
  const ScopeID function = scopes.addScope(ScopeKind::Function, scopes.packageScope());
  const std::vector<TypeParameterSpec> scoped_parameters{{"Scoped", integerConstraint(types)}};
  auto scoped = checkTypeParameterScope(ref(scoped_parameters), types, scopes, function);
  expect(scoped && scoped.value().front().object == scopes.lookupLocal(function, "Scoped") &&
             scopes.object(scoped.value().front().object)->type ==
                 scoped.value().front().declaration.type,
         "type parameters occupy the declared function/type scope as TypeName objects");
  expect(!checkTypeParameterScope(ref(scoped_parameters), types, scopes, function),
         "type parameter scope insertion detects an existing binding before mutating the scope");
}

void chapter14() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID string = types.basic(BasicKind::String);
  const std::vector<TypeParameterSpec> specifications{{"T", integerConstraint(types)}};
  auto parameters = checkTypeParameters(ref(specifications), types);
  const TypeID parameter = parameters.value().front().type;
  GenericFunction first{ObjectID{101},
                        parameters.value(),
                        {types.sliceOf(parameter)},
                        {types.pointerTo(parameter)},
                        false};
  GenericInstanceCache cache(types);
  const std::array<Operand, 1> arguments{value(types.sliceOf(integer))};
  auto inferred = cache.instantiate(first, {}, ref(arguments));
  auto repeated = cache.instantiate(first, {}, ref(arguments));
  const SemanticType *inferred_signature =
      inferred ? types.type(inferred.value().signature) : nullptr;
  const SemanticType *inferred_parameter =
      inferred_signature == nullptr || inferred_signature->elements.size() < 2U
          ? nullptr
          : types.type(types.underlying(inferred_signature->elements[0]));
  const SemanticType *inferred_result =
      inferred_signature == nullptr || inferred_signature->elements.size() < 2U
          ? nullptr
          : types.type(types.underlying(inferred_signature->elements[1]));
  expect(inferred && repeated && inferred.value().type_arguments.front() == integer &&
             inferred_signature != nullptr && inferred_signature->kind == TypeKind::Signature &&
             inferred_signature->result_count == 1U && inferred_parameter != nullptr &&
             inferred_parameter->kind == TypeKind::Slice &&
             inferred_parameter->element == integer && inferred_result != nullptr &&
             inferred_result->kind == TypeKind::Pointer && inferred_result->element == integer &&
             !inferred.value().cache_hit && repeated.value().cache_hit && cache.size() == 1U,
         "function argument inference substitutes nested types and canonicalizes instances");
  const TypeID named_slice = namedWithUnderlying(types, "Integers", types.sliceOf(integer));
  const std::array<Operand, 1> named_arguments{value(named_slice)};
  auto named_inference = cache.instantiate(first, {}, ref(named_arguments));
  expect(named_inference && named_inference.value().type_arguments.front() == integer,
         "inference matches a structural parameter against a named argument's underlying type");
  const TypeID integer_alias = types.alias("example/p", "IntegerAlias", integer);
  const std::array<TypeID, 1> alias_explicit{integer_alias};
  auto alias_instance = cache.instantiate(first, ref(alias_explicit), ref(arguments));
  expect(alias_instance && alias_instance.value().cache_hit && cache.size() == 1U,
         "alias type arguments canonicalize to the same generic instance cache key");

  const TypeID method_pattern = types.signature({parameter}, {});
  const TypeID method_interface =
      types.interfaceType({Method{"Accept", method_pattern, false, "example/p"}});
  const TypeID worker = namedWithUnderlying(types, "Worker", integer);
  expect(
      types.addMethod(worker, Method{"Accept", types.signature({integer}, {}), false, "example/p"})
          .hasValue(),
      "interface inference fixture attaches a concrete method");
  GenericFunction through_interface{
      ObjectID{105}, parameters.value(), {method_interface}, {parameter}, false};
  const std::array<Operand, 1> worker_arguments{value(worker)};
  auto interface_inference = cache.instantiate(through_interface, {}, ref(worker_arguments));
  expect(interface_inference && interface_inference.value().type_arguments.front() == integer &&
             implements(worker, types.type(interface_inference.value().signature)->elements.front(),
                        types),
         "interface method signatures participate in inference and substitution");

  GenericFunction send_channel{ObjectID{106},
                               parameters.value(),
                               {types.channelOf(ChannelDirection::SendOnly, parameter)},
                               {},
                               false};
  const std::array<Operand, 1> bidirectional_argument{
      value(types.channelOf(ChannelDirection::SendReceive, integer))};
  expect(cache.instantiate(send_channel, {}, ref(bidirectional_argument)).hasValue(),
         "inexact channel inference ignores direction before assignment validates it");
  GenericFunction bidirectional_channel{ObjectID{107},
                                        parameters.value(),
                                        {types.channelOf(ChannelDirection::SendReceive, parameter)},
                                        {},
                                        false};
  const std::array<Operand, 1> receive_argument{
      value(types.channelOf(ChannelDirection::ReceiveOnly, integer))};
  expect(!cache.instantiate(bidirectional_channel, {}, ref(receive_argument)),
         "final instantiated-argument checking rejects a directed channel for a bidirectional "
         "parameter");

  GenericFunction variadic{ObjectID{108}, parameters.value(), {types.sliceOf(parameter)}, {}, true};
  const std::array<Operand, 1> slice_ellipsis{value(types.sliceOf(integer))};
  auto ellipsis_instance = cache.instantiate(variadic, {}, ref(slice_ellipsis), true);
  expect(ellipsis_instance && ellipsis_instance.value().type_arguments.front() == integer,
         "generic variadic inference distinguishes a slice ellipsis from element arguments");
  expect(!cache.instantiate(first, {}, ref(arguments), true),
         "ellipsis is rejected for a non-variadic generic function");

  const std::array<TypeID, 1> bad_explicit{types.basic(BasicKind::Bool)};
  expect(!cache.instantiate(first, ref(bad_explicit), ref(arguments)),
         "explicit arguments still pass through normalized constraint satisfaction");

  GenericFunction conflict{ObjectID{102}, parameters.value(), {parameter, parameter}, {}, false};
  const std::array<Operand, 2> conflicting_arguments{value(integer), value(string)};
  auto conflict_result = cache.instantiate(conflict, {}, ref(conflicting_arguments));
  expect(!conflict_result &&
             conflict_result.error().code == ConstraintErrorCode::ConflictingInference &&
             !conflict_result.error().trace.empty(),
         "unification reports conflicting inferences with a deterministic trace");

  const std::vector<TypeParameterSpec> two_specs{{"T", TypeSet{}}, {"U", TypeSet{}}};
  auto two_parameters = checkTypeParameters(ref(two_specs), types);
  GenericFunction partial{ObjectID{103},
                          two_parameters.value(),
                          {two_parameters.value()[0].type, two_parameters.value()[1].type},
                          {two_parameters.value()[1].type},
                          false};
  const std::array<TypeID, 1> first_explicit{integer};
  const std::array<Operand, 2> partial_arguments{value(integer), value(string)};
  auto partial_instance = cache.instantiate(partial, ref(first_explicit), ref(partial_arguments));
  expect(partial_instance &&
             partial_instance.value().type_arguments == std::vector<TypeID>({integer, string}),
         "partial explicit type arguments leave the suffix available for inference");

  GenericFunction uninferable{ObjectID{104}, parameters.value(), {}, {parameter}, false};
  auto no_arguments = cache.instantiate(uninferable, {}, {});
  expect(!no_arguments && no_arguments.error().code == ConstraintErrorCode::CannotInfer,
         "a type parameter absent from value parameters fails without an invented default");
}

void chapter15() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  auto slice_range = checkRange(types.sliceOf(integer), types);
  auto string_range = checkRange(types.basic(BasicKind::String), types);
  auto integer_range = checkRange(integer, types);
  expect(slice_range && slice_range.value().maximum_variables == 2U &&
             slice_range.value().value == integer && string_range &&
             string_range.value().value == types.basic(BasicKind::Int32) && integer_range &&
             integer_range.value().maximum_variables == 1U,
         "range computes slice, UTF-8 string, and Go 1.22 integer iteration types");
  const TypeID receive = types.channelOf(ChannelDirection::ReceiveOnly, integer);
  const TypeID send = types.channelOf(ChannelDirection::SendOnly, integer);
  const TypeID both = types.channelOf(ChannelDirection::SendReceive, integer);
  expect(checkRange(receive, types) && !checkRange(send, types) &&
             checkSend(both, value(integer), types) && !checkSend(receive, value(integer), types) &&
             checkReceive(both, true, types) && !checkReceive(send, false, types),
         "range/send/receive enforce channel direction at their semantic boundary");

  const TypeID yield =
      types.signature({integer, types.basic(BasicKind::String)}, {types.basic(BasicKind::Bool)});
  const TypeID iterator = types.signature({yield}, {});
  auto iterator_range = checkRange(iterator, types);
  expect(iterator_range && iterator_range.value().kind == RangeKind::IteratorFunction &&
             iterator_range.value().key == integer &&
             iterator_range.value().value == types.basic(BasicKind::String),
         "Go 1.23 range-over-function validates yield shape and exposes up to two values");
  const TypeID bad_yield = types.signature({integer}, {integer});
  expect(!checkRange(types.signature({bad_yield}, {}), types),
         "iterator yield must return the predeclared bool type");

  const std::array<std::uint32_t, 3> parents{0, 0, 1};
  const std::vector<LabelTarget> labels{{"Loop", 0, 0, LabelTargetKind::For},
                                        {"Inside", 1, 5, LabelTargetKind::Statement},
                                        {"Unused", 0, 9, LabelTargetKind::Statement}};
  const std::vector<BranchUse> branches{
      {BranchKind::Continue, "Loop", 2, 2, true, false, false, false, false},
      {BranchKind::Goto, "Inside", 0, 1, false, false, false, false, false},
      {BranchKind::Goto, "Loop", 0, 1, false, false, false, false, false},
      {BranchKind::Fallthrough, {}, 1, 4, false, true, false, false, false}};
  const std::vector<LocalDeclarationPoint> declarations{{0, 3}};
  const auto branch_errors =
      checkBranchTargets(ref(branches), ref(labels), ref(declarations), ref(parents));
  bool jump_into = false;
  bool bad_fallthrough = false;
  bool unused = false;
  for (const StatementError &error : branch_errors) {
    jump_into = jump_into || error.code == StatementErrorCode::JumpIntoBlock;
    bad_fallthrough = bad_fallthrough || error.code == StatementErrorCode::InvalidBranch;
    unused = unused || error.code == StatementErrorCode::UnusedLabel;
  }
  expect(jump_into && bad_fallthrough && unused,
         "branch checking catches jumps into blocks, misplaced fallthrough, and unused labels");
}

void chapter16() {
  InitializationGraph graph;
  graph.addNode(InitializationNode{ObjectID{1}, 1, 0, true, false});
  graph.addNode(InitializationNode{ObjectID{2}, 2, 0, true, false});
  graph.addNode(InitializationNode{ObjectID{3}, 3, 0, true, false});
  graph.addNode(InitializationNode{ObjectID{4}, 4, 0, false, true});
  graph.addDependency(ObjectID{1}, ObjectID{2});
  graph.addDependency(ObjectID{1}, ObjectID{4});
  graph.addDependency(ObjectID{4}, ObjectID{3});
  const InitializationOrder order = graph.compute();
  expect(
      order.cycle.empty() &&
          order.objects == std::vector<ObjectID>({ObjectID{2}, ObjectID{3}, ObjectID{1}}),
      "initialization order removes function nodes while preserving their transitive dependencies");

  InitializationGraph cyclic;
  cyclic.addNode(InitializationNode{ObjectID{5}, 1, 0, true, false});
  cyclic.addNode(InitializationNode{ObjectID{6}, 2, 0, true, false});
  cyclic.addDependency(ObjectID{5}, ObjectID{6});
  cyclic.addDependency(ObjectID{6}, ObjectID{5});
  const InitializationOrder cycle = cyclic.compute();
  expect(cycle.cycle.size() == 3U && cycle.cycle.front() == cycle.cycle.back(),
         "initialization cycles retain a closed deterministic object path");

  InitializationGraph grouped;
  grouped.addNode(InitializationNode{ObjectID{10}, 1, 77, true, false});
  grouped.addNode(InitializationNode{ObjectID{11}, 1, 77, true, false});
  grouped.addNode(InitializationNode{ObjectID{12}, 2, 0, true, false});
  grouped.addDependency(ObjectID{11}, ObjectID{12});
  expect(grouped.compute().objects == std::vector<ObjectID>({ObjectID{12}, ObjectID{10}}),
         "one multi-variable initializer waits for the union of all group dependencies");

  TypeContext types;
  const TypeID empty = types.signature({}, {});
  const TypeID bad = types.signature({types.basic(BasicKind::Int)}, {});
  const std::vector<EntryFunction> valid{{"init", empty, false, false},
                                         {"main", empty, false, false}};
  expect(checkEntryFunctions("main", ref(valid), types).empty(),
         "valid init and main entry signatures are accepted");
  const std::vector<EntryFunction> invalid{{"init", bad, false, false},
                                           {"main", empty, false, true}};
  const auto entry_errors = checkEntryFunctions("main", ref(invalid), types);
  expect(entry_errors.size() == 2U && entry_errors[0].code == EntryErrorCode::InvalidInit &&
             entry_errors[1].code == EntryErrorCode::InvalidMain,
         "init/main reject parameters, receivers, results, and type parameters");
  expect(checkEntryFunctions("main", {}, types).front().code == EntryErrorCode::MissingMain,
         "package main without func main has a stable entry error");

  auto module = effectiveLanguageVersion("go1.20.4", std::nullopt);
  auto downgraded = effectiveLanguageVersion("go1.24", std::string_view("go1.19"));
  expect(module && module.value() == "go1.20" && downgraded && downgraded.value() == "go1.21" &&
             !effectiveLanguageVersion("go1.24", std::string_view("go1.25")) &&
             !effectiveLanguageVersion("go1.24.bad", std::nullopt) &&
             !effectiveLanguageVersion("go1x.24", std::nullopt) &&
             !effectiveLanguageVersion("go1.25", std::string_view("go1.20")) &&
             !effectiveLanguageVersion("go1.24", std::string_view("go1.23.1")) &&
             effectiveLanguageVersion("go1.24rc1", std::nullopt),
         "effective language versions normalize patch releases and apply the Go 1.21 file floor");
}

void chapter17() {
  TypeContext types;
  const SemanticInvalidValue recovery = SemanticInvalidValue::invalid(types, ObjectID{7});
  expect(recovery.type == types.invalidType() && recovery.operand.mode == OperandMode::Invalid &&
             recovery.object == ObjectID{7} && recovery.suppress_follow_on,
         "one explicit recovery value ties invalid type, operand, and object propagation together");

  const std::array<std::string, 5> names{"counter", "count", "country", "value", "zzzz"};
  const SemanticDiagnostic candidate = diagnoseCandidates("cout", {}, ref(names));
  expect(candidate.code == SemanticDiagnosticCode::UndefinedName && !candidate.notes.empty() &&
             candidate.notes.front().message.find("count") != std::string::npos,
         "undefined-name candidates are distance-ranked and bounded");

  SemanticDiagnosticBuffer diagnostics(2);
  SemanticDiagnostic first{SemanticDiagnosticCode::InvalidOperand, {}, "root one", {}};
  SemanticDiagnostic second{SemanticDiagnosticCode::InvalidStatement, {}, "root two", {}};
  expect(diagnostics.report(first, 11) && !diagnostics.report(first, 11) &&
             diagnostics.report(second, 12) && !diagnostics.report(second, 13) &&
             diagnostics.stopped() && diagnostics.diagnostics().size() == 3U &&
             diagnostics.diagnostics().back().code == SemanticDiagnosticCode::TooManyErrors &&
             diagnostics.suppressedCount() == 2U,
         "diagnostics suppress one cascade root and stop with one stable limit diagnostic");

  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID signature = types.signature({}, {integer});
  const MissingMethodResult missing{Method{"M", signature, false, "example/p"}, std::nullopt,
                                    MissingMethodReason::Absent, "missing method M"};
  expect(diagnoseMissingMethod(missing, {}, types).notes.size() == 1U,
         "missing-method diagnostics carry the required signature as a note");
  ConstraintError inference{ConstraintErrorCode::CannotInfer,
                            "cannot infer T",
                            {"T appears in result only", "no explicit argument"}};
  expect(diagnoseInferenceFailure(inference, {}).notes.size() == 2U,
         "inference diagnostics preserve the solver trace without flattening it into prose");
}

} // namespace

int main(int argument_count, char **arguments) {
  if (argument_count != 2) {
    std::cerr << "usage: lions-advanced-semantics-tests CHAPTER\n";
    return 2;
  }
  const std::string_view chapter = arguments[1];
  if (chapter == "11") {
    chapter11();
  } else if (chapter == "12") {
    chapter12();
  } else if (chapter == "13") {
    chapter13();
  } else if (chapter == "14") {
    chapter14();
  } else if (chapter == "15") {
    chapter15();
  } else if (chapter == "16") {
    chapter16();
  } else if (chapter == "17") {
    chapter17();
  } else {
    std::cerr << "unknown advanced semantic chapter\n";
    return 2;
  }
  if (failures != 0) {
    std::cerr << failures << " advanced semantic chapter assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 3 advanced semantics chapter " << chapter << '\n';
  return 0;
}
