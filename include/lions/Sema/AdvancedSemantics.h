// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_SEMA_ADVANCEDSEMANTICS_H
#define LIONS_SEMA_ADVANCEDSEMANTICS_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Basic/SourceLocation.h"
#include "lions/Sema/SemanticCore.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace lions::sema {

// Chapters 11-12: method sets, interface satisfaction, and dynamic types.

struct MethodSetEntry final {
  Method method;
  std::vector<std::uint32_t> index_path;
  bool indirect = false;
};

class MethodSet final {
public:
  [[nodiscard]] ArrayRef<MethodSetEntry> methods() const noexcept {
    return ArrayRef<MethodSetEntry>(methods_.data(), methods_.size());
  }
  [[nodiscard]] const MethodSetEntry *lookup(std::string_view package_path,
                                             std::string_view name) const noexcept;

private:
  friend MethodSet buildMethodSet(TypeID, const TypeContext &);
  std::vector<MethodSetEntry> methods_;
};

enum class MissingMethodReason : std::uint8_t {
  Absent,
  WrongSignature,
  PointerReceiver,
  Ambiguous,
  FieldCollision,
};

struct MissingMethodResult final {
  Method required;
  std::optional<Method> found;
  MissingMethodReason reason = MissingMethodReason::Absent;
  std::string message;
};

[[nodiscard]] MethodSet buildMethodSet(TypeID receiver, const TypeContext &types);
[[nodiscard]] std::optional<MissingMethodResult> missingMethod(TypeID value, TypeID interface_type,
                                                               const TypeContext &types,
                                                               bool static_interface_check = true);
[[nodiscard]] bool implements(TypeID value, TypeID interface_type, const TypeContext &types);

enum class DynamicTypeErrorCode : std::uint8_t {
  SourceNotInterface,
  ImpossibleAssertion,
  DuplicateCase,
  InvalidCase,
};

struct DynamicTypeError final {
  DynamicTypeErrorCode code;
  std::string message;
  std::optional<std::size_t> previous_case;
};

struct TypeAssertionResult final {
  Operand operand;
  bool comma_ok = false;
};

[[nodiscard]] Result<TypeAssertionResult, DynamicTypeError>
checkTypeAssertion(TypeID source_interface, TypeID asserted_type, bool comma_ok,
                   const TypeContext &types);

// An invalid TypeID denotes the predeclared nil case. The default clause is not
// represented here because it never participates in duplicate-type checks.
struct TypeSwitchClause final {
  std::vector<TypeID> cases;
};

struct TypeSwitchClauseResult final {
  TypeID variable_type;
};

[[nodiscard]] Result<std::vector<TypeSwitchClauseResult>, DynamicTypeError>
checkTypeSwitch(TypeID source_interface, ArrayRef<TypeSwitchClause> clauses,
                const TypeContext &types);

// Chapters 13-14: normalized constraint type sets and generic instances.

struct TypeTerm final {
  TypeID type;
  bool approximation = false;
};

struct TypeSet final {
  std::vector<Method> methods;
  std::vector<TypeTerm> terms;
  bool all_types = true;
  bool comparable = false;
  bool empty = false;
};

struct ConstraintSpec final {
  std::vector<Method> methods;
  std::vector<TypeTerm> union_terms;
  std::vector<TypeSet> embedded;
  bool comparable = false;
};

enum class ConstraintErrorCode : std::uint8_t {
  InvalidMethod,
  DuplicateMethod,
  InvalidTerm,
  OverlappingTerm,
  EmptyTypeSet,
  DuplicateTypeParameter,
  UnsatisfiedConstraint,
  CannotInfer,
  ConflictingInference,
  InvalidTypeArgumentCount,
  RecursiveInstantiation,
};

struct ConstraintError final {
  ConstraintErrorCode code;
  std::string message;
  std::vector<std::string> trace;
};

[[nodiscard]] Result<TypeSet, ConstraintError> normalizeConstraint(ConstraintSpec specification,
                                                                   const TypeContext &types);
[[nodiscard]] bool typeInSet(TypeID type, const TypeSet &set, const TypeContext &types);
[[nodiscard]] TypeID coreType(const TypeSet &set, const TypeContext &types) noexcept;

struct TypeParameterSpec final {
  std::string name;
  TypeSet constraint;
};

struct TypeParameterDecl final {
  TypeID type;
  TypeSet constraint;
};

struct TypeParameterBinding final {
  TypeParameterDecl declaration;
  ObjectID object;
};

[[nodiscard]] Result<std::vector<TypeParameterDecl>, ConstraintError>
checkTypeParameters(ArrayRef<TypeParameterSpec> parameters, TypeContext &types);
[[nodiscard]] Result<std::vector<TypeParameterBinding>, ConstraintError>
checkTypeParameterScope(ArrayRef<TypeParameterSpec> parameters, TypeContext &types,
                        ScopeGraph &scopes, ScopeID scope, SourceSpan declaration = {},
                        std::uint32_t visible_from = 0);

struct GenericFunction final {
  ObjectID origin;
  std::vector<TypeParameterDecl> type_parameters;
  std::vector<TypeID> parameters;
  std::vector<TypeID> results;
  bool variadic = false;
};

struct GenericInstance final {
  ObjectID origin;
  std::vector<TypeID> type_arguments;
  TypeID signature;
  bool cache_hit = false;
};

using GenericNamedTypeSubstituter = std::function<TypeID(
    TypeID, const std::unordered_map<std::uint32_t, TypeID> &)>;
using GenericNamedTypeMatcher = std::function<
    std::optional<std::vector<std::pair<TypeID, TypeID>>>(TypeID, TypeID)>;

class GenericInstanceCache final {
public:
  explicit GenericInstanceCache(TypeContext &types) : types_(types) {}

  [[nodiscard]] Result<GenericInstance, ConstraintError>
  instantiate(const GenericFunction &function, ArrayRef<TypeID> explicit_arguments,
              ArrayRef<Operand> value_arguments, bool has_ellipsis = false,
              const std::unordered_map<std::uint32_t, TypeSet> *contextual_constraints = nullptr,
              const GenericNamedTypeSubstituter &named_type_substituter = {},
              const GenericNamedTypeMatcher &named_type_matcher = {},
              TypeID contextual_signature = {});
  [[nodiscard]] std::size_t size() const noexcept { return instances_.size(); }

private:
  [[nodiscard]] Result<TypeID, ConstraintError>
  substitute(TypeID type, const std::unordered_map<std::uint32_t, TypeID> &arguments,
             std::unordered_set<std::uint32_t> &active,
             const GenericNamedTypeSubstituter &named_type_substituter);

  TypeContext &types_;
  std::vector<GenericInstance> instances_;
  std::unordered_map<std::string, std::size_t> cache_;
  std::unordered_set<std::string> active_;
};

// Chapters 15-16: statement legality and deterministic initialization.

enum class RangeKind : std::uint8_t {
  Array,
  Slice,
  String,
  Map,
  Channel,
  Integer,
  IteratorFunction,
};

struct RangeResult final {
  RangeKind kind = RangeKind::Array;
  TypeID key;
  TypeID value;
  std::uint8_t maximum_variables = 0;
};

enum class StatementErrorCode : std::uint8_t {
  InvalidRange,
  InvalidSend,
  InvalidReceive,
  InvalidBranch,
  MissingLabel,
  JumpIntoBlock,
  JumpOverDeclaration,
  UnusedLabel,
};

struct StatementError final {
  StatementErrorCode code;
  std::string message;
  std::optional<std::size_t> related;
};

[[nodiscard]] Result<RangeResult, StatementError> checkRange(TypeID range_type, TypeContext &types);
[[nodiscard]] Result<bool, StatementError> checkSend(TypeID channel, const Operand &value,
                                                     const TypeContext &types);
[[nodiscard]] Result<Operand, StatementError> checkReceive(TypeID channel, bool comma_ok,
                                                           const TypeContext &types);

enum class BranchKind : std::uint8_t {
  Break,
  Continue,
  Goto,
  Fallthrough,
};

enum class LabelTargetKind : std::uint8_t {
  Statement,
  For,
  Switch,
  Select,
};

struct LabelTarget final {
  std::string name;
  std::uint32_t block = 0;
  std::uint32_t order = 0;
  LabelTargetKind kind = LabelTargetKind::Statement;
};

struct BranchUse final {
  BranchKind kind = BranchKind::Break;
  std::string label;
  std::uint32_t block = 0;
  std::uint32_t order = 0;
  bool in_loop = false;
  bool in_switch = false;
  bool in_select = false;
  bool final_switch_clause = false;
  bool last_nonempty_statement = false;
};

struct LocalDeclarationPoint final {
  std::uint32_t block = 0;
  std::uint32_t order = 0;
};

[[nodiscard]] std::vector<StatementError>
checkBranchTargets(ArrayRef<BranchUse> branches, ArrayRef<LabelTarget> labels,
                   ArrayRef<LocalDeclarationPoint> declarations,
                   ArrayRef<std::uint32_t> block_parents);

struct InitializationNode final {
  ObjectID object;
  std::uint32_t source_order = 0;
  std::uint32_t initializer_group = 0;
  bool has_initializer = true;
  bool function = false;
};

struct InitializationOrder final {
  std::vector<ObjectID> objects;
  std::vector<ObjectID> cycle;
};

class InitializationGraph final {
public:
  void addNode(InitializationNode node);
  void addDependency(ObjectID source, ObjectID dependency);
  [[nodiscard]] InitializationOrder compute() const;

private:
  std::vector<InitializationNode> nodes_;
  std::unordered_map<std::uint32_t, std::size_t> indices_;
  std::vector<std::vector<ObjectID>> dependencies_;
};

struct EntryFunction final {
  std::string name;
  TypeID signature;
  bool has_receiver = false;
  bool generic = false;
};

enum class EntryErrorCode : std::uint8_t {
  InvalidInit,
  InvalidMain,
  MissingMain,
  InvalidLanguageVersion,
};

struct EntryError final {
  EntryErrorCode code;
  std::string message;
  std::optional<std::size_t> function;
};

[[nodiscard]] std::vector<EntryError> checkEntryFunctions(std::string_view package_name,
                                                          ArrayRef<EntryFunction> functions,
                                                          const TypeContext &types);
[[nodiscard]] Result<std::string, EntryError>
effectiveLanguageVersion(std::string_view module_version,
                         std::optional<std::string_view> file_version);

// Chapter 17: structured semantic recovery and bounded candidate diagnostics.

enum class SemanticDiagnosticCode : std::uint16_t {
  InvalidOperand,
  UndefinedName,
  MissingMethod,
  InferenceFailure,
  InvalidStatement,
  CascadingError,
  TooManyErrors,
};

struct SemanticDiagnosticNote final {
  SourceSpan source;
  std::string message;
};

struct SemanticDiagnostic final {
  SemanticDiagnosticCode code = SemanticDiagnosticCode::InvalidOperand;
  SourceSpan primary;
  std::string message;
  std::vector<SemanticDiagnosticNote> notes;
};

struct SemanticInvalidValue final {
  TypeID type;
  Operand operand;
  ObjectID object;
  bool suppress_follow_on = true;

  [[nodiscard]] static SemanticInvalidValue invalid(TypeContext &types, ObjectID object = {});
};

class SemanticDiagnosticBuffer final {
public:
  explicit SemanticDiagnosticBuffer(std::size_t error_limit = 10) : error_limit_(error_limit) {}

  [[nodiscard]] bool report(SemanticDiagnostic diagnostic,
                            std::optional<std::uint64_t> cascade_key = std::nullopt);
  [[nodiscard]] ArrayRef<SemanticDiagnostic> diagnostics() const noexcept {
    return ArrayRef<SemanticDiagnostic>(diagnostics_.data(), diagnostics_.size());
  }
  [[nodiscard]] std::size_t suppressedCount() const noexcept { return suppressed_count_; }
  [[nodiscard]] bool stopped() const noexcept { return stopped_; }

private:
  std::size_t error_limit_;
  std::size_t suppressed_count_ = 0;
  bool stopped_ = false;
  std::unordered_set<std::uint64_t> cascade_roots_;
  std::vector<SemanticDiagnostic> diagnostics_;
};

[[nodiscard]] SemanticDiagnostic diagnoseCandidates(std::string_view name, SourceSpan source,
                                                    ArrayRef<std::string> candidates);
[[nodiscard]] SemanticDiagnostic diagnoseMissingMethod(const MissingMethodResult &missing,
                                                       SourceSpan source, const TypeContext &types);
[[nodiscard]] SemanticDiagnostic diagnoseInferenceFailure(const ConstraintError &error,
                                                          SourceSpan source);

} // namespace lions::sema

#endif
