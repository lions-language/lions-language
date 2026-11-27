// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_SEMA_SEMANTICCORE_H
#define LIONS_SEMA_SEMANTICCORE_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Basic/SourceLocation.h"
#include "lions/Lex/Token.h"

#include <cstdint>
#include <deque>
#include <functional>
#include <iosfwd>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lions::sema {

template <typename Tag> class DenseSemanticID final {
public:
  constexpr DenseSemanticID() noexcept = default;
  explicit constexpr DenseSemanticID(std::uint32_t value) noexcept : value_(value) {}

  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(DenseSemanticID, DenseSemanticID) noexcept = default;

private:
  std::uint32_t value_ = 0;
};

using ScopeID = DenseSemanticID<struct ScopeIDTag>;
using ObjectID = DenseSemanticID<struct ObjectIDTag>;
using TypeID = DenseSemanticID<struct TypeIDTag>;
using ExpressionID = DenseSemanticID<struct ExpressionIDTag>;

enum class ScopeKind : std::uint8_t {
  Universe,
  Package,
  File,
  Function,
  Block,
  Label,
};

[[nodiscard]] std::string_view scopeKindName(ScopeKind kind) noexcept;

enum class ObjectKind : std::uint8_t {
  Invalid,
  PackageName,
  Constant,
  TypeName,
  Variable,
  Function,
  Field,
  Builtin,
  Nil,
  Label,
};

[[nodiscard]] std::string_view objectKindName(ObjectKind kind) noexcept;
[[nodiscard]] bool isExportedIdentifier(std::string_view name) noexcept;

struct SemanticObject final {
  ObjectID id;
  ObjectKind kind = ObjectKind::Invalid;
  std::string name;
  std::string package_path;
  TypeID type;
  ScopeID parent_scope;
  SourceSpan declaration;
  // A declaration is visible at offsets >= visible_from. Package declarations
  // use zero because their scope begins before every source declaration.
  std::uint32_t visible_from = 0;
  bool exported = false;
  bool used = false;
  bool recovered = false;
};

struct SemanticScope final {
  ScopeID id;
  ScopeKind kind = ScopeKind::Block;
  ScopeID parent;
  SourceSpan extent;
  std::vector<ScopeID> children;
  std::vector<ObjectID> declarations;
};

enum class DeclarationErrorCode : std::uint8_t {
  InvalidScope,
  EmptyName,
  DuplicateName,
};

struct DeclarationError final {
  DeclarationErrorCode code;
  std::string message;
  ObjectID previous;
};

// ScopeGraph owns the lexical scope tree and object identity table. The blank
// identifier receives an ObjectID for diagnostics but is never entered in a
// lookup map and therefore cannot conflict with another declaration.
class ScopeGraph final {
public:
  ScopeGraph();

  [[nodiscard]] ScopeID universeScope() const noexcept { return universe_scope_; }
  [[nodiscard]] ScopeID packageScope() const noexcept { return package_scope_; }
  [[nodiscard]] ScopeID addScope(ScopeKind kind, ScopeID parent, SourceSpan extent = {});
  [[nodiscard]] Result<ObjectID, DeclarationError> declareObject(ScopeID scope, ObjectKind kind,
                                                                 std::string name, TypeID type = {},
                                                                 SourceSpan declaration = {},
                                                                 std::uint32_t visible_from = 0,
                                                                 std::string package_path = {});
  [[nodiscard]] ObjectID addInvalidObject(ScopeID scope, std::string name,
                                          SourceSpan declaration = {});
  [[nodiscard]] ObjectID lookupLocal(ScopeID scope, std::string_view name,
                                     std::uint32_t use_offset = UINT32_MAX) const;
  [[nodiscard]] ObjectID lookup(ScopeID scope, std::string_view name,
                                std::uint32_t use_offset = UINT32_MAX) const;
  [[nodiscard]] const SemanticScope *scope(ScopeID id) const noexcept;
  [[nodiscard]] SemanticScope *scope(ScopeID id) noexcept;
  [[nodiscard]] const SemanticObject *object(ObjectID id) const noexcept;
  [[nodiscard]] SemanticObject *object(ObjectID id) noexcept;
  [[nodiscard]] ArrayRef<SemanticScope> scopes() const noexcept;
  [[nodiscard]] ArrayRef<SemanticObject> objects() const noexcept;

private:
  using BindingMap = std::map<std::string, ObjectID, std::less<>>;

  ScopeID universe_scope_;
  ScopeID package_scope_;
  std::vector<SemanticScope> scopes_;
  std::vector<SemanticObject> objects_;
  std::vector<BindingMap> bindings_;
};

enum class TypeKind : std::uint8_t {
  Invalid,
  Basic,
  Named,
  Alias,
  Pointer,
  Array,
  Slice,
  Struct,
  Map,
  Channel,
  Tuple,
  Signature,
  Interface,
  TypeParameter,
};

[[nodiscard]] std::string_view semanticTypeKindName(TypeKind kind) noexcept;

enum class BasicKind : std::uint8_t {
  Bool,
  Int,
  Int8,
  Int16,
  Int32,
  Int64,
  Uint,
  Uint8,
  Uint16,
  Uint32,
  Uint64,
  Uintptr,
  Float32,
  Float64,
  Complex64,
  Complex128,
  String,
  UntypedBool,
  UntypedInt,
  UntypedRune,
  UntypedFloat,
  UntypedComplex,
  UntypedString,
  UntypedNil,
};

[[nodiscard]] std::string_view basicKindName(BasicKind kind) noexcept;

enum class ChannelDirection : std::uint8_t {
  SendReceive,
  SendOnly,
  ReceiveOnly,
};

struct StructField final {
  std::string name;
  TypeID type;
  std::string tag;
  bool embedded = false;
  bool exported = false;
  // Unexported field identity includes its declaring package. Exported fields
  // deliberately ignore this value when unnamed struct types are interned.
  std::string package_path;
};

struct Method final {
  std::string name;
  TypeID signature;
  bool pointer_receiver = false;
  std::string package_path;
};

struct SemanticType final {
  TypeID id;
  TypeKind kind = TypeKind::Invalid;
  BasicKind basic = BasicKind::Int;
  std::string name;
  std::string package_path;
  TypeID element;
  TypeID key;
  TypeID underlying;
  std::uint64_t array_length = 0;
  ChannelDirection channel_direction = ChannelDirection::SendReceive;
  std::vector<TypeID> elements;
  std::vector<StructField> fields;
  std::vector<Method> methods;
  std::uint32_t result_count = 0;
  bool variadic = false;
  bool complete = true;
};

enum class TypeErrorCode : std::uint8_t {
  InvalidType,
  InvalidElement,
  DuplicateField,
  InvalidUnderlying,
  AlreadyCompleted,
};

struct TypeError final {
  TypeErrorCode code;
  std::string message;
};

// TypeContext interns unnamed structural types but deliberately allocates a
// fresh identity for every defined Named type. Alias nodes preserve source
// identity while Identical follows their target.
class TypeContext final {
public:
  TypeContext();

  [[nodiscard]] TypeID invalidType() const noexcept { return invalid_type_; }
  [[nodiscard]] TypeID basic(BasicKind kind) const noexcept;
  [[nodiscard]] TypeID pointerTo(TypeID element);
  [[nodiscard]] TypeID arrayOf(std::uint64_t length, TypeID element);
  [[nodiscard]] TypeID sliceOf(TypeID element);
  [[nodiscard]] TypeID mapOf(TypeID key, TypeID element);
  [[nodiscard]] TypeID channelOf(ChannelDirection direction, TypeID element);
  [[nodiscard]] Result<TypeID, TypeError> structure(std::vector<StructField> fields);
  [[nodiscard]] TypeID tuple(std::vector<TypeID> elements);
  [[nodiscard]] TypeID signature(std::vector<TypeID> parameters, std::vector<TypeID> results,
                                 bool variadic = false);
  [[nodiscard]] TypeID interfaceType(std::vector<Method> methods = {});
  [[nodiscard]] TypeID typeParameter(std::string name, TypeID constraint);
  [[nodiscard]] Result<bool, TypeError> setTypeParameterConstraint(TypeID parameter,
                                                                   TypeID constraint,
                                                                   TypeID core = {});
  [[nodiscard]] TypeID named(std::string package_path, std::string name);
  [[nodiscard]] TypeID alias(std::string package_path, std::string name, TypeID target);
  [[nodiscard]] Result<bool, TypeError> setNamedUnderlying(TypeID named, TypeID underlying);
  [[nodiscard]] Result<bool, TypeError> validateNamedRecursion(TypeID named) const;
  [[nodiscard]] Result<bool, TypeError> addMethod(TypeID named, Method method);

  [[nodiscard]] const SemanticType *type(TypeID id) const noexcept;
  [[nodiscard]] SemanticType *type(TypeID id) noexcept;
  [[nodiscard]] TypeID unalias(TypeID id) const noexcept;
  [[nodiscard]] TypeID underlying(TypeID id) const noexcept;
  [[nodiscard]] bool identical(TypeID left, TypeID right) const noexcept;
  [[nodiscard]] bool identicalIgnoringTags(TypeID left, TypeID right) const;
  [[nodiscard]] bool isNamed(TypeID id) const noexcept;
  [[nodiscard]] bool isUntyped(TypeID id) const noexcept;
  [[nodiscard]] bool isInteger(TypeID id) const noexcept;
  [[nodiscard]] bool isNumeric(TypeID id) const noexcept;
  [[nodiscard]] bool isOrdered(TypeID id) const noexcept;
  [[nodiscard]] bool isBoolean(TypeID id) const noexcept;
  [[nodiscard]] bool isString(TypeID id) const noexcept;
  [[nodiscard]] bool isComparable(TypeID id) const noexcept;
  [[nodiscard]] bool isStrictlyComparable(TypeID id) const noexcept;
  [[nodiscard]] TypeID defaultType(TypeID id) const noexcept;
  [[nodiscard]] const std::deque<SemanticType> &types() const noexcept { return types_; }
  [[nodiscard]] std::string format(TypeID id) const;

private:
  [[nodiscard]] TypeID addType(SemanticType type);
  [[nodiscard]] TypeID intern(std::string key, SemanticType type);

  TypeID invalid_type_;
  std::vector<TypeID> basic_types_;
  // push_back preserves references and pointers to existing elements. Sema
  // routinely interns result types while inspecting another type, so stable
  // addresses are part of the TypeContext query contract.
  std::deque<SemanticType> types_;
  std::unordered_map<std::string, TypeID> interned_;
};

enum class DependencyKind : std::uint8_t {
  DirectType,
  IndirectType,
  Value,
  Initialization,
};

struct DeclarationDependency final {
  ObjectID target;
  DependencyKind kind = DependencyKind::Value;
};

enum class DeclarationState : std::uint8_t {
  Unchecked,
  Checking,
  Complete,
  InvalidCycle,
};

struct DeclarationNode final {
  ObjectID object;
  DeclarationState state = DeclarationState::Unchecked;
  std::vector<DeclarationDependency> dependencies;
};

struct DeclarationCycle final {
  std::vector<ObjectID> objects;
  bool legal_recursive_type = false;
};

class DeclarationGraph final {
public:
  void addDeclaration(ObjectID object);
  void addDependency(ObjectID source, ObjectID target, DependencyKind kind);
  [[nodiscard]] std::vector<DeclarationCycle> checkCycles();
  [[nodiscard]] const DeclarationNode *node(ObjectID object) const noexcept;

private:
  std::vector<DeclarationNode> nodes_;
  std::unordered_map<std::uint32_t, std::size_t> index_;
};

enum class ConstantKind : std::uint8_t {
  Invalid,
  Bool,
  Integer,
  Rational,
  Complex,
  String,
  Nil,
};

[[nodiscard]] std::string_view constantKindName(ConstantKind kind) noexcept;

// Integer and rational components are canonical base-10 strings. Rational
// denominators are positive; gcd normalization makes equality deterministic.
struct ConstantValue final {
  ConstantKind kind = ConstantKind::Invalid;
  std::string real_numerator;
  std::string real_denominator = "1";
  std::string imaginary_numerator = "0";
  std::string imaginary_denominator = "1";
  std::string text;
  bool boolean = false;

  [[nodiscard]] bool isValid() const noexcept { return kind != ConstantKind::Invalid; }
  [[nodiscard]] std::string format() const;
  friend bool operator==(const ConstantValue &, const ConstantValue &) noexcept = default;

  [[nodiscard]] static ConstantValue invalid();
  [[nodiscard]] static ConstantValue booleanValue(bool value);
  [[nodiscard]] static ConstantValue integer(std::string_view spelling);
  [[nodiscard]] static ConstantValue floating(std::string_view spelling);
  [[nodiscard]] static ConstantValue imaginary(std::string_view spelling);
  [[nodiscard]] static ConstantValue rune(std::string_view normalized_utf8);
  [[nodiscard]] static ConstantValue string(std::string value);
  [[nodiscard]] static ConstantValue nil();
};

enum class ConstantErrorCode : std::uint8_t {
  InvalidLiteral,
  InvalidOperator,
  DivisionByZero,
  InvalidShift,
  NotRepresentable,
};

struct ConstantError final {
  ConstantErrorCode code;
  std::string message;
};

[[nodiscard]] Result<ConstantValue, ConstantError>
evaluateUnaryConstant(lex::TokenKind operation, const ConstantValue &operand);
[[nodiscard]] Result<ConstantValue, ConstantError>
evaluateBinaryConstant(lex::TokenKind operation, const ConstantValue &left,
                       const ConstantValue &right);
[[nodiscard]] bool representable(const ConstantValue &value, TypeID destination,
                                 const TypeContext &types);
[[nodiscard]] Result<ConstantValue, ConstantError>
convertConstantValue(const ConstantValue &value, TypeID destination, const TypeContext &types);
[[nodiscard]] ConstantValue iotaConstant(std::uint64_t specification_index);

enum class OperandMode : std::uint8_t {
  Invalid,
  NoValue,
  Builtin,
  Type,
  Constant,
  Variable,
  MapIndex,
  Value,
  Nil,
  CommaOk,
};

[[nodiscard]] std::string_view operandModeName(OperandMode mode) noexcept;

struct Operand final {
  Operand() = default;
  Operand(OperandMode operand_mode, TypeID operand_type, ConstantValue operand_constant = {},
          ObjectID operand_object = {}, ExpressionID operand_expression = {},
          bool is_addressable = false, bool is_call_result = false,
          bool is_statement_eligible = false,
          std::vector<TypeID> type_arguments = {})
      : mode(operand_mode), type(operand_type), constant(std::move(operand_constant)),
        object(operand_object), expression(operand_expression), addressable(is_addressable),
        call_result(is_call_result), statement_eligible(is_statement_eligible),
        explicit_type_arguments(std::move(type_arguments)) {}

  OperandMode mode = OperandMode::Invalid;
  TypeID type;
  ConstantValue constant;
  ObjectID object;
  ExpressionID expression;
  bool addressable = false;
  bool call_result = false;
  bool statement_eligible = false;
  std::vector<TypeID> explicit_type_arguments;
};

enum class ExpressionContext : std::uint8_t {
  Value,
  Type,
  Assignment,
  Conversion,
  Call,
  Constant,
  Statement,
};

class ExpressionTable final {
public:
  [[nodiscard]] ExpressionID record(Operand operand);
  [[nodiscard]] const Operand *lookup(ExpressionID id) const noexcept;
  [[nodiscard]] ArrayRef<Operand> operands() const noexcept;

private:
  std::vector<Operand> operands_;
};

enum class CheckErrorCode : std::uint8_t {
  InvalidOperand,
  WrongContext,
  TypeMismatch,
  NotAssignable,
  NotConvertible,
  ArityMismatch,
  InvalidCall,
  InvalidBuiltin,
  InvalidSelector,
  AmbiguousSelector,
};

struct CheckError final {
  CheckErrorCode code;
  std::string message;
};

[[nodiscard]] Result<Operand, CheckError> checkExpressionContext(Operand operand,
                                                                 ExpressionContext context);
[[nodiscard]] Result<Operand, CheckError> checkUnary(lex::TokenKind operation, Operand operand,
                                                     TypeContext &types);
[[nodiscard]] Result<Operand, CheckError> checkBinary(lex::TokenKind operation, Operand left,
                                                      Operand right, const TypeContext &types);

struct CompositeElement final {
  Operand key;
  std::string field_name;
  Operand value;
  bool keyed = false;
};

[[nodiscard]] Result<Operand, CheckError> checkCompositeLiteral(TypeID literal_type,
                                                                ArrayRef<CompositeElement> elements,
                                                                std::string_view accessing_package,
                                                                const TypeContext &types);
[[nodiscard]] Result<Operand, CheckError> checkFunctionLiteral(TypeID signature,
                                                               const TypeContext &types);
[[nodiscard]] Result<Operand, CheckError> checkIndex(Operand container, Operand index,
                                                     const TypeContext &types);
[[nodiscard]] Result<Operand, CheckError>
checkSlice(Operand container, const std::optional<Operand> &low, const std::optional<Operand> &high,
           const std::optional<Operand> &maximum, TypeContext &types);
[[nodiscard]] bool assignableTo(const Operand &source, TypeID destination,
                                const TypeContext &types);
[[nodiscard]] bool convertibleTo(TypeID source, TypeID destination, const TypeContext &types);
[[nodiscard]] Result<Operand, CheckError> convertOperand(Operand source, TypeID destination,
                                                         const TypeContext &types);

struct AssignmentTarget final {
  TypeID type;
  bool blank = false;
  bool assignable = true;
};

[[nodiscard]] Result<bool, CheckError>
checkAssignment(ArrayRef<TypeID> destinations, ArrayRef<Operand> sources, const TypeContext &types);
[[nodiscard]] Result<bool, CheckError>
checkAssignmentTargets(ArrayRef<AssignmentTarget> destinations, ArrayRef<Operand> sources,
                       const TypeContext &types);
[[nodiscard]] Result<std::vector<ObjectID>, CheckError>
checkShortDeclaration(ScopeGraph &scopes, ScopeID scope, ArrayRef<std::string> names,
                      ArrayRef<Operand> values, const TypeContext &types,
                      SourceSpan declaration = {}, std::uint32_t visible_from = 0);

enum class BuiltinKind : std::uint8_t {
  Append,
  Cap,
  Clear,
  Close,
  Complex,
  Copy,
  Delete,
  Imag,
  Len,
  Make,
  Max,
  Min,
  New,
  Panic,
  Print,
  Println,
  Real,
  Recover,
};

[[nodiscard]] std::string_view builtinKindName(BuiltinKind kind) noexcept;
[[nodiscard]] std::optional<BuiltinKind> lookupBuiltin(std::string_view name) noexcept;

[[nodiscard]] Result<Operand, CheckError> checkCall(TypeID callable, ArrayRef<Operand> arguments,
                                                    bool has_ellipsis, const TypeContext &types);
[[nodiscard]] Result<Operand, CheckError>
checkBuiltin(BuiltinKind builtin, ArrayRef<Operand> arguments, TypeContext &types,
             bool has_ellipsis = false, bool array_length_constant_eligible = true);
[[nodiscard]] Result<bool, CheckError> checkGoDeferCall(const Operand &call_result);

enum class SelectionKind : std::uint8_t {
  FieldValue,
  MethodValue,
  MethodExpression,
};

struct Selection final {
  SelectionKind kind = SelectionKind::FieldValue;
  TypeID receiver;
  TypeID type;
  std::vector<std::uint32_t> index_path;
  std::string name;
  bool indirect = false;
};

[[nodiscard]] Result<Selection, CheckError>
lookupFieldOrMethod(TypeID receiver, std::string_view name, bool addressable, bool type_expression,
                    TypeContext &types, std::string_view accessing_package = {});

void printScopeGraph(const ScopeGraph &graph, std::ostream &stream);
void printTypeContext(const TypeContext &types, std::ostream &stream);

static_assert(sizeof(ScopeID) == 4);
static_assert(sizeof(ObjectID) == 4);
static_assert(sizeof(TypeID) == 4);
static_assert(sizeof(ExpressionID) == 4);

} // namespace lions::sema

#endif
