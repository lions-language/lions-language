// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_MIR_CORE_H
#define LIONS_MIR_CORE_H

#include "lions/Basic/Result.h"
#include "lions/HIR/TypedHIR.h"

#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace lions::mir::core {

template <typename Tag> class DenseID final {
public:
  constexpr DenseID() noexcept = default;
  explicit constexpr DenseID(std::uint32_t value) noexcept : value_(value) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(DenseID, DenseID) noexcept = default;
  friend constexpr bool operator<(DenseID left, DenseID right) noexcept {
    return left.value_ < right.value_;
  }

private:
  std::uint32_t value_ = 0;
};

using LocalID = DenseID<struct LocalIDTag>;
using GlobalID = DenseID<struct GlobalIDTag>;
using BasicBlockID = DenseID<struct BasicBlockIDTag>;
using SourceInfoID = DenseID<struct SourceInfoIDTag>;
using SafepointID = DenseID<struct SafepointIDTag>;
using InstanceID = DenseID<struct InstanceIDTag>;

enum class Phase : std::uint8_t {
  Built,
  Analyzed,
  Optimized,
};

[[nodiscard]] std::string_view phaseName(Phase phase) noexcept;

enum class TypeShape : std::uint8_t {
  Invalid,
  Void,
  Bool,
  Int,
  String,
  Slice,
  Map,
  Array,
  Pointer,
  Interface,
  Tuple,
  Aggregate,
  UnsafePointer,
};

struct TypeRef final {
  TypeRef() noexcept = default;
  TypeRef(sema::TypeID id, TypeShape shape) noexcept
      : id(id), shape(shape), integer_bits(shape == TypeShape::Int ? 64U : 0U),
        integer_signed(shape == TypeShape::Int) {}

  sema::TypeID id;
  TypeShape shape = TypeShape::Invalid;
  bool managed_reference = false;
  std::uint8_t integer_bits = 0;
  bool integer_signed = false;
  sema::TypeID element_id;
  TypeShape element_shape = TypeShape::Invalid;
  std::uint8_t element_integer_bits = 0;
  bool element_integer_signed = false;
  sema::TypeID key_id;
  TypeShape key_shape = TypeShape::Invalid;
  std::uint8_t key_integer_bits = 0;
  bool key_integer_signed = false;
  std::uint64_t array_length = 0;
  std::vector<TypeRef> element_types;
  std::vector<sema::TypeID> field_ids;
  std::vector<TypeShape> field_shapes;
  std::vector<TypeRef> field_types;
  friend bool operator==(const TypeRef &, const TypeRef &) noexcept = default;
};

enum class SourceOrigin : std::uint8_t {
  User,
  Desugared,
  Synthetic,
};

struct SourceInfo final {
  SourceInfoID id;
  SourceSpan span;
  SourceOrigin origin = SourceOrigin::User;
  SourceInfoID parent;
  std::string reason;
};

enum class LocalRole : std::uint8_t {
  Return,
  Parameter,
  User,
  Temporary,
  Capture,
  RuntimeState,
};

enum class PointerShape : std::uint8_t {
  None,
  Managed,
  Interior,
  UnsafeUnknown,
  Aggregate,
};

enum class AllocationPlacement : std::uint8_t {
  Undecided,
  Stack,
  Heap,
  Unknown,
};

struct LocalDecl final {
  LocalID id;
  TypeRef type;
  LocalRole role = LocalRole::Temporary;
  PointerShape pointer_shape = PointerShape::None;
  AllocationPlacement placement = AllocationPlacement::Undecided;
  SourceInfoID source;
  std::string name;
  bool mutable_value = true;
  bool address_taken = false;
  LocalID interior_base;
};

enum class ProjectionKind : std::uint8_t {
  Dereference,
  Field,
  Index,
  Slice,
  InterfacePayload,
};

struct Projection final {
  ProjectionKind kind = ProjectionKind::Field;
  std::uint32_t index = 0;
  LocalID index_local;
  std::int64_t constant_index = 0;
  bool index_is_constant = false;
  TypeRef result_type;
  bool checked = false;
};

enum class PlaceKind : std::uint8_t {
  Local,
  Global,
  Discard,
};

struct Place final {
  PlaceKind kind = PlaceKind::Local;
  LocalID local;
  GlobalID global;
  TypeRef type;
  std::vector<Projection> projections;

  [[nodiscard]] static Place localPlace(LocalID local, TypeRef type);
  [[nodiscard]] static Place globalPlace(GlobalID global, TypeRef type);
  [[nodiscard]] static Place discard(TypeRef type);
};

enum class ConstantKind : std::uint8_t {
  Invalid,
  Integer,
  Boolean,
  String,
  Aggregate,
  Nil,
  Zero,
};

struct Constant final {
  ConstantKind kind = ConstantKind::Invalid;
  TypeRef type;
  std::int64_t integer = 0;
  bool boolean = false;
  std::string string;
  std::vector<Constant> elements;

  [[nodiscard]] static Constant integerValue(TypeRef type, std::int64_t value);
  [[nodiscard]] static Constant booleanValue(TypeRef type, bool value);
  [[nodiscard]] static Constant stringValue(TypeRef type, std::string value);
  [[nodiscard]] static Constant aggregateValue(TypeRef type, std::vector<Constant> elements);
  [[nodiscard]] static Constant nilValue(TypeRef type);
  [[nodiscard]] static Constant zeroValue(TypeRef type);
};

enum class OperandKind : std::uint8_t {
  Copy,
  Move,
  Constant,
};

struct Operand final {
  OperandKind kind = OperandKind::Constant;
  TypeRef type;
  Place place;
  Constant constant;

  [[nodiscard]] static Operand copy(Place place);
  [[nodiscard]] static Operand move(Place place);
  [[nodiscard]] static Operand fromConstant(Constant constant);
};

enum class UnaryOperator : std::uint8_t {
  Negate,
  LogicalNot,
  BitwiseNot,
};

enum class BinaryOperator : std::uint8_t {
  Add,
  Subtract,
  Multiply,
  Divide,
  Remainder,
  Equal,
  NotEqual,
  Less,
  LessEqual,
  Greater,
  GreaterEqual,
  LogicalAnd,
  LogicalOr,
  BitwiseAnd,
  BitwiseAndNot,
  BitwiseOr,
  BitwiseXor,
  ShiftLeft,
  ShiftRight,
};

enum class Effect : std::uint32_t {
  Read = 1U << 0U,
  Write = 1U << 1U,
  Allocate = 1U << 2U,
  MayPanic = 1U << 3U,
  MayBlock = 1U << 4U,
  MaySafepoint = 1U << 5U,
  Launch = 1U << 6U,
  Synchronize = 1U << 7U,
  Foreign = 1U << 8U,
  Volatile = 1U << 9U,
  Atomic = 1U << 10U,
};

class EffectSet final {
public:
  constexpr EffectSet() noexcept = default;
  explicit constexpr EffectSet(std::uint32_t bits) noexcept : bits_(bits) {}
  constexpr EffectSet(Effect effect) noexcept : bits_(static_cast<std::uint32_t>(effect)) {}

  [[nodiscard]] constexpr bool empty() const noexcept { return bits_ == 0; }
  [[nodiscard]] constexpr bool contains(Effect effect) const noexcept {
    return (bits_ & static_cast<std::uint32_t>(effect)) != 0;
  }
  [[nodiscard]] constexpr std::uint32_t bits() const noexcept { return bits_; }
  constexpr void insert(Effect effect) noexcept { bits_ |= static_cast<std::uint32_t>(effect); }
  friend constexpr bool operator==(EffectSet, EffectSet) noexcept = default;
  friend constexpr EffectSet operator|(EffectSet left, EffectSet right) noexcept {
    return EffectSet(left.bits_ | right.bits_);
  }

private:
  std::uint32_t bits_ = 0;
};

[[nodiscard]] std::string formatEffects(EffectSet effects);

enum class RvalueKind : std::uint8_t {
  Use,
  Unary,
  Binary,
  CheckedBinary,
  Convert,
  StringSwitchBool,
  Aggregate,
  Tuple,
  AddressOf,
  Length,
  StringIndex,
  StringFromBytes,
  Capacity,
  SliceFromArray,
  Reslice,
  CopyBytes,
  SliceFromPointer,
  CopySlice,
};

struct Rvalue final {
  RvalueKind kind = RvalueKind::Use;
  TypeRef type;
  UnaryOperator unary = UnaryOperator::Negate;
  BinaryOperator binary = BinaryOperator::Add;
  std::vector<Operand> operands;
  std::vector<std::string> string_cases;
  bool string_case_result = true;
  bool string_default_result = false;
  bool slice_has_low = false;
  bool slice_has_high = false;
  bool slice_has_max = false;
  Place address_source;
  EffectSet effects;

  [[nodiscard]] static Rvalue use(Operand operand);
  [[nodiscard]] static Rvalue unaryValue(UnaryOperator operation, TypeRef result, Operand operand);
  [[nodiscard]] static Rvalue binaryValue(BinaryOperator operation, TypeRef result, Operand left,
                                          Operand right);
  [[nodiscard]] static Rvalue convertValue(TypeRef result, Operand operand);
  [[nodiscard]] static Rvalue stringSwitchBool(TypeRef result, Operand operand,
                                               std::vector<std::string> cases, bool case_result,
                                               bool default_result);
  [[nodiscard]] static Rvalue addressOf(TypeRef result, Place source);
  [[nodiscard]] static Rvalue sliceFromArray(TypeRef result, Place source);
};

enum class StatementKind : std::uint8_t {
  StorageLive,
  StorageDead,
  Assign,
  Evaluate,
  DebugPrint,
  Nop,
};

struct Statement final {
  StatementKind kind = StatementKind::Nop;
  SourceInfoID source;
  LocalID storage_local;
  Place destination;
  Rvalue value;
  std::vector<Operand> arguments;
  bool print_newline = false;

  [[nodiscard]] static Statement storageLive(LocalID local, SourceInfoID source);
  [[nodiscard]] static Statement storageDead(LocalID local, SourceInfoID source);
  [[nodiscard]] static Statement assign(Place destination, Rvalue value, SourceInfoID source);
  [[nodiscard]] static Statement evaluate(Rvalue value, SourceInfoID source);
  [[nodiscard]] static Statement debugPrint(std::vector<Operand> arguments, bool newline,
                                            SourceInfoID source);
};

enum class RuntimeOp : std::uint8_t {
  Allocate,
  TypedCopy,
  MapLookup,
  MapInsert,
  MapIter,
  InterfaceBox,
  InterfaceAssert,
  MakeClosure,
  IndirectCall,
  RegisterDefer,
  RunDefers,
  BeginPanic,
  Recover,
  Spawn,
  ChannelSend,
  ChannelReceive,
  ChannelClose,
  Select,
  SafepointPoll,
  ForeignCall,
  RangeNext,
  MapMake,
  MapLength,
  MapDelete,
  MapClear,
  SliceClear,
  ChannelMake,
  ChannelLength,
  ChannelCapacity,
  SliceCopy,
  MapRangeNext,
  // Typed compiler producer for Channel ABI v1 select.  RuntimeOp::Select is
  // the frozen Operation ABI v0 declaration and must retain its ordinal and
  // symbol.
  ChannelSelect,
  // Managed-owner producer for Channel make ABI v2.  ChannelMake remains the
  // frozen v1/native-owner declaration and retains its ordinal.
  ChannelMakeManaged,
  // Managed-owner producer for Map make ABI v2. MapMake remains the frozen
  // v1/native-owner declaration and retains its ordinal.
  MapMakeManaged,
  // Capacity-hint producer for Map make ABI v3.  Keeping this as a new
  // operation preserves the frozen v2 frame and makes the hint visible to MIR
  // verification and object-level provider audits.
  MapMakeManagedHint,
};

[[nodiscard]] std::string_view runtimeOpName(RuntimeOp operation) noexcept;
[[nodiscard]] EffectSet requiredEffects(RuntimeOp operation) noexcept;

enum class EdgeKind : std::uint8_t {
  Normal,
  True,
  False,
  Case,
  Default,
  Panic,
  Cleanup,
};

struct Edge final {
  EdgeKind kind = EdgeKind::Normal;
  BasicBlockID target;
  std::uint32_t case_index = 0;
};

enum class SelectCaseOperation : std::uint8_t {
  Send,
  Receive,
};

struct SelectCase final {
  SelectCaseOperation operation = SelectCaseOperation::Receive;
  Operand channel;
  Operand send_value;
  Place receive_value;
  Place receive_ok;
};

enum class TerminatorKind : std::uint8_t {
  Goto,
  SwitchInt,
  Call,
  Runtime,
  Return,
  Panic,
  Unreachable,
};

struct Terminator final {
  TerminatorKind kind = TerminatorKind::Unreachable;
  SourceInfoID source;
  Operand condition;
  std::vector<std::int64_t> switch_values;
  std::string callee;
  RuntimeOp runtime_op = RuntimeOp::SafepointPoll;
  std::uint32_t runtime_version = 1;
  // Persistent concrete type identity consumed by typed runtime adapters.
  // InterfaceBox uses it when a structural TypeRef alone cannot distinguish
  // two instantiated pointer types.
  std::string runtime_type_identity;
  std::vector<Operand> arguments;
  std::vector<Place> destinations;
  std::vector<SelectCase> select_cases;
  bool select_has_default = false;
  // Optional lowering hint for the common one-case SwitchInt form. The first
  // explicit case is expected to dominate the default edge.
  bool first_switch_case_likely = false;
  std::vector<Edge> edges;
  EffectSet effects;

  [[nodiscard]] static Terminator goTo(BasicBlockID target, SourceInfoID source);
  [[nodiscard]] static Terminator returnValue(std::vector<Operand> values, SourceInfoID source);
};

struct BasicBlock final {
  BasicBlockID id;
  SourceInfoID source;
  std::vector<Statement> statements;
  Terminator terminator;
};

struct GlobalDecl final {
  GlobalID id;
  TypeRef type;
  SourceInfoID source;
  std::string name;
  Constant initializer;
  bool imported = false;
};

struct Body final {
  hir::typed::BodyID id;
  std::uint64_t revision = 1;
  Phase phase = Phase::Built;
  std::string stable_name;
  std::string source_name;
  bool package_body = false;
  bool init_function = false;
  bool user_main = false;
  bool linkonce_odr = false;
  bool language_frame_managed = false;
  std::vector<LocalID> recovery_result_locals;
  std::vector<SourceInfo> source_infos;
  std::vector<GlobalDecl> globals;
  std::vector<LocalDecl> locals;
  std::vector<BasicBlock> blocks;
  BasicBlockID entry;

  [[nodiscard]] const SourceInfo *sourceInfo(SourceInfoID id) const noexcept;
  [[nodiscard]] const GlobalDecl *global(GlobalID id) const noexcept;
  [[nodiscard]] const LocalDecl *local(LocalID id) const noexcept;
  [[nodiscard]] LocalDecl *local(LocalID id) noexcept;
  [[nodiscard]] const BasicBlock *block(BasicBlockID id) const noexcept;
  [[nodiscard]] BasicBlock *block(BasicBlockID id) noexcept;
};

enum class VerificationErrorCode : std::uint8_t {
  InvalidBodyIdentity,
  InvalidRevision,
  InvalidSource,
  InvalidLocal,
  InvalidType,
  InvalidPlace,
  InvalidOperand,
  InvalidStatement,
  InvalidTerminator,
  InvalidEdge,
  InvalidEffect,
  InvalidPhase,
  UseBeforeInitialization,
  HeapPointsToStack,
  MissingInteriorBase,
};

struct VerificationError final {
  VerificationErrorCode code;
  std::string message;
  BasicBlockID block;
  LocalID local;
  SourceInfoID source;
};

using VerificationResult = Result<bool, VerificationError>;

class Verifier final {
public:
  [[nodiscard]] static VerificationResult verify(const Body &body);
};

using BuildResult = Result<Body, VerificationError>;

class BodyBuilder final {
public:
  BodyBuilder(hir::typed::BodyID id, std::string stable_name, Phase phase = Phase::Built);

  [[nodiscard]] SourceInfoID addSource(SourceSpan span, SourceOrigin origin,
                                       std::string reason = {}, SourceInfoID parent = {});
  [[nodiscard]] GlobalID addGlobal(TypeRef type, std::string name, Constant initializer,
                                   SourceInfoID source);
  [[nodiscard]] GlobalID addImportedGlobal(TypeRef type, std::string name, SourceInfoID source);
  [[nodiscard]] LocalID addLocal(TypeRef type, LocalRole role, std::string name,
                                 SourceInfoID source, PointerShape pointer = PointerShape::None,
                                 LocalID interior_base = {});
  [[nodiscard]] BasicBlockID addBlock(SourceInfoID source);
  void append(BasicBlockID block, Statement statement);
  void terminate(BasicBlockID block, Terminator terminator);
  void setEntry(BasicBlockID entry) noexcept { body_.entry = entry; }
  [[nodiscard]] BuildResult finish();
  [[nodiscard]] Body takeUnchecked() { return std::move(body_); }

private:
  Body body_;
};

[[nodiscard]] std::string stableDump(const Body &body, bool include_debug = true);
[[nodiscard]] std::uint64_t semanticHash(const Body &body) noexcept;
[[nodiscard]] std::uint64_t debugHash(const Body &body) noexcept;
[[nodiscard]] std::string cfgDot(const Body &body);

enum class ExecutableLoweringErrorCode : std::uint8_t {
  InvalidHIR,
  UnsupportedType,
  UnsupportedExpression,
  InvalidMIR,
};

struct ExecutableLoweringError final {
  ExecutableLoweringErrorCode code = ExecutableLoweringErrorCode::InvalidHIR;
  std::string message;
};

using ExecutableLoweringResult = Result<std::vector<Body>, ExecutableLoweringError>;

class ExecutableLowering final {
public:
  [[nodiscard]] static ExecutableLoweringResult lower(const hir::typed::Package &package);
};

static_assert(sizeof(LocalID) == 4);
static_assert(sizeof(BasicBlockID) == 4);
static_assert(sizeof(SourceInfoID) == 4);

} // namespace lions::mir::core

#endif
