// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_HIR_TYPEDHIR_H
#define LIONS_HIR_TYPEDHIR_H

#include "lions/Basic/ArrayRef.h"
#include "lions/Basic/Result.h"
#include "lions/Parse/SyntaxTree.h"
#include "lions/Sema/PackageModel.h"

#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace lions {
class SourceManager;
}

namespace lions::hir::typed {

class PackageOwner final {
public:
  constexpr PackageOwner() noexcept = default;
  explicit constexpr PackageOwner(std::uint64_t value) noexcept : value_(value) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint64_t value() const noexcept { return value_; }
  friend constexpr bool operator==(PackageOwner, PackageOwner) noexcept = default;

private:
  std::uint64_t value_ = 0;
};

class DefID final {
public:
  constexpr DefID() noexcept = default;
  constexpr DefID(PackageOwner owner, std::uint32_t index) noexcept
      : owner_(owner), index_(index) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return owner_.isValid() && index_ != 0; }
  [[nodiscard]] constexpr PackageOwner owner() const noexcept { return owner_; }
  [[nodiscard]] constexpr std::uint32_t index() const noexcept { return index_; }
  friend constexpr bool operator==(DefID, DefID) noexcept = default;
  friend constexpr bool operator<(DefID left, DefID right) noexcept {
    return left.owner_.value() < right.owner_.value() ||
           (left.owner_ == right.owner_ && left.index_ < right.index_);
  }

private:
  PackageOwner owner_;
  std::uint32_t index_ = 0;
};

class BodyID final {
public:
  constexpr BodyID() noexcept = default;
  constexpr BodyID(DefID owner, std::uint32_t index = 1) noexcept : owner_(owner), index_(index) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return owner_.isValid() && index_ != 0; }
  [[nodiscard]] constexpr DefID owner() const noexcept { return owner_; }
  [[nodiscard]] constexpr std::uint32_t index() const noexcept { return index_; }
  friend constexpr bool operator==(BodyID, BodyID) noexcept = default;
  friend constexpr bool operator<(BodyID left, BodyID right) noexcept {
    return left.owner() < right.owner() ||
           (left.owner() == right.owner() && left.index() < right.index());
  }

private:
  DefID owner_;
  std::uint32_t index_ = 0;
};

template <typename Tag> class DenseID final {
public:
  constexpr DenseID() noexcept = default;
  explicit constexpr DenseID(std::uint32_t value) noexcept : value_(value) {}
  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }
  friend constexpr bool operator==(DenseID, DenseID) noexcept = default;

private:
  std::uint32_t value_ = 0;
};

using SourceInfoID = DenseID<struct SourceInfoIDTag>;
using NodeID = DenseID<struct NodeIDTag>;
using ExecutableLocalID = DenseID<struct ExecutableLocalIDTag>;
using ExecutableExpressionID = DenseID<struct ExecutableExpressionIDTag>;
using ExecutableGlobalID = DenseID<struct ExecutableGlobalIDTag>;
using ExecutableBlockID = DenseID<struct ExecutableBlockIDTag>;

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
};

enum class DefinitionKind : std::uint8_t {
  Constant,
  Type,
  Variable,
  Function,
  Method,
  Label,
};

struct Definition final {
  DefID id;
  DefinitionKind kind = DefinitionKind::Variable;
  sema::ObjectID semantic_object;
  sema::TypeID type;
  std::string name;
  std::string stable_key;
  SourceInfoID source;
};

enum class NodeClass : std::uint8_t {
  Declaration,
  Statement,
  Expression,
  StructuredControl,
};

struct Node final {
  NodeID id;
  NodeClass node_class = NodeClass::Statement;
  parse::SyntaxKind syntax_kind = parse::SyntaxKind::Error;
  SourceInfoID source;
  sema::TypeID type;
  sema::OperandMode mode = sema::OperandMode::NoValue;
  sema::ObjectID object;
  sema::ConstantValue constant;
  std::vector<sema::TypeID> instance_arguments;
  bool has_selection = false;
  sema::Selection selection;
};

struct Body final {
  BodyID id;
  std::string name;
  SourceInfoID source;
  std::vector<Node> nodes;

  [[nodiscard]] const Node *node(NodeID id) const noexcept;
};

// The generic typed nodes above preserve every accepted Book 3 language
// construct.  ExecutableBody is the checked executable-value projection consumed by the
// production MIR/backend path.  Keeping the projection in HIR makes unsupported
// backend surface explicit without asking MIR to recover tokens or re-run sema.
enum class ExecutableTypeShape : std::uint8_t {
  Invalid,
  Void,
  Bool,
  Int,
  String,
  Slice,
  Map,
  Array,
  Interface,
  Pointer,
  UnsafePointer,
  Aggregate,
};

struct ExecutableType final {
  ExecutableType() noexcept = default;
  ExecutableType(sema::TypeID semantic_type, ExecutableTypeShape shape) noexcept
      : semantic_type(semantic_type), shape(shape),
        integer_bits(shape == ExecutableTypeShape::Int ? 64U : 0U),
        integer_signed(shape == ExecutableTypeShape::Int) {}

  sema::TypeID semantic_type;
  ExecutableTypeShape shape = ExecutableTypeShape::Invalid;
  // True only for a language value whose machine word points into the Lions
  // managed heap.  Channel uses this identity before other handle families are
  // migrated; an ordinary Go *T remains a native/non-owning pointer here.
  bool managed_reference = false;
  std::uint8_t integer_bits = 0;
  bool integer_signed = false;
  sema::TypeID element_semantic_type;
  ExecutableTypeShape element_shape = ExecutableTypeShape::Invalid;
  std::uint8_t element_integer_bits = 0;
  bool element_integer_signed = false;
  sema::TypeID key_semantic_type;
  ExecutableTypeShape key_shape = ExecutableTypeShape::Invalid;
  std::uint8_t key_integer_bits = 0;
  bool key_integer_signed = false;
  std::uint64_t array_length = 0;
  // Exact value-contained type records.  The shallow IDs/shapes above remain the
  // stable compatibility surface; these vectors retain widths, array lengths,
  // and nested aggregate layouts required by production lowering.
  std::vector<ExecutableType> element_types;
  std::vector<sema::TypeID> field_semantic_types;
  std::vector<ExecutableTypeShape> field_shapes;
  std::vector<ExecutableType> field_types;
};

enum class ExecutableConstantKind : std::uint8_t {
  Invalid,
  Zero,
  Boolean,
  Integer,
  String,
  Aggregate,
};

struct ExecutableConstant final {
  ExecutableConstantKind kind = ExecutableConstantKind::Invalid;
  ExecutableType type;
  std::int64_t integer = 0;
  bool boolean = false;
  std::string string;
  std::vector<ExecutableConstant> elements;
};

enum class ExecutableExpressionKind : std::uint8_t {
  Invalid,
  Zero,
  Integer,
  Boolean,
  String,
  Local,
  PackageConstant,
  PackageGlobal,
  Unary,
  Binary,
  Convert,
  AddressOf,
  Dereference,
  Field,
  Index,
  FullSlice,
  Slice,
  Length,
  Capacity,
  MakeSlice,
  MakeMap,
  MakeChannel,
  ChannelLength,
  ChannelCapacity,
  ChannelReceive,
  ChannelReceiveOk,
  CopyBytes,
  AppendSlice,
  MapLookup,
  MapLookupOk,
  Aggregate,
  StringSwitchBool,
  UnsafeSlice,
  Call,
  Recover,
  NewObject,
  MapRangeNext,
};

struct ExecutableExpression final {
  ExecutableExpressionID id;
  ExecutableExpressionKind kind = ExecutableExpressionKind::Invalid;
  ExecutableType type;
  ExecutableType integer_work_type;
  ExecutableType boolean_work_type;
  ExecutableType byte_slice_work_type;
  SourceInfoID source;
  std::int64_t integer = 0;
  bool boolean = false;
  std::string string;
  std::vector<std::string> string_cases;
  bool string_case_result = true;
  bool string_default_result = false;
  bool slice_has_low = false;
  bool slice_has_high = false;
  bool slice_has_max = false;
  bool append_ellipsis = false;
  ExecutableLocalID local;
  ExecutableLocalID map_range_cursor;
  ExecutableLocalID map_range_key;
  ExecutableLocalID map_range_value;
  ExecutableGlobalID global;
  std::vector<std::uint32_t> projection_indices;
  lex::TokenKind operation = lex::TokenKind::Invalid;
  std::string callee;
  std::vector<ExecutableExpressionID> operands;
};

enum class ExecutableStatementKind : std::uint8_t {
  Invalid,
  Assign,
  MapInsert,
  MapDelete,
  MapClear,
  SliceClear,
  ChannelSend,
  ChannelClose,
  Call,
  Evaluate,
  Print,
  Return,
  Goto,
  Branch,
  DeferCall,
  Panic,
  Unreachable,
  // Appended to preserve the stable ordinals of the existing executable HIR
  // statement kinds.  A ChannelSelect is a CFG terminator whose case targets
  // retain source order for the Channel ABI v1 chosen ordinal.
  ChannelSelect,
};

enum class ExecutableSelectCaseOperation : std::uint8_t {
  Send,
  Receive,
};

struct ExecutableSelectCase final {
  ExecutableSelectCaseOperation operation = ExecutableSelectCaseOperation::Receive;
  ExecutableExpressionID channel;
  ExecutableExpressionID send_value;
  ExecutableExpressionID receive_value;
  ExecutableExpressionID receive_ok;
  ExecutableBlockID target;
};

struct ExecutableStatement final {
  ExecutableStatementKind kind = ExecutableStatementKind::Invalid;
  SourceInfoID source;
  ExecutableBlockID block;
  ExecutableLocalID local;
  ExecutableGlobalID global;
  ExecutableExpressionID destination;
  ExecutableExpressionID expression;
  std::vector<ExecutableExpressionID> expressions;
  std::string callee;
  std::vector<ExecutableLocalID> call_destinations;
  std::vector<ExecutableType> call_result_types;
  bool print_newline = false;
  ExecutableBlockID target;
  ExecutableBlockID true_target;
  ExecutableBlockID false_target;
  std::vector<ExecutableSelectCase> select_cases;
  bool select_has_default = false;
  ExecutableBlockID select_default_target;
};

struct ExecutableLocal final {
  ExecutableLocalID id;
  sema::ObjectID semantic_object;
  std::string name;
  ExecutableType type;
  SourceInfoID source;
  bool parameter = false;
  bool result = false;
};

struct ExecutableGlobal final {
  enum class InitializerKind : std::uint8_t {
    Zero,
    Boolean,
    Integer,
    StringSlice,
    Aggregate,
  };

  ExecutableGlobalID id;
  sema::ObjectID semantic_object;
  std::string name;
  std::string stable_name;
  ExecutableType type;
  SourceInfoID source;
  InitializerKind initializer_kind = InitializerKind::Zero;
  std::int64_t integer_initializer = 0;
  bool boolean_initializer = false;
  std::vector<std::string> string_slice_initializer;
  ExecutableConstant aggregate_initializer;
};

struct ExecutableBody final {
  BodyID id;
  std::string stable_name;
  std::string source_name;
  ExecutableType result;
  std::vector<ExecutableType> results;
  SourceInfoID source;
  std::vector<ExecutableLocal> locals;
  std::vector<ExecutableLocalID> parameters;
  std::vector<ExecutableLocalID> result_locals;
  std::vector<ExecutableExpression> expressions;
  std::vector<ExecutableStatement> statements;
  ExecutableBlockID entry;
  std::uint32_t block_count = 0;
  bool init_function = false;
  bool user_main = false;
  bool language_frame_managed = false;

  [[nodiscard]] const ExecutableLocal *local(ExecutableLocalID id) const noexcept;
  [[nodiscard]] const ExecutableExpression *expression(ExecutableExpressionID id) const noexcept;
};

struct Package final {
  PackageOwner owner;
  std::string package_path;
  std::string package_name;
  std::vector<SourceInfo> source_infos;
  std::vector<Definition> definitions;
  std::vector<Body> bodies;
  std::vector<ExecutableBody> executable_bodies;
  std::vector<ExecutableGlobal> executable_globals;
  std::vector<std::string> executable_issues;
  bool executable_projection_complete = false;

  [[nodiscard]] bool executableComplete() const noexcept {
    return executable_projection_complete && executable_issues.empty();
  }

  [[nodiscard]] const SourceInfo *sourceInfo(SourceInfoID id) const noexcept;
  [[nodiscard]] const Definition *definition(DefID id) const noexcept;
  [[nodiscard]] const Body *body(BodyID id) const noexcept;
};

enum class LoweringErrorCode : std::uint8_t {
  InvalidArtifact,
  InputIdentityMismatch,
  RecoveryArtifact,
  MissingSemanticFact,
  InvalidSource,
};

struct LoweringError final {
  LoweringErrorCode code;
  std::string message;
};

using LoweringResult = Result<Package, LoweringError>;

class Lowering final {
public:
  [[nodiscard]] static LoweringResult lower(const sema::PackageSemanticArtifact &artifact,
                                            ArrayRef<sema::SemanticFileInput> files,
                                            const SourceManager &sources);
};

enum class VerificationErrorCode : std::uint8_t {
  InvalidOwner,
  InvalidIdentity,
  InvalidType,
  InvalidSemanticFact,
  InvalidProvenance,
};

struct VerificationError final {
  VerificationErrorCode code;
  std::string message;
};

using VerificationResult = Result<bool, VerificationError>;

class Verifier final {
public:
  [[nodiscard]] static VerificationResult verify(const Package &package);
};

[[nodiscard]] std::uint64_t semanticHash(const Package &package) noexcept;
void printPackage(const Package &package, std::ostream &stream);

static_assert(sizeof(PackageOwner) == 8);
static_assert(sizeof(SourceInfoID) == 4);
static_assert(sizeof(NodeID) == 4);

} // namespace lions::hir::typed

#endif
