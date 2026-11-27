// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_PORTABLEGENERICBODY_H
#define LIONS_FRONTEND_PORTABLEGENERICBODY_H

#include "lions/Basic/Result.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::frontend::portable::v1 {

inline constexpr std::uint32_t schemaVersion = 1;

enum class ValueKind : std::uint8_t {
  Argument,
  PrivateGlobal,
};

struct Value final {
  ValueKind kind = ValueKind::Argument;
  std::uint32_t argument_index = 0;
  std::string definition_key;

  [[nodiscard]] static Value argument(std::uint32_t index) {
    return Value{ValueKind::Argument, index, {}};
  }
  [[nodiscard]] static Value privateGlobal(std::string key) {
    return Value{ValueKind::PrivateGlobal, 0, std::move(key)};
  }

  friend bool operator==(const Value &, const Value &) noexcept = default;
};

enum class InstructionKind : std::uint8_t {
  StoreInterfaceGlobal,
};

struct Instruction final {
  InstructionKind kind = InstructionKind::StoreInterfaceGlobal;
  Value destination;
  Value source;

  friend bool operator==(const Instruction &, const Instruction &) noexcept = default;
};

enum class TerminatorKind : std::uint8_t {
  Goto,
  Branch,
  Return,
};

struct Terminator final {
  TerminatorKind kind = TerminatorKind::Return;
  Value value;
  std::uint32_t first_target = 0;
  std::uint32_t second_target = 0;

  [[nodiscard]] static Terminator goTo(std::uint32_t target) {
    return Terminator{TerminatorKind::Goto, {}, target, 0};
  }
  [[nodiscard]] static Terminator branch(Value condition, std::uint32_t true_target,
                                         std::uint32_t false_target) {
    return Terminator{TerminatorKind::Branch, std::move(condition), true_target, false_target};
  }
  [[nodiscard]] static Terminator returnValue(Value value) {
    return Terminator{TerminatorKind::Return, std::move(value), 0, 0};
  }

  friend bool operator==(const Terminator &, const Terminator &) noexcept = default;
};

struct Block final {
  std::vector<Instruction> instructions;
  Terminator terminator;

  friend bool operator==(const Block &, const Block &) noexcept = default;
};

struct Body final {
  std::uint32_t schema_version = schemaVersion;
  std::uint32_t argument_count = 0;
  std::vector<Block> blocks;

  friend bool operator==(const Body &, const Body &) noexcept = default;
};

struct Limits final {
  std::size_t maximum_encoded_bytes = 4U * 1024U * 1024U;
  std::size_t maximum_blocks = 10000U;
  std::size_t maximum_instructions = 100000U;
};

enum class ErrorCode : std::uint8_t {
  InvalidSyntax,
  UnsupportedVersion,
  ResourceLimit,
  InvalidReference,
  InvalidCFG,
  NonCanonical,
};

struct Error final {
  ErrorCode code = ErrorCode::InvalidSyntax;
  std::string message;
};

using EncodeResult = Result<std::string, Error>;
using DecodeResult = Result<Body, Error>;

class Codec final {
public:
  [[nodiscard]] static EncodeResult encode(Body body, Limits limits = {});
  [[nodiscard]] static DecodeResult decode(std::string_view encoded, Limits limits = {});
  [[nodiscard]] static std::vector<std::string> privateDefinitionKeys(const Body &body);
};

} // namespace lions::frontend::portable::v1

namespace lions::frontend::portable::v2 {

inline constexpr std::uint32_t schemaVersion = 2;

// v2 is a typed, block-structured body dialect.  Unlike v1's deliberately
// narrow argument/global vocabulary, every value lives in a typed local and
// calls carry persistent definition identities.  The first producer is
// internal/abi.TypeFor, but none of these records name that function.
enum class TypeKind : std::uint8_t {
  TypeParameter,
  PointerToTypeParameter,
  EmptyInterface,
  Exported,
};

struct Type final {
  TypeKind kind = TypeKind::TypeParameter;
  std::uint32_t binder_index = 0;
  std::string type_key;

  [[nodiscard]] static Type typeParameter(std::uint32_t index) {
    return Type{TypeKind::TypeParameter, index, {}};
  }
  [[nodiscard]] static Type pointerToTypeParameter(std::uint32_t index) {
    return Type{TypeKind::PointerToTypeParameter, index, {}};
  }
  [[nodiscard]] static Type emptyInterface() {
    return Type{TypeKind::EmptyInterface, 0, {}};
  }
  [[nodiscard]] static Type exported(std::string key) {
    return Type{TypeKind::Exported, 0, std::move(key)};
  }

  friend bool operator==(const Type &, const Type &) noexcept = default;
};

enum class LocalInitializer : std::uint8_t {
  None,
  Zero,
  Nil,
};

struct Local final {
  Type type;
  LocalInitializer initializer = LocalInitializer::None;

  friend bool operator==(const Local &, const Local &) noexcept = default;
};

enum class CalleeKind : std::uint8_t {
  Function,
  PointerMethod,
};

struct Callee final {
  CalleeKind kind = CalleeKind::Function;
  std::string definition_key;
  std::string receiver_type_key;

  [[nodiscard]] static Callee function(std::string definition_key) {
    return Callee{CalleeKind::Function, std::move(definition_key), {}};
  }
  [[nodiscard]] static Callee pointerMethod(std::string definition_key,
                                            std::string receiver_type_key) {
    return Callee{CalleeKind::PointerMethod, std::move(definition_key),
                  std::move(receiver_type_key)};
  }

  friend bool operator==(const Callee &, const Callee &) noexcept = default;
};

enum class TerminatorKind : std::uint8_t {
  InterfaceBox,
  Call,
  BranchNonNil,
  Return,
  Panic,
};

struct Terminator final {
  TerminatorKind kind = TerminatorKind::Panic;
  Callee callee;
  std::vector<std::uint32_t> arguments;
  std::uint32_t source_local = 0;
  std::uint32_t destination_local = 0;
  std::uint32_t first_target = 0;
  std::uint32_t second_target = 0;

  [[nodiscard]] static Terminator interfaceBox(std::uint32_t source,
                                               std::uint32_t destination,
                                               std::uint32_t normal_target,
                                               std::uint32_t panic_target) {
    Terminator result;
    result.kind = TerminatorKind::InterfaceBox;
    result.source_local = source;
    result.destination_local = destination;
    result.first_target = normal_target;
    result.second_target = panic_target;
    return result;
  }
  [[nodiscard]] static Terminator call(Callee callee, std::vector<std::uint32_t> arguments,
                                       std::uint32_t destination,
                                       std::uint32_t normal_target) {
    Terminator result;
    result.kind = TerminatorKind::Call;
    result.callee = std::move(callee);
    result.arguments = std::move(arguments);
    result.destination_local = destination;
    result.first_target = normal_target;
    return result;
  }
  [[nodiscard]] static Terminator branchNonNil(std::uint32_t value,
                                               std::uint32_t non_nil_target,
                                               std::uint32_t nil_target) {
    Terminator result;
    result.kind = TerminatorKind::BranchNonNil;
    result.source_local = value;
    result.first_target = non_nil_target;
    result.second_target = nil_target;
    return result;
  }
  [[nodiscard]] static Terminator returnValue(std::uint32_t value) {
    Terminator result;
    result.kind = TerminatorKind::Return;
    result.source_local = value;
    return result;
  }
  [[nodiscard]] static Terminator panic() { return {}; }

  friend bool operator==(const Terminator &, const Terminator &) noexcept = default;
};

struct Block final {
  Terminator terminator;

  friend bool operator==(const Block &, const Block &) noexcept = default;
};

struct Body final {
  std::uint32_t schema_version = schemaVersion;
  std::uint32_t type_parameter_count = 0;
  Type result_type;
  std::vector<Local> locals;
  std::vector<Block> blocks;

  friend bool operator==(const Body &, const Body &) noexcept = default;
};

struct Limits final {
  std::size_t maximum_encoded_bytes = 4U * 1024U * 1024U;
  std::size_t maximum_locals = 100000U;
  std::size_t maximum_blocks = 10000U;
  std::size_t maximum_call_arguments = 10000U;
};

enum class ErrorCode : std::uint8_t {
  InvalidSyntax,
  UnsupportedVersion,
  ResourceLimit,
  InvalidReference,
  InvalidType,
  InvalidCFG,
  NonCanonical,
};

struct Error final {
  ErrorCode code = ErrorCode::InvalidSyntax;
  std::string message;
};

using EncodeResult = Result<std::string, Error>;
using DecodeResult = Result<Body, Error>;

class Codec final {
public:
  [[nodiscard]] static EncodeResult encode(Body body, Limits limits = {});
  [[nodiscard]] static DecodeResult decode(std::string_view encoded, Limits limits = {});
  [[nodiscard]] static std::vector<std::string> definitionKeys(const Body &body);
};

} // namespace lions::frontend::portable::v2

#endif
