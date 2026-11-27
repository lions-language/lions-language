// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/PortableGenericBody.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <queue>
#include <set>
#include <string_view>
#include <utility>

namespace lions::frontend::portable::v1 {
namespace {

constexpr std::string_view prefix = "portable-hir-v1:";

template <typename Value> Result<Value, Error> failure(ErrorCode code, std::string message) {
  return Result<Value, Error>::failure(Error{code, std::move(message)});
}

bool validDefinitionKey(std::string_view key) {
  constexpr std::string_view definition_prefix = "def-sha256:";
  if (key.size() != definition_prefix.size() + 64U ||
      key.substr(0, definition_prefix.size()) != definition_prefix) {
    return false;
  }
  return std::all_of(key.begin() + static_cast<std::ptrdiff_t>(definition_prefix.size()), key.end(),
                     [](unsigned char value) {
                       return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
                     });
}

class Writer final {
public:
  void byte(std::uint8_t value) { bytes_.push_back(value); }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift < 32U; shift += 8U) {
      byte(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
  }
  void string(std::string_view value) {
    u32(static_cast<std::uint32_t>(value.size()));
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  std::vector<std::uint8_t> take() { return std::move(bytes_); }

private:
  std::vector<std::uint8_t> bytes_;
};

class Reader final {
public:
  explicit Reader(std::vector<std::uint8_t> bytes) : bytes_(std::move(bytes)) {}

  Result<std::uint8_t, Error> byte() {
    if (offset_ == bytes_.size()) {
      return failure<std::uint8_t>(ErrorCode::InvalidSyntax, "portable generic body is truncated");
    }
    return Result<std::uint8_t, Error>::success(bytes_[offset_++]);
  }

  Result<std::uint32_t, Error> u32() {
    if (bytes_.size() - offset_ < 4U) {
      return failure<std::uint32_t>(ErrorCode::InvalidSyntax,
                                    "portable generic body integer is truncated");
    }
    std::uint32_t value = 0;
    for (unsigned shift = 0; shift < 32U; shift += 8U) {
      value |= static_cast<std::uint32_t>(bytes_[offset_++]) << shift;
    }
    return Result<std::uint32_t, Error>::success(value);
  }

  Result<std::string, Error> string() {
    auto size = u32();
    if (!size || size.value() > bytes_.size() - offset_) {
      return failure<std::string>(ErrorCode::InvalidSyntax,
                                  "portable generic body string is truncated");
    }
    std::string value(reinterpret_cast<const char *>(bytes_.data() + offset_), size.value());
    offset_ += size.value();
    return Result<std::string, Error>::success(std::move(value));
  }

  [[nodiscard]] bool finished() const noexcept { return offset_ == bytes_.size(); }

private:
  std::vector<std::uint8_t> bytes_;
  std::size_t offset_ = 0;
};

Error validateValue(const Value &value, std::uint32_t argument_count,
                    std::optional<ValueKind> expected = std::nullopt) {
  if (expected && value.kind != *expected) {
    return {ErrorCode::InvalidReference, "portable generic value has the wrong reference kind"};
  }
  switch (value.kind) {
  case ValueKind::Argument:
    if (value.argument_index >= argument_count || !value.definition_key.empty()) {
      return {ErrorCode::InvalidReference, "portable generic argument reference is invalid"};
    }
    break;
  case ValueKind::PrivateGlobal:
    if (value.argument_index != 0U || !validDefinitionKey(value.definition_key)) {
      return {ErrorCode::InvalidReference, "portable generic private-global reference is invalid"};
    }
    break;
  default:
    return {ErrorCode::InvalidReference, "portable generic value kind is unsupported"};
  }
  return {};
}

Error validate(const Body &body, const Limits &limits) {
  if (body.schema_version != schemaVersion) {
    return {ErrorCode::UnsupportedVersion, "unsupported portable generic body version"};
  }
  if (body.argument_count == 0U || body.blocks.empty()) {
    return {ErrorCode::InvalidCFG, "portable generic body requires arguments and an entry block"};
  }
  if (body.blocks.size() > limits.maximum_blocks ||
      body.blocks.size() > std::numeric_limits<std::uint32_t>::max()) {
    return {ErrorCode::ResourceLimit, "portable generic body block table exceeds its limit"};
  }
  std::size_t instruction_count = 0;
  const auto validTarget = [&](std::uint32_t target) { return target < body.blocks.size(); };
  for (const Block &block : body.blocks) {
    if (block.instructions.size() >
        limits.maximum_instructions - std::min(instruction_count, limits.maximum_instructions)) {
      return {ErrorCode::ResourceLimit,
              "portable generic body instruction table exceeds its limit"};
    }
    instruction_count += block.instructions.size();
    for (const Instruction &instruction : block.instructions) {
      if (instruction.kind != InstructionKind::StoreInterfaceGlobal) {
        return {ErrorCode::InvalidCFG, "portable generic instruction kind is unsupported"};
      }
      if (Error error =
              validateValue(instruction.destination, body.argument_count, ValueKind::PrivateGlobal);
          !error.message.empty()) {
        return error;
      }
      if (Error error = validateValue(instruction.source, body.argument_count, ValueKind::Argument);
          !error.message.empty()) {
        return error;
      }
    }
    switch (block.terminator.kind) {
    case TerminatorKind::Goto:
      if (!validTarget(block.terminator.first_target) || block.terminator.second_target != 0U ||
          block.terminator.value != Value{}) {
        return {ErrorCode::InvalidCFG, "portable generic goto terminator is invalid"};
      }
      break;
    case TerminatorKind::Branch:
      if (!validTarget(block.terminator.first_target) ||
          !validTarget(block.terminator.second_target)) {
        return {ErrorCode::InvalidCFG, "portable generic branch target is invalid"};
      }
      if (Error error =
              validateValue(block.terminator.value, body.argument_count, ValueKind::PrivateGlobal);
          !error.message.empty()) {
        return error;
      }
      break;
    case TerminatorKind::Return:
      if (block.terminator.first_target != 0U || block.terminator.second_target != 0U) {
        return {ErrorCode::InvalidCFG, "portable generic return target is invalid"};
      }
      if (Error error =
              validateValue(block.terminator.value, body.argument_count, ValueKind::Argument);
          !error.message.empty()) {
        return error;
      }
      break;
    default:
      return {ErrorCode::InvalidCFG, "portable generic terminator kind is unsupported"};
    }
  }
  std::vector<bool> reachable(body.blocks.size(), false);
  std::queue<std::uint32_t> pending;
  reachable[0] = true;
  pending.push(0);
  while (!pending.empty()) {
    const std::uint32_t block = pending.front();
    pending.pop();
    const Terminator &terminator = body.blocks[block].terminator;
    const auto visit = [&](std::uint32_t target) {
      if (!reachable[target]) {
        reachable[target] = true;
        pending.push(target);
      }
    };
    if (terminator.kind == TerminatorKind::Goto) {
      visit(terminator.first_target);
    } else if (terminator.kind == TerminatorKind::Branch) {
      visit(terminator.first_target);
      visit(terminator.second_target);
    }
  }
  if (std::find(reachable.begin(), reachable.end(), false) != reachable.end()) {
    return {ErrorCode::InvalidCFG, "portable generic body contains an unreachable block"};
  }
  return {};
}

void writeValue(Writer &writer, const Value &value) {
  writer.byte(static_cast<std::uint8_t>(value.kind));
  if (value.kind == ValueKind::Argument) {
    writer.u32(value.argument_index);
  } else {
    writer.string(value.definition_key);
  }
}

Result<Value, Error> readValue(Reader &reader) {
  auto kind = reader.byte();
  if (!kind || kind.value() > static_cast<std::uint8_t>(ValueKind::PrivateGlobal)) {
    return failure<Value>(ErrorCode::InvalidSyntax, "portable generic value kind is malformed");
  }
  if (static_cast<ValueKind>(kind.value()) == ValueKind::Argument) {
    auto index = reader.u32();
    return index ? Result<Value, Error>::success(Value::argument(index.value()))
                 : Result<Value, Error>::failure(index.error());
  }
  auto key = reader.string();
  return key ? Result<Value, Error>::success(Value::privateGlobal(std::move(key).value()))
             : Result<Value, Error>::failure(key.error());
}

std::string hexadecimal(const std::vector<std::uint8_t> &bytes) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(prefix.size() + bytes.size() * 2U);
  result.append(prefix);
  for (std::uint8_t byte : bytes) {
    result.push_back(digits[byte >> 4U]);
    result.push_back(digits[byte & 0x0fU]);
  }
  return result;
}

std::optional<std::vector<std::uint8_t>> unhex(std::string_view value) {
  if (value.size() % 2U != 0U)
    return std::nullopt;
  const auto digit = [](char character) -> int {
    if (character >= '0' && character <= '9')
      return character - '0';
    if (character >= 'a' && character <= 'f')
      return character - 'a' + 10;
    return -1;
  };
  std::vector<std::uint8_t> bytes;
  bytes.reserve(value.size() / 2U);
  for (std::size_t index = 0; index < value.size(); index += 2U) {
    const int high = digit(value[index]);
    const int low = digit(value[index + 1U]);
    if (high < 0 || low < 0)
      return std::nullopt;
    bytes.push_back(static_cast<std::uint8_t>((high << 4U) | low));
  }
  return bytes;
}

} // namespace

EncodeResult Codec::encode(Body body, Limits limits) {
  if (Error error = validate(body, limits); !error.message.empty()) {
    return EncodeResult::failure(std::move(error));
  }
  Writer writer;
  writer.u32(body.schema_version);
  writer.u32(body.argument_count);
  writer.u32(static_cast<std::uint32_t>(body.blocks.size()));
  for (const Block &block : body.blocks) {
    writer.u32(static_cast<std::uint32_t>(block.instructions.size()));
    for (const Instruction &instruction : block.instructions) {
      writer.byte(static_cast<std::uint8_t>(instruction.kind));
      writeValue(writer, instruction.destination);
      writeValue(writer, instruction.source);
    }
    writer.byte(static_cast<std::uint8_t>(block.terminator.kind));
    switch (block.terminator.kind) {
    case TerminatorKind::Goto:
      writer.u32(block.terminator.first_target);
      break;
    case TerminatorKind::Branch:
      writeValue(writer, block.terminator.value);
      writer.u32(block.terminator.first_target);
      writer.u32(block.terminator.second_target);
      break;
    case TerminatorKind::Return:
      writeValue(writer, block.terminator.value);
      break;
    }
  }
  std::string encoded = hexadecimal(writer.take());
  if (encoded.size() > limits.maximum_encoded_bytes) {
    return failure<std::string>(ErrorCode::ResourceLimit,
                                "portable generic body encoding exceeds its byte limit");
  }
  return EncodeResult::success(std::move(encoded));
}

DecodeResult Codec::decode(std::string_view encoded, Limits limits) {
  if (encoded.size() > limits.maximum_encoded_bytes) {
    return failure<Body>(ErrorCode::ResourceLimit,
                         "portable generic body encoding exceeds its byte limit");
  }
  if (encoded.substr(0, prefix.size()) != prefix) {
    return failure<Body>(ErrorCode::UnsupportedVersion,
                         "portable generic body prefix/version is unsupported");
  }
  auto bytes = unhex(encoded.substr(prefix.size()));
  if (!bytes) {
    return failure<Body>(ErrorCode::InvalidSyntax,
                         "portable generic body is not canonical lowercase hexadecimal");
  }
  Reader reader(std::move(*bytes));
  Body body;
  auto version = reader.u32();
  auto arguments = reader.u32();
  auto block_count = reader.u32();
  if (!version || !arguments || !block_count) {
    return failure<Body>(ErrorCode::InvalidSyntax, "portable generic body header is truncated");
  }
  body.schema_version = version.value();
  body.argument_count = arguments.value();
  if (body.schema_version != schemaVersion) {
    return failure<Body>(ErrorCode::UnsupportedVersion,
                         "unsupported portable generic body version");
  }
  if (block_count.value() > limits.maximum_blocks) {
    return failure<Body>(ErrorCode::ResourceLimit,
                         "portable generic body block table exceeds its limit");
  }
  body.blocks.reserve(block_count.value());
  std::size_t instructions_read = 0;
  for (std::uint32_t block_index = 0; block_index < block_count.value(); ++block_index) {
    auto instruction_count = reader.u32();
    if (!instruction_count ||
        instruction_count.value() > limits.maximum_instructions -
                                        std::min(instructions_read, limits.maximum_instructions)) {
      return failure<Body>(ErrorCode::ResourceLimit,
                           "portable generic body instruction table exceeds its limit");
    }
    instructions_read += instruction_count.value();
    Block block;
    block.instructions.reserve(instruction_count.value());
    for (std::uint32_t index = 0; index < instruction_count.value(); ++index) {
      auto kind = reader.byte();
      auto destination = readValue(reader);
      auto source = readValue(reader);
      if (!kind || !destination || !source ||
          kind.value() != static_cast<std::uint8_t>(InstructionKind::StoreInterfaceGlobal)) {
        return failure<Body>(ErrorCode::InvalidSyntax, "portable generic instruction is malformed");
      }
      block.instructions.push_back({InstructionKind::StoreInterfaceGlobal,
                                    std::move(destination).value(), std::move(source).value()});
    }
    auto terminator = reader.byte();
    if (!terminator || terminator.value() > static_cast<std::uint8_t>(TerminatorKind::Return)) {
      return failure<Body>(ErrorCode::InvalidSyntax,
                           "portable generic terminator kind is malformed");
    }
    switch (static_cast<TerminatorKind>(terminator.value())) {
    case TerminatorKind::Goto: {
      auto target = reader.u32();
      if (!target)
        return DecodeResult::failure(target.error());
      block.terminator = Terminator::goTo(target.value());
      break;
    }
    case TerminatorKind::Branch: {
      auto condition = readValue(reader);
      auto true_target = reader.u32();
      auto false_target = reader.u32();
      if (!condition || !true_target || !false_target) {
        return failure<Body>(ErrorCode::InvalidSyntax,
                             "portable generic branch terminator is truncated");
      }
      block.terminator = Terminator::branch(std::move(condition).value(), true_target.value(),
                                            false_target.value());
      break;
    }
    case TerminatorKind::Return: {
      auto value = readValue(reader);
      if (!value)
        return DecodeResult::failure(value.error());
      block.terminator = Terminator::returnValue(std::move(value).value());
      break;
    }
    }
    body.blocks.push_back(std::move(block));
  }
  if (!reader.finished()) {
    return failure<Body>(ErrorCode::NonCanonical, "portable generic body has trailing bytes");
  }
  if (Error error = validate(body, limits); !error.message.empty()) {
    return DecodeResult::failure(std::move(error));
  }
  auto canonical = encode(body, limits);
  if (!canonical || canonical.value() != encoded) {
    return failure<Body>(ErrorCode::NonCanonical,
                         "portable generic body is not an exact canonical encoding");
  }
  return DecodeResult::success(std::move(body));
}

std::vector<std::string> Codec::privateDefinitionKeys(const Body &body) {
  std::set<std::string, std::less<>> keys;
  const auto collect = [&](const Value &value) {
    if (value.kind == ValueKind::PrivateGlobal)
      keys.insert(value.definition_key);
  };
  for (const Block &block : body.blocks) {
    for (const Instruction &instruction : block.instructions) {
      collect(instruction.destination);
      collect(instruction.source);
    }
    collect(block.terminator.value);
  }
  return {keys.begin(), keys.end()};
}

} // namespace lions::frontend::portable::v1

namespace lions::frontend::portable::v2 {
namespace {

constexpr std::string_view prefix = "portable-hir-v2:";

template <typename Value> Result<Value, Error> failure(ErrorCode code, std::string message) {
  return Result<Value, Error>::failure(Error{code, std::move(message)});
}

bool validPersistentKey(std::string_view key, std::string_view key_prefix) {
  if (key.size() != key_prefix.size() + 64U || key.substr(0, key_prefix.size()) != key_prefix) {
    return false;
  }
  return std::all_of(key.begin() + static_cast<std::ptrdiff_t>(key_prefix.size()), key.end(),
                     [](unsigned char value) {
                       return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
                     });
}

class Writer final {
public:
  void byte(std::uint8_t value) { bytes_.push_back(value); }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift < 32U; shift += 8U)
      byte(static_cast<std::uint8_t>((value >> shift) & 0xffU));
  }
  void string(std::string_view value) {
    u32(static_cast<std::uint32_t>(value.size()));
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  std::vector<std::uint8_t> take() { return std::move(bytes_); }

private:
  std::vector<std::uint8_t> bytes_;
};

class Reader final {
public:
  explicit Reader(std::vector<std::uint8_t> bytes) : bytes_(std::move(bytes)) {}

  Result<std::uint8_t, Error> byte() {
    if (offset_ == bytes_.size())
      return failure<std::uint8_t>(ErrorCode::InvalidSyntax, "portable generic v2 body is truncated");
    return Result<std::uint8_t, Error>::success(bytes_[offset_++]);
  }
  Result<std::uint32_t, Error> u32() {
    if (bytes_.size() - offset_ < 4U)
      return failure<std::uint32_t>(ErrorCode::InvalidSyntax,
                                    "portable generic v2 integer is truncated");
    std::uint32_t value = 0;
    for (unsigned shift = 0; shift < 32U; shift += 8U)
      value |= static_cast<std::uint32_t>(bytes_[offset_++]) << shift;
    return Result<std::uint32_t, Error>::success(value);
  }
  Result<std::string, Error> string() {
    auto size = u32();
    if (!size || size.value() > bytes_.size() - offset_)
      return failure<std::string>(ErrorCode::InvalidSyntax,
                                  "portable generic v2 string is truncated");
    std::string value(reinterpret_cast<const char *>(bytes_.data() + offset_), size.value());
    offset_ += size.value();
    return Result<std::string, Error>::success(std::move(value));
  }
  [[nodiscard]] bool finished() const noexcept { return offset_ == bytes_.size(); }

private:
  std::vector<std::uint8_t> bytes_;
  std::size_t offset_ = 0;
};

Error validateType(const Type &type, std::uint32_t type_parameter_count) {
  switch (type.kind) {
  case TypeKind::TypeParameter:
  case TypeKind::PointerToTypeParameter:
    if (type.binder_index >= type_parameter_count || !type.type_key.empty())
      return {ErrorCode::InvalidType, "portable generic v2 type-parameter reference is invalid"};
    break;
  case TypeKind::EmptyInterface:
    if (type.binder_index != 0U || !type.type_key.empty())
      return {ErrorCode::InvalidType, "portable generic v2 empty-interface type is malformed"};
    break;
  case TypeKind::Exported:
    if (type.binder_index != 0U || !validPersistentKey(type.type_key, "type-sha256:"))
      return {ErrorCode::InvalidType, "portable generic v2 exported type key is malformed"};
    break;
  default:
    return {ErrorCode::InvalidType, "portable generic v2 type kind is unsupported"};
  }
  return {};
}

Error validateCallee(const Callee &callee) {
  if (!validPersistentKey(callee.definition_key, "def-sha256:"))
    return {ErrorCode::InvalidReference, "portable generic v2 callee identity is malformed"};
  if (callee.kind == CalleeKind::Function) {
    if (!callee.receiver_type_key.empty())
      return {ErrorCode::InvalidReference,
              "portable generic v2 function callee has a receiver identity"};
  } else if (callee.kind == CalleeKind::PointerMethod) {
    if (!validPersistentKey(callee.receiver_type_key, "type-sha256:"))
      return {ErrorCode::InvalidReference,
              "portable generic v2 method receiver identity is malformed"};
  } else {
    return {ErrorCode::InvalidReference, "portable generic v2 callee kind is unsupported"};
  }
  return {};
}

Error validate(const Body &body, const Limits &limits) {
  if (body.schema_version != schemaVersion)
    return {ErrorCode::UnsupportedVersion, "unsupported portable generic body v2 version"};
  if (body.type_parameter_count == 0U || body.locals.empty() || body.blocks.empty())
    return {ErrorCode::InvalidCFG,
            "portable generic v2 body requires type parameters, locals, and an entry block"};
  if (body.locals.size() > limits.maximum_locals ||
      body.locals.size() > std::numeric_limits<std::uint32_t>::max() ||
      body.blocks.size() > limits.maximum_blocks ||
      body.blocks.size() > std::numeric_limits<std::uint32_t>::max())
    return {ErrorCode::ResourceLimit, "portable generic v2 table exceeds its resource limit"};
  if (Error error = validateType(body.result_type, body.type_parameter_count);
      !error.message.empty())
    return error;
  for (const Local &local : body.locals) {
    if (Error error = validateType(local.type, body.type_parameter_count); !error.message.empty())
      return error;
    if ((local.initializer == LocalInitializer::Zero &&
         local.type.kind != TypeKind::TypeParameter) ||
        (local.initializer == LocalInitializer::Nil &&
         local.type.kind != TypeKind::PointerToTypeParameter &&
         local.type.kind != TypeKind::Exported) ||
        static_cast<std::uint8_t>(local.initializer) >
            static_cast<std::uint8_t>(LocalInitializer::Nil))
      return {ErrorCode::InvalidType, "portable generic v2 local initializer is incompatible"};
  }
  const auto validLocal = [&](std::uint32_t local) { return local < body.locals.size(); };
  const auto validTarget = [&](std::uint32_t target) { return target < body.blocks.size(); };
  std::vector<std::vector<std::uint32_t>> successors(body.blocks.size());
  for (std::size_t block_index = 0; block_index < body.blocks.size(); ++block_index) {
    const Terminator &terminator = body.blocks[block_index].terminator;
    switch (terminator.kind) {
    case TerminatorKind::InterfaceBox:
      if (!validLocal(terminator.source_local) || !validLocal(terminator.destination_local) ||
          body.locals[terminator.destination_local].type.kind != TypeKind::EmptyInterface ||
          !validTarget(terminator.first_target) || !validTarget(terminator.second_target) ||
          !terminator.arguments.empty() || terminator.callee != Callee{})
        return {ErrorCode::InvalidCFG, "portable generic v2 interface-box terminator is invalid"};
      successors[block_index] = {terminator.first_target, terminator.second_target};
      break;
    case TerminatorKind::Call:
      if (Error error = validateCallee(terminator.callee); !error.message.empty())
        return error;
      if (terminator.arguments.empty() ||
          terminator.arguments.size() > limits.maximum_call_arguments ||
          !std::all_of(terminator.arguments.begin(), terminator.arguments.end(), validLocal) ||
          !validLocal(terminator.destination_local) || !validTarget(terminator.first_target) ||
          terminator.source_local != 0U || terminator.second_target != 0U)
        return {ErrorCode::InvalidCFG, "portable generic v2 call terminator is invalid"};
      if (terminator.callee.kind == CalleeKind::PointerMethod) {
        const Local &receiver = body.locals[terminator.arguments.front()];
        if (receiver.type.kind != TypeKind::Exported ||
            receiver.type.type_key != terminator.callee.receiver_type_key)
          return {ErrorCode::InvalidCFG,
                  "portable generic v2 method call receiver type is inconsistent"};
      }
      successors[block_index] = {terminator.first_target};
      break;
    case TerminatorKind::BranchNonNil:
      if (!validLocal(terminator.source_local) ||
          (body.locals[terminator.source_local].type.kind != TypeKind::Exported &&
           body.locals[terminator.source_local].type.kind != TypeKind::PointerToTypeParameter) ||
          !validTarget(terminator.first_target) || !validTarget(terminator.second_target) ||
          terminator.destination_local != 0U || !terminator.arguments.empty() ||
          terminator.callee != Callee{})
        return {ErrorCode::InvalidCFG, "portable generic v2 non-nil branch is invalid"};
      successors[block_index] = {terminator.first_target, terminator.second_target};
      break;
    case TerminatorKind::Return:
      if (!validLocal(terminator.source_local) ||
          body.locals[terminator.source_local].type != body.result_type ||
          terminator.destination_local != 0U || terminator.first_target != 0U ||
          terminator.second_target != 0U || !terminator.arguments.empty() ||
          terminator.callee != Callee{})
        return {ErrorCode::InvalidCFG, "portable generic v2 return terminator is invalid"};
      break;
    case TerminatorKind::Panic:
      if (terminator != Terminator{})
        return {ErrorCode::InvalidCFG, "portable generic v2 panic terminator is malformed"};
      break;
    default:
      return {ErrorCode::InvalidCFG, "portable generic v2 terminator kind is unsupported"};
    }
  }
  std::vector<bool> reachable(body.blocks.size(), false);
  std::queue<std::uint32_t> pending;
  reachable[0] = true;
  pending.push(0);
  while (!pending.empty()) {
    const std::uint32_t block = pending.front();
    pending.pop();
    for (const std::uint32_t target : successors[block]) {
      if (!reachable[target]) {
        reachable[target] = true;
        pending.push(target);
      }
    }
  }
  if (std::find(reachable.begin(), reachable.end(), false) != reachable.end())
    return {ErrorCode::InvalidCFG, "portable generic v2 body contains an unreachable block"};
  return {};
}

void writeType(Writer &writer, const Type &type) {
  writer.byte(static_cast<std::uint8_t>(type.kind));
  writer.u32(type.binder_index);
  writer.string(type.type_key);
}

Result<Type, Error> readType(Reader &reader) {
  auto kind = reader.byte();
  auto binder = reader.u32();
  auto key = reader.string();
  if (!kind || !binder || !key ||
      kind.value() > static_cast<std::uint8_t>(TypeKind::Exported))
    return failure<Type>(ErrorCode::InvalidSyntax, "portable generic v2 type is truncated");
  return Result<Type, Error>::success(
      Type{static_cast<TypeKind>(kind.value()), binder.value(), std::move(key).value()});
}

void writeCallee(Writer &writer, const Callee &callee) {
  writer.byte(static_cast<std::uint8_t>(callee.kind));
  writer.string(callee.definition_key);
  writer.string(callee.receiver_type_key);
}

Result<Callee, Error> readCallee(Reader &reader) {
  auto kind = reader.byte();
  auto definition = reader.string();
  auto receiver = reader.string();
  if (!kind || !definition || !receiver ||
      kind.value() > static_cast<std::uint8_t>(CalleeKind::PointerMethod))
    return failure<Callee>(ErrorCode::InvalidSyntax, "portable generic v2 callee is truncated");
  return Result<Callee, Error>::success(Callee{static_cast<CalleeKind>(kind.value()),
                                               std::move(definition).value(),
                                               std::move(receiver).value()});
}

std::string hexadecimal(const std::vector<std::uint8_t> &bytes) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string result(prefix);
  result.reserve(prefix.size() + bytes.size() * 2U);
  for (const std::uint8_t byte : bytes) {
    result.push_back(digits[byte >> 4U]);
    result.push_back(digits[byte & 0x0fU]);
  }
  return result;
}

std::optional<std::vector<std::uint8_t>> unhex(std::string_view value) {
  if (value.size() % 2U != 0U)
    return std::nullopt;
  const auto digit = [](char character) -> int {
    if (character >= '0' && character <= '9')
      return character - '0';
    if (character >= 'a' && character <= 'f')
      return character - 'a' + 10;
    return -1;
  };
  std::vector<std::uint8_t> bytes;
  bytes.reserve(value.size() / 2U);
  for (std::size_t index = 0; index < value.size(); index += 2U) {
    const int high = digit(value[index]);
    const int low = digit(value[index + 1U]);
    if (high < 0 || low < 0)
      return std::nullopt;
    bytes.push_back(static_cast<std::uint8_t>((high << 4U) | low));
  }
  return bytes;
}

} // namespace

EncodeResult Codec::encode(Body body, Limits limits) {
  if (Error error = validate(body, limits); !error.message.empty())
    return EncodeResult::failure(std::move(error));
  Writer writer;
  writer.u32(body.schema_version);
  writer.u32(body.type_parameter_count);
  writeType(writer, body.result_type);
  writer.u32(static_cast<std::uint32_t>(body.locals.size()));
  for (const Local &local : body.locals) {
    writeType(writer, local.type);
    writer.byte(static_cast<std::uint8_t>(local.initializer));
  }
  writer.u32(static_cast<std::uint32_t>(body.blocks.size()));
  for (const Block &block : body.blocks) {
    const Terminator &terminator = block.terminator;
    writer.byte(static_cast<std::uint8_t>(terminator.kind));
    switch (terminator.kind) {
    case TerminatorKind::InterfaceBox:
      writer.u32(terminator.source_local);
      writer.u32(terminator.destination_local);
      writer.u32(terminator.first_target);
      writer.u32(terminator.second_target);
      break;
    case TerminatorKind::Call:
      writeCallee(writer, terminator.callee);
      writer.u32(static_cast<std::uint32_t>(terminator.arguments.size()));
      for (const std::uint32_t argument : terminator.arguments)
        writer.u32(argument);
      writer.u32(terminator.destination_local);
      writer.u32(terminator.first_target);
      break;
    case TerminatorKind::BranchNonNil:
      writer.u32(terminator.source_local);
      writer.u32(terminator.first_target);
      writer.u32(terminator.second_target);
      break;
    case TerminatorKind::Return:
      writer.u32(terminator.source_local);
      break;
    case TerminatorKind::Panic:
      break;
    }
  }
  std::string encoded = hexadecimal(writer.take());
  if (encoded.size() > limits.maximum_encoded_bytes)
    return failure<std::string>(ErrorCode::ResourceLimit,
                                "portable generic v2 encoding exceeds its byte limit");
  return EncodeResult::success(std::move(encoded));
}

DecodeResult Codec::decode(std::string_view encoded, Limits limits) {
  if (encoded.size() > limits.maximum_encoded_bytes)
    return failure<Body>(ErrorCode::ResourceLimit,
                         "portable generic v2 encoding exceeds its byte limit");
  if (encoded.substr(0, prefix.size()) != prefix)
    return failure<Body>(ErrorCode::UnsupportedVersion,
                         "portable generic body v2 prefix/version is unsupported");
  auto bytes = unhex(encoded.substr(prefix.size()));
  if (!bytes)
    return failure<Body>(ErrorCode::InvalidSyntax,
                         "portable generic v2 body is not canonical lowercase hexadecimal");
  Reader reader(std::move(*bytes));
  Body body;
  auto version = reader.u32();
  auto parameters = reader.u32();
  auto result = readType(reader);
  auto local_count = reader.u32();
  if (!version || !parameters || !result || !local_count)
    return failure<Body>(ErrorCode::InvalidSyntax, "portable generic v2 header is truncated");
  body.schema_version = version.value();
  body.type_parameter_count = parameters.value();
  body.result_type = std::move(result).value();
  if (body.schema_version != schemaVersion)
    return failure<Body>(ErrorCode::UnsupportedVersion,
                         "unsupported portable generic body v2 version");
  if (local_count.value() > limits.maximum_locals)
    return failure<Body>(ErrorCode::ResourceLimit,
                         "portable generic v2 local table exceeds its limit");
  body.locals.reserve(local_count.value());
  for (std::uint32_t index = 0; index < local_count.value(); ++index) {
    auto type = readType(reader);
    auto initializer = reader.byte();
    if (!type || !initializer ||
        initializer.value() > static_cast<std::uint8_t>(LocalInitializer::Nil))
      return failure<Body>(ErrorCode::InvalidSyntax, "portable generic v2 local is truncated");
    body.locals.push_back(
        {std::move(type).value(), static_cast<LocalInitializer>(initializer.value())});
  }
  auto block_count = reader.u32();
  if (!block_count || block_count.value() > limits.maximum_blocks)
    return failure<Body>(ErrorCode::ResourceLimit,
                         "portable generic v2 block table exceeds its limit");
  body.blocks.reserve(block_count.value());
  for (std::uint32_t index = 0; index < block_count.value(); ++index) {
    auto kind = reader.byte();
    if (!kind || kind.value() > static_cast<std::uint8_t>(TerminatorKind::Panic))
      return failure<Body>(ErrorCode::InvalidSyntax,
                           "portable generic v2 terminator kind is malformed");
    Terminator terminator;
    terminator.kind = static_cast<TerminatorKind>(kind.value());
    switch (terminator.kind) {
    case TerminatorKind::InterfaceBox: {
      auto source = reader.u32();
      auto destination = reader.u32();
      auto normal = reader.u32();
      auto panic = reader.u32();
      if (!source || !destination || !normal || !panic)
        return failure<Body>(ErrorCode::InvalidSyntax,
                             "portable generic v2 interface-box terminator is truncated");
      terminator = Terminator::interfaceBox(source.value(), destination.value(), normal.value(),
                                            panic.value());
      break;
    }
    case TerminatorKind::Call: {
      auto callee = readCallee(reader);
      auto argument_count = reader.u32();
      if (!callee || !argument_count || argument_count.value() > limits.maximum_call_arguments)
        return failure<Body>(ErrorCode::InvalidSyntax,
                             "portable generic v2 call header is truncated");
      std::vector<std::uint32_t> arguments;
      arguments.reserve(argument_count.value());
      for (std::uint32_t argument = 0; argument < argument_count.value(); ++argument) {
        auto value = reader.u32();
        if (!value)
          return failure<Body>(ErrorCode::InvalidSyntax,
                               "portable generic v2 call argument is truncated");
        arguments.push_back(value.value());
      }
      auto destination = reader.u32();
      auto normal = reader.u32();
      if (!destination || !normal)
        return failure<Body>(ErrorCode::InvalidSyntax,
                             "portable generic v2 call result is truncated");
      terminator = Terminator::call(std::move(callee).value(), std::move(arguments),
                                    destination.value(), normal.value());
      break;
    }
    case TerminatorKind::BranchNonNil: {
      auto value = reader.u32();
      auto non_nil = reader.u32();
      auto nil = reader.u32();
      if (!value || !non_nil || !nil)
        return failure<Body>(ErrorCode::InvalidSyntax,
                             "portable generic v2 non-nil branch is truncated");
      terminator = Terminator::branchNonNil(value.value(), non_nil.value(), nil.value());
      break;
    }
    case TerminatorKind::Return: {
      auto value = reader.u32();
      if (!value)
        return failure<Body>(ErrorCode::InvalidSyntax,
                             "portable generic v2 return is truncated");
      terminator = Terminator::returnValue(value.value());
      break;
    }
    case TerminatorKind::Panic:
      terminator = Terminator::panic();
      break;
    }
    body.blocks.push_back({std::move(terminator)});
  }
  if (!reader.finished())
    return failure<Body>(ErrorCode::NonCanonical, "portable generic v2 body has trailing bytes");
  if (Error error = validate(body, limits); !error.message.empty())
    return DecodeResult::failure(std::move(error));
  auto canonical = encode(body, limits);
  if (!canonical || canonical.value() != encoded)
    return failure<Body>(ErrorCode::NonCanonical,
                         "portable generic v2 body is not an exact canonical encoding");
  return DecodeResult::success(std::move(body));
}

std::vector<std::string> Codec::definitionKeys(const Body &body) {
  std::set<std::string, std::less<>> keys;
  for (const Block &block : body.blocks) {
    if (block.terminator.kind == TerminatorKind::Call)
      keys.insert(block.terminator.callee.definition_key);
  }
  return {keys.begin(), keys.end()};
}

} // namespace lions::frontend::portable::v2
