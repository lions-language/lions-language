// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_MIR_INTERPRETER_H
#define LIONS_MIR_INTERPRETER_H

#include "lions/MIR/Core.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lions::mir::core {

enum class ValueKind : std::uint8_t {
  Invalid,
  Integer,
  Boolean,
  Pointer,
  Nil,
};

struct Value final {
  ValueKind kind = ValueKind::Invalid;
  TypeRef type;
  std::int64_t integer = 0;
  bool boolean = false;
  std::uint64_t pointer = 0;

  [[nodiscard]] static Value integerValue(TypeRef type, std::int64_t value);
  [[nodiscard]] static Value booleanValue(TypeRef type, bool value);
  [[nodiscard]] static Value pointerValue(TypeRef type, std::uint64_t value);
  [[nodiscard]] static Value nilValue(TypeRef type);
  friend bool operator==(const Value &, const Value &) noexcept = default;
};

enum class RuntimeDecisionKind : std::uint8_t {
  Normal,
  Case,
  Panic,
  Unsupported,
};

struct RuntimeDecision final {
  RuntimeDecisionKind kind = RuntimeDecisionKind::Normal;
  std::uint32_t case_index = 0;
  std::vector<Value> results;
  std::string detail;
};

class RuntimeAdapter {
public:
  virtual ~RuntimeAdapter() = default;
  [[nodiscard]] virtual RuntimeDecision invoke(RuntimeOp operation,
                                               const std::vector<Value> &arguments,
                                               const std::vector<TypeRef> &results) = 0;
};

class DeterministicRuntimeAdapter final : public RuntimeAdapter {
public:
  explicit DeterministicRuntimeAdapter(std::uint32_t select_case = 0)
      : select_case_(select_case) {}
  [[nodiscard]] RuntimeDecision invoke(RuntimeOp operation,
                                       const std::vector<Value> &arguments,
                                       const std::vector<TypeRef> &results) override;

private:
  std::uint32_t select_case_;
  std::uint64_t next_allocation_ = 1;
};

enum class ExecutionStatus : std::uint8_t {
  Returned,
  Panicked,
  Unsupported,
  ResourceLimit,
  InvalidMIR,
};

struct InterpreterOptions final {
  std::uint64_t maximum_steps = 100000;
  std::size_t maximum_trace_bytes = 1024 * 1024;
};

struct ExecutionResult final {
  ExecutionStatus status = ExecutionStatus::InvalidMIR;
  std::vector<Value> returned;
  std::vector<std::string> trace;
  std::uint64_t steps = 0;
  BasicBlockID last_block;
  SourceInfoID last_source;
  std::string detail;

  [[nodiscard]] std::string canonicalResult() const;
};

class Interpreter final {
public:
  [[nodiscard]] static ExecutionResult run(const Body &body, RuntimeAdapter &runtime,
                                           std::vector<Value> parameters = {},
                                           InterpreterOptions options = {});
};

} // namespace lions::mir::core

#endif
