// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/MIR/Interpreter.h"

#include <algorithm>
#include <limits>
#include <optional>
#include <sstream>
#include <utility>

namespace lions::mir::core {

namespace {

std::size_t indexOf(LocalID local) noexcept { return local.value() - 1; }

std::string valueText(const Value &value) {
  switch (value.kind) {
  case ValueKind::Integer:
    return std::to_string(value.integer);
  case ValueKind::Boolean:
    return value.boolean ? "true" : "false";
  case ValueKind::Pointer:
    return "ptr#" + std::to_string(value.pointer);
  case ValueKind::Nil:
    return "nil";
  case ValueKind::Invalid:
    return "invalid";
  }
  return "invalid";
}

std::optional<Value> zeroValue(TypeRef type) {
  switch (type.shape) {
  case TypeShape::Int:
    return Value::integerValue(type, 0);
  case TypeShape::Bool:
    return Value::booleanValue(type, false);
  case TypeShape::Pointer:
  case TypeShape::UnsafePointer:
  case TypeShape::Interface:
  case TypeShape::Slice:
  case TypeShape::Map:
    return Value::nilValue(type);
  case TypeShape::String:
    return std::nullopt;
  default:
    return std::nullopt;
  }
}

std::optional<Value> constantValue(const Constant &constant) {
  switch (constant.kind) {
  case ConstantKind::Integer:
    return Value::integerValue(constant.type, constant.integer);
  case ConstantKind::Boolean:
    return Value::booleanValue(constant.type, constant.boolean);
  case ConstantKind::String:
  case ConstantKind::Aggregate:
    return std::nullopt;
  case ConstantKind::Nil:
    return Value::nilValue(constant.type);
  case ConstantKind::Zero:
    return zeroValue(constant.type);
  case ConstantKind::Invalid:
    return std::nullopt;
  }
  return std::nullopt;
}

struct Machine final {
  const Body &body;
  RuntimeAdapter &runtime;
  InterpreterOptions options;
  ExecutionResult result;
  std::vector<std::optional<Value>> locals;
  std::vector<bool> live;
  std::size_t trace_bytes = 0;

  Machine(const Body &body, RuntimeAdapter &runtime, InterpreterOptions options)
      : body(body), runtime(runtime), options(options), locals(body.locals.size()),
        live(body.locals.size(), false) {}

  bool step(BasicBlockID block, SourceInfoID source, std::string event) {
    result.last_block = block;
    result.last_source = source;
    if (result.steps >= options.maximum_steps) {
      result.status = ExecutionStatus::ResourceLimit;
      result.detail = "MIR interpreter step budget exhausted";
      return false;
    }
    ++result.steps;
    trace_bytes += event.size();
    if (trace_bytes > options.maximum_trace_bytes) {
      result.status = ExecutionStatus::ResourceLimit;
      result.detail = "MIR interpreter trace budget exhausted";
      return false;
    }
    result.trace.push_back(std::move(event));
    return true;
  }

  std::optional<Value> load(const Operand &operand) {
    if (operand.kind == OperandKind::Constant) {
      return constantValue(operand.constant);
    }
    if (operand.place.kind == PlaceKind::Global) {
      result.status = ExecutionStatus::Unsupported;
      result.detail = "interpreter does not model package globals";
      return std::nullopt;
    }
    if (!operand.place.projections.empty() || !operand.place.local.isValid() ||
        operand.place.local.value() > locals.size()) {
      result.status = ExecutionStatus::Unsupported;
      result.detail = "interpreter does not model projected place loads";
      return std::nullopt;
    }
    const std::size_t index = indexOf(operand.place.local);
    if (!live[index] || !locals[index].has_value()) {
      result.status = ExecutionStatus::InvalidMIR;
      result.detail = "interpreter observed use before initialization";
      return std::nullopt;
    }
    return locals[index];
  }

  bool store(const Place &place, Value value) {
    if (place.kind == PlaceKind::Discard) {
      return true;
    }
    if (place.kind == PlaceKind::Global) {
      result.status = ExecutionStatus::Unsupported;
      result.detail = "interpreter does not model package globals";
      return false;
    }
    if (!place.projections.empty() || !place.local.isValid() ||
        place.local.value() > locals.size()) {
      result.status = ExecutionStatus::Unsupported;
      result.detail = "interpreter does not model projected place stores";
      return false;
    }
    const std::size_t index = indexOf(place.local);
    if (!live[index]) {
      result.status = ExecutionStatus::InvalidMIR;
      result.detail = "interpreter observed assignment outside storage lifetime";
      return false;
    }
    locals[index] = std::move(value);
    return true;
  }

  std::optional<Value> evaluate(const Rvalue &value) {
    if (value.kind == RvalueKind::AddressOf) {
      if (!value.address_source.local.isValid() || !value.address_source.projections.empty()) {
        result.status = ExecutionStatus::Unsupported;
        result.detail = "interpreter address-of supports whole locals only";
        return std::nullopt;
      }
      return Value::pointerValue(value.type, value.address_source.local.value());
    }
    std::vector<Value> operands;
    for (const Operand &operand : value.operands) {
      auto loaded = load(operand);
      if (!loaded.has_value()) {
        return std::nullopt;
      }
      operands.push_back(*loaded);
    }
    if (value.kind == RvalueKind::Use || value.kind == RvalueKind::Convert) {
      if (operands.empty()) {
        return std::nullopt;
      }
      operands[0].type = value.type;
      return operands[0];
    }
    if (value.kind == RvalueKind::Unary && operands.size() == 1) {
      if (value.unary == UnaryOperator::LogicalNot) {
        return Value::booleanValue(value.type, !operands[0].boolean);
      }
      const std::uint64_t bits = static_cast<std::uint64_t>(operands[0].integer);
      const std::uint64_t result_bits = value.unary == UnaryOperator::Negate ? 0U - bits : ~bits;
      return Value::integerValue(value.type, static_cast<std::int64_t>(result_bits));
    }
    if ((value.kind == RvalueKind::Binary || value.kind == RvalueKind::CheckedBinary) &&
        operands.size() == 2) {
      const Value &left = operands[0];
      const Value &right = operands[1];
      if (left.kind == ValueKind::Boolean) {
        switch (value.binary) {
        case BinaryOperator::Equal:
          return Value::booleanValue(value.type, left.boolean == right.boolean);
        case BinaryOperator::NotEqual:
          return Value::booleanValue(value.type, left.boolean != right.boolean);
        case BinaryOperator::LogicalAnd:
          return Value::booleanValue(value.type, left.boolean && right.boolean);
        case BinaryOperator::LogicalOr:
          return Value::booleanValue(value.type, left.boolean || right.boolean);
        default:
          break;
        }
      }
      const std::uint64_t lhs = static_cast<std::uint64_t>(left.integer);
      const std::uint64_t rhs = static_cast<std::uint64_t>(right.integer);
      switch (value.binary) {
      case BinaryOperator::Add:
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs + rhs));
      case BinaryOperator::Subtract:
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs - rhs));
      case BinaryOperator::Multiply:
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs * rhs));
      case BinaryOperator::Divide:
      case BinaryOperator::Remainder:
        if (right.integer == 0) {
          result.status = ExecutionStatus::Panicked;
          result.detail = "integer divide by zero";
          return std::nullopt;
        }
        if (!value.operands[0].type.integer_signed) {
          return Value::integerValue(
              value.type, static_cast<std::int64_t>(value.binary == BinaryOperator::Divide
                                                        ? lhs / rhs
                                                        : lhs % rhs));
        }
        if (left.integer == std::numeric_limits<std::int64_t>::min() && right.integer == -1) {
          return Value::integerValue(value.type,
                                     value.binary == BinaryOperator::Divide ? left.integer : 0);
        }
        return Value::integerValue(value.type, value.binary == BinaryOperator::Divide
                                                   ? left.integer / right.integer
                                                   : left.integer % right.integer);
      case BinaryOperator::BitwiseXor:
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs ^ rhs));
      case BinaryOperator::BitwiseAnd:
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs & rhs));
      case BinaryOperator::BitwiseAndNot:
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs & ~rhs));
      case BinaryOperator::BitwiseOr:
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs | rhs));
      case BinaryOperator::ShiftRight:
        if (rhs >= value.type.integer_bits)
          return Value::integerValue(value.type,
                                     value.type.integer_signed && left.integer < 0 ? -1 : 0);
        return Value::integerValue(
            value.type, value.type.integer_signed
                            ? left.integer >> rhs
                            : static_cast<std::int64_t>(lhs >> rhs));
      case BinaryOperator::ShiftLeft:
        if (rhs >= value.type.integer_bits)
          return Value::integerValue(value.type, 0);
        return Value::integerValue(value.type, static_cast<std::int64_t>(lhs << rhs));
      case BinaryOperator::Equal:
        return Value::booleanValue(value.type, left.integer == right.integer);
      case BinaryOperator::NotEqual:
        return Value::booleanValue(value.type, left.integer != right.integer);
      case BinaryOperator::Less:
        return Value::booleanValue(value.type, value.operands[0].type.integer_signed
                                                   ? left.integer < right.integer
                                                   : lhs < rhs);
      case BinaryOperator::LessEqual:
        return Value::booleanValue(value.type, value.operands[0].type.integer_signed
                                                   ? left.integer <= right.integer
                                                   : lhs <= rhs);
      case BinaryOperator::Greater:
        return Value::booleanValue(value.type, value.operands[0].type.integer_signed
                                                   ? left.integer > right.integer
                                                   : lhs > rhs);
      case BinaryOperator::GreaterEqual:
        return Value::booleanValue(value.type, value.operands[0].type.integer_signed
                                                   ? left.integer >= right.integer
                                                   : lhs >= rhs);
      case BinaryOperator::LogicalAnd:
      case BinaryOperator::LogicalOr:
        break;
      }
    }
    result.status = ExecutionStatus::Unsupported;
    result.detail = "interpreter does not support this MIR rvalue";
    return std::nullopt;
  }
};

const Edge *findEdge(const Terminator &terminator, EdgeKind kind, std::uint32_t case_index = 0) {
  const auto found =
      std::find_if(terminator.edges.begin(), terminator.edges.end(), [&](const Edge &edge) {
        return edge.kind == kind && (kind != EdgeKind::Case || edge.case_index == case_index);
      });
  return found == terminator.edges.end() ? nullptr : &*found;
}

} // namespace

Value Value::integerValue(TypeRef type, std::int64_t value) {
  return Value{ValueKind::Integer, type, value, false, 0};
}

Value Value::booleanValue(TypeRef type, bool value) {
  return Value{ValueKind::Boolean, type, 0, value, 0};
}

Value Value::pointerValue(TypeRef type, std::uint64_t value) {
  return Value{ValueKind::Pointer, type, 0, false, value};
}

Value Value::nilValue(TypeRef type) { return Value{ValueKind::Nil, type, 0, false, 0}; }

RuntimeDecision DeterministicRuntimeAdapter::invoke(RuntimeOp operation,
                                                    const std::vector<Value> &arguments,
                                                    const std::vector<TypeRef> &results) {
  static_cast<void>(arguments);
  RuntimeDecision decision;
  if (operation == RuntimeOp::Select || operation == RuntimeOp::RangeNext) {
    decision.kind = RuntimeDecisionKind::Case;
    decision.case_index = select_case_;
  }
  for (TypeRef type : results) {
    if (operation == RuntimeOp::Allocate &&
        (type.shape == TypeShape::Pointer || type.shape == TypeShape::UnsafePointer)) {
      decision.results.push_back(Value::pointerValue(type, next_allocation_++));
      continue;
    }
    const auto value = zeroValue(type);
    if (!value.has_value()) {
      decision.kind = RuntimeDecisionKind::Unsupported;
      decision.detail = "deterministic runtime cannot construct this result type";
      return decision;
    }
    decision.results.push_back(*value);
  }
  return decision;
}

std::string ExecutionResult::canonicalResult() const {
  std::ostringstream stream;
  switch (status) {
  case ExecutionStatus::Returned:
    stream << "returned";
    break;
  case ExecutionStatus::Panicked:
    stream << "panicked";
    break;
  case ExecutionStatus::Unsupported:
    stream << "unsupported";
    break;
  case ExecutionStatus::ResourceLimit:
    stream << "resource-limit";
    break;
  case ExecutionStatus::InvalidMIR:
    stream << "invalid-mir";
    break;
  }
  for (const Value &value : returned) {
    stream << ':' << valueText(value);
  }
  if (status != ExecutionStatus::Returned && !detail.empty()) {
    stream << ':' << detail;
  }
  return stream.str();
}

ExecutionResult Interpreter::run(const Body &body, RuntimeAdapter &runtime,
                                 std::vector<Value> parameters, InterpreterOptions options) {
  auto verified = Verifier::verify(body);
  if (!verified) {
    ExecutionResult result;
    result.status = ExecutionStatus::InvalidMIR;
    result.detail = verified.error().message;
    result.last_block = verified.error().block;
    result.last_source = verified.error().source;
    return result;
  }
  Machine machine(body, runtime, options);
  machine.result.status = ExecutionStatus::InvalidMIR;
  std::size_t parameter_index = 0;
  for (const LocalDecl &local : body.locals) {
    if (local.role == LocalRole::Return || local.role == LocalRole::Parameter ||
        local.role == LocalRole::RuntimeState) {
      machine.live[indexOf(local.id)] = true;
    }
    if (local.role == LocalRole::Parameter) {
      if (parameter_index >= parameters.size() || parameters[parameter_index].type != local.type) {
        machine.result.detail = "interpreter parameter arity/type mismatch";
        return machine.result;
      }
      machine.locals[indexOf(local.id)] = parameters[parameter_index++];
    } else if (local.role == LocalRole::RuntimeState) {
      machine.locals[indexOf(local.id)] = zeroValue(local.type);
    }
  }
  if (parameter_index != parameters.size()) {
    machine.result.detail = "interpreter received extra parameters";
    return machine.result;
  }

  BasicBlockID current = body.entry;
  while (true) {
    const BasicBlock *block = body.block(current);
    if (block == nullptr) {
      machine.result.status = ExecutionStatus::InvalidMIR;
      machine.result.detail = "interpreter reached a foreign block";
      return machine.result;
    }
    if (!machine.step(current, block->source, "EnterBlock bb" + std::to_string(current.value()))) {
      return machine.result;
    }
    for (const Statement &statement : block->statements) {
      if (!machine.step(current, statement.source,
                        "Statement " + std::to_string(static_cast<unsigned>(statement.kind)))) {
        return machine.result;
      }
      if (statement.kind == StatementKind::StorageLive) {
        const std::size_t index = indexOf(statement.storage_local);
        machine.live[index] = true;
        machine.locals[index].reset();
      } else if (statement.kind == StatementKind::StorageDead) {
        const std::size_t index = indexOf(statement.storage_local);
        machine.live[index] = false;
        machine.locals[index].reset();
      } else if (statement.kind == StatementKind::Assign) {
        auto value = machine.evaluate(statement.value);
        if (!value.has_value() || !machine.store(statement.destination, *value)) {
          return machine.result;
        }
        machine.trace_bytes += valueText(*value).size();
        machine.result.trace.push_back("Store " + valueText(*value));
      } else if (statement.kind == StatementKind::Evaluate) {
        if (!machine.evaluate(statement.value).has_value()) {
          return machine.result;
        }
      }
    }

    const Terminator &terminator = block->terminator;
    if (!machine.step(current, terminator.source,
                      "Terminator " + std::to_string(static_cast<unsigned>(terminator.kind)))) {
      return machine.result;
    }
    if (terminator.kind == TerminatorKind::Goto) {
      current = terminator.edges[0].target;
      continue;
    }
    if (terminator.kind == TerminatorKind::SwitchInt) {
      auto condition = machine.load(terminator.condition);
      if (!condition.has_value()) {
        return machine.result;
      }
      const std::int64_t value =
          condition->kind == ValueKind::Boolean ? (condition->boolean ? 1 : 0) : condition->integer;
      std::size_t selected = terminator.switch_values.size();
      for (std::size_t index = 0; index < terminator.switch_values.size(); ++index) {
        if (terminator.switch_values[index] == value) {
          selected = index;
          break;
        }
      }
      current = terminator.edges[selected].target;
      continue;
    }
    if (terminator.kind == TerminatorKind::Return) {
      for (const Operand &operand : terminator.arguments) {
        auto value = machine.load(operand);
        if (!value.has_value()) {
          return machine.result;
        }
        machine.result.returned.push_back(*value);
      }
      machine.result.status = ExecutionStatus::Returned;
      machine.result.detail.clear();
      return machine.result;
    }
    if (terminator.kind == TerminatorKind::Panic) {
      machine.result.status = ExecutionStatus::Panicked;
      machine.result.detail = "explicit panic";
      return machine.result;
    }
    if (terminator.kind == TerminatorKind::Unreachable) {
      machine.result.status = ExecutionStatus::InvalidMIR;
      machine.result.detail = "interpreter reached Unreachable";
      return machine.result;
    }
    if (terminator.kind == TerminatorKind::Call) {
      machine.result.status = ExecutionStatus::Unsupported;
      machine.result.detail = "direct/indirect MIR call requires a call-stack adapter";
      return machine.result;
    }

    std::vector<Value> arguments;
    for (const Operand &operand : terminator.arguments) {
      auto value = machine.load(operand);
      if (!value.has_value()) {
        return machine.result;
      }
      arguments.push_back(*value);
    }
    std::vector<TypeRef> results;
    for (const Place &destination : terminator.destinations) {
      results.push_back(destination.type);
    }
    RuntimeDecision decision = runtime.invoke(terminator.runtime_op, arguments, results);
    machine.result.trace.push_back("Runtime " + std::string(runtimeOpName(terminator.runtime_op)));
    if (decision.kind == RuntimeDecisionKind::Unsupported) {
      machine.result.status = ExecutionStatus::Unsupported;
      machine.result.detail = std::move(decision.detail);
      return machine.result;
    }
    if (decision.kind == RuntimeDecisionKind::Panic) {
      const Edge *panic = findEdge(terminator, EdgeKind::Panic);
      if (panic == nullptr) {
        machine.result.status = ExecutionStatus::Panicked;
        machine.result.detail = std::move(decision.detail);
        return machine.result;
      }
      current = panic->target;
      continue;
    }
    if (decision.results.size() != terminator.destinations.size()) {
      machine.result.status = ExecutionStatus::InvalidMIR;
      machine.result.detail = "runtime adapter returned the wrong result arity";
      return machine.result;
    }
    for (std::size_t index = 0; index < decision.results.size(); ++index) {
      if (!machine.store(terminator.destinations[index], decision.results[index])) {
        return machine.result;
      }
    }
    const Edge *next = decision.kind == RuntimeDecisionKind::Case
                           ? findEdge(terminator, EdgeKind::Case, decision.case_index)
                           : findEdge(terminator, EdgeKind::Normal);
    if (next == nullptr && decision.kind == RuntimeDecisionKind::Case) {
      next = findEdge(terminator, EdgeKind::Default);
    }
    if (next == nullptr) {
      machine.result.status = ExecutionStatus::InvalidMIR;
      machine.result.detail = "runtime decision has no matching MIR edge";
      return machine.result;
    }
    current = next->target;
  }
}

} // namespace lions::mir::core
