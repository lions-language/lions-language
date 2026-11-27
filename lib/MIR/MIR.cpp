// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/MIR/MIR.h"

#include <optional>
#include <ostream>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace lions::mir {

std::string_view opcodeName(Opcode opcode) noexcept {
  switch (opcode) {
  case Opcode::Parameter:
    return "parameter";
  case Opcode::ConstantInt:
    return "const-int";
  case Opcode::ConstantBool:
    return "const-bool";
  case Opcode::Negate:
    return "negate";
  case Opcode::LogicalNot:
    return "logical-not";
  case Opcode::Add:
    return "add";
  case Opcode::Subtract:
    return "subtract";
  case Opcode::Multiply:
    return "multiply";
  case Opcode::Divide:
    return "divide";
  case Opcode::Remainder:
    return "remainder";
  case Opcode::Equal:
    return "equal";
  case Opcode::NotEqual:
    return "not-equal";
  case Opcode::Less:
    return "less";
  case Opcode::LessEqual:
    return "less-equal";
  case Opcode::Greater:
    return "greater";
  case Opcode::GreaterEqual:
    return "greater-equal";
  case Opcode::LogicalAnd:
    return "logical-and";
  case Opcode::LogicalOr:
    return "logical-or";
  case Opcode::Call:
    return "call";
  }
  return "<invalid-opcode>";
}

const Instruction *Function::value(ValueID id) const noexcept {
  return !id.isValid() || id.value() > values.size() ? nullptr : &values[id.value() - 1];
}

const Function *Module::function(FunctionID id) const noexcept {
  return !id.isValid() || id.value() > functions.size() ? nullptr : &functions[id.value() - 1];
}

namespace {

std::optional<Opcode> unaryOpcode(ast::UnaryOperator op) {
  switch (op) {
  case ast::UnaryOperator::Positive:
    return std::nullopt;
  case ast::UnaryOperator::Negative:
    return Opcode::Negate;
  case ast::UnaryOperator::LogicalNot:
    return Opcode::LogicalNot;
  }
  return std::nullopt;
}

Opcode binaryOpcode(ast::BinaryOperator op) {
  switch (op) {
  case ast::BinaryOperator::Add:
    return Opcode::Add;
  case ast::BinaryOperator::Subtract:
    return Opcode::Subtract;
  case ast::BinaryOperator::Multiply:
    return Opcode::Multiply;
  case ast::BinaryOperator::Divide:
    return Opcode::Divide;
  case ast::BinaryOperator::Remainder:
    return Opcode::Remainder;
  case ast::BinaryOperator::Equal:
    return Opcode::Equal;
  case ast::BinaryOperator::NotEqual:
    return Opcode::NotEqual;
  case ast::BinaryOperator::Less:
    return Opcode::Less;
  case ast::BinaryOperator::LessEqual:
    return Opcode::LessEqual;
  case ast::BinaryOperator::Greater:
    return Opcode::Greater;
  case ast::BinaryOperator::GreaterEqual:
    return Opcode::GreaterEqual;
  case ast::BinaryOperator::LogicalAnd:
    return Opcode::LogicalAnd;
  case ast::BinaryOperator::LogicalOr:
    return Opcode::LogicalOr;
  }
  return Opcode::Add;
}

class LoweringImpl final {
public:
  explicit LoweringImpl(const hir::Module &source) : source_(source) {}

  LoweringResult run() {
    output_.package_name = source_.package_name;
    output_.functions.reserve(source_.functions.size());
    for (const hir::Function &function : source_.functions) {
      output_.functions.push_back(lowerFunction(function));
      if (failure_.has_value()) {
        return LoweringResult::failure(std::move(*failure_));
      }
    }
    return LoweringResult::success(std::move(output_));
  }

private:
  Function lowerFunction(const hir::Function &source) {
    Function result;
    result.id = source.id;
    result.name = source.name;
    result.result = source.result;
    current_source_ = &source;
    current_ = &result;
    locals_.clear();
    for (std::size_t index = 0; index < source.parameters.size(); ++index) {
      const hir::Local *local = source.local(source.parameters[index]);
      if (local == nullptr) {
        fail(LoweringFailureCode::InvalidHIR, "HIR parameter references an invalid local");
        break;
      }
      result.parameters.push_back(local->type);
      Instruction parameter;
      parameter.opcode = Opcode::Parameter;
      parameter.type = local->type;
      parameter.span = local->span;
      parameter.parameter_index = static_cast<std::uint32_t>(index);
      locals_.emplace(local->id.value(), addInstruction(std::move(parameter)));
    }
    bool terminated = false;
    if (!failure_.has_value()) {
      terminated = lowerStatement(source.body);
    }
    if (!terminated && !failure_.has_value()) {
      if (result.result == TypeKind::Void) {
        result.entry.terminator = Terminator{TerminatorKind::Return, source.span, ValueID{}};
      } else {
        fail(LoweringFailureCode::InvalidHIR,
             "non-void HIR function reaches the end without a return");
      }
    }
    current_ = nullptr;
    current_source_ = nullptr;
    return result;
  }

  void fail(LoweringFailureCode code, std::string message) {
    if (!failure_.has_value()) {
      failure_ = LoweringFailure{code, std::move(message)};
    }
  }

  ValueID addInstruction(Instruction instruction) {
    instruction.id = ValueID(static_cast<std::uint32_t>(current_->values.size() + 1));
    const ValueID id = instruction.id;
    current_->values.push_back(std::move(instruction));
    current_->entry.instructions.push_back(id);
    return id;
  }

  bool lowerStatement(const hir::Stmt &statement) {
    switch (statement.kind) {
    case hir::StmtKind::Error:
      fail(LoweringFailureCode::InvalidHIR, "cannot lower a recovery HIR statement to MIR");
      return false;
    case hir::StmtKind::Block:
      for (const hir::Stmt &child : statement.children) {
        if (lowerStatement(child)) {
          return true;
        }
        if (failure_.has_value()) {
          return false;
        }
      }
      return false;
    case hir::StmtKind::Declare:
    case hir::StmtKind::Assign: {
      const ValueID value = lowerExpression(statement.expression);
      if (!failure_.has_value()) {
        locals_.insert_or_assign(statement.local.value(), value);
      }
      return false;
    }
    case hir::StmtKind::Evaluate:
      static_cast<void>(lowerExpression(statement.expression));
      return false;
    case hir::StmtKind::Return:
      current_->entry.terminator = Terminator{
          TerminatorKind::Return, statement.span,
          statement.expression.isValid() ? lowerExpression(statement.expression) : ValueID{}};
      return !failure_.has_value();
    }
    return false;
  }

  ValueID lowerExpression(hir::ExprID id) {
    const hir::Expr *expression = current_source_->expression(id);
    if (expression == nullptr) {
      fail(LoweringFailureCode::InvalidHIR, "HIR expression identity is out of range");
      return {};
    }
    if (expression->kind == hir::ExprKind::Local) {
      const auto found = locals_.find(expression->local.value());
      if (found == locals_.end()) {
        fail(LoweringFailureCode::UninitializedLocal,
             "HIR reads a local before its MIR definition");
        return {};
      }
      return found->second;
    }
    if (expression->kind == hir::ExprKind::Error) {
      fail(LoweringFailureCode::InvalidHIR, "cannot lower a recovery HIR expression to MIR");
      return {};
    }

    Instruction instruction;
    instruction.type = expression->type;
    instruction.span = expression->span;
    switch (expression->kind) {
    case hir::ExprKind::Integer:
      instruction.opcode = Opcode::ConstantInt;
      instruction.integer = expression->integer;
      break;
    case hir::ExprKind::Boolean:
      instruction.opcode = Opcode::ConstantBool;
      instruction.boolean = expression->boolean;
      break;
    case hir::ExprKind::Unary: {
      const ValueID operand = lowerExpression(expression->operands.front());
      const auto opcode = unaryOpcode(expression->unary);
      if (!opcode.has_value()) {
        return operand;
      }
      instruction.opcode = *opcode;
      instruction.operands.push_back(operand);
      break;
    }
    case hir::ExprKind::Binary:
      instruction.opcode = binaryOpcode(expression->binary);
      for (hir::ExprID operand : expression->operands) {
        instruction.operands.push_back(lowerExpression(operand));
      }
      break;
    case hir::ExprKind::Call:
      instruction.opcode = Opcode::Call;
      instruction.callee = expression->callee;
      for (hir::ExprID operand : expression->operands) {
        instruction.operands.push_back(lowerExpression(operand));
      }
      break;
    case hir::ExprKind::Error:
    case hir::ExprKind::Local:
      break;
    }
    return failure_.has_value() ? ValueID{} : addInstruction(std::move(instruction));
  }

  const hir::Module &source_;
  Module output_;
  const hir::Function *current_source_ = nullptr;
  Function *current_ = nullptr;
  std::unordered_map<std::uint32_t, ValueID> locals_;
  std::optional<LoweringFailure> failure_;
};

VerificationResult verificationFailure(VerificationErrorCode code, std::string message) {
  return VerificationResult::failure(VerificationError{code, std::move(message)});
}

bool isIntegerBinary(Opcode opcode) {
  return opcode >= Opcode::Add && opcode <= Opcode::GreaterEqual;
}

bool isComparison(Opcode opcode) {
  return opcode >= Opcode::Equal && opcode <= Opcode::GreaterEqual;
}

bool isValidOpcode(Opcode opcode) {
  switch (opcode) {
  case Opcode::Parameter:
  case Opcode::ConstantInt:
  case Opcode::ConstantBool:
  case Opcode::Negate:
  case Opcode::LogicalNot:
  case Opcode::Add:
  case Opcode::Subtract:
  case Opcode::Multiply:
  case Opcode::Divide:
  case Opcode::Remainder:
  case Opcode::Equal:
  case Opcode::NotEqual:
  case Opcode::Less:
  case Opcode::LessEqual:
  case Opcode::Greater:
  case Opcode::GreaterEqual:
  case Opcode::LogicalAnd:
  case Opcode::LogicalOr:
  case Opcode::Call:
    return true;
  }
  return false;
}

bool isRuntimeValueType(TypeKind type) { return type == TypeKind::Int || type == TypeKind::Bool; }

bool isFunctionResultType(TypeKind type) {
  return type == TypeKind::Void || isRuntimeValueType(type);
}

} // namespace

LoweringResult Lowering::lower(const hir::Module &module) { return LoweringImpl(module).run(); }

VerificationResult Verifier::verify(const Module &module) {
  if (module.package_name.empty()) {
    return verificationFailure(VerificationErrorCode::InvalidIdentity,
                               "MIR module package name must not be empty");
  }
  std::unordered_set<std::string_view> function_names;
  for (std::size_t function_index = 0; function_index < module.functions.size(); ++function_index) {
    const Function &function = module.functions[function_index];
    if (!function.id.isValid() || function.id.value() != function_index + 1) {
      return verificationFailure(VerificationErrorCode::InvalidIdentity,
                                 "MIR function identities must be dense and source ordered");
    }
    if (function.name.empty() || !function_names.emplace(function.name).second) {
      return verificationFailure(VerificationErrorCode::InvalidIdentity,
                                 "MIR function names must be non-empty and unique");
    }
    if (!isFunctionResultType(function.result)) {
      return verificationFailure(VerificationErrorCode::TypeMismatch,
                                 "MIR function result must be void, int, or bool");
    }
    for (TypeKind parameter : function.parameters) {
      if (!isRuntimeValueType(parameter)) {
        return verificationFailure(VerificationErrorCode::TypeMismatch,
                                   "MIR function parameter must be int or bool");
      }
    }
    if (function.entry.id != 1 || function.entry.instructions.size() != function.values.size()) {
      return verificationFailure(VerificationErrorCode::InvalidIdentity,
                                 "Book 1 MIR requires one complete entry block");
    }
    std::size_t parameter_count = 0;
    for (std::size_t value_index = 0; value_index < function.values.size(); ++value_index) {
      const Instruction &instruction = function.values[value_index];
      if (!instruction.id.isValid() || instruction.id.value() != value_index + 1 ||
          function.entry.instructions[value_index] != instruction.id) {
        return verificationFailure(VerificationErrorCode::InvalidIdentity,
                                   "MIR value identities must be dense and block ordered");
      }
      if (!isValidOpcode(instruction.opcode)) {
        return verificationFailure(VerificationErrorCode::InvalidOperand,
                                   "MIR instruction has an invalid opcode");
      }
      if (instruction.type == TypeKind::Error || instruction.type == TypeKind::Function) {
        return verificationFailure(VerificationErrorCode::ErrorValue,
                                   "verified MIR cannot contain error/function values");
      }
      for (ValueID operand : instruction.operands) {
        if (!operand.isValid() || operand.value() >= instruction.id.value()) {
          return verificationFailure(VerificationErrorCode::InvalidOperand,
                                     "MIR operands must dominate their use in the entry block");
        }
      }
      if (instruction.opcode == Opcode::Parameter) {
        if (!instruction.operands.empty() || instruction.parameter_index != parameter_count ||
            value_index != parameter_count ||
            instruction.parameter_index >= function.parameters.size() ||
            function.parameters[instruction.parameter_index] != instruction.type) {
          return verificationFailure(
              VerificationErrorCode::InvalidIdentity,
              "MIR parameters must appear once in signature order before other values");
        }
        ++parameter_count;
      } else if (instruction.opcode == Opcode::ConstantInt) {
        if (instruction.type != TypeKind::Int || !instruction.operands.empty()) {
          return verificationFailure(VerificationErrorCode::TypeMismatch,
                                     "MIR integer constant must be operand-free int");
        }
      } else if (instruction.opcode == Opcode::ConstantBool) {
        if (instruction.type != TypeKind::Bool || !instruction.operands.empty()) {
          return verificationFailure(VerificationErrorCode::TypeMismatch,
                                     "MIR boolean constant must be operand-free bool");
        }
      } else if (instruction.opcode == Opcode::Negate || instruction.opcode == Opcode::LogicalNot) {
        if (instruction.operands.size() != 1) {
          return verificationFailure(VerificationErrorCode::InvalidOperand,
                                     "unary MIR instruction requires one operand");
        }
        const TypeKind required =
            instruction.opcode == Opcode::Negate ? TypeKind::Int : TypeKind::Bool;
        if (instruction.type != required ||
            function.value(instruction.operands.front())->type != required) {
          return verificationFailure(VerificationErrorCode::TypeMismatch,
                                     "unary MIR instruction has inconsistent types");
        }
      } else if (instruction.opcode == Opcode::LogicalAnd ||
                 instruction.opcode == Opcode::LogicalOr) {
        return verificationFailure(VerificationErrorCode::InvalidOperand,
                                   "short-circuit boolean operation requires branch-form CFG MIR");
      } else if (isIntegerBinary(instruction.opcode)) {
        if (instruction.operands.size() != 2) {
          return verificationFailure(VerificationErrorCode::InvalidOperand,
                                     "binary MIR instruction requires two operands");
        }
        TypeKind operand_type = TypeKind::Int;
        if (instruction.opcode == Opcode::Equal || instruction.opcode == Opcode::NotEqual) {
          operand_type = function.value(instruction.operands[0])->type;
          if (operand_type != TypeKind::Int && operand_type != TypeKind::Bool) {
            return verificationFailure(VerificationErrorCode::TypeMismatch,
                                       "MIR equality requires int or bool operands");
          }
        }
        const TypeKind result_type =
            isComparison(instruction.opcode) ? TypeKind::Bool : operand_type;
        if (instruction.type != result_type ||
            function.value(instruction.operands[0])->type != operand_type ||
            function.value(instruction.operands[1])->type != operand_type) {
          return verificationFailure(VerificationErrorCode::TypeMismatch,
                                     "binary MIR instruction has inconsistent types");
        }
      } else if (instruction.opcode == Opcode::Call) {
        const Function *callee = module.function(instruction.callee);
        if (callee == nullptr || callee->parameters.size() != instruction.operands.size() ||
            callee->result != instruction.type) {
          return verificationFailure(VerificationErrorCode::InvalidCall,
                                     "MIR call does not match its callee signature");
        }
        for (std::size_t index = 0; index < instruction.operands.size(); ++index) {
          if (function.value(instruction.operands[index])->type != callee->parameters[index]) {
            return verificationFailure(VerificationErrorCode::InvalidCall,
                                       "MIR call argument type mismatch");
          }
        }
      }
    }
    if (parameter_count != function.parameters.size()) {
      return verificationFailure(VerificationErrorCode::InvalidIdentity,
                                 "MIR must define every function parameter exactly once");
    }
    if (function.entry.terminator.kind != TerminatorKind::Return) {
      return verificationFailure(VerificationErrorCode::InvalidTerminator,
                                 "Book 1 MIR function must end in return");
    }
    if (function.result == TypeKind::Void) {
      if (function.entry.terminator.value.isValid()) {
        return verificationFailure(VerificationErrorCode::InvalidTerminator,
                                   "void MIR return cannot carry a value");
      }
    } else {
      const Instruction *returned = function.value(function.entry.terminator.value);
      if (returned == nullptr || returned->type != function.result) {
        return verificationFailure(VerificationErrorCode::InvalidTerminator,
                                   "MIR return value does not match function result");
      }
    }
  }
  return VerificationResult::success(std::monostate{});
}

void printModule(const Module &module, std::ostream &stream) {
  stream << "mir-module package=\"" << module.package_name
         << "\" functions=" << module.functions.size() << '\n';
  for (const Function &function : module.functions) {
    stream << "function @" << function.id.value() << " \"" << function.name << "\" (";
    for (std::size_t index = 0; index < function.parameters.size(); ++index) {
      stream << (index == 0 ? "" : ",") << sema::typeKindName(function.parameters[index]);
    }
    stream << ")->" << sema::typeKindName(function.result) << " {\n  bb1:\n";
    for (const Instruction &instruction : function.values) {
      stream << "    %" << instruction.id.value() << " = " << opcodeName(instruction.opcode)
             << " : " << sema::typeKindName(instruction.type);
      if (instruction.opcode == Opcode::ConstantInt) {
        stream << " " << instruction.integer;
      } else if (instruction.opcode == Opcode::ConstantBool) {
        stream << " " << (instruction.boolean ? "true" : "false");
      } else if (instruction.opcode == Opcode::Parameter) {
        stream << " index=" << instruction.parameter_index;
      } else if (instruction.opcode == Opcode::Call) {
        stream << " @" << instruction.callee.value();
      }
      for (ValueID operand : instruction.operands) {
        stream << " %" << operand.value();
      }
      stream << '\n';
    }
    stream << "    return";
    if (function.entry.terminator.value.isValid()) {
      stream << " %" << function.entry.terminator.value.value();
    }
    stream << "\n}\n";
  }
}

} // namespace lions::mir
