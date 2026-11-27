// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/MIR/Core.h"

#include <algorithm>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace lions::mir::core {
namespace {

using hir::typed::ExecutableBody;
using hir::typed::ExecutableExpression;
using hir::typed::ExecutableExpressionID;
using hir::typed::ExecutableExpressionKind;
using hir::typed::ExecutableLocal;
using hir::typed::ExecutableLocalID;
using hir::typed::ExecutableStatementKind;
using hir::typed::ExecutableType;
using hir::typed::ExecutableTypeShape;

ExecutableLoweringResult failure(ExecutableLoweringErrorCode code, std::string message) {
  return ExecutableLoweringResult::failure(ExecutableLoweringError{code, std::move(message)});
}

TypeShape lowerShape(ExecutableTypeShape shape) {
  switch (shape) {
  case ExecutableTypeShape::Void:
    return TypeShape::Void;
  case ExecutableTypeShape::Bool:
    return TypeShape::Bool;
  case ExecutableTypeShape::Int:
    return TypeShape::Int;
  case ExecutableTypeShape::String:
    return TypeShape::String;
  case ExecutableTypeShape::Slice:
    return TypeShape::Slice;
  case ExecutableTypeShape::Map:
    return TypeShape::Map;
  case ExecutableTypeShape::Array:
    return TypeShape::Array;
  case ExecutableTypeShape::Interface:
    return TypeShape::Interface;
  case ExecutableTypeShape::Pointer:
    return TypeShape::Pointer;
  case ExecutableTypeShape::UnsafePointer:
    return TypeShape::UnsafePointer;
  case ExecutableTypeShape::Aggregate:
    return TypeShape::Aggregate;
  case ExecutableTypeShape::Invalid:
    return TypeShape::Invalid;
  }
  return TypeShape::Invalid;
}

std::optional<TypeRef> lowerType(const ExecutableType &type, std::size_t depth) {
  if (depth > 64U)
    return std::nullopt;
  const TypeShape shape = lowerShape(type.shape);
  if (!type.semantic_type.isValid() || shape == TypeShape::Invalid) {
    return std::nullopt;
  }
  TypeRef result{type.semantic_type, shape};
  result.managed_reference = type.managed_reference;
  result.integer_bits = type.integer_bits;
  result.integer_signed = type.integer_signed;
  if (shape == TypeShape::Slice || shape == TypeShape::Array) {
    if (!type.element_semantic_type.isValid() ||
        (type.element_shape != ExecutableTypeShape::Bool &&
         type.element_shape != ExecutableTypeShape::String &&
         type.element_shape != ExecutableTypeShape::Int &&
         type.element_shape != ExecutableTypeShape::Pointer &&
         type.element_shape != ExecutableTypeShape::UnsafePointer &&
         type.element_shape != ExecutableTypeShape::Aggregate &&
         type.element_shape != ExecutableTypeShape::Interface &&
         type.element_shape != ExecutableTypeShape::Slice &&
         type.element_shape != ExecutableTypeShape::Map)) {
      return std::nullopt;
    }
    result.element_id = type.element_semantic_type;
    result.element_shape = lowerShape(type.element_shape);
    result.element_integer_bits = type.element_integer_bits;
    result.element_integer_signed = type.element_integer_signed;
    result.array_length = type.array_length;
    if (!type.element_types.empty()) {
      if (type.element_types.size() != 1U)
        return std::nullopt;
      auto element = lowerType(type.element_types.front(), depth + 1U);
      if (!element)
        return std::nullopt;
      result.element_types.push_back(std::move(*element));
    }
  } else if (shape == TypeShape::Map) {
    if (!type.key_semantic_type.isValid() || !type.element_semantic_type.isValid())
      return std::nullopt;
    result.key_id = type.key_semantic_type;
    result.key_shape = lowerShape(type.key_shape);
    result.key_integer_bits = type.key_integer_bits;
    result.key_integer_signed = type.key_integer_signed;
    result.element_id = type.element_semantic_type;
    result.element_shape = lowerShape(type.element_shape);
    result.element_integer_bits = type.element_integer_bits;
    result.element_integer_signed = type.element_integer_signed;
    if (result.key_shape == TypeShape::Invalid || result.element_shape == TypeShape::Invalid)
      return std::nullopt;
    if (!type.element_types.empty()) {
      if (type.element_types.size() != 2U)
        return std::nullopt;
      auto key = lowerType(type.element_types[0], depth + 1U);
      auto element = lowerType(type.element_types[1], depth + 1U);
      if (!key || !element || key->id != result.key_id || key->shape != result.key_shape ||
          element->id != result.element_id || element->shape != result.element_shape)
        return std::nullopt;
      result.element_types.push_back(std::move(*key));
      result.element_types.push_back(std::move(*element));
    }
  } else if (shape == TypeShape::Pointer && type.element_semantic_type.isValid()) {
    result.element_id = type.element_semantic_type;
    result.element_shape = lowerShape(type.element_shape);
    result.element_integer_bits = type.element_integer_bits;
    result.element_integer_signed = type.element_integer_signed;
    if (result.element_shape == TypeShape::Invalid)
      return std::nullopt;
    if (!type.element_types.empty()) {
      if (type.element_types.size() != 1U)
        return std::nullopt;
      auto element = lowerType(type.element_types.front(), depth + 1U);
      if (!element || element->id != result.element_id || element->shape != result.element_shape)
        return std::nullopt;
      result.element_types.push_back(std::move(*element));
    }
  } else if (shape == TypeShape::Aggregate) {
    if (type.field_semantic_types.empty() ||
        type.field_semantic_types.size() != type.field_shapes.size())
      return std::nullopt;
    result.field_ids = type.field_semantic_types;
    for (std::size_t index = 0; index < type.field_shapes.size(); ++index) {
      const ExecutableTypeShape field = type.field_shapes[index];
      const TypeShape lowered = lowerShape(field);
      if (lowered == TypeShape::Invalid || lowered == TypeShape::Void)
        return std::nullopt;
      result.field_shapes.push_back(lowered);
      if (!type.field_types.empty()) {
        if (type.field_types.size() != type.field_shapes.size())
          return std::nullopt;
        auto field_type = lowerType(type.field_types[index], depth + 1U);
        if (!field_type)
          return std::nullopt;
        result.field_types.push_back(std::move(*field_type));
      }
    }
  }
  return result;
}

std::optional<TypeRef> lowerType(const ExecutableType &type) { return lowerType(type, 0U); }

bool pointerBearing(const TypeRef &type, std::size_t depth = 0U) noexcept {
  if (depth > 64U)
    return true;
  switch (type.shape) {
  case TypeShape::String:
  case TypeShape::Slice:
  case TypeShape::Map:
  case TypeShape::Pointer:
  case TypeShape::UnsafePointer:
  case TypeShape::Interface:
    return true;
  case TypeShape::Array:
    return !type.element_types.empty() ? pointerBearing(type.element_types.front(), depth + 1U)
                                       : type.element_shape == TypeShape::String ||
                                             type.element_shape == TypeShape::Slice ||
                                             type.element_shape == TypeShape::Map ||
                                             type.element_shape == TypeShape::Pointer ||
                                             type.element_shape == TypeShape::UnsafePointer ||
                                             type.element_shape == TypeShape::Interface ||
                                             type.element_shape == TypeShape::Aggregate;
  case TypeShape::Aggregate:
    if (!type.field_types.empty()) {
      return std::any_of(type.field_types.begin(), type.field_types.end(),
                         [&](const TypeRef &field) { return pointerBearing(field, depth + 1U); });
    }
    return std::any_of(type.field_shapes.begin(), type.field_shapes.end(), [](TypeShape field) {
      return field == TypeShape::String || field == TypeShape::Slice || field == TypeShape::Map ||
             field == TypeShape::Pointer || field == TypeShape::UnsafePointer ||
             field == TypeShape::Interface || field == TypeShape::Aggregate;
    });
  case TypeShape::Invalid:
  case TypeShape::Void:
  case TypeShape::Bool:
  case TypeShape::Int:
  case TypeShape::Tuple:
    return false;
  }
  return true;
}

bool requiresHeapTypedCopy(const Place &destination) noexcept {
  return pointerBearing(destination.type) &&
         std::any_of(destination.projections.begin(), destination.projections.end(),
                     [](const Projection &projection) {
                       return projection.kind == ProjectionKind::Dereference;
                     });
}

std::optional<Constant> lowerConstant(const hir::typed::ExecutableConstant &constant,
                                      std::size_t depth = 0) {
  if (depth > 256U || constant.elements.size() > 1000000U)
    return std::nullopt;
  const auto type = lowerType(constant.type);
  if (!type)
    return std::nullopt;
  switch (constant.kind) {
  case hir::typed::ExecutableConstantKind::Zero:
    return Constant::zeroValue(*type);
  case hir::typed::ExecutableConstantKind::Boolean:
    return Constant::booleanValue(*type, constant.boolean);
  case hir::typed::ExecutableConstantKind::Integer:
    return Constant::integerValue(*type, constant.integer);
  case hir::typed::ExecutableConstantKind::String:
    return Constant::stringValue(*type, constant.string);
  case hir::typed::ExecutableConstantKind::Aggregate: {
    std::vector<Constant> elements;
    elements.reserve(constant.elements.size());
    for (const hir::typed::ExecutableConstant &element : constant.elements) {
      auto lowered = lowerConstant(element, depth + 1U);
      if (!lowered)
        return std::nullopt;
      elements.push_back(std::move(*lowered));
    }
    return Constant::aggregateValue(*type, std::move(elements));
  }
  case hir::typed::ExecutableConstantKind::Invalid:
    return std::nullopt;
  }
  return std::nullopt;
}

std::optional<UnaryOperator> unaryOperator(lex::TokenKind operation) {
  switch (operation) {
  case lex::TokenKind::Minus:
    return UnaryOperator::Negate;
  case lex::TokenKind::Bang:
    return UnaryOperator::LogicalNot;
  case lex::TokenKind::Caret:
    return UnaryOperator::BitwiseNot;
  default:
    return std::nullopt;
  }
}

std::optional<BinaryOperator> binaryOperator(lex::TokenKind operation) {
  switch (operation) {
  case lex::TokenKind::Plus:
    return BinaryOperator::Add;
  case lex::TokenKind::Minus:
    return BinaryOperator::Subtract;
  case lex::TokenKind::Star:
    return BinaryOperator::Multiply;
  case lex::TokenKind::Slash:
    return BinaryOperator::Divide;
  case lex::TokenKind::Percent:
    return BinaryOperator::Remainder;
  case lex::TokenKind::EqualEqual:
    return BinaryOperator::Equal;
  case lex::TokenKind::BangEqual:
    return BinaryOperator::NotEqual;
  case lex::TokenKind::Less:
    return BinaryOperator::Less;
  case lex::TokenKind::LessEqual:
    return BinaryOperator::LessEqual;
  case lex::TokenKind::Greater:
    return BinaryOperator::Greater;
  case lex::TokenKind::GreaterEqual:
    return BinaryOperator::GreaterEqual;
  case lex::TokenKind::AndAnd:
    return BinaryOperator::LogicalAnd;
  case lex::TokenKind::OrOr:
    return BinaryOperator::LogicalOr;
  case lex::TokenKind::Ampersand:
    return BinaryOperator::BitwiseAnd;
  case lex::TokenKind::AndNot:
    return BinaryOperator::BitwiseAndNot;
  case lex::TokenKind::Pipe:
    return BinaryOperator::BitwiseOr;
  case lex::TokenKind::Caret:
    return BinaryOperator::BitwiseXor;
  case lex::TokenKind::ShiftRight:
    return BinaryOperator::ShiftRight;
  case lex::TokenKind::ShiftLeft:
    return BinaryOperator::ShiftLeft;
  default:
    return std::nullopt;
  }
}

class BodyLowering final {
public:
  BodyLowering(const hir::typed::Package &package, const ExecutableBody &source)
      : package_(package), source_(source), builder_(source.id, source.stable_name),
        has_defer_(std::any_of(source.statements.begin(), source.statements.end(),
                               [](const hir::typed::ExecutableStatement &statement) {
                                 return statement.kind == ExecutableStatementKind::DeferCall;
                               })) {}

  Result<Body, ExecutableLoweringError> run() {
    if (!source_.id.isValid() || source_.stable_name.empty()) {
      return fail(ExecutableLoweringErrorCode::InvalidHIR,
                  "executable HIR body has no stable identity");
    }
    const SourceInfoID body_source = source(source_.source);
    if (!body_source.isValid()) {
      return fail(ExecutableLoweringErrorCode::InvalidHIR,
                  "executable HIR body has dangling provenance");
    }
    for (const hir::typed::ExecutableGlobal &global : package_.executable_globals) {
      const auto type = lowerType(global.type);
      const SourceInfoID global_source = source(global.source);
      if (!type || !global_source.isValid()) {
        return fail(ExecutableLoweringErrorCode::UnsupportedType,
                    "executable HIR global is not representable in MIR");
      }
      Constant initializer;
      switch (global.initializer_kind) {
      case hir::typed::ExecutableGlobal::InitializerKind::Zero:
        if (type->shape == TypeShape::Bool) {
          initializer = Constant::booleanValue(*type, false);
        } else if (type->shape == TypeShape::Int) {
          initializer = Constant::integerValue(*type, 0);
        } else if (type->shape == TypeShape::Slice) {
          initializer = Constant::nilValue(*type);
        } else if (type->shape == TypeShape::Interface) {
          initializer = Constant::nilValue(*type);
        } else if (type->shape == TypeShape::Map) {
          initializer = Constant::nilValue(*type);
        } else if (type->shape == TypeShape::Pointer || type->shape == TypeShape::UnsafePointer) {
          initializer = Constant::nilValue(*type);
        } else if (type->shape == TypeShape::Array || type->shape == TypeShape::Aggregate) {
          initializer = Constant::zeroValue(*type);
        }
        break;
      case hir::typed::ExecutableGlobal::InitializerKind::Boolean:
        initializer = Constant::booleanValue(*type, global.boolean_initializer);
        break;
      case hir::typed::ExecutableGlobal::InitializerKind::Integer:
        initializer = Constant::integerValue(*type, global.integer_initializer);
        break;
      case hir::typed::ExecutableGlobal::InitializerKind::StringSlice: {
        const TypeRef string_type{global.type.element_semantic_type, TypeShape::String};
        std::vector<Constant> elements;
        elements.reserve(global.string_slice_initializer.size());
        for (const std::string &value : global.string_slice_initializer)
          elements.push_back(Constant::stringValue(string_type, value));
        initializer = Constant::aggregateValue(*type, std::move(elements));
        break;
      }
      case hir::typed::ExecutableGlobal::InitializerKind::Aggregate: {
        auto lowered = lowerConstant(global.aggregate_initializer);
        if (lowered)
          initializer = std::move(*lowered);
        break;
      }
      }
      if (initializer.kind == ConstantKind::Invalid) {
        return fail(ExecutableLoweringErrorCode::UnsupportedType,
                    "executable HIR global initializer is not representable in MIR");
      }
      globals_.emplace(
          global.id.value(),
          builder_.addGlobal(*type, global.stable_name, std::move(initializer), global_source));
    }
    if (source_.results.empty()) {
      const auto result_type = lowerType(source_.result);
      if (!result_type || result_type->shape != TypeShape::Void) {
        return fail(ExecutableLoweringErrorCode::UnsupportedType,
                    "executable HIR void result type is not representable in MIR");
      }
      static_cast<void>(builder_.addLocal(*result_type, LocalRole::Return, "$return", body_source));
    } else {
      for (std::size_t index = 0; index < source_.results.size(); ++index) {
        const auto result_type = lowerType(source_.results[index]);
        if (!result_type || result_type->shape == TypeShape::Void) {
          return fail(ExecutableLoweringErrorCode::UnsupportedType,
                      "executable HIR result type is not representable in MIR");
        }
        static_cast<void>(builder_.addLocal(*result_type, LocalRole::Return,
                                            "$return" + std::to_string(index), body_source));
      }
    }
    for (const auto &local : source_.locals) {
      const auto type = lowerType(local.type);
      const SourceInfoID local_source = source(local.source);
      if (!type || !local_source.isValid()) {
        return fail(ExecutableLoweringErrorCode::UnsupportedType,
                    "executable HIR local is not representable in MIR");
      }
      const LocalRole role = local.parameter ? LocalRole::Parameter : LocalRole::User;
      locals_.emplace(local.id.value(), builder_.addLocal(*type, role, local.name, local_source));
    }
    if (!source_.entry.isValid() || source_.block_count == 0U ||
        source_.entry.value() > source_.block_count) {
      return fail(ExecutableLoweringErrorCode::InvalidHIR,
                  "executable HIR body has no valid CFG entry");
    }
    for (std::uint32_t index = 1; index <= source_.block_count; ++index) {
      hir_blocks_.emplace(index, builder_.addBlock(body_source));
    }
    builder_.setEntry(hir_blocks_.at(source_.entry.value()));
    current_block_ = hir_blocks_.at(source_.entry.value());
    for (const auto &local : source_.locals) {
      if (!local.parameter) {
        const LocalID lowered_local = locals_.at(local.id.value());
        const SourceInfoID local_source = source(local.source);
        builder_.append(current_block_, Statement::storageLive(lowered_local, local_source));
        if (local.result) {
          const auto type = lowerType(local.type);
          if (!type) {
            return fail(ExecutableLoweringErrorCode::UnsupportedType,
                        "executable HIR named result is not representable in MIR");
          }
          // Go result parameters enter the function initialized to their type's
          // zero value.  A naked return therefore reads a defined value even if
          // no control-flow path assigned the named result explicitly.
          builder_.append(
              current_block_,
              Statement::assign(Place::localPlace(lowered_local, *type),
                                Rvalue::use(Operand::fromConstant(Constant::zeroValue(*type))),
                                local_source));
        }
      }
    }
    for (std::uint32_t block_index = 1; block_index <= source_.block_count; ++block_index) {
      current_block_ = hir_blocks_.at(block_index);
      bool terminated = false;
      for (const auto &statement : source_.statements) {
        if (statement.block.value() != block_index)
          continue;
        if (terminated) {
          return fail(ExecutableLoweringErrorCode::InvalidHIR,
                      "executable HIR contains a statement after a block terminator");
        }
        const SourceInfoID statement_source = source(statement.source);
        if (!statement_source.isValid()) {
          return fail(ExecutableLoweringErrorCode::InvalidHIR,
                      "executable HIR statement has dangling provenance");
        }
        if (statement.kind == ExecutableStatementKind::Return) {
          std::vector<Operand> values;
          const std::vector<ExecutableExpressionID> returned =
              statement.expressions.empty() && statement.expression.isValid()
                  ? std::vector<ExecutableExpressionID>{statement.expression}
                  : statement.expressions;
          for (std::size_t return_index = 0; return_index < returned.size(); ++return_index) {
            const ExecutableExpressionID returned_value = returned[return_index];
            auto value = expression(returned_value);
            if (!value)
              return Result<Body, ExecutableLoweringError>::failure(value.error());
            Operand lowered = std::move(value).value();
            const auto expected = return_index < source_.results.size()
                                      ? lowerType(source_.results[return_index])
                                      : std::optional<TypeRef>{};
            const bool erase_pointer_layout =
                expected && expected->shape == TypeShape::Pointer &&
                lowered.type.shape == TypeShape::Pointer && expected->id == lowered.type.id &&
                expected->element_id == lowered.type.element_id &&
                expected->element_shape == lowered.type.element_shape &&
                expected->element_types.empty() && lowered.type.element_types.size() == 1U;
            if (erase_pointer_layout) {
              const LocalID normalized = builder_.addLocal(*expected, LocalRole::Temporary,
                                                           "$return.pointer", statement_source);
              builder_.append(current_block_, Statement::storageLive(normalized, statement_source));
              builder_.append(current_block_,
                              Statement::assign(Place::localPlace(normalized, *expected),
                                                Rvalue::convertValue(*expected, std::move(lowered)),
                                                statement_source));
              lowered = Operand::copy(Place::localPlace(normalized, *expected));
            }
            values.push_back(std::move(lowered));
          }
          Terminator return_terminator =
              Terminator::returnValue(std::move(values), statement_source);
          if (has_defer_) {
            const BasicBlockID return_block = builder_.addBlock(statement_source);
            const BasicBlockID panic_block = builder_.addBlock(statement_source);
            Terminator run_defers;
            run_defers.kind = TerminatorKind::Runtime;
            run_defers.source = statement_source;
            run_defers.runtime_op = RuntimeOp::RunDefers;
            run_defers.runtime_version = 1;
            run_defers.effects = requiredEffects(RuntimeOp::RunDefers);
            run_defers.edges.push_back(Edge{EdgeKind::Normal, return_block, 0});
            run_defers.edges.push_back(Edge{EdgeKind::Panic, panic_block, 0});
            builder_.terminate(current_block_, std::move(run_defers));
            builder_.terminate(return_block, std::move(return_terminator));
            Terminator panic;
            panic.kind = TerminatorKind::Panic;
            panic.source = statement_source;
            panic.effects.insert(Effect::MayPanic);
            builder_.terminate(panic_block, std::move(panic));
          } else {
            builder_.terminate(current_block_, std::move(return_terminator));
          }
          terminated = true;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::Goto) {
          const auto target = hir_blocks_.find(statement.target.value());
          if (target == hir_blocks_.end())
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR goto has an invalid target");
          builder_.terminate(current_block_, Terminator::goTo(target->second, statement_source));
          terminated = true;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::Branch) {
          auto condition = expression(statement.expression);
          const auto true_target = hir_blocks_.find(statement.true_target.value());
          const auto false_target = hir_blocks_.find(statement.false_target.value());
          if (!condition || condition.value().type.shape != TypeShape::Bool ||
              true_target == hir_blocks_.end() || false_target == hir_blocks_.end()) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR branch has an invalid condition or target");
          }
          Terminator branch;
          branch.kind = TerminatorKind::SwitchInt;
          branch.source = statement_source;
          branch.condition = std::move(condition).value();
          branch.switch_values = {1};
          branch.edges.push_back(Edge{EdgeKind::True, true_target->second, 0});
          branch.edges.push_back(Edge{EdgeKind::False, false_target->second, 0});
          builder_.terminate(current_block_, std::move(branch));
          terminated = true;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::DeferCall) {
          if (statement.callee.empty()) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR defer has no direct callee");
          }
          std::vector<Operand> captures;
          captures.reserve(statement.expressions.size());
          for (std::size_t capture_index = 0; capture_index < statement.expressions.size();
               ++capture_index) {
            auto capture = expression(statement.expressions[capture_index]);
            if (!capture) {
              return Result<Body, ExecutableLoweringError>::failure(capture.error());
            }
            Operand lowered = std::move(capture).value();
            if (lowered.type.shape != TypeShape::Bool && lowered.type.shape != TypeShape::Int &&
                lowered.type.shape != TypeShape::String &&
                lowered.type.shape != TypeShape::Pointer &&
                lowered.type.shape != TypeShape::UnsafePointer &&
                lowered.type.shape != TypeShape::Interface) {
              return fail(ExecutableLoweringErrorCode::UnsupportedType,
                          "executable HIR defer capture has no production ABI encoding");
            }
            // Go evaluates deferred-call arguments at registration time.  Keep
            // that value in addressable storage so MakeClosure can copy one
            // exact environment snapshot into Runtime-owned memory.
            const TypeRef capture_type = lowered.type;
            const LocalID capture_local = builder_.addLocal(
                capture_type, LocalRole::Capture,
                "$defer.argument." + std::to_string(capture_index), statement_source);
            builder_.append(current_block_,
                            Statement::storageLive(capture_local, statement_source));
            builder_.append(current_block_,
                            Statement::assign(Place::localPlace(capture_local, capture_type),
                                              Rvalue::use(std::move(lowered)), statement_source));
            captures.push_back(Operand::copy(Place::localPlace(capture_local, capture_type)));
          }
          const BasicBlockID normal = builder_.addBlock(statement_source);
          const BasicBlockID panic = builder_.addBlock(statement_source);
          Terminator register_defer;
          register_defer.kind = TerminatorKind::Runtime;
          register_defer.source = statement_source;
          register_defer.runtime_op = RuntimeOp::RegisterDefer;
          register_defer.runtime_version = 1;
          register_defer.effects = requiredEffects(RuntimeOp::RegisterDefer);
          register_defer.callee = statement.callee;
          register_defer.arguments = std::move(captures);
          register_defer.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
          register_defer.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
          builder_.terminate(current_block_, std::move(register_defer));
          Terminator panic_terminator;
          panic_terminator.kind = TerminatorKind::Panic;
          panic_terminator.source = statement_source;
          panic_terminator.effects.insert(Effect::MayPanic);
          builder_.terminate(panic, std::move(panic_terminator));
          current_block_ = normal;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::Panic) {
          auto payload = expression(statement.expression);
          if (!payload || (payload.value().type.shape != TypeShape::Bool &&
                           payload.value().type.shape != TypeShape::Int &&
                           payload.value().type.shape != TypeShape::String &&
                           payload.value().type.shape != TypeShape::Pointer &&
                           payload.value().type.shape != TypeShape::UnsafePointer &&
                           payload.value().type.shape != TypeShape::Interface)) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR panic has no supported checked payload");
          }
          Operand lowered = std::move(payload).value();
          const TypeRef payload_type = lowered.type;
          const LocalID payload_local = builder_.addLocal(payload_type, LocalRole::Temporary,
                                                          "$panic.payload", statement_source);
          builder_.append(current_block_, Statement::storageLive(payload_local, statement_source));
          builder_.append(current_block_,
                          Statement::assign(Place::localPlace(payload_local, payload_type),
                                            Rvalue::use(std::move(lowered)), statement_source));
          Terminator panic;
          panic.kind = TerminatorKind::Panic;
          panic.source = statement_source;
          panic.effects.insert(Effect::MayPanic);
          panic.runtime_type_identity = statement.callee;
          panic.arguments.push_back(Operand::copy(Place::localPlace(payload_local, payload_type)));
          builder_.terminate(current_block_, std::move(panic));
          terminated = true;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::Unreachable) {
          Terminator unreachable;
          unreachable.kind = TerminatorKind::Unreachable;
          unreachable.source = statement_source;
          builder_.terminate(current_block_, std::move(unreachable));
          terminated = true;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::Print) {
          std::vector<Operand> arguments;
          arguments.reserve(statement.expressions.size());
          for (ExecutableExpressionID expression_id : statement.expressions) {
            auto argument = expression(expression_id);
            if (!argument)
              return Result<Body, ExecutableLoweringError>::failure(argument.error());
            arguments.push_back(std::move(argument).value());
          }
          builder_.append(current_block_,
                          Statement::debugPrint(std::move(arguments), statement.print_newline,
                                                statement_source));
          continue;
        }
        if (statement.kind == ExecutableStatementKind::Call) {
          if (statement.callee.empty() ||
              statement.call_destinations.size() != statement.call_result_types.size()) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR multi-result call has an invalid signature");
          }
          Terminator call;
          call.kind = TerminatorKind::Call;
          call.source = statement_source;
          call.callee = statement.callee;
          for (ExecutableExpressionID argument_id : statement.expressions) {
            auto argument = expression(argument_id);
            if (!argument)
              return Result<Body, ExecutableLoweringError>::failure(argument.error());
            call.arguments.push_back(std::move(argument).value());
          }
          for (std::size_t index = 0; index < statement.call_result_types.size(); ++index) {
            const auto result_type = lowerType(statement.call_result_types[index]);
            if (!result_type || result_type->shape == TypeShape::Void) {
              return fail(ExecutableLoweringErrorCode::UnsupportedType,
                          "executable HIR multi-result call result is not representable");
            }
            const ExecutableLocalID destination = statement.call_destinations[index];
            if (!destination.isValid()) {
              call.destinations.push_back(Place::discard(*result_type));
              continue;
            }
            const auto local = locals_.find(destination.value());
            const auto *declaration = source_.local(destination);
            const auto local_type =
                declaration == nullptr ? std::optional<TypeRef>{} : lowerType(declaration->type);
            if (local == locals_.end() || !local_type || local_type->shape != result_type->shape ||
                (local_type->shape == TypeShape::Int &&
                 (local_type->integer_bits != result_type->integer_bits ||
                  local_type->integer_signed != result_type->integer_signed))) {
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR multi-result call destination type mismatches");
            }
            call.destinations.push_back(Place::localPlace(local->second, *local_type));
          }
          const BasicBlockID normal = builder_.addBlock(statement_source);
          call.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
          builder_.terminate(current_block_, std::move(call));
          current_block_ = normal;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::ChannelSelect) {
          const auto chosen_type = statement.call_result_types.size() == 2U
                                       ? lowerType(statement.call_result_types[0])
                                       : std::optional<TypeRef>{};
          const auto status_type = statement.call_result_types.size() == 2U
                                       ? lowerType(statement.call_result_types[1])
                                       : std::optional<TypeRef>{};
          if (!chosen_type || !status_type || chosen_type->shape != TypeShape::Int ||
              chosen_type->integer_bits != 64U || status_type->shape != TypeShape::Int ||
              statement.select_cases.size() > 65536U) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR channel select has an invalid result/case contract");
          }
          const LocalID chosen = builder_.addLocal(*chosen_type, LocalRole::RuntimeState,
                                                   "$channel.select.chosen", statement_source);
          const LocalID runtime_status = builder_.addLocal(
              *status_type, LocalRole::RuntimeState, "$channel.select.status", statement_source);
          builder_.append(current_block_, Statement::storageLive(chosen, statement_source));
          builder_.append(current_block_, Statement::storageLive(runtime_status, statement_source));

          Terminator select;
          select.kind = TerminatorKind::Runtime;
          select.source = statement_source;
          select.runtime_op = RuntimeOp::ChannelSelect;
          select.runtime_version = 1;
          select.effects = requiredEffects(RuntimeOp::ChannelSelect);
          select.destinations = {Place::localPlace(chosen, *chosen_type),
                                 Place::localPlace(runtime_status, *status_type)};
          select.select_has_default = statement.select_has_default;
          select.select_cases.reserve(statement.select_cases.size());
          select.edges.reserve(statement.select_cases.size() +
                               (statement.select_has_default ? 2U : 1U));
          for (std::size_t index = 0; index < statement.select_cases.size(); ++index) {
            const hir::typed::ExecutableSelectCase &input = statement.select_cases[index];
            auto channel = expression(input.channel);
            const auto target = hir_blocks_.find(input.target.value());
            if (!channel || channel.value().type.shape != TypeShape::Pointer ||
                !channel.value().type.element_id.isValid() || target == hir_blocks_.end()) {
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR select case has an invalid channel or target");
            }
            SelectCase lowered_case;
            lowered_case.operation =
                input.operation == hir::typed::ExecutableSelectCaseOperation::Send
                    ? SelectCaseOperation::Send
                    : SelectCaseOperation::Receive;
            lowered_case.channel = std::move(channel).value();
            if (lowered_case.operation == SelectCaseOperation::Send) {
              auto value = expression(input.send_value);
              if (!value || value.value().type.id != lowered_case.channel.type.element_id) {
                return fail(ExecutableLoweringErrorCode::InvalidHIR,
                            "executable HIR select send value mismatches its channel");
              }
              Operand sent = std::move(value).value();
              if (sent.kind == OperandKind::Constant) {
                const TypeRef sent_type = sent.type;
                const LocalID sent_local = builder_.addLocal(
                    sent_type, LocalRole::Temporary,
                    "$channel.select.send." + std::to_string(index), statement_source);
                builder_.append(current_block_,
                                Statement::storageLive(sent_local, statement_source));
                builder_.append(current_block_,
                                Statement::assign(Place::localPlace(sent_local, sent_type),
                                                  Rvalue::use(std::move(sent)), statement_source));
                sent = Operand::copy(Place::localPlace(sent_local, sent_type));
              }
              lowered_case.send_value = std::move(sent);
            } else {
              auto value = expression(input.receive_value);
              auto ok = expression(input.receive_ok);
              if (!value || !ok || value.value().kind == OperandKind::Constant ||
                  ok.value().kind == OperandKind::Constant ||
                  value.value().type.id != lowered_case.channel.type.element_id ||
                  ok.value().type.shape != TypeShape::Bool) {
                return fail(ExecutableLoweringErrorCode::InvalidHIR,
                            "executable HIR select receive storage mismatches its channel");
              }
              lowered_case.receive_value = std::move(value).value().place;
              lowered_case.receive_ok = std::move(ok).value().place;
            }
            select.select_cases.push_back(std::move(lowered_case));
            select.edges.push_back(
                Edge{EdgeKind::Case, target->second, static_cast<std::uint32_t>(index)});
          }
          if (statement.select_has_default) {
            const auto target = hir_blocks_.find(statement.select_default_target.value());
            if (target == hir_blocks_.end()) {
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR channel select has an invalid default target");
            }
            select.edges.push_back(Edge{EdgeKind::Default, target->second, 0});
          } else if (statement.select_default_target.isValid()) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR channel select has a stray default target");
          }
          const BasicBlockID panic = builder_.addBlock(statement_source);
          select.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
          builder_.terminate(current_block_, std::move(select));
          Terminator panic_terminator;
          panic_terminator.kind = TerminatorKind::Panic;
          panic_terminator.source = statement_source;
          panic_terminator.effects.insert(Effect::MayPanic);
          panic_terminator.arguments.push_back(
              Operand::copy(Place::localPlace(runtime_status, *status_type)));
          builder_.terminate(panic, std::move(panic_terminator));
          terminated = true;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::ChannelSend ||
            statement.kind == ExecutableStatementKind::ChannelClose) {
          const std::size_t expected =
              statement.kind == ExecutableStatementKind::ChannelSend ? 2U : 1U;
          const auto status_type = statement.call_result_types.size() == 1U
                                       ? lowerType(statement.call_result_types.front())
                                       : std::optional<TypeRef>{};
          if (statement.expressions.size() != expected || !status_type ||
              status_type->shape != TypeShape::Int) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR channel send/close has an invalid contract");
          }
          auto channel = expression(statement.expressions.front());
          if (!channel || channel.value().type.shape != TypeShape::Pointer ||
              !channel.value().type.element_id.isValid()) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR channel operation has no checked channel");
          }
          std::vector<Operand> arguments;
          arguments.push_back(std::move(channel).value());
          if (statement.kind == ExecutableStatementKind::ChannelSend) {
            auto value = expression(statement.expressions[1]);
            if (!value || value.value().type.id != arguments.front().type.element_id) {
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR channel send value mismatches its element type");
            }
            Operand sent = std::move(value).value();
            if (sent.kind == OperandKind::Constant) {
              const TypeRef sent_type = sent.type;
              const LocalID sent_local = builder_.addLocal(sent_type, LocalRole::Temporary,
                                                           "$channel.send.value", statement_source);
              builder_.append(current_block_, Statement::storageLive(sent_local, statement_source));
              builder_.append(current_block_,
                              Statement::assign(Place::localPlace(sent_local, sent_type),
                                                Rvalue::use(std::move(sent)), statement_source));
              sent = Operand::copy(Place::localPlace(sent_local, sent_type));
            }
            arguments.push_back(std::move(sent));
          }
          const LocalID runtime_status = builder_.addLocal(*status_type, LocalRole::RuntimeState,
                                                           "$channel.status", statement_source);
          builder_.append(current_block_, Statement::storageLive(runtime_status, statement_source));
          builder_.append(current_block_,
                          Statement::assign(
                              Place::localPlace(runtime_status, *status_type),
                              Rvalue::use(Operand::fromConstant(Constant::zeroValue(*status_type))),
                              statement_source));
          const BasicBlockID normal = builder_.addBlock(statement_source);
          const BasicBlockID panic = builder_.addBlock(statement_source);
          Terminator operation;
          operation.kind = TerminatorKind::Runtime;
          operation.source = statement_source;
          operation.runtime_op = statement.kind == ExecutableStatementKind::ChannelSend
                                     ? RuntimeOp::ChannelSend
                                     : RuntimeOp::ChannelClose;
          operation.runtime_version = 1;
          operation.effects = requiredEffects(operation.runtime_op);
          operation.arguments = std::move(arguments);
          operation.destinations.push_back(Place::localPlace(runtime_status, *status_type));
          operation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
          operation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
          builder_.terminate(current_block_, std::move(operation));
          Terminator panic_terminator;
          panic_terminator.kind = TerminatorKind::Panic;
          panic_terminator.source = statement_source;
          panic_terminator.effects.insert(Effect::MayPanic);
          panic_terminator.arguments.push_back(
              Operand::copy(Place::localPlace(runtime_status, *status_type)));
          builder_.terminate(panic, std::move(panic_terminator));
          current_block_ = normal;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::MapDelete ||
            statement.kind == ExecutableStatementKind::MapClear ||
            statement.kind == ExecutableStatementKind::SliceClear) {
          const std::size_t expected =
              statement.kind == ExecutableStatementKind::MapDelete ? 2U : 1U;
          if (statement.expressions.size() != expected) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR clear/delete builtin has invalid arity");
          }
          auto container = expression(statement.expressions.front());
          const TypeShape required_shape = statement.kind == ExecutableStatementKind::SliceClear
                                               ? TypeShape::Slice
                                               : TypeShape::Map;
          if (!container || container.value().type.shape != required_shape) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR clear/delete builtin has no checked container operand");
          }
          std::vector<Operand> arguments;
          arguments.push_back(std::move(container).value());
          RuntimeOp runtime_op = statement.kind == ExecutableStatementKind::SliceClear
                                     ? RuntimeOp::SliceClear
                                     : RuntimeOp::MapClear;
          if (statement.kind == ExecutableStatementKind::MapDelete) {
            auto key = expression(statement.expressions[1]);
            if (!key || key.value().type.id != arguments.front().type.key_id) {
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR map delete key does not match the map type");
            }
            Operand lowered_key = std::move(key).value();
            if (lowered_key.kind == OperandKind::Constant) {
              const TypeRef key_type = lowered_key.type;
              const LocalID key_local = builder_.addLocal(key_type, LocalRole::Temporary,
                                                          "$map.delete.key", statement_source);
              builder_.append(current_block_, Statement::storageLive(key_local, statement_source));
              builder_.append(current_block_,
                              Statement::assign(Place::localPlace(key_local, key_type),
                                                Rvalue::use(std::move(lowered_key)),
                                                statement_source));
              lowered_key = Operand::copy(Place::localPlace(key_local, key_type));
            }
            if (lowered_key.kind == OperandKind::Constant) {
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR map delete key is not addressable");
            }
            arguments.push_back(std::move(lowered_key));
            runtime_op = RuntimeOp::MapDelete;
          }
          const BasicBlockID normal = builder_.addBlock(statement_source);
          const BasicBlockID panic = builder_.addBlock(statement_source);
          Terminator operation;
          operation.kind = TerminatorKind::Runtime;
          operation.source = statement_source;
          operation.runtime_op = runtime_op;
          operation.runtime_version = 1;
          operation.effects = requiredEffects(runtime_op);
          operation.arguments = std::move(arguments);
          operation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
          operation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
          builder_.terminate(current_block_, std::move(operation));
          Terminator panic_terminator;
          panic_terminator.kind = TerminatorKind::Panic;
          panic_terminator.source = statement_source;
          panic_terminator.effects.insert(Effect::MayPanic);
          builder_.terminate(panic, std::move(panic_terminator));
          current_block_ = normal;
          continue;
        }
        if (statement.kind == ExecutableStatementKind::MapInsert) {
          const ExecutableExpression *indexed = source_.expression(statement.destination);
          if (indexed == nullptr || indexed->kind != ExecutableExpressionKind::MapLookup ||
              indexed->operands.size() != 2U) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR map insertion has no checked map index");
          }
          auto map = expression(indexed->operands[0]);
          auto key = expression(indexed->operands[1]);
          auto value = expression(statement.expression);
          if (!map || !key || !value || map.value().type.shape != TypeShape::Map ||
              key.value().type.id != map.value().type.key_id ||
              value.value().type.id != map.value().type.element_id) {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR map insertion operands do not match the map type");
          }
          const BasicBlockID normal = builder_.addBlock(statement_source);
          const BasicBlockID panic = builder_.addBlock(statement_source);
          Terminator insert;
          insert.kind = TerminatorKind::Runtime;
          insert.source = statement_source;
          insert.runtime_op = RuntimeOp::MapInsert;
          insert.runtime_version = 1;
          insert.effects = requiredEffects(RuntimeOp::MapInsert);
          insert.arguments = {std::move(map).value(), std::move(key).value(),
                              std::move(value).value()};
          insert.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
          insert.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
          builder_.terminate(current_block_, std::move(insert));
          Terminator panic_terminator;
          panic_terminator.kind = TerminatorKind::Panic;
          panic_terminator.source = statement_source;
          panic_terminator.effects.insert(Effect::MayPanic);
          builder_.terminate(panic, std::move(panic_terminator));
          current_block_ = normal;
          continue;
        }
        Place destination;
        if (statement.kind == ExecutableStatementKind::Assign) {
          if (statement.destination.isValid()) {
            auto projected = expression(statement.destination);
            if (!projected || projected.value().kind == OperandKind::Constant) {
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR assignment projection is not addressable");
            }
            destination = std::move(projected).value().place;
          } else if (statement.local.isValid()) {
            const auto local = locals_.find(statement.local.value());
            const auto *declaration = source_.local(statement.local);
            const auto type =
                declaration == nullptr ? std::optional<TypeRef>{} : lowerType(declaration->type);
            if (local == locals_.end() || !type)
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR assignment has an invalid local");
            destination = Place::localPlace(local->second, *type);
          } else if (statement.global.isValid() &&
                     statement.global.value() <= package_.executable_globals.size()) {
            const auto global = globals_.find(statement.global.value());
            const auto type =
                lowerType(package_.executable_globals[statement.global.value() - 1].type);
            if (global == globals_.end() || !type)
              return fail(ExecutableLoweringErrorCode::InvalidHIR,
                          "executable HIR assignment has an invalid package global");
            destination = Place::globalPlace(global->second, *type);
          } else {
            return fail(ExecutableLoweringErrorCode::InvalidHIR,
                        "executable HIR assignment has no destination");
          }
        }
        auto value = expression(statement.expression);
        if (!value)
          return Result<Body, ExecutableLoweringError>::failure(value.error());
        if (statement.kind == ExecutableStatementKind::Assign) {
          Operand assigned = std::move(value).value();
          if (destination.type.shape == TypeShape::Interface &&
              destination.type.id != assigned.type.id && !statement.callee.empty()) {
            if ((destination.kind != PlaceKind::Local && destination.kind != PlaceKind::Global) ||
                !destination.projections.empty() ||
                (assigned.type.shape != TypeShape::Bool && assigned.type.shape != TypeShape::Int &&
                 assigned.type.shape != TypeShape::Pointer)) {
              return fail(ExecutableLoweringErrorCode::UnsupportedType,
                          "interface assignment has no production boxing contract");
            }
            // InterfaceBox consumes an addressable concrete value because the
            // Runtime may allocate and copy it.  Always snapshot the RHS in a
            // temporary so constants, projections, and aliasing obey Go's
            // evaluate-before-assign rule.
            const TypeRef concrete_type = assigned.type;
            const LocalID concrete = builder_.addLocal(
                concrete_type, LocalRole::Temporary,
                "$interface.box." + std::to_string(statement.expression.value()), statement_source);
            builder_.append(current_block_, Statement::storageLive(concrete, statement_source));
            builder_.append(current_block_,
                            Statement::assign(Place::localPlace(concrete, concrete_type),
                                              Rvalue::use(std::move(assigned)), statement_source));
            const BasicBlockID normal = builder_.addBlock(statement_source);
            const BasicBlockID panic = builder_.addBlock(statement_source);
            Terminator box;
            box.kind = TerminatorKind::Runtime;
            box.source = statement_source;
            box.runtime_op = RuntimeOp::InterfaceBox;
            // MIR's version is the semantic adapter contract.  InterfaceBox
            // v1 deliberately continues to call the frozen Operation ABI v0
            // provider symbol, matching imported generic bodies.
            box.runtime_version = 1;
            box.runtime_type_identity = statement.callee;
            box.effects = requiredEffects(RuntimeOp::InterfaceBox);
            box.arguments.push_back(Operand::copy(Place::localPlace(concrete, concrete_type)));
            box.destinations.push_back(std::move(destination));
            box.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
            box.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
            builder_.terminate(current_block_, std::move(box));
            Terminator panic_terminator;
            panic_terminator.kind = TerminatorKind::Panic;
            panic_terminator.source = statement_source;
            panic_terminator.effects.insert(Effect::MayPanic);
            builder_.terminate(panic, std::move(panic_terminator));
            current_block_ = normal;
            continue;
          }
          const bool erase_pointer_layout =
              destination.type.shape == TypeShape::Pointer &&
              assigned.type.shape == TypeShape::Pointer &&
              destination.type.id == assigned.type.id &&
              destination.type.element_id == assigned.type.element_id &&
              destination.type.element_shape == assigned.type.element_shape &&
              destination.type.element_types.empty() && assigned.type.element_types.size() == 1U;
          Rvalue assigned_value = erase_pointer_layout
                                      ? Rvalue::convertValue(destination.type, std::move(assigned))
                                      : Rvalue::use(std::move(assigned));
          appendAssignment(std::move(destination), std::move(assigned_value), statement_source);
        } else if (statement.kind == ExecutableStatementKind::Evaluate) {
          builder_.append(current_block_, Statement::evaluate(Rvalue::use(std::move(value).value()),
                                                              statement_source));
        } else {
          return fail(ExecutableLoweringErrorCode::InvalidHIR,
                      "executable HIR contains an invalid statement kind");
        }
      }
      if (!terminated) {
        return fail(ExecutableLoweringErrorCode::InvalidHIR,
                    "executable HIR block has no terminator in " + source_.stable_name +
                        " (block=" + std::to_string(block_index) + ")");
      }
    }
    auto body = builder_.finish();
    if (!body) {
      return fail(ExecutableLoweringErrorCode::InvalidMIR,
                  "MIR verification rejected executable HIR in " + source_.stable_name + ": " +
                      body.error().message);
    }
    Body result = std::move(body).value();
    result.source_name = source_.source_name;
    result.package_body = true;
    result.init_function = source_.init_function;
    result.user_main = source_.user_main;
    result.language_frame_managed = source_.language_frame_managed;
    for (ExecutableLocalID result_local : source_.result_locals) {
      const auto lowered = locals_.find(result_local.value());
      if (lowered != locals_.end())
        result.recovery_result_locals.push_back(lowered->second);
    }
    if (auto verified = Verifier::verify(result); !verified) {
      return fail(ExecutableLoweringErrorCode::InvalidMIR,
                  "MIR verification rejected package role/provenance in " + source_.stable_name +
                      ": " + verified.error().message);
    }
    return Result<Body, ExecutableLoweringError>::success(std::move(result));
  }

private:
  void appendAssignment(Place destination, Rvalue value, SourceInfoID statement_source) {
    if (!requiresHeapTypedCopy(destination)) {
      builder_.append(current_block_, Statement::assign(std::move(destination), std::move(value),
                                                        statement_source));
      return;
    }
    // Heap-visible pointer-bearing writes use the frozen typed-copy provider so
    // the Runtime descriptor and write barrier, rather than a raw LLVM store,
    // own pointer publication.  Materializing the rvalue first also preserves
    // Go's evaluate-before-assign rule for aggregate/interface values.
    const TypeRef value_type = destination.type;
    const LocalID temporary =
        builder_.addLocal(value_type, LocalRole::Temporary, "$typed.copy.value", statement_source);
    builder_.append(current_block_, Statement::storageLive(temporary, statement_source));
    builder_.append(current_block_, Statement::assign(Place::localPlace(temporary, value_type),
                                                      std::move(value), statement_source));
    const BasicBlockID normal = builder_.addBlock(statement_source);
    Terminator typed_copy;
    typed_copy.kind = TerminatorKind::Runtime;
    typed_copy.source = statement_source;
    typed_copy.runtime_op = RuntimeOp::TypedCopy;
    typed_copy.runtime_version = 1;
    typed_copy.effects = requiredEffects(RuntimeOp::TypedCopy);
    typed_copy.arguments.push_back(Operand::copy(Place::localPlace(temporary, value_type)));
    typed_copy.destinations.push_back(std::move(destination));
    typed_copy.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
    builder_.terminate(current_block_, std::move(typed_copy));
    current_block_ = normal;
  }

  Result<Body, ExecutableLoweringError> fail(ExecutableLoweringErrorCode code,
                                             std::string message) const {
    return Result<Body, ExecutableLoweringError>::failure(
        ExecutableLoweringError{code, std::move(message)});
  }

  SourceInfoID source(hir::typed::SourceInfoID id) {
    if (!id.isValid()) {
      return {};
    }
    const auto found = sources_.find(id.value());
    if (found != sources_.end()) {
      return found->second;
    }
    const hir::typed::SourceInfo *input = package_.sourceInfo(id);
    if (input == nullptr || !input->span.isValid()) {
      return {};
    }
    SourceInfoID parent;
    if (input->parent.isValid()) {
      parent = source(input->parent);
      if (!parent.isValid()) {
        return {};
      }
    }
    const SourceInfoID lowered = builder_.addSource(
        input->span,
        input->origin == hir::typed::SourceOrigin::User
            ? SourceOrigin::User
            : (input->origin == hir::typed::SourceOrigin::Desugared ? SourceOrigin::Desugared
                                                                    : SourceOrigin::Synthetic),
        input->origin == hir::typed::SourceOrigin::User ? std::string{}
                                                        : std::string("typed HIR projection"),
        parent);
    sources_.emplace(id.value(), lowered);
    return lowered;
  }

  Result<Operand, ExecutableLoweringError> expression(ExecutableExpressionID id) {
    const auto cached = values_.find(id.value());
    if (cached != values_.end()) {
      return Result<Operand, ExecutableLoweringError>::success(cached->second);
    }
    const ExecutableExpression *input = source_.expression(id);
    if (input == nullptr) {
      return Result<Operand, ExecutableLoweringError>::failure(
          ExecutableLoweringError{ExecutableLoweringErrorCode::InvalidHIR,
                                  "executable HIR expression identity is out of range"});
    }
    const auto type = lowerType(input->type);
    const SourceInfoID input_source = source(input->source);
    if (!type || !input_source.isValid()) {
      return Result<Operand, ExecutableLoweringError>::failure(ExecutableLoweringError{
          ExecutableLoweringErrorCode::UnsupportedType,
          "executable HIR expression type/provenance is invalid in " + source_.stable_name +
              " (expression=" + std::to_string(id.value()) +
              ", kind=" + std::to_string(static_cast<unsigned>(input->kind)) +
              ", shape=" + std::to_string(static_cast<unsigned>(input->type.shape)) + ")"});
    }
    Operand result;
    const ExecutableExpression *first_input =
        input->operands.empty() ? nullptr : source_.expression(input->operands.front());
    const bool bytes_to_string = input->kind == ExecutableExpressionKind::Convert &&
                                 input->operands.size() == 1U && first_input != nullptr &&
                                 first_input->type.shape == ExecutableTypeShape::Slice &&
                                 input->type.shape == ExecutableTypeShape::String;
    const bool string_concat = input->kind == ExecutableExpressionKind::Binary &&
                               input->operation == lex::TokenKind::Plus &&
                               input->type.shape == ExecutableTypeShape::String;
    if (input->kind == ExecutableExpressionKind::Zero) {
      result = Operand::fromConstant(Constant::zeroValue(*type));
    } else if (input->kind == ExecutableExpressionKind::Integer ||
               input->kind == ExecutableExpressionKind::String ||
               input->kind == ExecutableExpressionKind::PackageConstant) {
      if (input->type.shape == ExecutableTypeShape::Bool)
        result = Operand::fromConstant(Constant::booleanValue(*type, input->boolean));
      else if (input->type.shape == ExecutableTypeShape::String)
        result = Operand::fromConstant(Constant::stringValue(*type, input->string));
      else
        result = Operand::fromConstant(Constant::integerValue(*type, input->integer));
    } else if (input->kind == ExecutableExpressionKind::Boolean) {
      result = Operand::fromConstant(Constant::booleanValue(*type, input->boolean));
    } else if (input->kind == ExecutableExpressionKind::Local) {
      const auto local = locals_.find(input->local.value());
      if (local == locals_.end()) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::InvalidHIR,
                                    "executable HIR expression has an invalid local"});
      }
      result = Operand::copy(Place::localPlace(local->second, *type));
    } else if (input->kind == ExecutableExpressionKind::PackageGlobal) {
      const auto global = globals_.find(input->global.value());
      if (global == globals_.end()) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::InvalidHIR,
                                    "executable HIR expression has an invalid package global"});
      }
      result = Operand::copy(Place::globalPlace(global->second, *type));
    } else if (input->kind == ExecutableExpressionKind::MapRangeNext) {
      if (input->operands.size() != 1U || type->shape != TypeShape::Bool) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked map range next has invalid arity/result"});
      }
      auto map = expression(input->operands.front());
      const auto cursor = locals_.find(input->map_range_cursor.value());
      const auto key = locals_.find(input->map_range_key.value());
      const auto value = locals_.find(input->map_range_value.value());
      const ExecutableLocal *cursor_hir = source_.local(input->map_range_cursor);
      const ExecutableLocal *key_hir = source_.local(input->map_range_key);
      const ExecutableLocal *value_hir = source_.local(input->map_range_value);
      const auto cursor_type = cursor_hir == nullptr ? std::nullopt : lowerType(cursor_hir->type);
      const auto key_type = key_hir == nullptr ? std::nullopt : lowerType(key_hir->type);
      const auto value_type = value_hir == nullptr ? std::nullopt : lowerType(value_hir->type);
      if (!map || map.value().type.shape != TypeShape::Map || cursor == locals_.end() ||
          key == locals_.end() || value == locals_.end() || !cursor_type || !key_type ||
          !value_type || cursor_type->shape != TypeShape::Int ||
          key_type->id != map.value().type.key_id ||
          value_type->id != map.value().type.element_id) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked map range locals do not match the map type"});
      }
      const LocalID valid =
          builder_.addLocal(*type, LocalRole::Temporary,
                            "$map.range.valid" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(valid, input_source));
      builder_.append(current_block_, Statement::assign(Place::localPlace(valid, *type),
                                                        Rvalue::use(Operand::fromConstant(
                                                            Constant::booleanValue(*type, false))),
                                                        input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator operation;
      operation.kind = TerminatorKind::Runtime;
      operation.source = input_source;
      operation.runtime_op = RuntimeOp::MapRangeNext;
      operation.runtime_version = 2;
      operation.effects = requiredEffects(RuntimeOp::MapRangeNext);
      operation.arguments = {std::move(map).value()};
      operation.destinations.push_back(Place::localPlace(cursor->second, *cursor_type));
      operation.destinations.push_back(Place::localPlace(key->second, *key_type));
      operation.destinations.push_back(Place::localPlace(value->second, *value_type));
      operation.destinations.push_back(Place::localPlace(valid, *type));
      operation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      operation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(operation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(valid, *type));
    } else if (input->kind == ExecutableExpressionKind::MapLookup ||
               input->kind == ExecutableExpressionKind::MapLookupOk) {
      if (input->operands.size() != 2U) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked map lookup has invalid arity"});
      }
      auto map = expression(input->operands[0]);
      auto key = expression(input->operands[1]);
      const auto boolean_type = lowerType(input->boolean_work_type);
      if (!map || !key || !boolean_type || map.value().type.shape != TypeShape::Map ||
          key.value().type.id != map.value().type.key_id ||
          boolean_type->shape != TypeShape::Bool) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked map lookup operands do not match the map type"});
      }
      TypeRef value_type;
      if (map.value().type.element_types.size() == 2U) {
        value_type = map.value().type.element_types[1];
      } else {
        value_type = TypeRef{map.value().type.element_id, map.value().type.element_shape};
        value_type.integer_bits = map.value().type.element_integer_bits;
        value_type.integer_signed = map.value().type.element_integer_signed;
      }
      const LocalID value_local =
          builder_.addLocal(value_type, LocalRole::Temporary,
                            "$map.lookup.value" + std::to_string(input->id.value()), input_source);
      const LocalID found_local =
          builder_.addLocal(*boolean_type, LocalRole::Temporary,
                            "$map.lookup.ok" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(value_local, input_source));
      builder_.append(current_block_, Statement::storageLive(found_local, input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(value_local, value_type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(value_type))),
                            input_source));
      builder_.append(current_block_,
                      Statement::assign(Place::localPlace(found_local, *boolean_type),
                                        Rvalue::use(Operand::fromConstant(
                                            Constant::booleanValue(*boolean_type, false))),
                                        input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator lookup;
      lookup.kind = TerminatorKind::Runtime;
      lookup.source = input_source;
      lookup.runtime_op = RuntimeOp::MapLookup;
      lookup.runtime_version = 1;
      lookup.effects = requiredEffects(RuntimeOp::MapLookup);
      lookup.arguments = {std::move(map).value(), std::move(key).value()};
      lookup.destinations.push_back(Place::localPlace(value_local, value_type));
      lookup.destinations.push_back(Place::localPlace(found_local, *boolean_type));
      lookup.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      lookup.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(lookup));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = input->kind == ExecutableExpressionKind::MapLookupOk
                   ? Operand::copy(Place::localPlace(found_local, *boolean_type))
                   : Operand::copy(Place::localPlace(value_local, value_type));
    } else if (input->kind == ExecutableExpressionKind::ChannelReceive ||
               input->kind == ExecutableExpressionKind::ChannelReceiveOk) {
      if (input->operands.size() != 1U) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked channel receive has invalid arity"});
      }
      auto channel = expression(input->operands.front());
      const auto boolean_type = lowerType(input->boolean_work_type);
      const auto status_type = lowerType(input->integer_work_type);
      if (!channel || !boolean_type || !status_type ||
          channel.value().type.shape != TypeShape::Pointer ||
          !channel.value().type.element_id.isValid() || boolean_type->shape != TypeShape::Bool ||
          status_type->shape != TypeShape::Int) {
        return Result<Operand, ExecutableLoweringError>::failure(ExecutableLoweringError{
            ExecutableLoweringErrorCode::UnsupportedExpression,
            "checked channel receive operands do not match the channel type"});
      }
      TypeRef value_type{channel.value().type.element_id, channel.value().type.element_shape};
      value_type.integer_bits = channel.value().type.element_integer_bits;
      value_type.integer_signed = channel.value().type.element_integer_signed;
      if (!channel.value().type.element_types.empty())
        value_type = channel.value().type.element_types.front();
      const LocalID value_local = builder_.addLocal(
          value_type, LocalRole::Temporary,
          "$channel.receive.value" + std::to_string(input->id.value()), input_source);
      const LocalID received_local = builder_.addLocal(
          *boolean_type, LocalRole::Temporary,
          "$channel.receive.ok" + std::to_string(input->id.value()), input_source);
      const LocalID runtime_status = builder_.addLocal(
          *status_type, LocalRole::RuntimeState,
          "$channel.receive.status" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(value_local, input_source));
      builder_.append(current_block_, Statement::storageLive(received_local, input_source));
      builder_.append(current_block_, Statement::storageLive(runtime_status, input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(value_local, value_type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(value_type))),
                            input_source));
      builder_.append(current_block_,
                      Statement::assign(Place::localPlace(received_local, *boolean_type),
                                        Rvalue::use(Operand::fromConstant(
                                            Constant::booleanValue(*boolean_type, false))),
                                        input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(runtime_status, *status_type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(*status_type))),
                            input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator operation;
      operation.kind = TerminatorKind::Runtime;
      operation.source = input_source;
      operation.runtime_op = RuntimeOp::ChannelReceive;
      operation.runtime_version = 1;
      operation.effects = requiredEffects(RuntimeOp::ChannelReceive);
      operation.arguments = {std::move(channel).value()};
      operation.destinations.push_back(Place::localPlace(value_local, value_type));
      operation.destinations.push_back(Place::localPlace(received_local, *boolean_type));
      operation.destinations.push_back(Place::localPlace(runtime_status, *status_type));
      operation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      operation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(operation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      panic_terminator.arguments.push_back(
          Operand::copy(Place::localPlace(runtime_status, *status_type)));
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = input->kind == ExecutableExpressionKind::ChannelReceiveOk
                   ? Operand::copy(Place::localPlace(received_local, *boolean_type))
                   : Operand::copy(Place::localPlace(value_local, value_type));
    } else if (input->kind == ExecutableExpressionKind::Index && input->operands.size() == 2U &&
               source_.expression(input->operands.front()) != nullptr &&
               source_.expression(input->operands.front())->type.shape ==
                   ExecutableTypeShape::String) {
      auto base = expression(input->operands.front());
      auto index = expression(input->operands[1]);
      if (!base || !index || base.value().type.shape != TypeShape::String ||
          index.value().type.shape != TypeShape::Int || type->shape != TypeShape::Int ||
          type->integer_bits != 8U || type->integer_signed) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported checked string index"});
      }
      Rvalue value;
      value.kind = RvalueKind::StringIndex;
      value.type = *type;
      value.operands = {std::move(base).value(), std::move(index).value()};
      value.effects.insert(Effect::Read);
      const LocalID temporary =
          builder_.addLocal(*type, LocalRole::Temporary,
                            "$string.index" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(temporary, input_source));
      builder_.append(current_block_, Statement::assign(Place::localPlace(temporary, *type),
                                                        std::move(value), input_source));
      result = Operand::copy(Place::localPlace(temporary, *type));
    } else if (input->kind == ExecutableExpressionKind::Dereference ||
               input->kind == ExecutableExpressionKind::Field ||
               input->kind == ExecutableExpressionKind::Index) {
      const std::size_t required_operands =
          input->kind == ExecutableExpressionKind::Index ? 2U : 1U;
      if (input->operands.size() != required_operands) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "projected executable HIR expression has invalid arity"});
      }
      auto base = expression(input->operands.front());
      if (!base || base.value().kind == OperandKind::Constant) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "projected executable HIR expression has no addressable base"});
      }
      Place projected = std::move(base).value().place;
      if (input->kind == ExecutableExpressionKind::Dereference) {
        Projection projection;
        projection.kind = ProjectionKind::Dereference;
        projection.result_type = *type;
        projected.projections.push_back(std::move(projection));
      } else if (input->kind == ExecutableExpressionKind::Field) {
        if (input->projection_indices.size() != 1U) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "aggregate field expression has no canonical index"});
        }
        Projection projection;
        projection.kind = ProjectionKind::Field;
        projection.index = input->projection_indices.front();
        projection.result_type = *type;
        projected.projections.push_back(std::move(projection));
      } else {
        auto index = expression(input->operands[1]);
        if (!index || index.value().type.shape != TypeShape::Int) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "slice index is not a checked integer value"});
        }
        Projection projection;
        projection.kind = ProjectionKind::Index;
        projection.result_type = *type;
        projection.checked = true;
        if (index.value().kind == OperandKind::Constant) {
          projection.index_is_constant = true;
          projection.constant_index = index.value().constant.integer;
        } else if (index.value().place.kind == PlaceKind::Local &&
                   index.value().place.projections.empty()) {
          projection.index_local = index.value().place.local;
        } else {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "slice index does not have a stable MIR local"});
        }
        projected.projections.push_back(std::move(projection));
      }
      projected.type = *type;
      result = Operand::copy(std::move(projected));
    } else if (input->kind == ExecutableExpressionKind::Length && first_input != nullptr &&
               first_input->type.shape == ExecutableTypeShape::Map) {
      if (input->operands.size() != 1U || type->shape != TypeShape::Int) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported executable HIR map len operation"});
      }
      auto map = expression(input->operands.front());
      if (!map || map.value().type.shape != TypeShape::Map) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked map len operand is not a map"});
      }
      const LocalID length =
          builder_.addLocal(*type, LocalRole::Temporary,
                            "$map.length" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(length, input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(length, *type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(*type))),
                            input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator operation;
      operation.kind = TerminatorKind::Runtime;
      operation.source = input_source;
      operation.runtime_op = RuntimeOp::MapLength;
      operation.runtime_version = 1;
      operation.effects = requiredEffects(RuntimeOp::MapLength);
      operation.arguments = {std::move(map).value()};
      operation.destinations.push_back(Place::localPlace(length, *type));
      operation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      operation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(operation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(length, *type));
    } else if (input->kind == ExecutableExpressionKind::ChannelLength ||
               input->kind == ExecutableExpressionKind::ChannelCapacity) {
      if (input->operands.size() != 1U || type->shape != TypeShape::Int) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported executable HIR channel len/cap operation"});
      }
      auto channel = expression(input->operands.front());
      if (!channel || channel.value().type.shape != TypeShape::Pointer ||
          !channel.value().type.element_id.isValid()) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked channel len/cap operand is not a channel"});
      }
      const LocalID measured =
          builder_.addLocal(*type, LocalRole::Temporary,
                            "$channel.measure" + std::to_string(input->id.value()), input_source);
      const LocalID runtime_status = builder_.addLocal(
          *type, LocalRole::RuntimeState,
          "$channel.measure.status" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(measured, input_source));
      builder_.append(current_block_, Statement::storageLive(runtime_status, input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(measured, *type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(*type))),
                            input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(runtime_status, *type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(*type))),
                            input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator operation;
      operation.kind = TerminatorKind::Runtime;
      operation.source = input_source;
      operation.runtime_op = input->kind == ExecutableExpressionKind::ChannelLength
                                 ? RuntimeOp::ChannelLength
                                 : RuntimeOp::ChannelCapacity;
      operation.runtime_version = 1;
      operation.effects = requiredEffects(operation.runtime_op);
      operation.arguments = {std::move(channel).value()};
      operation.destinations.push_back(Place::localPlace(measured, *type));
      operation.destinations.push_back(Place::localPlace(runtime_status, *type));
      operation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      operation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(operation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      panic_terminator.arguments.push_back(Operand::copy(Place::localPlace(runtime_status, *type)));
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(measured, *type));
    } else if (input->kind == ExecutableExpressionKind::CopyBytes && first_input != nullptr &&
               first_input->type.shape == ExecutableTypeShape::Slice &&
               !(first_input->type.element_shape == ExecutableTypeShape::Int &&
                 (first_input->type.element_integer_bits == 8U ||
                  first_input->type.element_integer_bits == 16U ||
                  first_input->type.element_integer_bits == 32U ||
                  first_input->type.element_integer_bits == 64U))) {
      if (input->operands.size() != 2U || type->shape != TypeShape::Int) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked non-byte slice copy has invalid arity or result"});
      }
      auto destination = expression(input->operands[0]);
      auto source_operand = expression(input->operands[1]);
      if (!destination || !source_operand || destination.value().type.shape != TypeShape::Slice ||
          destination.value().type != source_operand.value().type) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "checked non-byte slice copy requires exact slice types"});
      }
      const LocalID copied =
          builder_.addLocal(*type, LocalRole::Temporary,
                            "$slice.copy" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(copied, input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(copied, *type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(*type))),
                            input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator copy;
      copy.kind = TerminatorKind::Runtime;
      copy.source = input_source;
      copy.runtime_op = RuntimeOp::SliceCopy;
      copy.runtime_version = 1;
      copy.effects = requiredEffects(RuntimeOp::SliceCopy);
      copy.arguments = {std::move(destination).value(), std::move(source_operand).value()};
      copy.destinations.push_back(Place::localPlace(copied, *type));
      copy.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      copy.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(copy));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(copied, *type));
    } else if (input->kind == ExecutableExpressionKind::AddressOf ||
               input->kind == ExecutableExpressionKind::FullSlice ||
               input->kind == ExecutableExpressionKind::UnsafeSlice ||
               input->kind == ExecutableExpressionKind::Slice ||
               input->kind == ExecutableExpressionKind::Length ||
               input->kind == ExecutableExpressionKind::Capacity ||
               input->kind == ExecutableExpressionKind::CopyBytes ||
               input->kind == ExecutableExpressionKind::Aggregate ||
               input->kind == ExecutableExpressionKind::Unary ||
               (input->kind == ExecutableExpressionKind::Binary && !string_concat) ||
               (input->kind == ExecutableExpressionKind::Convert && !bytes_to_string) ||
               input->kind == ExecutableExpressionKind::StringSwitchBool) {
      std::vector<Operand> operands;
      for (ExecutableExpressionID operand_id : input->operands) {
        auto operand = expression(operand_id);
        if (!operand) {
          return operand;
        }
        operands.push_back(std::move(operand).value());
      }
      Rvalue value;
      if (input->kind == ExecutableExpressionKind::AddressOf) {
        if (operands.size() != 1U || operands.front().kind == OperandKind::Constant) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR address-of"});
        }
        value = Rvalue::addressOf(*type, std::move(operands.front().place));
      } else if (input->kind == ExecutableExpressionKind::FullSlice) {
        if (operands.size() != 1U || operands.front().kind == OperandKind::Constant) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR full array slice"});
        }
        value = Rvalue::sliceFromArray(*type, std::move(operands.front().place));
      } else if (input->kind == ExecutableExpressionKind::UnsafeSlice) {
        if (operands.size() != 2U || operands[0].type.shape != TypeShape::Pointer ||
            operands[1].type.shape != TypeShape::Int || type->shape != TypeShape::Slice ||
            operands[0].type.element_id != type->element_id ||
            operands[0].type.element_shape != type->element_shape) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported checked unsafe.Slice operation"});
        }
        value.kind = RvalueKind::SliceFromPointer;
        value.type = *type;
        value.operands = std::move(operands);
        value.effects.insert(Effect::Read);
      } else if (input->kind == ExecutableExpressionKind::Slice) {
        const std::size_t expected = 1U + (input->slice_has_low ? 1U : 0U) +
                                     (input->slice_has_high ? 1U : 0U) +
                                     (input->slice_has_max ? 1U : 0U);
        const bool slice_sequence = !operands.empty() &&
                                    operands.front().type.shape == TypeShape::Slice &&
                                    type->shape == TypeShape::Slice;
        const bool string_sequence = !operands.empty() &&
                                     operands.front().type.shape == TypeShape::String &&
                                     type->shape == TypeShape::String && !input->slice_has_max;
        if (operands.size() != expected || (!slice_sequence && !string_sequence)) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR sequence reslice"});
        }
        value.kind = RvalueKind::Reslice;
        value.type = *type;
        value.operands = std::move(operands);
        value.slice_has_low = input->slice_has_low;
        value.slice_has_high = input->slice_has_high;
        value.slice_has_max = input->slice_has_max;
        value.effects.insert(Effect::Read);
      } else if (input->kind == ExecutableExpressionKind::Length) {
        if (operands.size() != 1U) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR len operation"});
        }
        value.kind = RvalueKind::Length;
        value.type = *type;
        value.operands = {std::move(operands.front())};
        value.effects.insert(Effect::Read);
      } else if (input->kind == ExecutableExpressionKind::Capacity) {
        if (operands.size() != 1U || operands.front().type.shape != TypeShape::Slice) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR cap operation"});
        }
        value.kind = RvalueKind::Capacity;
        value.type = *type;
        value.operands = {std::move(operands.front())};
        value.effects.insert(Effect::Read);
      } else if (input->kind == ExecutableExpressionKind::CopyBytes) {
        if (operands.size() != 2U) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR scalar slice copy"});
        }
        const bool byte_destination = operands.front().type.shape == TypeShape::Slice &&
                                      operands.front().type.element_shape == TypeShape::Int &&
                                      operands.front().type.element_integer_bits == 8U &&
                                      !operands.front().type.element_integer_signed;
        value.kind = byte_destination ? RvalueKind::CopyBytes : RvalueKind::CopySlice;
        value.type = *type;
        value.operands = std::move(operands);
        value.effects.insert(Effect::Read);
        value.effects.insert(Effect::Write);
      } else if (input->kind == ExecutableExpressionKind::Aggregate) {
        if (operands.empty()) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR aggregate"});
        }
        value.kind = RvalueKind::Aggregate;
        value.type = *type;
        value.operands = std::move(operands);
      } else if (input->kind == ExecutableExpressionKind::StringSwitchBool) {
        if (operands.size() != 1U) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR string switch"});
        }
        value = Rvalue::stringSwitchBool(*type, std::move(operands.front()), input->string_cases,
                                         input->string_case_result, input->string_default_result);
      } else if (input->kind == ExecutableExpressionKind::Convert) {
        if (operands.size() != 1U) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR conversion"});
        }
        value = Rvalue::convertValue(*type, std::move(operands.front()));
      } else if (input->kind == ExecutableExpressionKind::Unary) {
        const auto operation = unaryOperator(input->operation);
        if (!operation || operands.size() != 1) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR unary operation"});
        }
        value = Rvalue::unaryValue(*operation, *type, std::move(operands.front()));
      } else {
        const auto operation = binaryOperator(input->operation);
        if (!operation || operands.size() != 2) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "unsupported executable HIR binary operation"});
        }
        value =
            Rvalue::binaryValue(*operation, *type, std::move(operands[0]), std::move(operands[1]));
      }
      const LocalID temporary = builder_.addLocal(
          *type, LocalRole::Temporary, "$expr" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(temporary, input_source));
      builder_.append(current_block_, Statement::assign(Place::localPlace(temporary, *type),
                                                        std::move(value), input_source));
      result = Operand::copy(Place::localPlace(temporary, *type));
    } else if (bytes_to_string) {
      const auto integer_type = lowerType(input->integer_work_type);
      auto bytes = expression(input->operands.front());
      if (!integer_type || integer_type->shape != TypeShape::Int || !bytes ||
          bytes.value().type.shape != TypeShape::Slice ||
          bytes.value().type.element_shape != TypeShape::Int ||
          bytes.value().type.element_integer_bits != 8U ||
          bytes.value().type.element_integer_signed || type->shape != TypeShape::String) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported checked byte-slice to string conversion"});
      }
      const TypeRef byte_slice_type = bytes.value().type;
      const LocalID length =
          builder_.addLocal(*integer_type, LocalRole::Temporary,
                            "$string.length" + std::to_string(input->id.value()), input_source);
      const LocalID allocated =
          builder_.addLocal(byte_slice_type, LocalRole::Temporary,
                            "$string.bytes" + std::to_string(input->id.value()), input_source);
      const LocalID string = builder_.addLocal(
          *type, LocalRole::Temporary, "$string" + std::to_string(input->id.value()), input_source);
      for (LocalID local : {length, allocated, string})
        builder_.append(current_block_, Statement::storageLive(local, input_source));
      Rvalue length_value;
      length_value.kind = RvalueKind::Length;
      length_value.type = *integer_type;
      length_value.operands = {bytes.value()};
      length_value.effects.insert(Effect::Read);
      builder_.append(current_block_, Statement::assign(Place::localPlace(length, *integer_type),
                                                        std::move(length_value), input_source));
      const BasicBlockID copied = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator allocation;
      allocation.kind = TerminatorKind::Runtime;
      allocation.source = input_source;
      allocation.runtime_op = RuntimeOp::Allocate;
      allocation.runtime_version = 1;
      allocation.effects = requiredEffects(RuntimeOp::Allocate);
      allocation.arguments.push_back(Operand::copy(Place::localPlace(length, *integer_type)));
      allocation.destinations.push_back(Place::localPlace(allocated, byte_slice_type));
      allocation.edges.push_back(Edge{EdgeKind::Normal, copied, 0});
      allocation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(allocation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = copied;
      Rvalue copy;
      copy.kind = RvalueKind::CopyBytes;
      copy.type = *integer_type;
      copy.operands = {Operand::copy(Place::localPlace(allocated, byte_slice_type)), bytes.value()};
      copy.effects.insert(Effect::Read);
      copy.effects.insert(Effect::Write);
      builder_.append(current_block_, Statement::evaluate(std::move(copy), input_source));
      Rvalue converted;
      converted.kind = RvalueKind::StringFromBytes;
      converted.type = *type;
      converted.operands = {Operand::copy(Place::localPlace(allocated, byte_slice_type))};
      converted.effects.insert(Effect::Read);
      builder_.append(current_block_, Statement::assign(Place::localPlace(string, *type),
                                                        std::move(converted), input_source));
      result = Operand::copy(Place::localPlace(string, *type));
    } else if (string_concat) {
      const auto integer_type = lowerType(input->integer_work_type);
      const auto byte_slice_type = lowerType(input->byte_slice_work_type);
      if (!integer_type || integer_type->shape != TypeShape::Int || !byte_slice_type ||
          byte_slice_type->shape != TypeShape::Slice ||
          byte_slice_type->element_shape != TypeShape::Int ||
          byte_slice_type->element_integer_bits != 8U || byte_slice_type->element_integer_signed ||
          input->operands.size() != 2U || type->shape != TypeShape::String) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported checked string concatenation"});
      }
      auto left = expression(input->operands[0]);
      auto right = expression(input->operands[1]);
      if (!left || !right || left.value().type.shape != TypeShape::String ||
          right.value().type.shape != TypeShape::String) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "string concatenation operands are not checked strings"});
      }
      const auto temporary = [&](TypeRef local_type, std::string name) {
        const LocalID local =
            builder_.addLocal(local_type, LocalRole::Temporary, std::move(name), input_source);
        builder_.append(current_block_, Statement::storageLive(local, input_source));
        return local;
      };
      const LocalID left_length =
          temporary(*integer_type, "$concat.left.length" + std::to_string(input->id.value()));
      const LocalID right_length =
          temporary(*integer_type, "$concat.right.length" + std::to_string(input->id.value()));
      const LocalID total =
          temporary(*integer_type, "$concat.length" + std::to_string(input->id.value()));
      const LocalID allocated =
          temporary(*byte_slice_type, "$concat.bytes" + std::to_string(input->id.value()));
      const LocalID tail =
          temporary(*byte_slice_type, "$concat.tail" + std::to_string(input->id.value()));
      const LocalID string = temporary(*type, "$concat" + std::to_string(input->id.value()));
      const auto assign_length = [&](LocalID destination, const Operand &operand) {
        Rvalue length;
        length.kind = RvalueKind::Length;
        length.type = *integer_type;
        length.operands = {operand};
        length.effects.insert(Effect::Read);
        builder_.append(current_block_,
                        Statement::assign(Place::localPlace(destination, *integer_type),
                                          std::move(length), input_source));
      };
      assign_length(left_length, left.value());
      assign_length(right_length, right.value());
      builder_.append(
          current_block_,
          Statement::assign(
              Place::localPlace(total, *integer_type),
              Rvalue::binaryValue(BinaryOperator::Add, *integer_type,
                                  Operand::copy(Place::localPlace(left_length, *integer_type)),
                                  Operand::copy(Place::localPlace(right_length, *integer_type))),
              input_source));
      const BasicBlockID copied = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator allocation;
      allocation.kind = TerminatorKind::Runtime;
      allocation.source = input_source;
      allocation.runtime_op = RuntimeOp::Allocate;
      allocation.runtime_version = 1;
      allocation.effects = requiredEffects(RuntimeOp::Allocate);
      allocation.arguments.push_back(Operand::copy(Place::localPlace(total, *integer_type)));
      allocation.destinations.push_back(Place::localPlace(allocated, *byte_slice_type));
      allocation.edges.push_back(Edge{EdgeKind::Normal, copied, 0});
      allocation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(allocation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = copied;
      Rvalue copy_left;
      copy_left.kind = RvalueKind::CopyBytes;
      copy_left.type = *integer_type;
      copy_left.operands = {Operand::copy(Place::localPlace(allocated, *byte_slice_type)),
                            left.value()};
      copy_left.effects.insert(Effect::Read);
      copy_left.effects.insert(Effect::Write);
      builder_.append(current_block_, Statement::evaluate(std::move(copy_left), input_source));
      Rvalue reslice;
      reslice.kind = RvalueKind::Reslice;
      reslice.type = *byte_slice_type;
      reslice.operands = {Operand::copy(Place::localPlace(allocated, *byte_slice_type)),
                          Operand::copy(Place::localPlace(left_length, *integer_type))};
      reslice.slice_has_low = true;
      reslice.effects.insert(Effect::Read);
      builder_.append(current_block_, Statement::assign(Place::localPlace(tail, *byte_slice_type),
                                                        std::move(reslice), input_source));
      Rvalue copy_right;
      copy_right.kind = RvalueKind::CopyBytes;
      copy_right.type = *integer_type;
      copy_right.operands = {Operand::copy(Place::localPlace(tail, *byte_slice_type)),
                             right.value()};
      copy_right.effects.insert(Effect::Read);
      copy_right.effects.insert(Effect::Write);
      builder_.append(current_block_, Statement::evaluate(std::move(copy_right), input_source));
      Rvalue converted;
      converted.kind = RvalueKind::StringFromBytes;
      converted.type = *type;
      converted.operands = {Operand::copy(Place::localPlace(allocated, *byte_slice_type))};
      converted.effects.insert(Effect::Read);
      builder_.append(current_block_, Statement::assign(Place::localPlace(string, *type),
                                                        std::move(converted), input_source));
      result = Operand::copy(Place::localPlace(string, *type));
    } else if (input->kind == ExecutableExpressionKind::AppendSlice) {
      const auto integer_type = lowerType(input->integer_work_type);
      const auto boolean_type = lowerType(input->boolean_work_type);
      const bool expanded = input->append_ellipsis;
      const bool scalar_element =
          type && type->element_shape == TypeShape::Int &&
          (type->element_integer_bits == 8U || type->element_integer_bits == 16U ||
           type->element_integer_bits == 32U || type->element_integer_bits == 64U);
      const bool byte_element =
          scalar_element && type->element_integer_bits == 8U && !type->element_integer_signed;
      const bool aggregate_element =
          type && type->element_shape == TypeShape::Aggregate && type->element_types.size() == 1U;
      const bool pointer_element = type &&
                                   (type->element_shape == TypeShape::Pointer ||
                                    type->element_shape == TypeShape::UnsafePointer) &&
                                   type->element_types.size() == 1U;
      if (input->operands.size() < 2U || input->operands.size() > 1025U ||
          (expanded && input->operands.size() != 2U) || type->shape != TypeShape::Slice ||
          (!scalar_element && !aggregate_element && !pointer_element) || !integer_type ||
          integer_type->shape != TypeShape::Int || !boolean_type ||
          boolean_type->shape != TypeShape::Bool) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported executable HIR slice append"});
      }
      std::vector<Operand> operands;
      operands.reserve(input->operands.size());
      for (ExecutableExpressionID operand_id : input->operands) {
        auto operand = expression(operand_id);
        if (!operand)
          return operand;
        operands.push_back(std::move(operand).value());
      }
      if (operands.front().type != *type) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "slice append does not preserve its base slice type"});
      }
      TypeRef element_type{type->element_id, type->element_shape};
      element_type.integer_bits = type->element_integer_bits;
      element_type.integer_signed = type->element_integer_signed;
      if (aggregate_element || pointer_element)
        element_type = type->element_types.front();
      const bool expanded_slice =
          expanded && operands[1].type.shape == TypeShape::Slice &&
          operands[1].type.element_id == type->element_id &&
          operands[1].type.element_shape == type->element_shape &&
          operands[1].type.element_integer_bits == type->element_integer_bits &&
          operands[1].type.element_integer_signed == type->element_integer_signed;
      const bool expanded_string =
          expanded && byte_element && operands[1].type.shape == TypeShape::String;
      const bool invalid_elements =
          !expanded &&
          std::any_of(operands.begin() + 1, operands.end(), [&](const Operand &operand) {
            return scalar_element ? operand.type.shape != TypeShape::Int
                                  : operand.type != element_type;
          });
      if ((expanded && ((!scalar_element && !aggregate_element && !pointer_element) ||
                        (!expanded_slice && !expanded_string))) ||
          invalid_elements) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "slice append has an element operand of the wrong type"});
      }

      const auto temporary = [&](TypeRef local_type, std::string name) {
        const LocalID local =
            builder_.addLocal(local_type, LocalRole::Temporary, std::move(name), input_source);
        builder_.append(current_block_, Statement::storageLive(local, input_source));
        return local;
      };
      const LocalID result_local = temporary(*type, "$append" + std::to_string(input->id.value()));
      const LocalID old_length =
          temporary(*integer_type, "$append.len" + std::to_string(input->id.value()));
      const LocalID capacity =
          temporary(*integer_type, "$append.cap" + std::to_string(input->id.value()));
      const LocalID new_length =
          temporary(*integer_type, "$append.newlen" + std::to_string(input->id.value()));
      const LocalID reuses_backing =
          temporary(*boolean_type, "$append.reuse" + std::to_string(input->id.value()));
      const LocalID double_capacity =
          temporary(*integer_type, "$append.doublecap" + std::to_string(input->id.value()));
      const LocalID new_capacity =
          temporary(*integer_type, "$append.newcap" + std::to_string(input->id.value()));
      const LocalID capacity_test =
          temporary(*boolean_type, "$append.capacity.test" + std::to_string(input->id.value()));
      const LocalID growth =
          temporary(*integer_type, "$append.growth" + std::to_string(input->id.value()));
      const LocalID grown_capacity =
          temporary(*integer_type, "$append.growncap" + std::to_string(input->id.value()));

      Rvalue length_value;
      length_value.kind = RvalueKind::Length;
      length_value.type = *integer_type;
      length_value.operands = {operands.front()};
      length_value.effects.insert(Effect::Read);
      builder_.append(current_block_,
                      Statement::assign(Place::localPlace(old_length, *integer_type),
                                        std::move(length_value), input_source));
      Rvalue capacity_value;
      capacity_value.kind = RvalueKind::Capacity;
      capacity_value.type = *integer_type;
      capacity_value.operands = {operands.front()};
      capacity_value.effects.insert(Effect::Read);
      builder_.append(current_block_, Statement::assign(Place::localPlace(capacity, *integer_type),
                                                        std::move(capacity_value), input_source));
      Operand appended_count;
      if (expanded) {
        const LocalID source_length =
            temporary(*integer_type, "$append.source.len" + std::to_string(input->id.value()));
        Rvalue source_length_value;
        source_length_value.kind = RvalueKind::Length;
        source_length_value.type = *integer_type;
        source_length_value.operands = {operands[1]};
        source_length_value.effects.insert(Effect::Read);
        builder_.append(current_block_,
                        Statement::assign(Place::localPlace(source_length, *integer_type),
                                          std::move(source_length_value), input_source));
        appended_count = Operand::copy(Place::localPlace(source_length, *integer_type));
      } else {
        appended_count = Operand::fromConstant(
            Constant::integerValue(*integer_type, static_cast<std::int64_t>(operands.size() - 1U)));
      }
      builder_.append(current_block_,
                      Statement::assign(Place::localPlace(new_length, *integer_type),
                                        Rvalue::binaryValue(BinaryOperator::Add, *integer_type,
                                                            Operand::copy(Place::localPlace(
                                                                old_length, *integer_type)),
                                                            appended_count),
                                        input_source));
      const BasicBlockID reuse = builder_.addBlock(input_source);
      const BasicBlockID grow = builder_.addBlock(input_source);
      const BasicBlockID grow_capacity_kind = builder_.addBlock(input_source);
      const BasicBlockID grow_small = builder_.addBlock(input_source);
      const BasicBlockID grow_large = builder_.addBlock(input_source);
      const BasicBlockID grow_large_step = builder_.addBlock(input_source);
      const BasicBlockID grow_large_continue = builder_.addBlock(input_source);
      const BasicBlockID grow_exact = builder_.addBlock(input_source);
      const BasicBlockID grow_allocate = builder_.addBlock(input_source);
      const BasicBlockID allocated = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      const BasicBlockID join = builder_.addBlock(input_source);
      BasicBlockID capacity_check = current_block_;
      if (expanded) {
        const LocalID valid_length =
            temporary(*boolean_type, "$append.valid" + std::to_string(input->id.value()));
        builder_.append(
            current_block_,
            Statement::assign(
                Place::localPlace(valid_length, *boolean_type),
                Rvalue::binaryValue(BinaryOperator::GreaterEqual, *boolean_type,
                                    Operand::copy(Place::localPlace(new_length, *integer_type)),
                                    Operand::copy(Place::localPlace(old_length, *integer_type))),
                input_source));
        capacity_check = builder_.addBlock(input_source);
        Terminator length_branch;
        length_branch.kind = TerminatorKind::SwitchInt;
        length_branch.source = input_source;
        length_branch.condition = Operand::copy(Place::localPlace(valid_length, *boolean_type));
        length_branch.switch_values = {1};
        length_branch.edges.push_back(Edge{EdgeKind::True, capacity_check, 0});
        length_branch.edges.push_back(Edge{EdgeKind::False, panic, 0});
        builder_.terminate(current_block_, std::move(length_branch));
      }
      builder_.append(
          capacity_check,
          Statement::assign(
              Place::localPlace(reuses_backing, *boolean_type),
              Rvalue::binaryValue(BinaryOperator::GreaterEqual, *boolean_type,
                                  Operand::copy(Place::localPlace(capacity, *integer_type)),
                                  Operand::copy(Place::localPlace(new_length, *integer_type))),
              input_source));
      Terminator branch;
      branch.kind = TerminatorKind::SwitchInt;
      branch.source = input_source;
      branch.condition = Operand::copy(Place::localPlace(reuses_backing, *boolean_type));
      branch.switch_values = {1};
      branch.first_switch_case_likely = true;
      branch.edges.push_back(Edge{EdgeKind::True, reuse, 0});
      branch.edges.push_back(Edge{EdgeKind::False, grow, 0});
      builder_.terminate(capacity_check, std::move(branch));

      Rvalue reslice;
      reslice.kind = RvalueKind::Reslice;
      reslice.type = *type;
      reslice.operands = {operands.front(),
                          Operand::copy(Place::localPlace(new_length, *integer_type))};
      reslice.slice_has_high = true;
      reslice.effects.insert(Effect::Read);
      builder_.append(reuse, Statement::assign(Place::localPlace(result_local, *type),
                                               std::move(reslice), input_source));
      builder_.terminate(reuse, Terminator::goTo(join, input_source));

      // Match Go's nextslicecap growth policy in the production MIR path. Keeping
      // spare capacity here lets the existing reuse branch avoid allocating on
      // every append.
      builder_.append(
          grow,
          Statement::assign(
              Place::localPlace(double_capacity, *integer_type),
              Rvalue::binaryValue(BinaryOperator::Multiply, *integer_type,
                                  Operand::copy(Place::localPlace(capacity, *integer_type)),
                                  Operand::fromConstant(Constant::integerValue(*integer_type, 2))),
              input_source));
      builder_.append(
          grow,
          Statement::assign(
              Place::localPlace(capacity_test, *boolean_type),
              Rvalue::binaryValue(BinaryOperator::Greater, *boolean_type,
                                  Operand::copy(Place::localPlace(new_length, *integer_type)),
                                  Operand::copy(Place::localPlace(double_capacity, *integer_type))),
              input_source));
      Terminator exact_or_policy;
      exact_or_policy.kind = TerminatorKind::SwitchInt;
      exact_or_policy.source = input_source;
      exact_or_policy.condition = Operand::copy(Place::localPlace(capacity_test, *boolean_type));
      exact_or_policy.switch_values = {1};
      exact_or_policy.edges.push_back(Edge{EdgeKind::True, grow_exact, 0});
      exact_or_policy.edges.push_back(Edge{EdgeKind::False, grow_capacity_kind, 0});
      builder_.terminate(grow, std::move(exact_or_policy));

      builder_.append(
          grow_capacity_kind,
          Statement::assign(Place::localPlace(capacity_test, *boolean_type),
                            Rvalue::binaryValue(
                                BinaryOperator::Less, *boolean_type,
                                Operand::copy(Place::localPlace(capacity, *integer_type)),
                                Operand::fromConstant(Constant::integerValue(*integer_type, 256))),
                            input_source));
      Terminator small_or_large;
      small_or_large.kind = TerminatorKind::SwitchInt;
      small_or_large.source = input_source;
      small_or_large.condition = Operand::copy(Place::localPlace(capacity_test, *boolean_type));
      small_or_large.switch_values = {1};
      small_or_large.edges.push_back(Edge{EdgeKind::True, grow_small, 0});
      small_or_large.edges.push_back(Edge{EdgeKind::False, grow_large, 0});
      builder_.terminate(grow_capacity_kind, std::move(small_or_large));

      builder_.append(grow_small, Statement::assign(Place::localPlace(new_capacity, *integer_type),
                                                    Rvalue::use(Operand::copy(Place::localPlace(
                                                        double_capacity, *integer_type))),
                                                    input_source));
      builder_.terminate(grow_small, Terminator::goTo(grow_allocate, input_source));

      builder_.append(
          grow_large,
          Statement::assign(Place::localPlace(new_capacity, *integer_type),
                            Rvalue::use(Operand::copy(Place::localPlace(capacity, *integer_type))),
                            input_source));
      builder_.terminate(grow_large, Terminator::goTo(grow_large_step, input_source));

      builder_.append(
          grow_large_step,
          Statement::assign(
              Place::localPlace(growth, *integer_type),
              Rvalue::binaryValue(BinaryOperator::Divide, *integer_type,
                                  Operand::copy(Place::localPlace(new_capacity, *integer_type)),
                                  Operand::fromConstant(Constant::integerValue(*integer_type, 4))),
              input_source));
      builder_.append(
          grow_large_step,
          Statement::assign(Place::localPlace(growth, *integer_type),
                            Rvalue::binaryValue(
                                BinaryOperator::Add, *integer_type,
                                Operand::copy(Place::localPlace(growth, *integer_type)),
                                Operand::fromConstant(Constant::integerValue(*integer_type, 192))),
                            input_source));
      builder_.append(
          grow_large_step,
          Statement::assign(
              Place::localPlace(grown_capacity, *integer_type),
              Rvalue::binaryValue(BinaryOperator::Add, *integer_type,
                                  Operand::copy(Place::localPlace(new_capacity, *integer_type)),
                                  Operand::copy(Place::localPlace(growth, *integer_type))),
              input_source));
      builder_.append(
          grow_large_step,
          Statement::assign(
              Place::localPlace(capacity_test, *boolean_type),
              Rvalue::binaryValue(BinaryOperator::Greater, *boolean_type,
                                  Operand::copy(Place::localPlace(grown_capacity, *integer_type)),
                                  Operand::copy(Place::localPlace(new_capacity, *integer_type))),
              input_source));
      Terminator overflow_check;
      overflow_check.kind = TerminatorKind::SwitchInt;
      overflow_check.source = input_source;
      overflow_check.condition = Operand::copy(Place::localPlace(capacity_test, *boolean_type));
      overflow_check.switch_values = {1};
      overflow_check.edges.push_back(Edge{EdgeKind::True, grow_large_continue, 0});
      overflow_check.edges.push_back(Edge{EdgeKind::False, grow_exact, 0});
      builder_.terminate(grow_large_step, std::move(overflow_check));

      builder_.append(grow_large_continue,
                      Statement::assign(Place::localPlace(new_capacity, *integer_type),
                                        Rvalue::use(Operand::copy(
                                            Place::localPlace(grown_capacity, *integer_type))),
                                        input_source));
      builder_.append(
          grow_large_continue,
          Statement::assign(
              Place::localPlace(capacity_test, *boolean_type),
              Rvalue::binaryValue(BinaryOperator::GreaterEqual, *boolean_type,
                                  Operand::copy(Place::localPlace(new_capacity, *integer_type)),
                                  Operand::copy(Place::localPlace(new_length, *integer_type))),
              input_source));
      Terminator enough_capacity;
      enough_capacity.kind = TerminatorKind::SwitchInt;
      enough_capacity.source = input_source;
      enough_capacity.condition = Operand::copy(Place::localPlace(capacity_test, *boolean_type));
      enough_capacity.switch_values = {1};
      enough_capacity.edges.push_back(Edge{EdgeKind::True, grow_allocate, 0});
      enough_capacity.edges.push_back(Edge{EdgeKind::False, grow_large_step, 0});
      builder_.terminate(grow_large_continue, std::move(enough_capacity));

      builder_.append(grow_exact,
                      Statement::assign(
                          Place::localPlace(new_capacity, *integer_type),
                          Rvalue::use(Operand::copy(Place::localPlace(new_length, *integer_type))),
                          input_source));
      builder_.terminate(grow_exact, Terminator::goTo(grow_allocate, input_source));

      Terminator allocation;
      allocation.kind = TerminatorKind::Runtime;
      allocation.source = input_source;
      allocation.runtime_op = RuntimeOp::Allocate;
      allocation.runtime_version = 1;
      allocation.effects = requiredEffects(RuntimeOp::Allocate);
      allocation.arguments.push_back(Operand::copy(Place::localPlace(new_length, *integer_type)));
      allocation.arguments.push_back(Operand::copy(Place::localPlace(new_capacity, *integer_type)));
      allocation.destinations.push_back(Place::localPlace(result_local, *type));
      allocation.edges.push_back(Edge{EdgeKind::Normal, allocated, 0});
      allocation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(grow_allocate, std::move(allocation));

      if (byte_element) {
        Rvalue copy;
        copy.kind = RvalueKind::CopyBytes;
        copy.type = *integer_type;
        copy.operands = {Operand::copy(Place::localPlace(result_local, *type)), operands.front()};
        copy.effects.insert(Effect::Read);
        copy.effects.insert(Effect::Write);
        builder_.append(allocated, Statement::evaluate(std::move(copy), input_source));
        builder_.terminate(allocated, Terminator::goTo(join, input_source));
      } else {
        const LocalID copy_index = builder_.addLocal(
            *integer_type, LocalRole::Temporary,
            "$append.copy.index" + std::to_string(input->id.value()), input_source);
        const LocalID copy_more = builder_.addLocal(
            *boolean_type, LocalRole::Temporary,
            "$append.copy.more" + std::to_string(input->id.value()), input_source);
        builder_.append(allocated, Statement::storageLive(copy_index, input_source));
        builder_.append(allocated, Statement::storageLive(copy_more, input_source));
        builder_.append(allocated, Statement::assign(Place::localPlace(copy_index, *integer_type),
                                                     Rvalue::use(Operand::fromConstant(
                                                         Constant::integerValue(*integer_type, 0))),
                                                     input_source));
        const BasicBlockID copy_test = builder_.addBlock(input_source);
        const BasicBlockID copy_element = builder_.addBlock(input_source);
        const BasicBlockID copy_next = builder_.addBlock(input_source);
        builder_.terminate(allocated, Terminator::goTo(copy_test, input_source));
        builder_.append(
            copy_test,
            Statement::assign(
                Place::localPlace(copy_more, *boolean_type),
                Rvalue::binaryValue(BinaryOperator::Less, *boolean_type,
                                    Operand::copy(Place::localPlace(copy_index, *integer_type)),
                                    Operand::copy(Place::localPlace(old_length, *integer_type))),
                input_source));
        Terminator copy_branch;
        copy_branch.kind = TerminatorKind::SwitchInt;
        copy_branch.source = input_source;
        copy_branch.condition = Operand::copy(Place::localPlace(copy_more, *boolean_type));
        copy_branch.switch_values = {1};
        copy_branch.edges.push_back(Edge{EdgeKind::True, copy_element, 0});
        copy_branch.edges.push_back(Edge{EdgeKind::False, join, 0});
        builder_.terminate(copy_test, std::move(copy_branch));

        Place source = operands.front().place;
        Projection source_index;
        source_index.kind = ProjectionKind::Index;
        source_index.result_type = element_type;
        source_index.checked = true;
        source_index.index_local = copy_index;
        source.projections.push_back(source_index);
        source.type = element_type;
        Place destination = Place::localPlace(result_local, *type);
        Projection destination_projection = source_index;
        destination.projections.push_back(std::move(destination_projection));
        destination.type = element_type;
        if (scalar_element) {
          builder_.append(copy_element,
                          Statement::assign(std::move(destination),
                                            Rvalue::use(Operand::copy(std::move(source))),
                                            input_source));
          builder_.terminate(copy_element, Terminator::goTo(copy_next, input_source));
        } else {
          Terminator typed_copy;
          typed_copy.kind = TerminatorKind::Runtime;
          typed_copy.source = input_source;
          typed_copy.runtime_op = RuntimeOp::TypedCopy;
          typed_copy.runtime_version = 1;
          typed_copy.effects = requiredEffects(RuntimeOp::TypedCopy);
          typed_copy.arguments.push_back(Operand::copy(std::move(source)));
          typed_copy.destinations.push_back(std::move(destination));
          typed_copy.edges.push_back(Edge{EdgeKind::Normal, copy_next, 0});
          builder_.terminate(copy_element, std::move(typed_copy));
        }
        builder_.append(
            copy_next,
            Statement::assign(Place::localPlace(copy_index, *integer_type),
                              Rvalue::binaryValue(
                                  BinaryOperator::Add, *integer_type,
                                  Operand::copy(Place::localPlace(copy_index, *integer_type)),
                                  Operand::fromConstant(Constant::integerValue(*integer_type, 1))),
                              input_source));
        builder_.terminate(copy_next, Terminator::goTo(copy_test, input_source));
      }
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));

      current_block_ = join;
      if (expanded) {
        const LocalID tail = temporary(*type, "$append.tail" + std::to_string(input->id.value()));
        Rvalue tail_value;
        tail_value.kind = RvalueKind::Reslice;
        tail_value.type = *type;
        tail_value.operands = {Operand::copy(Place::localPlace(result_local, *type)),
                               Operand::copy(Place::localPlace(old_length, *integer_type)),
                               Operand::copy(Place::localPlace(new_length, *integer_type))};
        tail_value.slice_has_low = true;
        tail_value.slice_has_high = true;
        tail_value.effects.insert(Effect::Read);
        builder_.append(current_block_, Statement::assign(Place::localPlace(tail, *type),
                                                          std::move(tail_value), input_source));
        if (scalar_element) {
          Rvalue copy;
          copy.kind = RvalueKind::CopySlice;
          copy.type = *integer_type;
          copy.operands = {Operand::copy(Place::localPlace(tail, *type)), operands[1]};
          copy.effects.insert(Effect::Read);
          copy.effects.insert(Effect::Write);
          builder_.append(current_block_, Statement::evaluate(std::move(copy), input_source));
        } else {
          const LocalID copied =
              temporary(*integer_type, "$append.copied" + std::to_string(input->id.value()));
          builder_.append(current_block_,
                          Statement::assign(Place::localPlace(copied, *integer_type),
                                            Rvalue::use(Operand::fromConstant(
                                                Constant::zeroValue(*integer_type))),
                                            input_source));
          const BasicBlockID normal = builder_.addBlock(input_source);
          Terminator copy;
          copy.kind = TerminatorKind::Runtime;
          copy.source = input_source;
          copy.runtime_op = RuntimeOp::SliceCopy;
          copy.runtime_version = 1;
          copy.effects = requiredEffects(RuntimeOp::SliceCopy);
          copy.arguments = {Operand::copy(Place::localPlace(tail, *type)), operands[1]};
          copy.destinations.push_back(Place::localPlace(copied, *integer_type));
          copy.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
          copy.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
          builder_.terminate(current_block_, std::move(copy));
          current_block_ = normal;
        }
      }
      for (std::size_t index = 1U; !expanded && index < operands.size(); ++index) {
        LocalID destination_index = old_length;
        if (index != 1U) {
          destination_index =
              temporary(*integer_type, "$append.index" + std::to_string(input->id.value()) + "." +
                                           std::to_string(index - 1U));
          builder_.append(
              current_block_,
              Statement::assign(
                  Place::localPlace(destination_index, *integer_type),
                  Rvalue::binaryValue(BinaryOperator::Add, *integer_type,
                                      Operand::copy(Place::localPlace(old_length, *integer_type)),
                                      Operand::fromConstant(Constant::integerValue(
                                          *integer_type, static_cast<std::int64_t>(index - 1U)))),
                  input_source));
        }
        Place destination = Place::localPlace(result_local, *type);
        Projection projection;
        projection.kind = ProjectionKind::Index;
        projection.result_type = element_type;
        projection.checked = true;
        projection.index_local = destination_index;
        destination.projections.push_back(std::move(projection));
        destination.type = element_type;
        if (scalar_element) {
          Rvalue appended = operands[index].type == element_type
                                ? Rvalue::use(operands[index])
                                : Rvalue::convertValue(element_type, operands[index]);
          builder_.append(current_block_, Statement::assign(std::move(destination),
                                                            std::move(appended), input_source));
        } else {
          const BasicBlockID next = builder_.addBlock(input_source);
          Terminator typed_copy;
          typed_copy.kind = TerminatorKind::Runtime;
          typed_copy.source = input_source;
          typed_copy.runtime_op = RuntimeOp::TypedCopy;
          typed_copy.runtime_version = 1;
          typed_copy.effects = requiredEffects(RuntimeOp::TypedCopy);
          typed_copy.arguments.push_back(operands[index]);
          typed_copy.destinations.push_back(std::move(destination));
          typed_copy.edges.push_back(Edge{EdgeKind::Normal, next, 0});
          builder_.terminate(current_block_, std::move(typed_copy));
          current_block_ = next;
        }
      }
      result = Operand::copy(Place::localPlace(result_local, *type));
    } else if (input->kind == ExecutableExpressionKind::MakeMap) {
      if (input->operands.size() > 1U || type->shape != TypeShape::Map ||
          (!input->operands.empty() && !type->managed_reference)) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported executable HIR map allocation"});
      }
      std::optional<Operand> hint;
      if (!input->operands.empty()) {
        auto lowered_hint = expression(input->operands.front());
        if (!lowered_hint || lowered_hint.value().type.shape != TypeShape::Int) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "map allocation hint is not a checked integer"});
        }
        hint = std::move(lowered_hint).value();
      }
      const LocalID temporary =
          builder_.addLocal(*type, LocalRole::Temporary,
                            "$makemap" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(temporary, input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator allocation;
      allocation.kind = TerminatorKind::Runtime;
      allocation.source = input_source;
      allocation.runtime_op = hint.has_value()          ? RuntimeOp::MapMakeManagedHint
                              : type->managed_reference ? RuntimeOp::MapMakeManaged
                                                        : RuntimeOp::MapMake;
      allocation.runtime_version = hint.has_value() ? 3U : type->managed_reference ? 2U : 1U;
      allocation.effects = requiredEffects(allocation.runtime_op);
      if (hint.has_value())
        allocation.arguments.push_back(std::move(*hint));
      allocation.destinations.push_back(Place::localPlace(temporary, *type));
      allocation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      allocation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(allocation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(temporary, *type));
    } else if (input->kind == ExecutableExpressionKind::MakeChannel) {
      const auto integer_type = lowerType(input->integer_work_type);
      if (input->operands.size() > 1U || type->shape != TypeShape::Pointer ||
          !type->element_id.isValid() || !integer_type || integer_type->shape != TypeShape::Int) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported executable HIR channel allocation"});
      }
      Operand capacity = Operand::fromConstant(Constant::integerValue(*integer_type, 0));
      if (!input->operands.empty()) {
        auto lowered = expression(input->operands.front());
        if (!lowered || lowered.value().type.shape != TypeShape::Int) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "channel capacity is not a checked integer"});
        }
        capacity = std::move(lowered).value();
      }
      const LocalID channel =
          builder_.addLocal(*type, LocalRole::Temporary,
                            "$makechan" + std::to_string(input->id.value()), input_source);
      const LocalID runtime_status =
          builder_.addLocal(*integer_type, LocalRole::RuntimeState,
                            "$makechan.status" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(channel, input_source));
      builder_.append(current_block_, Statement::storageLive(runtime_status, input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(channel, *type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(*type))),
                            input_source));
      builder_.append(
          current_block_,
          Statement::assign(Place::localPlace(runtime_status, *integer_type),
                            Rvalue::use(Operand::fromConstant(Constant::zeroValue(*integer_type))),
                            input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator allocation;
      allocation.kind = TerminatorKind::Runtime;
      allocation.source = input_source;
      allocation.runtime_op =
          type->managed_reference ? RuntimeOp::ChannelMakeManaged : RuntimeOp::ChannelMake;
      allocation.runtime_version = type->managed_reference ? 2U : 1U;
      allocation.effects = requiredEffects(allocation.runtime_op);
      allocation.arguments.push_back(std::move(capacity));
      allocation.destinations.push_back(Place::localPlace(channel, *type));
      allocation.destinations.push_back(Place::localPlace(runtime_status, *integer_type));
      allocation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      allocation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(allocation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      panic_terminator.arguments.push_back(
          Operand::copy(Place::localPlace(runtime_status, *integer_type)));
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(channel, *type));
    } else if (input->kind == ExecutableExpressionKind::NewObject) {
      if (input->operands.size() > 1U || type->shape != TypeShape::Pointer ||
          type->element_types.size() != 1U) {
        return Result<Operand, ExecutableLoweringError>::failure(ExecutableLoweringError{
            ExecutableLoweringErrorCode::UnsupportedExpression,
            "unsupported executable HIR object allocation (operands=" +
                std::to_string(input->operands.size()) +
                ", hir-elements=" + std::to_string(input->type.element_types.size()) +
                ", mir-elements=" + std::to_string(type->element_types.size()) + ", body=" +
                source_.stable_name + ", expression=" + std::to_string(input->id.value()) + ")"});
      }
      std::optional<Operand> initializer;
      if (!input->operands.empty()) {
        auto lowered = expression(input->operands.front());
        if (!lowered || lowered.value().type != type->element_types.front()) {
          return Result<Operand, ExecutableLoweringError>::failure(ExecutableLoweringError{
              ExecutableLoweringErrorCode::UnsupportedExpression,
              "object allocation initializer does not match its exact element type"});
        }
        initializer = std::move(lowered).value();
      }
      const auto integer_type = lowerType(input->integer_work_type);
      if (!integer_type || integer_type->shape != TypeShape::Int) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "object allocation count type is not a checked integer"});
      }
      const LocalID temporary = builder_.addLocal(
          *type, LocalRole::Temporary, "$new" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(temporary, input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator allocation;
      allocation.kind = TerminatorKind::Runtime;
      allocation.source = input_source;
      allocation.runtime_op = RuntimeOp::Allocate;
      allocation.runtime_version = 1;
      allocation.effects = requiredEffects(RuntimeOp::Allocate);
      allocation.arguments.push_back(
          Operand::fromConstant(Constant::integerValue(*integer_type, 1)));
      allocation.destinations.push_back(Place::localPlace(temporary, *type));
      allocation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      allocation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(allocation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      if (initializer) {
        const TypeRef &element_type = type->element_types.front();
        Place initialized = Place::localPlace(temporary, *type);
        Projection dereference;
        dereference.kind = ProjectionKind::Dereference;
        dereference.result_type = element_type;
        initialized.projections.push_back(std::move(dereference));
        initialized.type = element_type;
        appendAssignment(std::move(initialized), Rvalue::use(std::move(*initializer)),
                         input_source);
      }
      result = Operand::copy(Place::localPlace(temporary, *type));
    } else if (input->kind == ExecutableExpressionKind::MakeSlice) {
      if ((input->operands.size() != 1U && input->operands.size() != 2U) ||
          type->shape != TypeShape::Slice || !type->element_id.isValid()) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported executable HIR slice allocation"});
      }
      auto length = expression(input->operands.front());
      if (!length || length.value().type.shape != TypeShape::Int) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "slice allocation length is not a checked integer"});
      }
      const LocalID temporary = builder_.addLocal(
          *type, LocalRole::Temporary, "$make" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(temporary, input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      const BasicBlockID panic = builder_.addBlock(input_source);
      Terminator allocation;
      allocation.kind = TerminatorKind::Runtime;
      allocation.source = input_source;
      allocation.runtime_op = RuntimeOp::Allocate;
      allocation.runtime_version = 1;
      allocation.effects = requiredEffects(RuntimeOp::Allocate);
      allocation.arguments.push_back(std::move(length).value());
      if (input->operands.size() == 2U) {
        auto capacity = expression(input->operands[1]);
        if (!capacity || capacity.value().type.shape != TypeShape::Int) {
          return Result<Operand, ExecutableLoweringError>::failure(
              ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                      "slice allocation capacity is not a checked integer"});
        }
        allocation.arguments.push_back(std::move(capacity).value());
      }
      allocation.destinations.push_back(Place::localPlace(temporary, *type));
      allocation.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      allocation.edges.push_back(Edge{EdgeKind::Panic, panic, 0});
      builder_.terminate(current_block_, std::move(allocation));
      Terminator panic_terminator;
      panic_terminator.kind = TerminatorKind::Panic;
      panic_terminator.source = input_source;
      panic_terminator.effects.insert(Effect::MayPanic);
      builder_.terminate(panic, std::move(panic_terminator));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(temporary, *type));
    } else if (input->kind == ExecutableExpressionKind::Recover) {
      if (!input->operands.empty() || type->shape != TypeShape::Interface) {
        return Result<Operand, ExecutableLoweringError>::failure(
            ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                    "unsupported executable HIR recover expression"});
      }
      const LocalID temporary =
          builder_.addLocal(*type, LocalRole::RuntimeState,
                            "$recover" + std::to_string(input->id.value()), input_source);
      builder_.append(current_block_, Statement::storageLive(temporary, input_source));
      const BasicBlockID normal = builder_.addBlock(input_source);
      Terminator recover;
      recover.kind = TerminatorKind::Runtime;
      recover.source = input_source;
      recover.runtime_op = RuntimeOp::Recover;
      recover.runtime_version = 1;
      recover.effects = requiredEffects(RuntimeOp::Recover);
      recover.destinations.push_back(Place::localPlace(temporary, *type));
      recover.edges.push_back(Edge{EdgeKind::Normal, normal, 0});
      builder_.terminate(current_block_, std::move(recover));
      current_block_ = normal;
      result = Operand::copy(Place::localPlace(temporary, *type));
    } else if (input->kind == ExecutableExpressionKind::Call) {
      std::vector<Operand> arguments;
      for (ExecutableExpressionID operand_id : input->operands) {
        auto argument = expression(operand_id);
        if (!argument) {
          return argument;
        }
        arguments.push_back(std::move(argument).value());
      }
      Terminator call;
      call.kind = TerminatorKind::Call;
      call.source = input_source;
      call.callee = input->callee;
      call.arguments = std::move(arguments);
      std::optional<LocalID> destination;
      if (type->shape != TypeShape::Void) {
        destination = builder_.addLocal(*type, LocalRole::Temporary,
                                        "$call" + std::to_string(input->id.value()), input_source);
        builder_.append(current_block_, Statement::storageLive(*destination, input_source));
        call.destinations.push_back(Place::localPlace(*destination, *type));
      }
      const BasicBlockID next = builder_.addBlock(input_source);
      call.edges.push_back(Edge{EdgeKind::Normal, next, 0});
      builder_.terminate(current_block_, std::move(call));
      current_block_ = next;
      if (!destination) {
        result = Operand::fromConstant(
            Constant::integerValue(TypeRef{input->type.semantic_type, TypeShape::Int}, 0));
      } else {
        result = Operand::copy(Place::localPlace(*destination, *type));
      }
    } else {
      return Result<Operand, ExecutableLoweringError>::failure(
          ExecutableLoweringError{ExecutableLoweringErrorCode::UnsupportedExpression,
                                  "invalid executable HIR expression kind"});
    }
    values_.emplace(id.value(), result);
    return Result<Operand, ExecutableLoweringError>::success(std::move(result));
  }

  const hir::typed::Package &package_;
  const ExecutableBody &source_;
  BodyBuilder builder_;
  BasicBlockID current_block_;
  std::map<std::uint32_t, SourceInfoID> sources_;
  std::map<std::uint32_t, LocalID> locals_;
  std::map<std::uint32_t, GlobalID> globals_;
  std::map<std::uint32_t, BasicBlockID> hir_blocks_;
  std::map<std::uint32_t, Operand> values_;
  bool has_defer_ = false;
};

} // namespace

ExecutableLoweringResult ExecutableLowering::lower(const hir::typed::Package &package) {
  if (!package.executableComplete()) {
    const std::string detail = package.executable_issues.empty()
                                   ? "executable HIR projection is incomplete"
                                   : package.executable_issues.front();
    return failure(ExecutableLoweringErrorCode::InvalidHIR, detail);
  }
  std::vector<Body> bodies;
  bodies.reserve(package.executable_bodies.size());
  for (const ExecutableBody &source : package.executable_bodies) {
    auto lowered = BodyLowering(package, source).run();
    if (!lowered) {
      return ExecutableLoweringResult::failure(std::move(lowered).error());
    }
    bodies.push_back(std::move(lowered).value());
  }
  return ExecutableLoweringResult::success(std::move(bodies));
}

} // namespace lions::mir::core
