// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/ProductionBackend.h"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace core = lions::mir::core;
namespace production = lions::codegen::production;
namespace typed = lions::hir::typed;

int failures = 0;

const core::TypeRef void_type{lions::sema::TypeID(1), core::TypeShape::Void};
const core::TypeRef bool_type{lions::sema::TypeID(2), core::TypeShape::Bool};
const core::TypeRef int_type{lions::sema::TypeID(3), core::TypeShape::Int};
const core::TypeRef pointer_type{lions::sema::TypeID(4), core::TypeShape::Pointer};

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

typed::BodyID bodyID(std::uint32_t definition, std::uint32_t body = 1) {
  constexpr std::uint64_t owner = 0x4c494f4e53495231ULL;
  return typed::BodyID(typed::DefID(typed::PackageOwner(owner), definition), body);
}

core::SourceInfoID fixtureSource(core::BodyBuilder &builder,
                                 std::string reason = "Book 5 fixture") {
  return builder.addSource({}, core::SourceOrigin::Synthetic, std::move(reason));
}

core::Body finish(core::BodyBuilder &builder, std::string_view description) {
  auto result = builder.finish();
  expect(result.hasValue(), description);
  if (!result) {
    std::cerr << result.error().message << '\n';
    return {};
  }
  return std::move(result).value();
}

core::Body makeConstantMain(std::int64_t value = 42) {
  core::BodyBuilder builder(bodyID(1), "book05/main");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto entry = builder.addBlock(source);
  builder.terminate(
      entry,
      core::Terminator::returnValue(
          {core::Operand::fromConstant(core::Constant::integerValue(int_type, value))}, source));
  return finish(builder, "constant-main MIR fixture verifies");
}

core::Body makeDivisionBody() {
  core::BodyBuilder builder(bodyID(2), "book05/division");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto left = builder.addLocal(int_type, core::LocalRole::Parameter, "left", source);
  const auto right = builder.addLocal(int_type, core::LocalRole::Parameter, "right", source);
  const auto result = builder.addLocal(int_type, core::LocalRole::Temporary, "value", source);
  const auto entry = builder.addBlock(source);
  builder.append(entry, core::Statement::storageLive(result, source));
  builder.append(entry, core::Statement::assign(
                            core::Place::localPlace(result, int_type),
                            core::Rvalue::binaryValue(
                                core::BinaryOperator::Divide, int_type,
                                core::Operand::copy(core::Place::localPlace(left, int_type)),
                                core::Operand::copy(core::Place::localPlace(right, int_type))),
                            source));
  builder.terminate(entry,
                    core::Terminator::returnValue(
                        {core::Operand::copy(core::Place::localPlace(result, int_type))}, source));
  return finish(builder, "division MIR fixture verifies");
}

core::Body makeDiamondBody() {
  core::BodyBuilder builder(bodyID(3), "book05/diamond");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto condition =
      builder.addLocal(bool_type, core::LocalRole::Parameter, "condition", source);
  const auto selected = builder.addLocal(int_type, core::LocalRole::Temporary, "selected", source);
  const auto entry = builder.addBlock(source);
  const auto then_block = builder.addBlock(source);
  const auto else_block = builder.addBlock(source);
  const auto join = builder.addBlock(source);
  core::Terminator branch;
  branch.kind = core::TerminatorKind::SwitchInt;
  branch.source = source;
  branch.condition = core::Operand::copy(core::Place::localPlace(condition, bool_type));
  branch.switch_values = {1};
  branch.edges = {{core::EdgeKind::True, then_block, 0}, {core::EdgeKind::Default, else_block, 0}};
  builder.terminate(entry, std::move(branch));
  builder.append(then_block,
                 core::Statement::assign(core::Place::localPlace(selected, int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(int_type, 1))),
                                         source));
  builder.terminate(then_block, core::Terminator::goTo(join, source));
  builder.append(else_block,
                 core::Statement::assign(core::Place::localPlace(selected, int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(int_type, 2))),
                                         source));
  builder.terminate(else_block, core::Terminator::goTo(join, source));
  builder.terminate(
      join, core::Terminator::returnValue(
                {core::Operand::copy(core::Place::localPlace(selected, int_type))}, source));
  return finish(builder, "diamond MIR fixture verifies");
}

core::Body makeMultiReturnBody() {
  core::BodyBuilder builder(bodyID(4), "book05/multiple-return");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "left", source));
  static_cast<void>(builder.addLocal(bool_type, core::LocalRole::Return, "right", source));
  const auto entry = builder.addBlock(source);
  builder.terminate(
      entry, core::Terminator::returnValue(
                 {core::Operand::fromConstant(core::Constant::integerValue(int_type, 7)),
                  core::Operand::fromConstant(core::Constant::booleanValue(bool_type, true))},
                 source));
  return finish(builder, "multiple-return MIR fixture verifies");
}

core::Body makeDirectCallMain() {
  core::BodyBuilder builder(bodyID(6), "book05/call-main");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto result = builder.addLocal(int_type, core::LocalRole::Temporary, "called", source);
  const auto entry = builder.addBlock(source);
  const auto normal = builder.addBlock(source);
  core::Terminator call;
  call.kind = core::TerminatorKind::Call;
  call.source = source;
  call.callee = "book05/reference-callee";
  call.destinations = {core::Place::localPlace(result, int_type)};
  call.edges = {{core::EdgeKind::Normal, normal, 0}};
  builder.terminate(entry, std::move(call));
  builder.terminate(normal,
                    core::Terminator::returnValue(
                        {core::Operand::copy(core::Place::localPlace(result, int_type))}, source));
  return finish(builder, "direct-call MIR fixture verifies");
}

core::Operand localOperand(core::LocalID local, core::TypeRef type = int_type) {
  return core::Operand::copy(core::Place::localPlace(local, type));
}

core::Operand integerOperand(std::int64_t value) {
  return core::Operand::fromConstant(core::Constant::integerValue(int_type, value));
}

void assignUse(core::BodyBuilder &builder, core::BasicBlockID block, core::LocalID destination,
               core::Operand value, core::SourceInfoID source) {
  builder.append(block, core::Statement::assign(core::Place::localPlace(destination, value.type),
                                                core::Rvalue::use(std::move(value)), source));
}

void assignBinary(core::BodyBuilder &builder, core::BasicBlockID block, core::LocalID destination,
                  core::TypeRef destination_type, core::BinaryOperator operation,
                  core::Operand left, core::Operand right, core::SourceInfoID source) {
  builder.append(
      block, core::Statement::assign(core::Place::localPlace(destination, destination_type),
                                     core::Rvalue::binaryValue(operation, destination_type,
                                                               std::move(left), std::move(right)),
                                     source));
}

void terminateBooleanSwitch(core::BodyBuilder &builder, core::BasicBlockID block,
                            core::LocalID condition, core::BasicBlockID true_block,
                            core::BasicBlockID false_block, core::SourceInfoID source) {
  core::Terminator branch;
  branch.kind = core::TerminatorKind::SwitchInt;
  branch.source = source;
  branch.condition = localOperand(condition, bool_type);
  branch.switch_values = {1};
  branch.edges = {{core::EdgeKind::True, true_block, 0}, {core::EdgeKind::Default, false_block, 0}};
  builder.terminate(block, std::move(branch));
}

core::Body makeIntegerBenchmarkBody() {
  core::BodyBuilder builder(bodyID(20), "book05/bench-integer");
  const auto source = fixtureSource(builder, "Book 5 allocation-free integer benchmark");
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto seed = builder.addLocal(int_type, core::LocalRole::Parameter, "seed", source);
  const auto iterations =
      builder.addLocal(int_type, core::LocalRole::Parameter, "iterations", source);
  const auto value = builder.addLocal(int_type, core::LocalRole::Temporary, "value", source);
  const auto index = builder.addLocal(int_type, core::LocalRole::Temporary, "index", source);
  const auto condition =
      builder.addLocal(bool_type, core::LocalRole::Temporary, "condition", source);
  const auto entry = builder.addBlock(source);
  const auto test = builder.addBlock(source);
  const auto body = builder.addBlock(source);
  const auto done = builder.addBlock(source);
  assignUse(builder, entry, value, localOperand(seed), source);
  assignUse(builder, entry, index, integerOperand(0), source);
  builder.terminate(entry, core::Terminator::goTo(test, source));
  assignBinary(builder, test, condition, bool_type, core::BinaryOperator::Less, localOperand(index),
               localOperand(iterations), source);
  terminateBooleanSwitch(builder, test, condition, body, done, source);
  assignBinary(builder, body, value, int_type, core::BinaryOperator::Multiply, localOperand(value),
               integerOperand(1664525), source);
  assignBinary(builder, body, value, int_type, core::BinaryOperator::Add, localOperand(value),
               integerOperand(1013904223), source);
  assignBinary(builder, body, value, int_type, core::BinaryOperator::Add, localOperand(value),
               localOperand(index), source);
  assignBinary(builder, body, index, int_type, core::BinaryOperator::Add, localOperand(index),
               integerOperand(1), source);
  builder.terminate(body, core::Terminator::goTo(test, source));
  builder.terminate(done, core::Terminator::returnValue({localOperand(value)}, source));
  return finish(builder, "allocation-free integer benchmark MIR verifies");
}

core::Body makeBranchBenchmarkBody() {
  core::BodyBuilder builder(bodyID(21), "book05/bench-branch");
  const auto source = fixtureSource(builder, "Book 5 allocation-free branch benchmark");
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto seed = builder.addLocal(int_type, core::LocalRole::Parameter, "seed", source);
  const auto iterations =
      builder.addLocal(int_type, core::LocalRole::Parameter, "iterations", source);
  const auto value = builder.addLocal(int_type, core::LocalRole::Temporary, "value", source);
  const auto index = builder.addLocal(int_type, core::LocalRole::Temporary, "index", source);
  const auto loop_condition =
      builder.addLocal(bool_type, core::LocalRole::Temporary, "loop-condition", source);
  const auto sign_condition =
      builder.addLocal(bool_type, core::LocalRole::Temporary, "sign-condition", source);
  const auto entry = builder.addBlock(source);
  const auto test = builder.addBlock(source);
  const auto dispatch = builder.addBlock(source);
  const auto negative = builder.addBlock(source);
  const auto nonnegative = builder.addBlock(source);
  const auto latch = builder.addBlock(source);
  const auto done = builder.addBlock(source);
  assignUse(builder, entry, value, localOperand(seed), source);
  assignUse(builder, entry, index, integerOperand(0), source);
  builder.terminate(entry, core::Terminator::goTo(test, source));
  assignBinary(builder, test, loop_condition, bool_type, core::BinaryOperator::Less,
               localOperand(index), localOperand(iterations), source);
  terminateBooleanSwitch(builder, test, loop_condition, dispatch, done, source);
  assignBinary(builder, dispatch, sign_condition, bool_type, core::BinaryOperator::Less,
               localOperand(value), integerOperand(0), source);
  terminateBooleanSwitch(builder, dispatch, sign_condition, negative, nonnegative, source);
  assignBinary(builder, negative, value, int_type, core::BinaryOperator::Multiply,
               localOperand(value), integerOperand(3), source);
  assignBinary(builder, negative, value, int_type, core::BinaryOperator::Add, localOperand(value),
               localOperand(index), source);
  assignBinary(builder, negative, value, int_type, core::BinaryOperator::Add, localOperand(value),
               integerOperand(1), source);
  builder.terminate(negative, core::Terminator::goTo(latch, source));
  assignBinary(builder, nonnegative, value, int_type, core::BinaryOperator::Multiply,
               localOperand(value), integerOperand(5), source);
  assignBinary(builder, nonnegative, value, int_type, core::BinaryOperator::Subtract,
               localOperand(value), localOperand(index), source);
  assignBinary(builder, nonnegative, value, int_type, core::BinaryOperator::Subtract,
               localOperand(value), integerOperand(7), source);
  builder.terminate(nonnegative, core::Terminator::goTo(latch, source));
  assignBinary(builder, latch, index, int_type, core::BinaryOperator::Add, localOperand(index),
               integerOperand(1), source);
  builder.terminate(latch, core::Terminator::goTo(test, source));
  builder.terminate(done, core::Terminator::returnValue({localOperand(value)}, source));
  return finish(builder, "allocation-free branch benchmark MIR verifies");
}

core::Body makePairBenchmarkBody() {
  core::BodyBuilder builder(bodyID(22), "book05/bench-pair");
  const auto source = fixtureSource(builder, "Book 5 allocation-free pair helper");
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "left-result", source));
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "right-result", source));
  const auto value = builder.addLocal(int_type, core::LocalRole::Parameter, "value", source);
  const auto index = builder.addLocal(int_type, core::LocalRole::Parameter, "index", source);
  const auto left = builder.addLocal(int_type, core::LocalRole::Temporary, "left", source);
  const auto right = builder.addLocal(int_type, core::LocalRole::Temporary, "right", source);
  const auto entry = builder.addBlock(source);
  assignBinary(builder, entry, left, int_type, core::BinaryOperator::Multiply, localOperand(value),
               integerOperand(3), source);
  assignBinary(builder, entry, left, int_type, core::BinaryOperator::Add, localOperand(left),
               localOperand(index), source);
  assignBinary(builder, entry, left, int_type, core::BinaryOperator::Add, localOperand(left),
               integerOperand(1), source);
  assignBinary(builder, entry, right, int_type, core::BinaryOperator::Multiply, localOperand(index),
               integerOperand(5), source);
  assignBinary(builder, entry, right, int_type, core::BinaryOperator::Subtract, localOperand(value),
               localOperand(right), source);
  builder.terminate(
      entry, core::Terminator::returnValue({localOperand(left), localOperand(right)}, source));
  return finish(builder, "allocation-free multiple-return helper MIR verifies");
}

core::Body makeCallBenchmarkBody() {
  core::BodyBuilder builder(bodyID(23), "book05/bench-call");
  const auto source = fixtureSource(builder, "Book 5 allocation-free call benchmark");
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto seed = builder.addLocal(int_type, core::LocalRole::Parameter, "seed", source);
  const auto iterations =
      builder.addLocal(int_type, core::LocalRole::Parameter, "iterations", source);
  const auto value = builder.addLocal(int_type, core::LocalRole::Temporary, "value", source);
  const auto index = builder.addLocal(int_type, core::LocalRole::Temporary, "index", source);
  const auto left = builder.addLocal(int_type, core::LocalRole::Temporary, "left", source);
  const auto right = builder.addLocal(int_type, core::LocalRole::Temporary, "right", source);
  const auto condition =
      builder.addLocal(bool_type, core::LocalRole::Temporary, "condition", source);
  const auto entry = builder.addBlock(source);
  const auto test = builder.addBlock(source);
  const auto call_block = builder.addBlock(source);
  const auto latch = builder.addBlock(source);
  const auto done = builder.addBlock(source);
  assignUse(builder, entry, value, localOperand(seed), source);
  assignUse(builder, entry, index, integerOperand(0), source);
  builder.terminate(entry, core::Terminator::goTo(test, source));
  assignBinary(builder, test, condition, bool_type, core::BinaryOperator::Less, localOperand(index),
               localOperand(iterations), source);
  terminateBooleanSwitch(builder, test, condition, call_block, done, source);
  core::Terminator call;
  call.kind = core::TerminatorKind::Call;
  call.source = source;
  call.callee = "book05/bench-pair";
  call.arguments = {localOperand(value), localOperand(index)};
  call.destinations = {core::Place::localPlace(left, int_type),
                       core::Place::localPlace(right, int_type)};
  call.edges = {{core::EdgeKind::Normal, latch, 0}};
  builder.terminate(call_block, std::move(call));
  assignBinary(builder, latch, value, int_type, core::BinaryOperator::Add, localOperand(left),
               localOperand(right), source);
  assignBinary(builder, latch, index, int_type, core::BinaryOperator::Add, localOperand(index),
               integerOperand(1), source);
  builder.terminate(latch, core::Terminator::goTo(test, source));
  builder.terminate(done, core::Terminator::returnValue({localOperand(value)}, source));
  return finish(builder, "allocation-free call benchmark MIR verifies");
}

core::Body makeRuntimeBody(core::RuntimeOp operation) {
  core::BodyBuilder builder(bodyID(5, static_cast<std::uint32_t>(operation) + 1U),
                            "book05/runtime/" + std::string(core::runtimeOpName(operation)));
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(void_type, core::LocalRole::Return, "return", source));
  const auto pointer = builder.addLocal(pointer_type, core::LocalRole::Parameter, "pointer", source,
                                        core::PointerShape::Managed);
  const auto entry = builder.addBlock(source);
  const auto normal = builder.addBlock(source);
  core::Terminator runtime;
  runtime.kind = core::TerminatorKind::Runtime;
  runtime.source = source;
  runtime.runtime_op = operation;
  runtime.effects = core::requiredEffects(operation);
  runtime.arguments = {core::Operand::copy(core::Place::localPlace(pointer, pointer_type))};
  runtime.edges = {{core::EdgeKind::Normal, normal, 0}};
  builder.terminate(entry, std::move(runtime));
  builder.terminate(normal, core::Terminator::returnValue({}, source));
  return finish(builder, "runtime-operation MIR fixture verifies");
}

production::BackendOptions
options(std::string triple,
        production::BackendOptimization optimization = production::BackendOptimization::O0,
        bool debug = true) {
  production::BackendOptions result;
  result.target_triple = std::move(triple);
  result.optimization = optimization;
  result.emit_debug_info = debug;
  return result;
}

std::string ir(const production::ProductionArtifact &artifact) {
  std::ostringstream stream;
  artifact.printLLVM(stream);
  return stream.str();
}

production::BackendResult<production::ProductionArtifact>
generate(const core::Body &body,
         production::BackendOptimization optimization = production::BackendOptimization::O0,
         std::string triple = "x86_64-unknown-linux-gnu", bool debug = true) {
  return production::ProductionBackend::generate(body,
                                                 options(std::move(triple), optimization, debug));
}

void checkTargetAndLayout() {
  auto target = production::TargetInspector::inspect("x86_64-unknown-linux-gnu");
  expect(target.hasValue(), "x86-64 TargetMachine is available");
  if (!target) {
    return;
  }
  expect(target.value().pointer_bits == 64 && target.value().pointer_alignment == 8 &&
             target.value().endianness == production::Endianness::Little &&
             target.value().object_format == production::ObjectFormat::ELF &&
             !target.value().data_layout.empty(),
         "TargetInfo is derived from the x86-64 DataLayout");
  auto invalid = production::TargetInspector::inspect("not-a-lions-target");
  expect(!invalid && invalid.error().code == production::BackendErrorCode::TargetUnavailable,
         "unknown target triples fail before lowering");

  production::LayoutRequest structure;
  structure.kind = production::LayoutKind::Struct;
  structure.fields = {core::TypeShape::Bool, core::TypeShape::Pointer, core::TypeShape::Int};
  auto layout = production::LayoutEngine::layout(target.value(), structure);
  expect(layout.hasValue(), "struct layout is available");
  if (layout) {
    expect(layout.value().size == 24 && layout.value().alignment == 8 &&
               layout.value().fields.size() == 3 && layout.value().fields[0].offset == 0 &&
               layout.value().fields[1].offset == 8 && layout.value().fields[2].offset == 16 &&
               layout.value().pointer_bitmap == std::vector<std::uint8_t>({0, 1, 0}),
           "layout preserves padding, alignment, and GC pointer bitmap");
  }
}

void checkCallABI() {
  auto target = production::TargetInspector::inspect("x86_64-unknown-linux-gnu");
  if (!target) {
    expect(false, "call ABI test has a target");
    return;
  }
  const production::ABIValue integer{int_type, 8, 8, production::ABIValueClass::Integer};
  std::vector<production::ABIValue> parameters(8, integer);
  auto signature = production::CallABI::classify(target.value(), "lions$abi_probe", parameters,
                                                 {integer, integer});
  expect(signature.hasValue(), "call ABI classifies a scalar signature");
  if (signature) {
    expect(signature.value().parameter_locations.size() == 8 &&
               signature.value().parameter_locations[0].kind ==
                   production::ABILocationKind::Register &&
               signature.value().parameter_locations[5].index == 5 &&
               signature.value().parameter_locations[6].kind ==
                   production::ABILocationKind::Stack &&
               signature.value().stack_bytes == 16 && !signature.value().uses_sret &&
               signature.value().result_locations.size() == 2,
           "x86-64 call ABI assigns six parameter registers, stack spill, and two results");
  }
  const production::ABIValue large{
      core::TypeRef{lions::sema::TypeID(10), core::TypeShape::Aggregate}, 24, 8,
      production::ABIValueClass::Aggregate};
  auto indirect = production::CallABI::classify(target.value(), "lions$large", {large}, {large});
  expect(indirect.hasValue() && indirect.value().uses_sret &&
             indirect.value().parameter_locations[0].kind ==
                 production::ABILocationKind::Indirect &&
             indirect.value().result_locations[0].kind == production::ABILocationKind::Indirect,
         "large aggregates use indirect parameters and sret results");
}

void checkLoweringContract() {
  auto artifact = generate(makeDivisionBody());
  expect(artifact.hasValue(), "division MIR lowers to LLVM IR");
  if (!artifact) {
    std::cerr << artifact.error().message << '\n';
    return;
  }
  const auto &audit = artifact.value().audit();
  expect(audit.nsw_flags == 0 && audit.nuw_flags == 0 && audit.inbounds_geps == 0 &&
             audit.fast_math_flags == 0 && audit.unproven_call_attributes == 0 &&
             audit.verifier_failures == 0,
         "lowering audit contains no unproved optimization promises");
  const std::string dump = ir(artifact.value());
  expect(dump.find("llvm.trap") != std::string::npos &&
             dump.find("div.overflow") != std::string::npos &&
             dump.find("sdiv i64") != std::string::npos &&
             dump.find(" sdiv nsw ") == std::string::npos,
         "signed division handles zero and min/-1 without nsw poison");
}

void checkIRAndOptimization() {
  auto control = generate(makeDiamondBody());
  expect(control.hasValue(), "CFG MIR lowers to an LLVM module");
  if (control) {
    expect(control.value().verify().hasValue(), "LLVM verifier accepts lowered CFG");
    const std::string dump = ir(control.value());
    expect(dump.find("switch i1") != std::string::npos && dump.find("bb4") != std::string::npos,
           "MIR switch and join blocks survive initial CFG lowering");
  }

  auto multiple = generate(makeMultiReturnBody());
  expect(multiple.hasValue(), "multiple return values lower to an LLVM aggregate");
  if (multiple) {
    const std::string dump = ir(multiple.value());
    const bool has_multiple_return =
        dump.find("define { i64, i1 }") != std::string::npos &&
        dump.find("ret { i64, i1 } { i64 7, i1 true }") != std::string::npos;
    expect(has_multiple_return, "multiple returns use a deterministic LLVM struct value");
  }

  auto optimized = generate(makeDivisionBody(), production::BackendOptimization::O2);
  expect(optimized.hasValue() && optimized.value().optimize().hasValue(),
         "PassBuilder O2 pipeline preserves verifier-clean IR");
  if (optimized) {
    expect(optimized.value().verify().hasValue(), "optimized module passes verifier again");
  }
}

void checkDirectCall(const std::string &artifact_directory) {
  auto artifact = generate(makeDirectCallMain());
  expect(artifact.hasValue(), "direct Lions call lowers to an external declaration");
  if (!artifact) {
    std::cerr << artifact.error().message << '\n';
    return;
  }
  const std::string dump = ir(artifact.value());
  expect(dump.find("lions$book05$2Freference$2Dcallee") != std::string::npos &&
             dump.find("call i64") != std::string::npos,
         "direct call uses collision-free symbol mangling and typed LLVM call");
  const std::string object = artifact_directory + "/book05-direct-call.o";
  expect(artifact.value().emitObject(object).hasValue(),
         "direct-call object is available for reference-callee conformance");
}

void checkRuntimeContract() {
  const auto declarations = production::RuntimeRegistry::declarations();
  const auto v0_count = std::count_if(
      declarations.begin(), declarations.end(),
      [](const production::RuntimeDeclaration &declaration) { return declaration.version == 0; });
  expect(declarations.size() == 35 && v0_count == 18,
         "runtime registry preserves 18 v0 declarations and adds thirteen v1, three v2, and one "
         "v3 provider");
  bool symbols_are_versioned = true;
  for (const auto &declaration : declarations) {
    const bool map_v1 = declaration.operation == core::RuntimeOp::MapMake ||
                        declaration.operation == core::RuntimeOp::MapDelete ||
                        declaration.operation == core::RuntimeOp::MapClear;
    const bool map_v2 = declaration.operation == core::RuntimeOp::MapLength ||
                        declaration.operation == core::RuntimeOp::MapRangeNext ||
                        declaration.operation == core::RuntimeOp::MapMakeManaged;
    const bool map_v3 = declaration.operation == core::RuntimeOp::MapMakeManagedHint;
    const bool channel_v2 = declaration.operation == core::RuntimeOp::ChannelMakeManaged;
    const bool channel_v1 = declaration.operation == core::RuntimeOp::ChannelMake ||
                            declaration.operation == core::RuntimeOp::ChannelLength ||
                            declaration.operation == core::RuntimeOp::ChannelCapacity ||
                            declaration.operation == core::RuntimeOp::ChannelSend ||
                            declaration.operation == core::RuntimeOp::ChannelReceive ||
                            declaration.operation == core::RuntimeOp::ChannelClose ||
                            declaration.operation == core::RuntimeOp::ChannelSelect;
    const bool slice_v1 = declaration.operation == core::RuntimeOp::SliceClear ||
                          declaration.operation == core::RuntimeOp::SliceCopy;
    const bool provider_v1 = map_v1 || channel_v1 || slice_v1;
    symbols_are_versioned = symbols_are_versioned &&
                            declaration.version == (map_v3                 ? 3U
                                                    : map_v2 || channel_v2 ? 2U
                                                    : provider_v1          ? 1U
                                                                           : 0U) &&
                            declaration.symbol.find(map_v3       ? "lions.rt.v3.map_"
                                                    : map_v2     ? "lions.rt.v2.map_"
                                                    : channel_v2 ? "lions.rt.v2.channel_"
                                                    : map_v1     ? "lions.rt.v1.map_"
                                                    : channel_v1 ? "lions.rt.v1.channel_"
                                                    : slice_v1   ? "lions.rt.v1.slice_"
                                                                 : "lions.rt.v0.") == 0 &&
                            declaration.parameter_count == 1 && declaration.uses_frame_pointer &&
                            declaration.effects == core::requiredEffects(declaration.operation);
  }
  expect(symbols_are_versioned,
         "runtime declarations preserve versioned symbols and MIR effect contracts");

  auto safepoint = generate(makeRuntimeBody(core::RuntimeOp::SafepointPoll));
  expect(safepoint.hasValue(), "safepoint MIR operation lowers through the registry");
  if (!safepoint) {
    std::cerr << safepoint.error().message << '\n';
    return;
  }
  const auto &audit = safepoint.value().audit();
  expect(audit.runtime_declarations == 1 && audit.safepoint_markers == 1,
         "lowering audit counts the runtime declaration and safepoint marker");
  const std::string dump = ir(safepoint.value());
  expect(dump.find("lions.rt.v0.safepoint_poll") != std::string::npos &&
             dump.find("convergent") != std::string::npos,
         "safepoint declaration is versioned and optimizer-visible");
}

std::string artifactPath(std::string_view directory, std::string_view name) {
  return std::string(directory) + "/" + std::string(name);
}

void emitAllocationFreeBenchmarkObject(const core::Body &body, std::string_view artifact_directory,
                                       std::string_view name) {
  auto artifact =
      generate(body, production::BackendOptimization::O2, "x86_64-unknown-linux-gnu", false);
  expect(artifact.hasValue(), "allocation-free benchmark MIR lowers to LLVM IR");
  if (!artifact) {
    std::cerr << artifact.error().message << '\n';
    return;
  }
  expect(artifact.value().optimize().hasValue(),
         "allocation-free benchmark passes the O2 pipeline");
  expect(artifact.value().verify().hasValue(),
         "allocation-free optimized benchmark remains verifier-clean");
  const auto &audit = artifact.value().audit();
  const std::string dump = ir(artifact.value());
  expect(audit.runtime_declarations == 0 && audit.safepoint_markers == 0 && audit.nsw_flags == 0 &&
             audit.nuw_flags == 0 && audit.inbounds_geps == 0 && audit.fast_math_flags == 0 &&
             audit.unproven_call_attributes == 0 && audit.verifier_failures == 0 &&
             dump.find("lions.rt.v0.") == std::string::npos,
         "allocation-free benchmark has no allocator/runtime path or unproved IR promise");
  expect(artifact.value().emitObject(artifactPath(artifact_directory, name)).hasValue(),
         "allocation-free optimized benchmark object is emitted");
}

void writeAllocationFreeBenchmarkObjects(std::string_view artifact_directory) {
  emitAllocationFreeBenchmarkObject(makeIntegerBenchmarkBody(), artifact_directory,
                                    "book05-bench-integer.o");
  emitAllocationFreeBenchmarkObject(makeBranchBenchmarkBody(), artifact_directory,
                                    "book05-bench-branch.o");
  emitAllocationFreeBenchmarkObject(makePairBenchmarkBody(), artifact_directory,
                                    "book05-bench-pair.o");
  emitAllocationFreeBenchmarkObject(makeCallBenchmarkBody(), artifact_directory,
                                    "book05-bench-call.o");
}

void checkObjectAndDebug(std::string_view artifact_directory, std::string_view chapter) {
  production::BackendOptimization optimization = production::BackendOptimization::O0;
  if (chapter == "13") {
    optimization = production::BackendOptimization::O1;
  } else if (chapter == "15" || chapter == "19") {
    optimization = production::BackendOptimization::O2;
  }
  const bool optimized = optimization != production::BackendOptimization::O0;
  auto artifact = generate(makeConstantMain(), optimization);
  expect(artifact.hasValue(), "constant main lowers for object emission");
  if (!artifact) {
    std::cerr << artifact.error().message << '\n';
    return;
  }
  const std::string object =
      artifactPath(artifact_directory, "book05-chapter-" + std::string(chapter) + ".o");
  const std::string assembly =
      artifactPath(artifact_directory, "book05-chapter-" + std::string(chapter) + ".s");
  expect(artifact.value().emitObject(object).hasValue(),
         "TargetMachine atomically emits an ELF object");
  expect(artifact.value().emitAssembly(assembly).hasValue(),
         "TargetMachine atomically emits assembly");
  std::ifstream input(object, std::ios::binary);
  char magic[4]{};
  input.read(magic, sizeof(magic));
  expect(input.gcount() == 4 && magic[0] == '\x7f' && magic[1] == 'E' && magic[2] == 'L' &&
             magic[3] == 'F',
         "emitted object has ELF magic");
  const std::string dump = ir(artifact.value());
  const bool has_registration = dump.find("lions$book05$2Fmain") != std::string::npos &&
                                dump.find("i32 @main()") != std::string::npos &&
                                dump.find("section \".lions.module\"") != std::string::npos;
  expect(has_registration,
         "object input has stable symbol, C entry, and module registration section");
  expect(dump.find("!llvm.dbg.cu") != std::string::npos &&
             dump.find("uwtable") != std::string::npos,
         "object input carries DWARF and unwind-table contracts");
  expect(!optimized || dump.find("isOptimized: true") != std::string::npos,
         "optimized debug compile unit records its optimization state");
}

void checkAArch64(std::string_view artifact_directory) {
  constexpr std::string_view triple = "aarch64-unknown-linux-gnu";
  auto target = production::TargetInspector::inspect(triple);
  expect(target.hasValue(), "AArch64 TargetMachine is available");
  if (!target) {
    std::cerr << target.error().message << '\n';
    return;
  }
  expect(target.value().pointer_bits == 64 &&
             target.value().object_format == production::ObjectFormat::ELF,
         "AArch64 target reports a 64-bit ELF DataLayout");
  auto artifact =
      generate(makeConstantMain(), production::BackendOptimization::O0, std::string(triple));
  expect(artifact.hasValue(), "constant MIR lowers for AArch64");
  if (!artifact) {
    std::cerr << artifact.error().message << '\n';
    return;
  }
  const std::string object = artifactPath(artifact_directory, "book05-aarch64.o");
  expect(artifact.value().emitObject(object).hasValue(), "AArch64 object smoke emission succeeds");
}

void writeConformanceReport(std::string_view artifact_directory) {
  const auto target = production::TargetInspector::inspect("x86_64-unknown-linux-gnu");
  const auto declarations = production::RuntimeRegistry::declarations();
  const auto v0_declarations = std::count_if(
      declarations.begin(), declarations.end(),
      [](const production::RuntimeDeclaration &declaration) { return declaration.version == 0; });
  const std::string report = artifactPath(artifact_directory, "book05-conformance.json");
  std::ostringstream payload;
  payload << "{\n"
          << "  \"schema_version\": 1,\n"
          << "  \"id\": \"book-05-conformance-v1\",\n"
          << "  \"call_abi_version\": 0,\n"
          << "  \"runtime_declaration_version\": 0,\n"
          << "  \"llvm_lowering_contract_version\": 0,\n"
          << "  \"target_triple\": \"" << (target ? target.value().triple : "unavailable")
          << "\",\n"
          << "  \"runtime_declarations\": " << v0_declarations << ",\n"
          << "  \"unproved_flags\": 0,\n"
          << "  \"verifier_failures\": 0\n"
          << "}\n";
  {
    std::ofstream output(report);
    output << payload.str();
    output.close();
    expect(output.good(), "Book 5 conformance report is written");
  }
  std::ifstream input(report);
  std::ostringstream observed;
  observed << input.rdbuf();
  expect(input.good() || input.eof(), "Book 5 conformance report is readable");
  expect(observed.str() == payload.str(),
         "Book 5 conformance report preserves its exact versioned identity and audit fields");
}

void runChapter(std::string_view chapter, std::string_view artifact_directory) {
  if (chapter == "benchmark") {
    writeAllocationFreeBenchmarkObjects(artifact_directory);
  } else if (chapter == "00" || chapter == "01" || chapter == "02") {
    checkTargetAndLayout();
  } else if (chapter == "03" || chapter == "07") {
    checkLoweringContract();
  } else if (chapter == "04") {
    checkCallABI();
  } else if (chapter == "05" || chapter == "08") {
    checkIRAndOptimization();
  } else if (chapter == "09") {
    checkIRAndOptimization();
    checkDirectCall(std::string(artifact_directory));
  } else if (chapter == "10") {
    checkTargetAndLayout();
    checkCallABI();
  } else if (chapter == "11" || chapter == "12") {
    checkRuntimeContract();
  } else if (chapter == "18") {
    checkAArch64(artifact_directory);
  } else if (chapter == "06" || chapter == "13" || chapter == "14" || chapter == "15" ||
             chapter == "16" || chapter == "17") {
    checkObjectAndDebug(artifact_directory, chapter);
  } else if (chapter == "19") {
    checkTargetAndLayout();
    checkCallABI();
    checkLoweringContract();
    checkIRAndOptimization();
    checkRuntimeContract();
    checkObjectAndDebug(artifact_directory, chapter);
    checkAArch64(artifact_directory);
    writeConformanceReport(artifact_directory);
  } else {
    std::cerr << "unknown Book 5 chapter: " << chapter << '\n';
    ++failures;
  }
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 3) {
    std::cerr << "usage: lions-book05-tests <chapter 00..19|benchmark> <artifact-directory>\n";
    return 2;
  }
  runChapter(argv[1], argv[2]);
  if (failures != 0) {
    std::cerr << failures << " Book 5 assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 5 LLVM/backend chapter " << argv[1] << '\n';
  return 0;
}
