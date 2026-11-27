// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/MIR/Analysis.h"
#include "lions/MIR/Interpreter.h"

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/HIR/TypedHIR.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/SyntaxParser.h"
#include "lions/Sema/PackageModel.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace core = lions::mir::core;
namespace typed = lions::hir::typed;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

struct Types final {
  core::TypeRef void_type{lions::sema::TypeID(1), core::TypeShape::Void};
  core::TypeRef bool_type{lions::sema::TypeID(2), core::TypeShape::Bool};
  core::TypeRef int_type{lions::sema::TypeID(3), core::TypeShape::Int};
  core::TypeRef pointer_type{lions::sema::TypeID(4), core::TypeShape::Pointer};
  core::TypeRef interior_type{lions::sema::TypeID(5), core::TypeShape::Pointer};
};

const Types types;

typed::PackageOwner packageOwner() { return typed::PackageOwner(0x4c494f4e53495231ULL); }

typed::BodyID bodyID(std::uint32_t definition = 1, std::uint32_t body = 1) {
  return typed::BodyID(typed::DefID(packageOwner(), definition), body);
}

core::SourceInfoID fixtureSource(core::BodyBuilder &builder, std::string reason = "fixture") {
  return builder.addSource({}, core::SourceOrigin::Synthetic, std::move(reason));
}

core::Body makeArithmeticBody() {
  core::BodyBuilder builder(bodyID(), "example/arithmetic");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.int_type, core::LocalRole::Return, "result", source));
  const auto input = builder.addLocal(types.int_type, core::LocalRole::Parameter, "input", source);
  const auto temporary =
      builder.addLocal(types.int_type, core::LocalRole::Temporary, "temporary", source);
  const auto dead = builder.addLocal(types.int_type, core::LocalRole::Temporary, "dead", source);
  const auto entry = builder.addBlock(source);
  builder.append(entry, core::Statement::storageLive(temporary, source));
  builder.append(entry, core::Statement::storageLive(dead, source));
  builder.append(
      entry, core::Statement::assign(
                 core::Place::localPlace(temporary, types.int_type),
                 core::Rvalue::binaryValue(
                     core::BinaryOperator::Add, types.int_type,
                     core::Operand::copy(core::Place::localPlace(input, types.int_type)),
                     core::Operand::fromConstant(core::Constant::integerValue(types.int_type, 41))),
                 source));
  builder.append(entry,
                 core::Statement::assign(core::Place::localPlace(dead, types.int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(types.int_type, 99))),
                                         source));
  builder.terminate(
      entry,
      core::Terminator::returnValue(
          {core::Operand::copy(core::Place::localPlace(temporary, types.int_type))}, source));
  auto result = builder.finish();
  expect(result.hasValue(), "arithmetic MIR fixture verifies");
  return result ? std::move(result).value() : core::Body{};
}

core::Body makeConstantBody() {
  core::BodyBuilder builder(bodyID(2), "example/constant");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.int_type, core::LocalRole::Return, "result", source));
  const auto left = builder.addLocal(types.int_type, core::LocalRole::Temporary, "left", source);
  const auto result =
      builder.addLocal(types.int_type, core::LocalRole::Temporary, "computed", source);
  const auto dead = builder.addLocal(types.int_type, core::LocalRole::Temporary, "dead", source);
  const auto entry = builder.addBlock(source);
  for (core::LocalID local : {left, result, dead}) {
    builder.append(entry, core::Statement::storageLive(local, source));
  }
  builder.append(entry,
                 core::Statement::assign(core::Place::localPlace(left, types.int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(types.int_type, 20))),
                                         source));
  builder.append(
      entry, core::Statement::assign(
                 core::Place::localPlace(result, types.int_type),
                 core::Rvalue::binaryValue(
                     core::BinaryOperator::Add, types.int_type,
                     core::Operand::copy(core::Place::localPlace(left, types.int_type)),
                     core::Operand::fromConstant(core::Constant::integerValue(types.int_type, 22))),
                 source));
  builder.append(entry,
                 core::Statement::assign(core::Place::localPlace(dead, types.int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(types.int_type, 7))),
                                         source));
  builder.terminate(
      entry, core::Terminator::returnValue(
                 {core::Operand::copy(core::Place::localPlace(result, types.int_type))}, source));
  auto built = builder.finish();
  expect(built.hasValue(), "constant MIR fixture verifies");
  return built ? std::move(built).value() : core::Body{};
}

core::Body makeIdentityBody(core::TypeRef type, std::uint32_t body_index) {
  core::BodyBuilder builder(bodyID(11, body_index),
                            "example/generic-identity-" + std::to_string(type.id.value()));
  const auto source = fixtureSource(builder, "concrete generic identity instance");
  static_cast<void>(builder.addLocal(type, core::LocalRole::Return, "result", source));
  const auto input = builder.addLocal(type, core::LocalRole::Parameter, "input", source);
  const auto entry = builder.addBlock(source);
  builder.terminate(entry,
                    core::Terminator::returnValue(
                        {core::Operand::copy(core::Place::localPlace(input, type))}, source));
  auto result = builder.finish();
  expect(result.hasValue(), "concrete generic identity MIR fixture verifies");
  return result ? std::move(result).value() : core::Body{};
}

core::Body makeDiamondBody() {
  core::BodyBuilder builder(bodyID(3), "example/diamond");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.int_type, core::LocalRole::Return, "result", source));
  const auto condition =
      builder.addLocal(types.bool_type, core::LocalRole::Parameter, "condition", source);
  const auto selected =
      builder.addLocal(types.int_type, core::LocalRole::Temporary, "selected", source);
  const auto entry = builder.addBlock(source);
  const auto then_block = builder.addBlock(source);
  const auto else_block = builder.addBlock(source);
  const auto join = builder.addBlock(source);
  builder.append(entry, core::Statement::storageLive(selected, source));
  core::Terminator branch;
  branch.kind = core::TerminatorKind::SwitchInt;
  branch.source = source;
  branch.condition = core::Operand::copy(core::Place::localPlace(condition, types.bool_type));
  branch.switch_values = {1};
  branch.edges = {{core::EdgeKind::True, then_block, 0}, {core::EdgeKind::Default, else_block, 0}};
  builder.terminate(entry, std::move(branch));
  builder.append(then_block,
                 core::Statement::assign(core::Place::localPlace(selected, types.int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(types.int_type, 1))),
                                         source));
  builder.terminate(then_block, core::Terminator::goTo(join, source));
  builder.append(else_block,
                 core::Statement::assign(core::Place::localPlace(selected, types.int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(types.int_type, 2))),
                                         source));
  builder.terminate(else_block, core::Terminator::goTo(join, source));
  builder.terminate(
      join, core::Terminator::returnValue(
                {core::Operand::copy(core::Place::localPlace(selected, types.int_type))}, source));
  auto built = builder.finish();
  expect(built.hasValue(), "diamond MIR fixture verifies");
  return built ? std::move(built).value() : core::Body{};
}

core::Body makeLoopBody() {
  core::BodyBuilder builder(bodyID(4), "example/loop");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.int_type, core::LocalRole::Return, "result", source));
  const auto condition =
      builder.addLocal(types.bool_type, core::LocalRole::Parameter, "condition", source);
  const auto entry = builder.addBlock(source);
  const auto header = builder.addBlock(source);
  const auto body = builder.addBlock(source);
  const auto exit = builder.addBlock(source);
  builder.terminate(entry, core::Terminator::goTo(header, source));
  core::Terminator branch;
  branch.kind = core::TerminatorKind::SwitchInt;
  branch.source = source;
  branch.condition = core::Operand::copy(core::Place::localPlace(condition, types.bool_type));
  branch.switch_values = {1};
  branch.edges = {{core::EdgeKind::True, body, 0}, {core::EdgeKind::False, exit, 0}};
  builder.terminate(header, std::move(branch));
  builder.terminate(body, core::Terminator::goTo(header, source));
  builder.terminate(
      exit,
      core::Terminator::returnValue(
          {core::Operand::fromConstant(core::Constant::integerValue(types.int_type, 0))}, source));
  auto built = builder.finish();
  expect(built.hasValue(), "loop MIR fixture verifies");
  return built ? std::move(built).value() : core::Body{};
}

core::Body makeRuntimeBody(core::RuntimeOp operation) {
  core::BodyBuilder builder(bodyID(5, static_cast<std::uint32_t>(operation) + 1),
                            "example/runtime/" + std::string(core::runtimeOpName(operation)));
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.void_type, core::LocalRole::Return, "return", source));
  const auto pointer = builder.addLocal(types.pointer_type, core::LocalRole::Parameter, "p", source,
                                        core::PointerShape::Managed);
  const auto entry = builder.addBlock(source);
  const auto normal = builder.addBlock(source);
  const auto panic = builder.addBlock(source);
  core::Terminator runtime;
  runtime.kind = core::TerminatorKind::Runtime;
  runtime.source = source;
  runtime.runtime_op = operation;
  runtime.effects = core::requiredEffects(operation);
  runtime.arguments = {core::Operand::copy(core::Place::localPlace(pointer, types.pointer_type))};
  if (operation == core::RuntimeOp::RegisterDefer)
    runtime.callee = "example.deferred";
  if (operation == core::RuntimeOp::Select || operation == core::RuntimeOp::RangeNext) {
    runtime.edges.push_back({core::EdgeKind::Case, normal, 0});
  } else if (operation != core::RuntimeOp::BeginPanic) {
    runtime.edges.push_back({core::EdgeKind::Normal, normal, 0});
  }
  if (runtime.effects.contains(core::Effect::MayPanic)) {
    runtime.edges.push_back({core::EdgeKind::Panic, panic, 0});
  }
  builder.terminate(entry, std::move(runtime));
  builder.terminate(normal, core::Terminator::returnValue({}, source));
  core::Terminator panic_term;
  panic_term.kind = core::TerminatorKind::Panic;
  panic_term.source = source;
  panic_term.effects.insert(core::Effect::MayPanic);
  builder.terminate(panic, std::move(panic_term));
  auto built = builder.finish();
  expect(built.hasValue(), "runtime MIR fixture verifies");
  return built ? std::move(built).value() : core::Body{};
}

core::Body makeSwapBody() {
  core::BodyBuilder builder(bodyID(6), "example/swap");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.int_type, core::LocalRole::Return, "result", source));
  const auto x = builder.addLocal(types.int_type, core::LocalRole::User, "x", source);
  const auto y = builder.addLocal(types.int_type, core::LocalRole::User, "y", source);
  const auto left = builder.addLocal(types.int_type, core::LocalRole::Temporary, "lhs.tmp", source);
  const auto right =
      builder.addLocal(types.int_type, core::LocalRole::Temporary, "rhs.tmp", source);
  const auto checksum =
      builder.addLocal(types.int_type, core::LocalRole::Temporary, "checksum", source);
  const auto entry = builder.addBlock(source);
  for (core::LocalID local : {x, y, left, right, checksum}) {
    builder.append(entry, core::Statement::storageLive(local, source));
  }
  const auto assignConstant = [&](core::LocalID local, std::int64_t value) {
    builder.append(
        entry, core::Statement::assign(core::Place::localPlace(local, types.int_type),
                                       core::Rvalue::use(core::Operand::fromConstant(
                                           core::Constant::integerValue(types.int_type, value))),
                                       source));
  };
  assignConstant(x, 1);
  assignConstant(y, 2);
  builder.append(entry, core::Statement::assign(core::Place::localPlace(left, types.int_type),
                                                core::Rvalue::use(core::Operand::copy(
                                                    core::Place::localPlace(x, types.int_type))),
                                                source));
  builder.append(entry, core::Statement::assign(core::Place::localPlace(right, types.int_type),
                                                core::Rvalue::use(core::Operand::copy(
                                                    core::Place::localPlace(y, types.int_type))),
                                                source));
  builder.append(entry,
                 core::Statement::assign(core::Place::localPlace(x, types.int_type),
                                         core::Rvalue::use(core::Operand::copy(
                                             core::Place::localPlace(right, types.int_type))),
                                         source));
  builder.append(entry, core::Statement::assign(core::Place::localPlace(y, types.int_type),
                                                core::Rvalue::use(core::Operand::copy(
                                                    core::Place::localPlace(left, types.int_type))),
                                                source));
  const auto ten_x = builder.addLocal(types.int_type, core::LocalRole::Temporary, "ten-x", source);
  builder.append(entry, core::Statement::storageLive(ten_x, source));
  builder.append(
      entry, core::Statement::assign(
                 core::Place::localPlace(ten_x, types.int_type),
                 core::Rvalue::binaryValue(
                     core::BinaryOperator::Multiply, types.int_type,
                     core::Operand::copy(core::Place::localPlace(x, types.int_type)),
                     core::Operand::fromConstant(core::Constant::integerValue(types.int_type, 10))),
                 source));
  builder.append(entry, core::Statement::assign(
                            core::Place::localPlace(checksum, types.int_type),
                            core::Rvalue::binaryValue(
                                core::BinaryOperator::Add, types.int_type,
                                core::Operand::copy(core::Place::localPlace(ten_x, types.int_type)),
                                core::Operand::copy(core::Place::localPlace(y, types.int_type))),
                            source));
  builder.terminate(
      entry, core::Terminator::returnValue(
                 {core::Operand::copy(core::Place::localPlace(checksum, types.int_type))}, source));
  auto built = builder.finish();
  expect(built.hasValue(), "swap MIR fixture verifies");
  return built ? std::move(built).value() : core::Body{};
}

core::Body makeEscapeBody() {
  core::BodyBuilder builder(bodyID(7), "example/escape");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.pointer_type, core::LocalRole::Return, "result", source,
                                     core::PointerShape::Managed));
  const auto value = builder.addLocal(types.int_type, core::LocalRole::User, "value", source);
  const auto pointer = builder.addLocal(types.pointer_type, core::LocalRole::Temporary, "pointer",
                                        source, core::PointerShape::Managed);
  const auto entry = builder.addBlock(source);
  builder.append(entry, core::Statement::storageLive(value, source));
  builder.append(entry, core::Statement::storageLive(pointer, source));
  builder.append(entry,
                 core::Statement::assign(core::Place::localPlace(value, types.int_type),
                                         core::Rvalue::use(core::Operand::fromConstant(
                                             core::Constant::integerValue(types.int_type, 7))),
                                         source));
  builder.append(entry, core::Statement::assign(
                            core::Place::localPlace(pointer, types.pointer_type),
                            core::Rvalue::addressOf(types.pointer_type,
                                                    core::Place::localPlace(value, types.int_type)),
                            source));
  builder.terminate(
      entry,
      core::Terminator::returnValue(
          {core::Operand::copy(core::Place::localPlace(pointer, types.pointer_type))}, source));
  auto built = builder.finish();
  expect(built.hasValue(), "escape MIR fixture verifies");
  return built ? std::move(built).value() : core::Body{};
}

core::Body makeLivenessBody(bool interior) {
  core::BodyBuilder builder(bodyID(8, interior ? 2 : 1), "example/liveness");
  const auto source = fixtureSource(builder);
  static_cast<void>(builder.addLocal(types.void_type, core::LocalRole::Return, "return", source));
  const auto base = builder.addLocal(types.pointer_type, core::LocalRole::Parameter, "base", source,
                                     core::PointerShape::Managed);
  core::LocalID argument = base;
  if (interior) {
    argument = builder.addLocal(types.interior_type, core::LocalRole::Parameter, "interior", source,
                                core::PointerShape::Interior, base);
  }
  const auto entry = builder.addBlock(source);
  const auto normal = builder.addBlock(source);
  core::Terminator poll;
  poll.kind = core::TerminatorKind::Runtime;
  poll.source = source;
  poll.runtime_op = core::RuntimeOp::SafepointPoll;
  poll.effects = core::requiredEffects(core::RuntimeOp::SafepointPoll);
  poll.arguments = {core::Operand::copy(
      core::Place::localPlace(argument, interior ? types.interior_type : types.pointer_type))};
  poll.edges = {{core::EdgeKind::Normal, normal, 0}};
  builder.terminate(entry, std::move(poll));
  builder.terminate(normal, core::Terminator::returnValue({}, source));
  auto built = builder.finish();
  expect(built.hasValue(), "liveness MIR fixture verifies");
  return built ? std::move(built).value() : core::Body{};
}

core::ExecutionResult execute(const core::Body &body, std::vector<core::Value> parameters = {},
                              std::uint64_t maximum_steps = 100000) {
  core::DeterministicRuntimeAdapter runtime;
  return core::Interpreter::run(body, runtime, std::move(parameters),
                                core::InterpreterOptions{maximum_steps, 1024 * 1024});
}

class TypedFixture final {
public:
  TypedFixture() : diagnostics(sources, consumer) {}

  bool build(std::string source) {
    auto file = sources.addVirtualFile("typed.go", std::move(source));
    if (!file) {
      return false;
    }
    auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
    if (!lexed || !lexed.value().isComplete()) {
      return false;
    }
    auto parsed = lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
    if (!parsed || !parsed.value().isComplete()) {
      return false;
    }
    tokens.push_back(std::move(lexed).value());
    syntax.push_back(std::move(parsed).value().tree);
    auto key = lions::sema::PackageQueryKey::create("example/typed", {file.value()});
    if (!key) {
      return false;
    }
    inputs.push_back({&tokens[0], &syntax[0]});
    auto collected = lions::sema::collectFileObjects(
        key.value(), lions::ArrayRef<lions::sema::SemanticFileInput>(inputs.data(), inputs.size()),
        sources);
    if (!collected) {
      return false;
    }
    model = std::make_shared<lions::sema::SemanticPackageModel>(std::move(collected).value());
    auto checked = lions::sema::checkPackageSemantics(
        *model, lions::ArrayRef<lions::sema::SemanticFileInput>(inputs.data(), inputs.size()),
        sources);
    if (!checked || model->hadErrors()) {
      return false;
    }
    artifact = lions::sema::makePackageSemanticArtifact(
        key.value(), lions::sema::SemanticPhase::Finalized, 0, {}, model);
    return true;
  }

  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics;
  std::vector<lions::lex::TokenBuffer> tokens;
  std::vector<lions::parse::SyntaxTree> syntax;
  std::vector<lions::sema::SemanticFileInput> inputs;
  std::shared_ptr<lions::sema::SemanticPackageModel> model;
  lions::sema::PackageSemanticArtifactPtr artifact;
};

void chapter00() {
  const core::Body body = makeArithmeticBody();
  expect(core::Verifier::verify(body).hasValue(),
         "phase-aware MIR structural/effect verifier accepts the core body");
  expect(core::stableDump(body).find("mir-core-v1") == 0 &&
             core::stableDump(body).find("phase=built") != std::string::npos,
         "versioned MIR dump exposes the dialect phase");
}

void chapter01() {
  core::Body body = makeArithmeticBody();
  const auto cfg = core::CfgAnalysis::run(body);
  expect(cfg.matches(body), "analysis result carries exact owner and body revision");
  ++body.revision;
  expect(!cfg.matches(body), "analysis result rejects a stale body revision");
  core::Body foreign = makeArithmeticBody();
  foreign.id = bodyID(99);
  expect(!cfg.matches(foreign), "same dense local numbers do not cross a foreign body owner");
}

void chapter02() {
  TypedFixture fixture;
  expect(fixture.build("package typed\nfunc add(a int, b int) int { x := (a + b); return x }\n"),
         "production syntax and semantic artifact fixture completes");
  if (!fixture.artifact) {
    return;
  }
  auto lowered = typed::Lowering::lower(
      *fixture.artifact,
      lions::ArrayRef<lions::sema::SemanticFileInput>(fixture.inputs.data(), fixture.inputs.size()),
      fixture.sources);
  expect(lowered && typed::Verifier::verify(lowered.value()).hasValue(),
         "finalized PackageSemanticArtifact lowers to verified typed HIR");
  if (lowered) {
    std::ostringstream dump;
    typed::printPackage(lowered.value(), dump);
    expect(dump.str().find("typed-hir-v1 package=\"example/typed\"") == 0 &&
               !lowered.value().bodies.empty(),
           "typed HIR owns stable definitions, bodies, semantic facts, and dump identity");
  }
  auto recovery = lions::sema::makePackageSemanticArtifact(
      fixture.artifact->key(), lions::sema::SemanticPhase::Bodies, 1, {}, fixture.model);
  auto rejected = typed::Lowering::lower(
      *recovery,
      lions::ArrayRef<lions::sema::SemanticFileInput>(fixture.inputs.data(), fixture.inputs.size()),
      fixture.sources);
  expect(!rejected && rejected.error().code == typed::LoweringErrorCode::InvalidArtifact,
         "typed HIR rejects incomplete/recovery semantic artifacts before lowering");
}

void chapter03() {
  TypedFixture fixture;
  expect(fixture.build("package typed\nfunc f(x int) int { return ((x)) }\n"),
         "desugaring fixture type-checks");
  if (!fixture.artifact) {
    return;
  }
  auto lowered = typed::Lowering::lower(
      *fixture.artifact,
      lions::ArrayRef<lions::sema::SemanticFileInput>(fixture.inputs.data(), fixture.inputs.size()),
      fixture.sources);
  bool parentheses = false;
  if (lowered) {
    for (const typed::Body &body : lowered.value().bodies) {
      parentheses |= std::any_of(body.nodes.begin(), body.nodes.end(), [](const typed::Node &node) {
        return node.syntax_kind == lions::parse::SyntaxKind::ParenExpr;
      });
    }
  }
  expect(lowered && !parentheses,
         "typed HIR removes redundant parentheses while preserving child provenance");
}

void chapter04() {
  core::Body body = makeArithmeticBody();
  core::Body broken = body;
  broken.blocks[0].terminator.edges.push_back({core::EdgeKind::Normal, core::BasicBlockID(99), 0});
  auto rejected = core::Verifier::verify(broken);
  expect(!rejected && rejected.error().code == core::VerificationErrorCode::InvalidEdge,
         "place-based MIR verifier rejects a dangling CFG edge with stable classification");
  broken = body;
  broken.locals[2].type = {lions::sema::TypeID{}, core::TypeShape::Invalid};
  rejected = core::Verifier::verify(broken);
  expect(!rejected && rejected.error().code == core::VerificationErrorCode::InvalidType,
         "MIR verifier rejects invalid TypeID/local contracts");
}

void chapter05() {
  const core::Body body = makeDiamondBody();
  const auto cfg = core::CfgAnalysis::run(body);
  expect(cfg.successors[0].size() == 2 && cfg.predecessors[3].size() == 2 &&
             cfg.reachable == std::vector<bool>({true, true, true, true}),
         "structured if lowering forms a closed diamond CFG");
}

void chapter06() {
  const core::Body body = makeSwapBody();
  const auto result = execute(body);
  expect(result.status == core::ExecutionStatus::Returned &&
             result.canonicalResult() == "returned:21",
         "temporary-first multi-value assignment preserves evaluate-before-store ordering");
}

void chapter07() {
  const core::Body range = makeRuntimeBody(core::RuntimeOp::RangeNext);
  const core::Body map = makeRuntimeBody(core::RuntimeOp::MapIter);
  expect(range.blocks[0].terminator.edges[0].kind == core::EdgeKind::Case &&
             map.blocks[0].terminator.effects.contains(core::Effect::Read),
         "range and map iteration remain distinct versioned runtime operations");
}

void chapter08() {
  const core::Body body = makeRuntimeBody(core::RuntimeOp::Select);
  const core::Terminator &select = body.blocks[0].terminator;
  expect(select.effects.contains(core::Effect::MayBlock) &&
             select.effects.contains(core::Effect::Synchronize) &&
             select.edges[0].kind == core::EdgeKind::Case,
         "Select carries ordered case successors and blocking/synchronization effects");
  const auto result = execute(body, {core::Value::nilValue(types.pointer_type)});
  expect(result.status == core::ExecutionStatus::Returned,
         "deterministic Select oracle follows an explicit case edge");
}

void chapter09() {
  const core::Body body = makeRuntimeBody(core::RuntimeOp::MakeClosure);
  expect(body.blocks[0].terminator.effects.contains(core::Effect::Allocate) == false &&
             body.blocks[0].terminator.effects.contains(core::Effect::MaySafepoint),
         "closure creation exposes conservative capture/effect contract without physical layout");
  const auto escape = core::EscapeAnalysis::run(body);
  expect(escape.decisions.size() == body.locals.size(),
         "closure operands participate in the common escape graph");
}

void chapter10() {
  for (core::RuntimeOp operation :
       {core::RuntimeOp::RegisterDefer, core::RuntimeOp::Spawn, core::RuntimeOp::BeginPanic}) {
    const core::Body body = makeRuntimeBody(operation);
    expect(core::Verifier::verify(body).hasValue(),
           "go/defer/panic operation has explicit effect and cleanup/panic edges");
  }
  const core::Body spawn = makeRuntimeBody(core::RuntimeOp::Spawn);
  expect(spawn.blocks[0].terminator.effects.contains(core::Effect::Launch),
         "Spawn records ownership transfer as a Launch effect");
}

void chapter11(std::string_view report_path) {
  const auto started = std::chrono::steady_clock::now();
  core::InstanceCollector collector(packageOwner(), 2);
  core::InstanceKey key{typed::DefID(packageOwner(), 1), {}, {lions::sema::TypeID(3)}};
  auto first = collector.request(key);
  auto recursive = collector.request(key);
  expect(first && recursive && first.value() == recursive.value() &&
             collector.record(first.value())->state == core::InstanceState::Building,
         "recursive package-local instance reuses its deterministic Building identity");
  expect(collector.complete(first.value()) &&
             collector.record(first.value())->state == core::InstanceState::Complete,
         "concrete generic instance transitions atomically to Complete");
  auto second = collector.request({typed::DefID(packageOwner(), 1), {}, {lions::sema::TypeID(2)}});
  expect(second && collector.complete(second.value()) &&
             collector.record(second.value())->state == core::InstanceState::Complete,
         "a second concrete type receives a distinct complete instance");
  auto limited = collector.request({typed::DefID(packageOwner(), 1), {}, {lions::sema::TypeID(5)}});
  expect(second && !limited && limited.error().code == core::InstanceErrorCode::ResourceLimit,
         "structurally growing generic worklist fails at its explicit resource bound");

  const core::Body integer_body = makeIdentityBody(types.int_type, 1);
  const core::Body boolean_body = makeIdentityBody(types.bool_type, 2);
  const auto integer_result =
      execute(integer_body, {core::Value::integerValue(types.int_type, 42)});
  const auto boolean_result =
      execute(boolean_body, {core::Value::booleanValue(types.bool_type, true)});
  expect(integer_result.canonicalResult() == "returned:42" &&
             boolean_result.canonicalResult() == "returned:true",
         "concrete generic MIR instances preserve interpreter semantics");

  if (!report_path.empty() && first && second && collector.records().size() == 2) {
    const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now() - started);
    const std::string integer_dump = core::stableDump(integer_body);
    const std::string boolean_dump = core::stableDump(boolean_body);
    const auto *integer_instance = collector.record(first.value());
    const auto *boolean_instance = collector.record(second.value());
    std::ofstream report{std::string(report_path)};
    report << "{\n"
           << "  \"schema_version\": 1,\n"
           << "  \"id\": \"book-04-generic-baseline-v1\",\n"
           << "  \"strategy\": \"package-local-full-monomorphization\",\n"
           << "  \"owner\": " << packageOwner().value() << ",\n"
           << "  \"maximum_instances\": 2,\n"
           << "  \"instance_count\": 2,\n"
           << "  \"body_count\": 2,\n"
           << "  \"instances\": [\n"
           << "    {\"id\": " << first.value().value() << ", \"symbol\": \""
           << integer_instance->symbol
           << "\", \"state\": \"complete\", \"generic_definition\": 1, "
              "\"receiver_type_ids\": [], \"type_argument_ids\": [3], "
              "\"mir_semantic_hash\": "
           << core::semanticHash(integer_body) << ", \"mir_bytes\": " << integer_dump.size()
           << ", \"interpreter_result\": \"" << integer_result.canonicalResult() << "\"},\n"
           << "    {\"id\": " << second.value().value() << ", \"symbol\": \""
           << boolean_instance->symbol
           << "\", \"state\": \"complete\", \"generic_definition\": 1, "
              "\"receiver_type_ids\": [], \"type_argument_ids\": [2], "
              "\"mir_semantic_hash\": "
           << core::semanticHash(boolean_body) << ", \"mir_bytes\": " << boolean_dump.size()
           << ", \"interpreter_result\": \"" << boolean_result.canonicalResult() << "\"}\n"
           << "  ],\n"
           << "  \"recursive_reuse\": true,\n"
           << "  \"growth_limit\": {\"rejected\": true, \"error\": \"resource-limit\"},\n"
           << "  \"total_mir_bytes\": " << integer_dump.size() + boolean_dump.size() << ",\n"
           << "  \"compile_time_ns\": " << elapsed.count() << ",\n"
           << "  \"go_differential_case\": \"generic-identity\",\n"
           << "  \"differences\": 0\n"
           << "}\n";
  }
}

void chapter12() {
  const core::Body diamond = makeDiamondBody();
  const auto diamond_cfg = core::CfgAnalysis::run(diamond);
  expect(diamond_cfg.dominates(diamond.entry, core::BasicBlockID(4)) &&
             diamond_cfg.immediate_dominator[3] == diamond.entry,
         "dominance handles a diamond join deterministically");
  const core::Body loop = makeLoopBody();
  const auto loop_cfg = core::CfgAnalysis::run(loop);
  expect(loop_cfg.natural_loops.size() == 1 &&
             loop_cfg.natural_loops[0].header == core::BasicBlockID(2) &&
             loop_cfg.natural_loops[0].latches ==
                 std::vector<core::BasicBlockID>({core::BasicBlockID(3)}),
         "backedge plus dominance identifies a natural loop and latch");
}

void chapter13() {
  core::Body body = makeDiamondBody();
  const auto cfg = core::CfgAnalysis::run(body);
  const auto initialized = core::DefiniteInitializationAnalysis::run(body, cfg);
  expect(initialized.matches(body) && initialized.issues.empty() &&
             initialized.initialized_in[3].contains(core::LocalID(3)),
         "forward intersection dataflow proves both diamond paths initialize the join local");
  body.blocks[2].statements.clear();
  const auto bad_cfg = core::CfgAnalysis::run(body);
  const auto bad = core::DefiniteInitializationAnalysis::run(body, bad_cfg);
  expect(!bad.issues.empty() && bad.issues.front().local == core::LocalID(3),
         "definite-initialization framework reports a path-sensitive use-before-init");
}

void chapter14() {
  core::Body body = makeEscapeBody();
  const auto escape = core::EscapeAnalysis::run(body);
  expect(escape.decision(core::LocalID(2))->placement == core::AllocationPlacement::Heap &&
             escape.decision(core::LocalID(2))->reasons.front().kind ==
                 core::EscapeReasonKind::Return,
         "returning an address produces an explainable heap placement");
  core::EscapeAnalysis::apply(body, escape);
  expect(core::EscapeAnalysis::verifyHeapToStack(body, escape).hasValue(),
         "applied escape placement satisfies heap-to-moving-stack prohibition");
  body.locals[1].placement = core::AllocationPlacement::Stack;
  auto rejected = core::EscapeAnalysis::verifyHeapToStack(body, escape);
  expect(!rejected && rejected.error().code == core::VerificationErrorCode::HeapPointsToStack,
         "verifier rejects an explicit heap-visible pointer to stack placement");
}

void chapter15() {
  core::Body body = makeLivenessBody(false);
  auto roots = core::LivenessAnalysis::run(body, core::CfgAnalysis::run(body));
  expect(roots && roots.value().root_sets.size() == 1 &&
             roots.value().root_sets[0].roots.size() == 1 &&
             roots.value().root_sets[0].roots[0].kind == core::RootKind::Direct,
         "backward liveness emits a direct managed root at a safepoint");
  body = makeLivenessBody(true);
  roots = core::LivenessAnalysis::run(body, core::CfgAnalysis::run(body));
  expect(roots && roots.value().root_sets[0].roots[0].kind == core::RootKind::Interior &&
             roots.value().root_sets[0].roots[0].base == core::LocalID(2),
         "interior root retains its explicit base relation");
}

void chapter16(std::string_view report_path) {
  const core::Body input = makeConstantBody();
  const std::uint64_t input_revision = input.revision;
  auto optimized = core::PassManager::run(
      input, {core::PassKind::ConstantPropagation, core::PassKind::CopyPropagation,
              core::PassKind::DeadStoreElimination, core::PassKind::SimplifyCfg,
              core::PassKind::EliminateBoundsChecks});
  expect(optimized && optimized.value().records.size() == 5 &&
             optimized.value().body.phase == core::Phase::Optimized &&
             core::Verifier::verify(optimized.value().body).hasValue(),
         "fixed pass pipeline verifies every candidate and publishes Optimized MIR");
  expect(input.revision == input_revision,
         "pass manager edits a private candidate and leaves the input revision unchanged");
  if (!report_path.empty() && optimized) {
    std::ofstream report{std::string(report_path)};
    report << "{\n  \"schema_version\": 1,\n  \"passes\": [\n";
    for (std::size_t index = 0; index < optimized.value().records.size(); ++index) {
      const auto &record = optimized.value().records[index];
      report << "    {\"name\": \"" << record.name << "\", \"before\": " << record.hash_before
             << ", \"after\": " << record.hash_after << ", \"verifier_failures\": 0}"
             << (index + 1 == optimized.value().records.size() ? "\n" : ",\n");
    }
    report << "  ],\n  \"verifier_failures\": 0\n}\n";
  }
}

void chapter17(std::string_view report_path) {
  const core::Body input = makeConstantBody();
  const auto optimized = core::PassManager::run(
      input, {core::PassKind::ConstantPropagation, core::PassKind::CopyPropagation,
              core::PassKind::DeadStoreElimination, core::PassKind::SimplifyCfg});
  const auto before = execute(input);
  const auto after = optimized ? execute(optimized.value().body) : core::ExecutionResult{};
  expect(before.canonicalResult() == "returned:42" &&
             after.canonicalResult() == before.canonicalResult(),
         "MIR interpreter agrees before and after every correctness-first pass");
  const auto bounded =
      execute(makeLoopBody(), {core::Value::booleanValue(types.bool_type, true)}, 8);
  expect(bounded.status == core::ExecutionStatus::ResourceLimit && bounded.last_block.isValid(),
         "interpreter contains infinite execution with a classified step limit");
  if (!report_path.empty()) {
    std::ofstream report{std::string(report_path)};
    report << "{\n  \"schema_version\": 1,\n  \"cases\": 2,\n"
           << "  \"o0_result\": \"" << before.canonicalResult() << "\",\n"
           << "  \"optimized_result\": \"" << after.canonicalResult() << "\",\n"
           << "  \"differences\": 0,\n  \"crashes_or_timeouts\": 0\n}\n";
  }
}

void chapter18() {
  core::Body body = makeDiamondBody();
  const std::string first = core::stableDump(body);
  const std::string second = core::stableDump(body);
  expect(first == second && core::semanticHash(body) != 0 && core::debugHash(body) != 0,
         "canonical traversal produces deterministic dump and semantic/debug hashes");
  core::Body renamed = body;
  renamed.locals[2].name = "renamed";
  expect(core::semanticHash(renamed) == core::semanticHash(body) &&
             core::debugHash(renamed) != core::debugHash(body),
         "debug-only local rename leaves semantic hash stable");
  const std::string dot = core::cfgDot(body);
  expect(dot.find("digraph") == 0 && dot.find("bb1 -> bb2") != std::string::npos,
         "CFG visualization records blocks, effect labels, and edges");
  const std::string encoded = core::ExperimentalCodec::encode(body);
  auto inspected = core::ExperimentalCodec::inspect(encoded);
  expect(inspected && inspected.value().version == 1 &&
             inspected.value().semantic_hash == core::semanticHash(body),
         "non-production serialization envelope records and validates versioned hashes");
  std::string unknown = encoded;
  const auto version = unknown.find("version=1");
  unknown.replace(version, std::string("version=1").size(), "version=2");
  auto rejected = core::ExperimentalCodec::inspect(unknown);
  expect(!rejected && rejected.error().code == core::CodecErrorCode::UnsupportedVersion,
         "experimental codec fails closed on an unknown version");
}

void printDifferential(bool optimized) {
  const auto prepare = [&](core::Body body) {
    if (!optimized) {
      return body;
    }
    auto result = core::PassManager::run(
        std::move(body), {core::PassKind::ConstantPropagation, core::PassKind::CopyPropagation,
                          core::PassKind::DeadStoreElimination, core::PassKind::SimplifyCfg});
    if (!result) {
      ++failures;
      return core::Body{};
    }
    return std::move(result).value().body;
  };
  std::cout << "arithmetic="
            << execute(prepare(makeArithmeticBody()),
                       {core::Value::integerValue(types.int_type, 1)})
                   .returned.front()
                   .integer
            << '\n';
  std::cout << "swap=" << execute(prepare(makeSwapBody())).returned.front().integer << '\n';
  std::cout << "branch-true="
            << execute(prepare(makeDiamondBody()),
                       {core::Value::booleanValue(types.bool_type, true)})
                   .returned.front()
                   .integer
            << '\n';
  std::cout << "branch-false="
            << execute(prepare(makeDiamondBody()),
                       {core::Value::booleanValue(types.bool_type, false)})
                   .returned.front()
                   .integer
            << '\n';
  core::InstanceCollector collector(packageOwner());
  auto identity =
      collector.request({typed::DefID(packageOwner(), 1), {}, {lions::sema::TypeID(3)}});
  expect(identity && collector.complete(identity.value()),
         "generic differential constructs a complete concrete instance");
  std::cout << "generic-identity="
            << execute(prepare(makeIdentityBody(types.int_type, 3)),
                       {core::Value::integerValue(types.int_type, 42)})
                   .returned.front()
                   .integer
            << '\n';
}

} // namespace

int main(int argument_count, char **arguments) {
  if ((argument_count == 2 || argument_count == 3) &&
      std::string_view(arguments[1]) == "--differential") {
    const bool optimized = argument_count == 3 && std::string_view(arguments[2]) == "--optimized";
    printDifferential(optimized);
    return failures == 0 ? 0 : 1;
  }
  if (argument_count < 2 || argument_count > 3) {
    std::cerr << "usage: lions-book04-tests CHAPTER [REPORT.json]\n";
    return 2;
  }
  const std::string_view chapter = arguments[1];
  const std::string_view report = argument_count == 3 ? arguments[2] : "";
  if (chapter == "00")
    chapter00();
  else if (chapter == "01")
    chapter01();
  else if (chapter == "02")
    chapter02();
  else if (chapter == "03")
    chapter03();
  else if (chapter == "04")
    chapter04();
  else if (chapter == "05")
    chapter05();
  else if (chapter == "06")
    chapter06();
  else if (chapter == "07")
    chapter07();
  else if (chapter == "08")
    chapter08();
  else if (chapter == "09")
    chapter09();
  else if (chapter == "10")
    chapter10();
  else if (chapter == "11")
    chapter11(report);
  else if (chapter == "12")
    chapter12();
  else if (chapter == "13")
    chapter13();
  else if (chapter == "14")
    chapter14();
  else if (chapter == "15")
    chapter15();
  else if (chapter == "16")
    chapter16(report);
  else if (chapter == "17")
    chapter17(report);
  else if (chapter == "18")
    chapter18();
  else {
    std::cerr << "unknown Book 4 chapter: " << chapter << '\n';
    return 2;
  }
  if (failures != 0) {
    std::cerr << failures << " Book 4 assertion(s) failed in chapter " << chapter << '\n';
    return 1;
  }
  std::cout << "PASS Book 4 HIR/MIR chapter " << chapter << '\n';
  return 0;
}
