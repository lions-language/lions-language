// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/ProductionBackend.h"
#include "lions/MIR/Core.h"

#include <cstdio>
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

const core::TypeRef bool_type{lions::sema::TypeID(2), core::TypeShape::Bool};
const core::TypeRef int_type{lions::sema::TypeID(3), core::TypeShape::Int};

core::TypeRef statusType() {
  core::TypeRef result{lions::sema::TypeID(4), core::TypeShape::Int};
  result.integer_bits = 32;
  return result;
}

core::TypeRef chosenType() {
  core::TypeRef result{lions::sema::TypeID(5), core::TypeShape::Int};
  result.integer_signed = false;
  return result;
}

core::TypeRef channelType() {
  core::TypeRef result{lions::sema::TypeID(6), core::TypeShape::Pointer};
  result.element_id = int_type.id;
  result.element_shape = core::TypeShape::Int;
  result.element_integer_bits = int_type.integer_bits;
  result.element_integer_signed = int_type.integer_signed;
  return result;
}

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

typed::BodyID bodyID(std::uint32_t definition) {
  constexpr std::uint64_t owner = 0x424f4f4b3130534cULL;
  return typed::BodyID(typed::DefID(typed::PackageOwner(owner), definition), 1);
}

core::Terminator returnInteger(std::int64_t value, core::SourceInfoID source) {
  return core::Terminator::returnValue(
      {core::Operand::fromConstant(core::Constant::integerValue(int_type, value))}, source);
}

core::Body makeReceiveSelect(std::uint32_t definition, std::string stable_name,
                             bool has_default) {
  core::BodyBuilder builder(bodyID(definition), std::move(stable_name));
  const auto source = builder.addSource({}, core::SourceOrigin::Synthetic,
                                        "Book 10 typed Select MIR fixture");
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const core::TypeRef channel_type = channelType();
  const auto first = builder.addLocal(channel_type, core::LocalRole::Parameter, "first", source,
                                      core::PointerShape::Managed);
  const auto second = builder.addLocal(channel_type, core::LocalRole::Parameter, "second", source,
                                       core::PointerShape::Managed);
  const auto first_value =
      builder.addLocal(int_type, core::LocalRole::Temporary, "first.value", source);
  const auto second_value =
      builder.addLocal(int_type, core::LocalRole::Temporary, "second.value", source);
  const auto first_ok =
      builder.addLocal(bool_type, core::LocalRole::Temporary, "first.ok", source);
  const auto second_ok =
      builder.addLocal(bool_type, core::LocalRole::Temporary, "second.ok", source);
  const auto chosen =
      builder.addLocal(chosenType(), core::LocalRole::RuntimeState, "chosen", source);
  const auto status =
      builder.addLocal(statusType(), core::LocalRole::RuntimeState, "status", source);

  const auto entry = builder.addBlock(source);
  const auto first_case = builder.addBlock(source);
  const auto second_case = builder.addBlock(source);
  const auto default_case = has_default ? builder.addBlock(source) : core::BasicBlockID{};
  const auto panic_case = builder.addBlock(source);
  builder.setEntry(entry);

  core::Terminator select;
  select.kind = core::TerminatorKind::Runtime;
  select.source = source;
  select.runtime_op = core::RuntimeOp::ChannelSelect;
  select.runtime_version = 1;
  select.effects = core::requiredEffects(select.runtime_op);
  select.destinations = {core::Place::localPlace(chosen, chosenType()),
                         core::Place::localPlace(status, statusType())};
  select.select_cases = {
      {core::SelectCaseOperation::Receive,
       core::Operand::copy(core::Place::localPlace(first, channel_type)), {},
       core::Place::localPlace(first_value, int_type),
       core::Place::localPlace(first_ok, bool_type)},
      {core::SelectCaseOperation::Receive,
       core::Operand::copy(core::Place::localPlace(second, channel_type)), {},
       core::Place::localPlace(second_value, int_type),
       core::Place::localPlace(second_ok, bool_type)},
  };
  select.select_has_default = has_default;
  select.edges = {{core::EdgeKind::Case, first_case, 0},
                  {core::EdgeKind::Case, second_case, 1}};
  if (has_default)
    select.edges.push_back({core::EdgeKind::Default, default_case, 0});
  select.edges.push_back({core::EdgeKind::Panic, panic_case, 0});
  builder.terminate(entry, std::move(select));
  builder.terminate(first_case,
                    core::Terminator::returnValue(
                        {core::Operand::copy(core::Place::localPlace(first_value, int_type))},
                        source));
  builder.terminate(second_case,
                    core::Terminator::returnValue(
                        {core::Operand::copy(core::Place::localPlace(second_value, int_type))},
                        source));
  if (has_default)
    builder.terminate(default_case, returnInteger(-1, source));
  builder.terminate(panic_case, returnInteger(-2, source));

  auto result = builder.finish();
  expect(result.hasValue(), "typed receive Select MIR verifies");
  if (!result) {
    std::cerr << result.error().message << '\n';
    return {};
  }
  return std::move(result).value();
}

core::Body makeEmptySelect() {
  core::BodyBuilder builder(bodyID(3), "book10/select-mir.Empty");
  const auto source = builder.addSource({}, core::SourceOrigin::Synthetic,
                                        "Book 10 empty Select MIR fixture");
  static_cast<void>(builder.addLocal(int_type, core::LocalRole::Return, "result", source));
  const auto chosen =
      builder.addLocal(chosenType(), core::LocalRole::RuntimeState, "chosen", source);
  const auto status =
      builder.addLocal(statusType(), core::LocalRole::RuntimeState, "status", source);
  const auto entry = builder.addBlock(source);
  const auto panic_case = builder.addBlock(source);
  builder.setEntry(entry);
  core::Terminator select;
  select.kind = core::TerminatorKind::Runtime;
  select.source = source;
  select.runtime_op = core::RuntimeOp::ChannelSelect;
  select.runtime_version = 1;
  select.effects = core::requiredEffects(select.runtime_op);
  select.destinations = {core::Place::localPlace(chosen, chosenType()),
                         core::Place::localPlace(status, statusType())};
  select.edges = {{core::EdgeKind::Panic, panic_case, 0}};
  builder.terminate(entry, std::move(select));
  builder.terminate(panic_case, returnInteger(-2, source));
  auto result = builder.finish();
  expect(result.hasValue(), "empty Select MIR verifies as a permanent blocking operation");
  if (!result) {
    std::cerr << result.error().message << '\n';
    return {};
  }
  return std::move(result).value();
}

template <typename Mutation>
void expectRejected(const core::Body &body, Mutation mutation, std::string_view message) {
  core::Body changed = body;
  mutation(changed.blocks.front().terminator);
  expect(!core::Verifier::verify(changed), message);
}

void checkMutations(const core::Body &blocking, const core::Body &with_default) {
  expectRejected(blocking, [](core::Terminator &value) { value.runtime_op = core::RuntimeOp::Select; },
                 "typed metadata cannot reinterpret frozen Select Operation ABI v0");
  expectRejected(blocking, [](core::Terminator &value) { value.runtime_version = 2; },
                 "unknown ChannelSelect runtime version is rejected");
  expectRejected(blocking, [](core::Terminator &value) { value.destinations.pop_back(); },
                 "missing Select status destination is rejected");
  expectRejected(blocking,
                 [](core::Terminator &value) { value.destinations.front().type = statusType(); },
                 "non-uintptr Select chosen destination is rejected");
  expectRejected(blocking,
                 [](core::Terminator &value) {
                   value.edges.erase(value.edges.begin() + 1);
                 },
                 "missing Select case successor is rejected");
  expectRejected(blocking,
                 [](core::Terminator &value) {
                   value.edges.back().case_index = 7;
                   value.edges.back().kind = core::EdgeKind::Case;
                 },
                 "out-of-range Select case successor is rejected");
  expectRejected(blocking,
                 [](core::Terminator &value) {
                   value.select_cases.front().channel.type =
                       core::TypeRef{lions::sema::TypeID(7), core::TypeShape::Pointer};
                 },
                 "untyped channel shell is rejected");
  expectRejected(blocking,
                 [](core::Terminator &value) {
                   auto &first = value.select_cases.front();
                   first.operation = core::SelectCaseOperation::Send;
                   first.send_value = core::Operand::fromConstant(
                       core::Constant::integerValue(int_type, 1));
                   first.receive_value = {};
                   first.receive_ok = {};
                 },
                 "constant send storage is rejected until materialized by lowering");
  expectRejected(blocking,
                 [](core::Terminator &value) {
                   value.select_cases.front().receive_value.type = bool_type;
                 },
                 "receive value type mismatch is rejected");
  expectRejected(blocking,
                 [](core::Terminator &value) {
                   value.select_cases.front().receive_ok =
                       value.select_cases.front().receive_value;
                 },
                 "receive comma-ok type mismatch is rejected");
  expectRejected(with_default,
                 [](core::Terminator &value) { value.select_has_default = false; },
                 "unowned default successor is rejected");
  expectRejected(blocking,
                 [](core::Terminator &value) { value.select_has_default = true; },
                 "missing declared default successor is rejected");
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: book10-select-mir-test <artifact-directory>\n";
    return 2;
  }
  const std::string object = std::string(argv[1]) + "/book10-select-mir.o";
  static_cast<void>(std::remove(object.c_str()));

  std::vector<core::Body> bodies;
  bodies.push_back(makeReceiveSelect(1, "book10/select-mir.Blocking", false));
  bodies.push_back(makeReceiveSelect(2, "book10/select-mir.Default", true));
  bodies.push_back(makeEmptySelect());
  checkMutations(bodies[0], bodies[1]);

  const std::string blocking_dump = core::stableDump(bodies[0]);
  const std::string default_dump = core::stableDump(bodies[1]);
  const std::string empty_dump = core::stableDump(bodies[2]);
  expect(blocking_dump.find("Runtime ChannelSelect.v1") != std::string::npos &&
             blocking_dump.find("typed-cases=2 default=0") != std::string::npos &&
             default_dump.find("typed-cases=2 default=1") != std::string::npos &&
             empty_dump.find("typed-cases=0 default=0") != std::string::npos,
         "stable MIR dump preserves typed case count, default, and empty-select identity");

  production::BackendOptions options;
  options.target_triple = "x86_64-unknown-linux-gnu";
  options.optimization = production::BackendOptimization::O2;
  options.emit_debug_info = false;
  auto generated = production::ProductionBackend::generate(
      lions::ArrayRef<core::Body>(bodies.data(), bodies.size()), options);
  expect(generated.hasValue(), "typed Select MIR lowers to a production LLVM module");
  if (generated) {
    expect(generated.value().optimize().hasValue() && generated.value().verify().hasValue(),
           "optimized typed Select module remains verifier-clean");
    std::ostringstream llvm;
    generated.value().printLLVM(llvm);
    const std::string text = llvm.str();
    expect(text.find("lions.rt.v2.channel_select") != std::string::npos &&
               text.find("lions.rt.v0.select") == std::string::npos &&
               text.find("channel.select.frame.v1") == std::string::npos &&
               text.find("channel.select.dispatch") != std::string::npos,
           "LLVM uses direct Select ABI v2 and explicit chosen/status dispatch");
    expect(generated.value().emitObject(object).hasValue(),
           "typed Select producer emits an ELF object");
  } else {
    std::cerr << generated.error().message << '\n';
  }
  std::ifstream published(object, std::ios::binary);
  expect(published.good(), "typed Select object publication is visible");

  for (const core::Body &body : bodies)
    std::cout << "BODY " << body.stable_name << '\n';
  if (failures != 0)
    return 1;
  std::cout << "PRODUCED Book 10 typed Select MIR fixture: bodies=3, mutations=12, "
               "blocking/default/empty CFG exact\n";
  return 0;
}
