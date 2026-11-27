// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/CompilationSession.h"
#include "lions/Frontend/CompilerInvocation.h"
#include "lions/Frontend/FrontendAction.h"
#include "lions/Frontend/QueryContext.h"

#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using lions::RecordingDiagnosticConsumer;
using lions::frontend::CompilationSession;
using lions::frontend::CompilerInvocation;
using lions::frontend::CompilerInvocationFactory;
using lions::frontend::CompilerInvocationOptions;
using lions::frontend::FrontendAction;
using lions::frontend::FrontendError;
using lions::frontend::FrontendErrorCode;
using lions::frontend::FrontendResult;
using lions::frontend::OptimizationLevel;
using lions::frontend::QueryContext;
using lions::frontend::QueryError;
using lions::frontend::QueryErrorCode;
using lions::frontend::QueryProvider;
using lions::frontend::QueryResult;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

struct DoubleQuery final {
  using Key = int;
  using Value = int;

  static constexpr std::string_view name() noexcept { return "test.double"; }
  static std::string describeKey(const Key &key) { return std::to_string(key); }
};

struct DoubleNameCollisionQuery final {
  using Key = int;
  using Value = std::string;

  static constexpr std::string_view name() noexcept { return "test.double"; }
  static std::string describeKey(const Key &key) { return std::to_string(key); }
};

struct MissingQuery final {
  using Key = std::string;
  using Value = int;

  static constexpr std::string_view name() noexcept { return "test.missing"; }
  static std::string describeKey(const Key &key) { return key; }
};

struct EmptyNameQuery final {
  using Key = int;
  using Value = int;

  static constexpr std::string_view name() noexcept { return {}; }
  static std::string describeKey(const Key &key) { return std::to_string(key); }
};

struct CountdownQuery final {
  using Key = int;
  using Value = int;

  static constexpr std::string_view name() noexcept { return "test.countdown"; }
  static std::string describeKey(const Key &key) { return std::to_string(key); }
};

struct CycleAQuery final {
  using Key = int;
  using Value = int;

  static constexpr std::string_view name() noexcept { return "test.cycle-a"; }
  static std::string describeKey(const Key &key) { return std::to_string(key); }
};

struct CycleBQuery final {
  using Key = int;
  using Value = int;

  static constexpr std::string_view name() noexcept { return "test.cycle-b"; }
  static std::string describeKey(const Key &key) { return std::to_string(key); }
};

void testQueryRegistryAndNoCache() {
  QueryContext context;
  int calls = 0;
  auto registration =
      context.registerProvider<DoubleQuery>([&calls](QueryContext &, const int &key) {
        ++calls;
        return QueryResult<int>::success(key * 2);
      });
  expect(registration.hasValue(), "first provider registration succeeds");
  expect(context.providerCount() == 1, "provider registry owns one provider");

  auto first = context.get<DoubleQuery>(21);
  auto second = context.get<DoubleQuery>(21);
  expect(first.hasValue() && first.value() == 42, "provider computes the typed query value");
  expect(second.hasValue() && second.value() == 42, "repeated query still computes a value");
  expect(calls == 2, "the non-caching QueryContext recomputes results");

  auto duplicate = context.registerProvider<DoubleQuery>(
      [](QueryContext &, const int &key) { return QueryResult<int>::success(key); });
  expect(!duplicate && duplicate.error().code == QueryErrorCode::DuplicateProvider,
         "duplicate provider registration is rejected");

  auto collision = context.registerProvider<DoubleNameCollisionQuery>(
      [](QueryContext &, const int &) { return QueryResult<std::string>::success("collision"); });
  expect(!collision && collision.error().code == QueryErrorCode::QueryIdentityConflict,
         "one stable query name cannot identify two C++ query types");

  auto missing = context.get<MissingQuery>(std::string("main.go"));
  expect(!missing && missing.error().code == QueryErrorCode::ProviderNotFound &&
             missing.error().query_name == "test.missing",
         "missing provider has structured query identity");

  QueryContext empty_provider_context;
  QueryProvider<DoubleQuery> empty_provider;
  auto empty_registration = empty_provider_context.registerProvider<DoubleQuery>(empty_provider);
  expect(!empty_registration && empty_registration.error().code == QueryErrorCode::EmptyProvider,
         "empty std::function provider is rejected at registration");

  QueryContext empty_name_context;
  auto empty_name_registration = empty_name_context.registerProvider<EmptyNameQuery>(
      [](QueryContext &, const int &key) { return QueryResult<int>::success(key); });
  auto empty_name_query = empty_name_context.get<EmptyNameQuery>(1);
  expect(!empty_name_registration && !empty_name_query &&
             empty_name_registration.error().code == QueryErrorCode::EmptyQueryName &&
             empty_name_query.error().code == QueryErrorCode::EmptyQueryName,
         "register and get consistently reject an empty query identity");
}

void testKeySensitiveRecursionAndCycle() {
  QueryContext countdown_context;
  auto countdown_registration = countdown_context.registerProvider<CountdownQuery>(
      [](QueryContext &context, const int &key) -> QueryResult<int> {
        if (key == 0) {
          return QueryResult<int>::success(0);
        }
        auto previous = context.get<CountdownQuery>(key - 1);
        if (!previous) {
          return QueryResult<int>::failure(previous.error());
        }
        return QueryResult<int>::success(previous.value() + 1);
      });
  expect(countdown_registration.hasValue(), "recursive provider registration succeeds");
  auto countdown = countdown_context.get<CountdownQuery>(4);
  expect(countdown.hasValue() && countdown.value() == 4,
         "same query with distinct keys is not a false cycle");
  expect(countdown_context.activeQueryCount() == 0,
         "successful recursion leaves no active query frames");

  QueryContext cycle_context;
  auto a_registration = cycle_context.registerProvider<CycleAQuery>(
      [](QueryContext &context, const int &key) { return context.get<CycleBQuery>(key); });
  auto b_registration = cycle_context.registerProvider<CycleBQuery>(
      [](QueryContext &context, const int &key) { return context.get<CycleAQuery>(key); });
  expect(a_registration.hasValue() && b_registration.hasValue(),
         "cycle fixture providers register successfully");

  auto cycle = cycle_context.get<CycleAQuery>(7);
  expect(!cycle && cycle.error().code == QueryErrorCode::CycleDetected,
         "a repeated query/key pair is diagnosed as a cycle");
  expect(!cycle && cycle.error().cycle.size() == 3, "cycle diagnostic closes the A-B-A chain");
  expect(!cycle && cycle.error().message == "query cycle detected: test.cycle-a(7) -> "
                                            "test.cycle-b(7) -> test.cycle-a(7)",
         "cycle diagnostic is deterministic and names every frame");
  expect(cycle_context.activeQueryCount() == 0, "failed nested queries unwind every active frame");
}

class RecordingFailureAction final : public FrontendAction {
public:
  explicit RecordingFailureAction(std::vector<std::string> &events) : events_(events) {}

  std::string_view name() const noexcept override { return "recording"; }

  FrontendResult begin(CompilationSession &) override {
    events_.emplace_back("begin");
    return lions::frontend::frontendSuccess();
  }

  FrontendResult execute(CompilationSession &) override {
    events_.emplace_back("execute");
    return FrontendResult::failure(
        FrontendError{FrontendErrorCode::ActionFailure, "expected failure"});
  }

  FrontendResult end(CompilationSession &) override {
    events_.emplace_back("end");
    return lions::frontend::frontendSuccess();
  }

private:
  std::vector<std::string> &events_;
};

void testImmutableInvocationAndActionLifetime() {
  static_assert(!std::is_copy_assignable_v<CompilerInvocation>);
  static_assert(!std::is_move_assignable_v<CompilerInvocation>);

  CompilerInvocationOptions options;
  options.inputs = {"main.go", "support.go"};
  options.output = "main.o";
  options.target_triple = "x86_64-unknown-linux-gnu";
  options.optimization = OptimizationLevel::O3;
  options.dumps = lions::frontend::dumpMaskFor(lions::frontend::DumpKind::MIR);

  auto invocation_result = CompilerInvocationFactory::create(options);
  expect(invocation_result.hasValue(), "valid options create an immutable compiler invocation");
  if (!invocation_result) {
    return;
  }
  CompilerInvocation invocation(std::move(invocation_result).value());
  options.inputs[0] = "mutated.go";
  options.target_triple = "invalid-after-freeze";
  expect(invocation.inputs().front() == "main.go",
         "invocation owns a frozen copy of input configuration");
  expect(invocation.target().triple() == "x86_64-unknown-linux-gnu",
         "later builder mutation cannot change target configuration");
  expect(invocation.optimization() == OptimizationLevel::O3,
         "optimization level survives invocation construction");

  RecordingDiagnosticConsumer diagnostic_consumer;
  CompilationSession session(std::move(invocation), diagnostic_consumer);
  expect(session.sources().fileCount() == 0,
         "each compilation session starts with an empty source table");
  expect(session.queries().providerCount() == 0,
         "each compilation session starts with its own provider registry");
  auto virtual_source = session.sources().addVirtualFile("session.go", "package session\n");
  expect(virtual_source.hasValue() && session.sources().fileCount() == 1,
         "the session owns source buffers for its full lifetime");
  std::vector<std::string> events;
  RecordingFailureAction action(events);
  auto result = session.executeAction(action);
  expect(!result && result.error().message == "expected failure",
         "execute failure remains the primary action result");
  expect(events == std::vector<std::string>({"begin", "execute", "end"}),
         "end runs after a failed execute to close action lifetime");

  auto session_registration = session.queries().registerProvider<DoubleQuery>(
      [](QueryContext &, const int &key) { return QueryResult<int>::success(key * 2); });
  expect(session_registration.hasValue(), "a session can own a provider after action execution");

  options.inputs = {"second.go"};
  options.output = "second.o";
  options.target_triple = "x86_64-unknown-linux-gnu";
  auto second_invocation = CompilerInvocationFactory::create(options);
  expect(second_invocation.hasValue(), "second invocation is independently valid");
  if (second_invocation) {
    RecordingDiagnosticConsumer second_diagnostic_consumer;
    CompilationSession second_session(std::move(second_invocation).value(),
                                      second_diagnostic_consumer);
    expect(session.queries().providerCount() == 1 && second_session.queries().providerCount() == 0,
           "provider registries are isolated between compilation sessions");
    expect(session.sources().fileCount() == 1 && second_session.sources().fileCount() == 0,
           "source tables are isolated between compilation sessions");
  }

  CompilerInvocationOptions invalid_options;
  auto invalid_invocation = CompilerInvocationFactory::create(std::move(invalid_options));
  expect(!invalid_invocation &&
             invalid_invocation.error().code == lions::frontend::InvocationErrorCode::MissingInput,
         "the frontend factory rejects invalid options even without Driver");

  CompilerInvocationOptions invalid_enum_options;
  invalid_enum_options.action = static_cast<lions::frontend::FrontendActionKind>(255);
  invalid_enum_options.inputs = {"main.go"};
  invalid_enum_options.output = "main.o";
  auto invalid_enum_invocation = CompilerInvocationFactory::create(std::move(invalid_enum_options));
  expect(!invalid_enum_invocation && invalid_enum_invocation.error().code ==
                                         lions::frontend::InvocationErrorCode::InvalidAction,
         "the frontend factory rejects out-of-range typed enum values");
  expect(lions::frontend::dumpMaskFor(static_cast<lions::frontend::DumpKind>(255)) == 0,
         "out-of-range dump values cannot trigger an invalid bit shift");

  CompilerInvocationOptions invalid_diagnostic_options;
  invalid_diagnostic_options.inputs = {"main.go"};
  invalid_diagnostic_options.output = "main.o";
  invalid_diagnostic_options.diagnostics.color = static_cast<lions::DiagnosticColorMode>(255);
  auto invalid_diagnostic_invocation =
      CompilerInvocationFactory::create(invalid_diagnostic_options);
  expect(!invalid_diagnostic_invocation &&
             invalid_diagnostic_invocation.error().code ==
                 lions::frontend::InvocationErrorCode::InvalidDiagnosticColor,
         "the frontend factory rejects an out-of-range diagnostic color mode");

  invalid_diagnostic_options.diagnostics.color = lions::DiagnosticColorMode::Auto;
  invalid_diagnostic_options.diagnostics.tab_width = 0;
  auto invalid_tab_invocation = CompilerInvocationFactory::create(invalid_diagnostic_options);
  expect(!invalid_tab_invocation &&
             invalid_tab_invocation.error().code ==
                 lions::frontend::InvocationErrorCode::InvalidDiagnosticTabWidth,
         "the frontend factory rejects an unusable diagnostic tab width");
}

void testEmitObjectSourceBoundary(std::string_view fixture_path,
                                  std::string_view invalid_fixture_path,
                                  std::string_view output_path) {
  CompilerInvocationOptions options;
  options.inputs = {std::string(fixture_path)};
  options.output = std::string(output_path);
  options.dumps = lions::frontend::dumpMaskFor(lions::frontend::DumpKind::AST) |
                  lions::frontend::dumpMaskFor(lions::frontend::DumpKind::HIR) |
                  lions::frontend::dumpMaskFor(lions::frontend::DumpKind::MIR) |
                  lions::frontend::dumpMaskFor(lions::frontend::DumpKind::LLVM);
  auto invocation = CompilerInvocationFactory::create(std::move(options));
  expect(invocation.hasValue(), "a physical source fixture forms an invocation");
  if (!invocation) {
    return;
  }

  RecordingDiagnosticConsumer diagnostic_consumer;
  CompilationSession session(std::move(invocation).value(), diagnostic_consumer);
  std::ostringstream dump_output;
  lions::frontend::EmitObjectAction action(dump_output);
  static_cast<void>(std::remove(std::string(output_path).c_str()));
  auto result = session.executeAction(action);
  expect(result.hasValue(), "a valid source reaches real object emission");
  expect(session.sources().fileCount() == 1,
         "EmitObjectAction loads input bytes into its compilation session");
  expect(diagnostic_consumer.diagnostics().empty(),
         "the valid vertical pipeline emits no diagnostic");
  expect(dump_output.str().find("parse-output complete=true errors=0") == 0 &&
             dump_output.str().find("file #1") != std::string::npos &&
             dump_output.str().find("hir-module package=\"main\"") != std::string::npos &&
             dump_output.str().find("mir-module package=\"main\"") != std::string::npos &&
             dump_output.str().find("@main()") != std::string::npos,
         "Frontend routes AST/HIR/MIR/LLVM dumps through their owning stages");
  std::ifstream object_stream(std::string(output_path), std::ios::binary);
  char magic[4]{};
  object_stream.read(magic, sizeof(magic));
  expect(object_stream.gcount() == 4 && magic[0] == '\x7f' && magic[1] == 'E' && magic[2] == 'L' &&
             magic[3] == 'F',
         "Frontend publishes the requested ELF object");
  object_stream.close();
  static_cast<void>(std::remove(std::string(output_path).c_str()));

  CompilerInvocationOptions invalid_source_options;
  invalid_source_options.inputs = {std::string(invalid_fixture_path)};
  invalid_source_options.output = "invalid.o";
  invalid_source_options.dumps = lions::frontend::dumpMaskFor(lions::frontend::DumpKind::Tokens);
  auto invalid_source_invocation =
      CompilerInvocationFactory::create(std::move(invalid_source_options));
  expect(invalid_source_invocation.hasValue(), "lexically invalid source forms an invocation");
  if (invalid_source_invocation) {
    RecordingDiagnosticConsumer invalid_source_consumer;
    CompilationSession invalid_source_session(std::move(invalid_source_invocation).value(),
                                              invalid_source_consumer);
    dump_output.str({});
    dump_output.clear();
    auto invalid_source_result = invalid_source_session.executeAction(action);
    expect(!invalid_source_result &&
               invalid_source_result.error().code == FrontendErrorCode::LexFailure,
           "a lexical error stops at the lex boundary instead of reaching code generation");
    expect(invalid_source_consumer.diagnostics().size() == 1 &&
               invalid_source_consumer.diagnostics().front().id ==
                   lions::diag::lexInvalidCharacter.id,
           "Frontend preserves the lexer's stable structured diagnostic without duplication");
    expect(dump_output.str().find("complete=true errors=1") != std::string::npos &&
               dump_output.str().find(" invalid ") != std::string::npos,
           "--dump=tokens can inspect the recovery buffer after a lexical error");
  }

  CompilerInvocationOptions missing_options;
  missing_options.inputs = {std::string(fixture_path) + ".missing"};
  missing_options.output = "missing.o";
  auto missing_invocation = CompilerInvocationFactory::create(std::move(missing_options));
  expect(missing_invocation.hasValue(), "missing paths remain structurally valid invocations");
  if (!missing_invocation) {
    return;
  }
  RecordingDiagnosticConsumer missing_diagnostic_consumer;
  CompilationSession missing_session(std::move(missing_invocation).value(),
                                     missing_diagnostic_consumer);
  auto missing_result = missing_session.executeAction(action);
  expect(!missing_result && missing_result.error().code == FrontendErrorCode::SourceFailure,
         "physical source open failures retain a structured frontend code");
  expect(missing_session.sources().fileCount() == 0,
         "a failed first input does not register a placeholder source buffer");
  expect(missing_diagnostic_consumer.diagnostics().size() == 1 &&
             missing_diagnostic_consumer.diagnostics().front().id ==
                 lions::diag::sourceFileOpenFailed.id,
         "source open failures emit one stable structured diagnostic");
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 4) {
    std::cerr << "usage: lions-frontend-unit-tests <physical-source-fixture> "
                 "<invalid-source-fixture> <object-output>\n";
    return 2;
  }
  testQueryRegistryAndNoCache();
  testKeySensitiveRecursionAndCycle();
  testImmutableInvocationAndActionLifetime();
  testEmitObjectSourceBoundary(argv[1], argv[2], argv[3]);
  if (failures != 0) {
    std::cerr << failures << " frontend test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS frontend invocation/session/query tests\n";
  return 0;
}
