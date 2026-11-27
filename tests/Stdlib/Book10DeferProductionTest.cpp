// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/PackageCompilation.h"

#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

namespace {

namespace frontend = lions::frontend;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::size_t count(std::string_view text, std::string_view needle) {
  std::size_t result = 0;
  for (std::size_t offset = 0;
       (offset = text.find(needle, offset)) != std::string_view::npos;
       offset += needle.size())
    ++result;
  return result;
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: defer-production-test <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path directory(argv[1]);
  std::filesystem::create_directories(directory);
  const std::filesystem::path object = directory / "book10-defer-production.o";
  std::filesystem::remove(object);
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v1:book10/defer-production", "book10/defer-production",
      {{"defer.go",
        "package deferproduction\n"
        "func Record(slot *int, digit int) { *slot = *slot*10 + digit }\n"
        "func Normal(slot *int, first int) {\n"
        "  defer Record(slot, first)\n"
        "  first = 9\n"
        "  defer Record(slot, 2)\n"
        "}\n"
        "func Panicking(slot *int) {\n"
        "  defer Record(slot, 7)\n"
        "  panic(5)\n"
        "}\n"
        "func Recovering() { recover() }\n"
        "func IndirectRecover() { Recovering() }\n"
        "func RecoverOutside() any { return recover() }\n"
        "func DeferredRecoverNormally() { defer Recovering() }\n"
        "func RecoveredPanic(slot *int) {\n"
        "  defer Record(slot, 3)\n"
        "  defer Recovering()\n"
        "  panic(42)\n"
        "}\n"
        "func IndirectPanic(slot *int) {\n"
        "  defer Record(slot, 4)\n"
        "  defer IndirectRecover()\n"
        "  panic(43)\n"
        "}\n"}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O2, object.string());
  expect(static_cast<bool>(input), "defer production package input is valid");
  if (!input)
    return 1;

  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  std::ostringstream rendered;
  auto result = frontend::PackageCompiler::compile(
      input.value(), sources, diagnostics,
      frontend::dumpMaskFor(frontend::DumpKind::HIR) |
          frontend::dumpMaskFor(frontend::DumpKind::MIR),
      rendered);
  for (const lions::Diagnostic &diagnostic : consumer.diagnostics())
    rendered << "DIAGNOSTIC " << diagnostic.code << ": " << diagnostic.message << '\n';
  const std::string dumps = rendered.str();
  expect(result && result.value().body_symbols.size() == 9U &&
             std::filesystem::exists(object),
         "direct defer/recover bodies reach production object publication");
  expect(count(dumps, "Runtime RegisterDefer.v1") == 8U,
         "MIR retains eight direct deferred-call registrations");
  expect(count(dumps, "Runtime RunDefers.v1") >= 1U,
         "MIR routes normal return through explicit defer execution");
  expect(count(dumps, "$defer.argument.") >= 10U,
         "MIR exposes registration-time addressable capture storage");
  expect(count(dumps, "Runtime Recover.v1") == 2U,
         "MIR keeps recover as an invocation-capability runtime operation");

  if (result) {
    for (const std::string &symbol : result.value().body_symbols)
      std::cout << "BODY " << symbol << '\n';
  }
  if (failures != 0) {
    std::cerr << dumps;
    return 1;
  }
  std::cout << "PRODUCED Book 10 defer production fixture: bodies=9, registrations=8, "
               "recover-ops=2\n";
  return 0;
}
