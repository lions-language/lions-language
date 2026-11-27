// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/PackageCompilation.h"

#include <filesystem>
#include <iostream>
#include <sstream>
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
    std::cerr << "usage: frame-unwind-production-test <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path directory(argv[1]);
  std::filesystem::create_directories(directory);
  const std::filesystem::path object = directory / "book10-frame-unwind-production.o";
  std::filesystem::remove(object);
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v1:book10/frame-unwind-production", "book10/frame-unwind-production",
      {{"frame.go",
        "package frameunwind\n"
        "func Record(slot *int, digit int) { *slot = *slot*10 + digit }\n"
        "func Recovering() { recover() }\n"
        "func Inner(slot *int) {\n"
        "  defer Record(slot, 3)\n"
        "  panic(42)\n"
        "  Record(slot, 9)\n"
        "}\n"
        "func Middle(slot *int) {\n"
        "  defer Record(slot, 2)\n"
        "  Inner(slot)\n"
        "  Record(slot, 8)\n"
        "}\n"
        "func Outer(slot *int) {\n"
        "  defer Record(slot, 1)\n"
        "  defer Recovering()\n"
        "  Middle(slot)\n"
        "  Record(slot, 7)\n"
        "}\n"
        "func NormalInner(slot *int) { defer Record(slot, 4) }\n"
        "func NormalOuter(slot *int) {\n"
        "  defer Record(slot, 5)\n"
        "  NormalInner(slot)\n"
        "  Record(slot, 6)\n"
        "}\n"
        "func PanicReplacement() { panic(99) }\n"
        "func RecoverAndRepanic() { value := recover(); panic(value) }\n"
        "func InnerReplacement(slot *int) {\n"
        "  defer Record(slot, 2)\n"
        "  defer PanicReplacement()\n"
        "  panic(43)\n"
        "}\n"
        "func OuterReplacement(slot *int) {\n"
        "  defer Record(slot, 1)\n"
        "  defer Recovering()\n"
        "  InnerReplacement(slot)\n"
        "  Record(slot, 9)\n"
        "}\n"
        "func InnerRepanic(slot *int) {\n"
        "  defer Record(slot, 2)\n"
        "  defer RecoverAndRepanic()\n"
        "  panic(44)\n"
        "}\n"
        "func OuterRepanic(slot *int) {\n"
        "  defer Record(slot, 1)\n"
        "  defer Recovering()\n"
        "  InnerRepanic(slot)\n"
        "  Record(slot, 8)\n"
        "}\n"
        "func NamedInner() { panic(45) }\n"
        "func NamedOuter() (result int) {\n"
        "  result = 57\n"
        "  defer Recovering()\n"
        "  NamedInner()\n"
        "  result = 99\n"
        "  return\n"
        "}\n"
        "func NilPanic() {\n"
        "  defer Recovering()\n"
        "  panic(nil)\n"
        "}\n"
        "func InnerUnrecovered(slot *int) {\n"
        "  defer Record(slot, 2)\n"
        "  panic(46)\n"
        "}\n"
        "func OuterUnrecovered(slot *int) {\n"
        "  defer Record(slot, 1)\n"
        "  InnerUnrecovered(slot)\n"
        "  Record(slot, 9)\n"
        "}\n"}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O2, object.string());
  expect(static_cast<bool>(input), "frame unwind production package input is valid");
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
  if (!result)
    rendered << "PACKAGE ERROR: " << result.error().message << '\n';
  const std::string dumps = rendered.str();
  expect(result && result.value().body_symbols.size() == 18U &&
             std::filesystem::exists(object),
         "cross-frame/nested/nil/unrecovered bodies reach production object publication");
  expect(count(dumps, "language-frame=1") == 17U &&
             count(dumps, "language-frame=0") == 1U,
         "HIR/MIR mark the panic/defer closure and leave Record unmanaged");
  expect(count(dumps, "Runtime RegisterDefer.v1") == 18U &&
             count(dumps, "Runtime RunDefers.v1") == 8U &&
             count(dumps, "Panic payloads=1") == 8U &&
             count(dumps, "recovery-results %") == 1U &&
             count(dumps, "Runtime Recover.v1") == 2U,
         "MIR preserves owner defers, normal epilogues, panic payloads, nil recovery, and named-result continuation");

  if (result) {
    for (const std::string &symbol : result.value().body_symbols)
      std::cout << "BODY " << symbol << '\n';
  }
  if (failures != 0) {
    std::cerr << dumps;
    return 1;
  }
  std::cout << "PRODUCED Book 10 frame unwind fixture: bodies=18, managed=17, "
               "registrations=18, normal-epilogues=8, panic-sites=8, recover-sites=2, "
               "named-results=1\n";
  return 0;
}
