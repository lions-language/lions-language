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

frontend::PackageCompilationResult compile(std::string source,
                                           const std::filesystem::path &output,
                                           std::string &dumps) {
  std::filesystem::remove(output);
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v1:book10/panic-production", "book10/panic-production",
      {{"panic.go", std::move(source)}}, "x86_64-unknown-linux-gnu",
      frontend::OptimizationLevel::O2, output.string());
  if (!input)
    return frontend::PackageCompilationResult::failure(input.error());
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
  dumps = rendered.str();
  return result;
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
    std::cerr << "usage: panic-production-test <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path directory(argv[1]);
  std::filesystem::create_directories(directory);
  const std::filesystem::path object = directory / "book10-panic-production.o";
  std::string dumps;
  auto positive = compile(
      "package panicproduction\n"
      "type Node struct { Value int }\n"
      "var byteSliceWork []byte\n"
      "func PanicInt(value int) { panic(value) }\n"
      "func PanicString(value string) { panic(value) }\n"
      "func PanicStringExpr(value string) { panic(\"prefix:\" + value[:2] + \":suffix\") }\n"
      "func PanicPointer(value *Node) { panic(value) }\n"
      "func PanicAny(value any) { panic(value) }\n",
      object, dumps);
  expect(positive && positive.value().body_symbols.size() == 5U &&
             std::filesystem::exists(object),
         "five checked panic payload bodies reach production object publication");
  if (!positive)
    std::cerr << "DIAGNOSTIC: " << positive.error().message << '\n' << dumps;
  expect(count(dumps, "Panic payloads=1 type=\"") == 5U &&
             dumps.find("type=\"*book10/panic-production.Node\"") != std::string::npos,
         "MIR retains one payload and persistent concrete type identity per panic");

  if (positive) {
    for (const std::string &symbol : positive.value().body_symbols)
      std::cout << "BODY " << symbol << '\n';
  }

  std::string unsupported_dumps;
  const std::filesystem::path unsupported_object =
      directory / "book10-panic-unsupported.o";
  auto unsupported = compile(
      "package panicproduction\n"
      "type Pair struct { First int; Second int }\n"
      "func PanicAggregate(value Pair) { panic(value) }\n",
      unsupported_object, unsupported_dumps);
  expect(!unsupported &&
             unsupported.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(unsupported_object),
         "aggregate panic payload fails closed before descriptor/GC shape support");

  if (failures != 0)
    return 1;
  std::cout << "PRODUCED Book 10 panic production fixture: int/string/string-expression/"
               "pointer/interface payloads=5, aggregate-negative=1\n";
  return 0;
}
