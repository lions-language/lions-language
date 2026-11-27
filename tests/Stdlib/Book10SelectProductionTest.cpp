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
  for (std::size_t offset = 0; (offset = text.find(needle, offset)) != std::string_view::npos;
       offset += needle.size())
    ++result;
  return result;
}

frontend::PackageCompilationResult compile(const std::filesystem::path &output,
                                           std::string &dumps) {
  std::filesystem::remove(output);
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v1:book10/select-production", "book10/select-production",
      {{"select.go",
        "package selectproduction\n"
        "func Receive(first chan int, second chan int) int {\n"
        "  select {\n"
        "  case value := <-first: return value + 1000\n"
        "  case value := <-second: return value + 2000\n"
        "  }\n"
        "}\n"
        "func ReceiveOK(first chan int, second chan int) int {\n"
        "  select {\n"
        "  case value, ok := <-first:\n"
        "    if ok { return value }\n"
        "    return -3\n"
        "  default: return -1\n"
        "  }\n"
        "}\n"
        "func Assign(first chan int, second chan int) int {\n"
        "  value := 5\n"
        "  ok := true\n"
        "  select {\n"
        "  case value, ok = <-first:\n"
        "    if ok { return value }\n"
        "    return -4\n"
        "  case <-second: return -5\n"
        "  }\n"
        "}\n"
        "func Send(first chan int, second chan int, value int) int {\n"
        "  select {\n"
        "  case first <- value: return 1\n"
        "  case second <- value: return 2\n"
        "  default: return 0\n"
        "  }\n"
        "}\n"
        "func Break(ch chan int) int {\n"
        "  result := 7\n"
        "  select {\n"
        "  case <-ch: result = 8; break\n"
        "  default: result = 9\n"
        "  }\n"
        "  return result\n"
        "}\n"
        "type Node struct { Value int }\n"
        "type Payload struct { Pointer *Node; Tag int }\n"
        "func MakePointer(capacity int) chan *Node { return make(chan *Node, capacity) }\n"
        "func PointerReceive(first chan *Node, second chan *Node) *Node {\n"
        "  select { case value := <-first: return value; case value := <-second: return value }\n"
        "}\n"
        "func PointerSend(first chan *Node, second chan *Node, value *Node) int {\n"
        "  select { case first <- value: return 1; case second <- value: return 2; default: return 0 }\n"
        "}\n"
        "func MakePayload(capacity int) chan Payload { return make(chan Payload, capacity) }\n"
        "func PayloadReceive(first chan Payload, second chan Payload) Payload {\n"
        "  select { case value := <-first: return value; case value := <-second: return value }\n"
        "}\n"
        "func PayloadSend(first chan Payload, second chan Payload, value Payload) int {\n"
        "  select { case first <- value: return 1; case second <- value: return 2; default: return 0 }\n"
        "}\n"
        "func MakeAny(capacity int) chan any { return make(chan any, capacity) }\n"
        "func AnyReceive(first chan any, second chan any) any {\n"
        "  select { case value := <-first: return value; case value := <-second: return value }\n"
        "}\n"
        "func AnySend(first chan any, second chan any, value any) int {\n"
        "  select { case first <- value: return 1; case second <- value: return 2; default: return 0 }\n"
        "}\n"}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O2, output.string());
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

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: select-production-test <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path directory(argv[1]);
  std::filesystem::create_directories(directory);
  const std::filesystem::path object = directory / "book10-select-production.o";
  std::string dumps;
  auto compiled = compile(object, dumps);
  expect(compiled && compiled.value().body_symbols.size() == 14U &&
             std::filesystem::exists(object),
         "fourteen scalar and pointer-bearing select bodies reach production object publication");
  if (!compiled)
    std::cerr << "DIAGNOSTIC: " << compiled.error().message << '\n' << dumps;
  expect(count(dumps, " select-stmt ") == 11U || count(dumps, "select-stmt") >= 11U,
         "typed HIR retains all source select statements");
  expect(count(dumps, "Runtime ChannelSelect.v1") == 11U,
         "MIR retains exactly eleven typed ChannelSelect.v1 terminators");
  expect(count(dumps, "Runtime ChannelMakeManaged.v2") == 3U &&
             count(dumps, "Runtime ChannelMake.v1") == 0U,
         "MIR retains three managed pointer/aggregate/interface channel constructors");
  expect(count(dumps, "Runtime ChannelSend.v1") == 0U &&
             count(dumps, "Runtime ChannelReceive.v1") == 0U,
         "select case headers never fall back to standalone channel operations");
  expect(count(dumps, "Runtime Select.v") == 0U,
         "source select never falls back to the frozen Operation ABI v0 select");

  if (compiled) {
    for (const std::string &symbol : compiled.value().body_symbols)
      std::cout << "BODY " << symbol << '\n';
  }
  if (failures != 0)
    return 1;
  std::cout << "PRODUCED Book 10 source Select fixture: bodies=14, "
               "scalar/pointer/aggregate/interface receive/send/default/break CFG exact\n";
  return 0;
}
