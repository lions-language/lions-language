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

frontend::PackageCompilationResult compile(std::string source, const std::filesystem::path &output,
                                           std::string &dumps) {
  std::filesystem::remove(output);
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v1:book10/channel-production", "book10/channel-production",
      {{"channel.go", std::move(source)}}, "x86_64-unknown-linux-gnu",
      frontend::OptimizationLevel::O2, output.string());
  if (!input)
    return frontend::PackageCompilationResult::failure(input.error());
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  std::ostringstream rendered;
  auto result =
      frontend::PackageCompiler::compile(input.value(), sources, diagnostics,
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
  for (std::size_t offset = 0; (offset = text.find(needle, offset)) != std::string_view::npos;
       offset += needle.size())
    ++result;
  return result;
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: channel-production-test <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path directory(argv[1]);
  std::filesystem::create_directories(directory);
  const std::filesystem::path object = directory / "book10-channel-production.o";
  std::string dumps;
  auto positive = compile("package channelproduction\n"
                          "func Make(capacity int) chan int { return make(chan int, capacity) }\n"
                          "var GlobalPointer chan *Node\n"
                          "func Measure(ch chan int) int { return len(ch)*10 + cap(ch) }\n"
                          "func Send(ch chan int, value int) { ch <- value }\n"
                          "func Receive(ch chan int) int { return <-ch }\n"
                          "func ReceiveOK(ch chan int) bool { _, ok := <-ch; return ok }\n"
                          "func Close(ch chan int) { close(ch) }\n"
                          "func ConsumeRecover() { recover() }\n"
                          "func MakeRecovered(capacity int) (result int) {\n"
                          "  result = 61\n"
                          "  defer ConsumeRecover()\n"
                          "  _ = make(chan int, capacity)\n"
                          "  result = 99\n"
                          "  return\n"
                          "}\n"
                          "func NilCloseRecovered(ch chan int) (result int) {\n"
                          "  result = 31\n"
                          "  defer ConsumeRecover()\n"
                          "  close(ch)\n"
                          "  result = 99\n"
                          "  return\n"
                          "}\n"
                          "func DoubleCloseRecovered(ch chan int) (result int) {\n"
                          "  close(ch)\n"
                          "  result = 41\n"
                          "  defer ConsumeRecover()\n"
                          "  close(ch)\n"
                          "  result = 99\n"
                          "  return\n"
                          "}\n"
                          "func SendClosedRecovered(ch chan int, value int) (result int) {\n"
                          "  close(ch)\n"
                          "  result = 51\n"
                          "  defer ConsumeRecover()\n"
                          "  ch <- value\n"
                          "  result = 99\n"
                          "  return\n"
                          "}\n"
                          "func BlockedSendRecovered(ch chan int, value int) (result int) {\n"
                          "  result = 71\n"
                          "  defer ConsumeRecover()\n"
                          "  ch <- value\n"
                          "  result = 99\n"
                          "  return\n"
                          "}\n"
                          "type Node struct { Value int }\n"
                          "type Payload struct { Pointer *Node; Tag int }\n"
                          "type ChannelHolder struct { Channel chan *Node; Tag int }\n"
                          "func MakePointer(capacity int) chan *Node { return make(chan *Node, capacity) }\n"
                          "func PointerStore(ch chan *Node, value *Node) { ch <- value }\n"
                          "func PointerLoad(ch chan *Node) *Node { return <-ch }\n"
                          "func PointerReceiveOK(ch chan *Node) bool { _, ok := <-ch; return ok }\n"
                          "func MakePayload(capacity int) chan Payload { return make(chan Payload, capacity) }\n"
                          "func PayloadStore(ch chan Payload, value Payload) { ch <- value }\n"
                          "func PayloadLoad(ch chan Payload) Payload { return <-ch }\n"
                          "func SetGlobalPointer(ch chan *Node) { GlobalPointer = ch }\n"
                          "func GlobalPointerLoad() *Node { return <-GlobalPointer }\n"
                          "func HolderPointerLoad(holder ChannelHolder, blocker chan int) *Node {\n"
                          "  <-blocker\n"
                          "  return <-holder.Channel\n"
                          "}\n"
                          "func ArrayPointerLoad(channels [2]chan *Node, blocker chan int) *Node {\n"
                          "  <-blocker\n"
                          "  chosen := channels[1]\n"
                          "  return <-chosen\n"
                          "}\n"
                          "func InterfaceKeep(value any, blocker chan int) any { <-blocker; return value }\n",
                          object, dumps);
  expect(positive && positive.value().body_symbols.size() == 24U && std::filesystem::exists(object),
         "twenty-four scalar, aggregate/interface, and global-root channel bodies reach production object publication");
  if (!positive)
    std::cerr << "DIAGNOSTIC: " << positive.error().message << '\n' << dumps;
  expect(count(dumps, "Runtime ChannelMakeManaged.v2") == 4U &&
             count(dumps, "Runtime ChannelMake.v1") == 0U &&
             count(dumps, "Runtime ChannelLength.v1") == 1U &&
             count(dumps, "Runtime ChannelCapacity.v1") == 1U &&
             count(dumps, "Runtime ChannelSend.v1") == 5U &&
             count(dumps, "Runtime ChannelReceive.v1") == 11U &&
             count(dumps, "Runtime ChannelClose.v1") == 5U,
         "MIR uses managed make v2 while preserving the frozen v1 channel operation set");

  if (positive) {
    for (const std::string &symbol : positive.value().body_symbols)
      std::cout << "BODY " << symbol << '\n';
  }

  if (failures != 0)
    return 1;
  std::cout << "PRODUCED Book 10 channel production fixture: bodies=24, "
               "scalar/pointer/aggregate/interface/global make/send/receive/close/recover exact\n";
  return 0;
}
