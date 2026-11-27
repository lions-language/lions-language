// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/PackageCompilation.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <string_view>

namespace {

namespace frontend = lions::frontend;

std::string readText(const std::filesystem::path &path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream)
    return {};
  return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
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
  if (argc != 3) {
    std::cerr << "usage: book10-core-capsule-producer <source> <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path source_path(argv[1]);
  const std::filesystem::path directory(argv[2]);
  const std::filesystem::path object = directory / "book10-core-capsules.o";
  std::filesystem::create_directories(directory);
  std::filesystem::remove(object);
  const std::string source = readText(source_path);
  if (source.empty()) {
    std::cerr << "FAIL: empty core capsule source\n";
    return 1;
  }

  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v1:book10/core-capsules", "book10/core-capsules",
      {{source_path.filename().string(), source}}, "x86_64-unknown-linux-gnu",
      frontend::OptimizationLevel::O2, object.string());
  if (!input) {
    std::cerr << "FAIL: " << input.error().message << '\n';
    return 1;
  }
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  std::ostringstream dumps;
  auto result =
      frontend::PackageCompiler::compile(input.value(), sources, diagnostics,
                                         frontend::dumpMaskFor(frontend::DumpKind::HIR) |
                                             frontend::dumpMaskFor(frontend::DumpKind::MIR),
                                         dumps);
  for (const lions::Diagnostic &diagnostic : consumer.diagnostics())
    dumps << "DIAGNOSTIC " << diagnostic.code << ": " << diagnostic.message << '\n';
  if (!result) {
    std::cerr << "FAIL: " << result.error().message << '\n' << dumps.str();
    return 1;
  }
  const std::string rendered = dumps.str();
  if (result.value().body_symbols.size() != 11U || !std::filesystem::exists(object) ||
      count(rendered, "Runtime MapMakeManaged.v2") != 3U ||
      count(rendered, "Runtime MapRangeNext.v2") != 1U ||
      count(rendered, "Runtime ChannelMakeManaged.v2") != 1U ||
      count(rendered, "Runtime ChannelSelect.v1") != 1U) {
    std::cerr << "FAIL: production capsule body/provider inventory mismatch\n" << rendered;
    return 1;
  }
  for (const std::string &symbol : result.value().body_symbols)
    std::cout << "BODY " << symbol << '\n';
  std::cout << "PRODUCED Book 10 core capsules: bodies=11 slice/map/gc/scheduler providers exact\n";
  return 0;
}
