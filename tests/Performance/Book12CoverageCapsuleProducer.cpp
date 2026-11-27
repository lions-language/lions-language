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

namespace {

std::string readText(const std::filesystem::path &path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream)
    return {};
  return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 3) {
    std::cerr << "usage: book12-coverage-capsule-producer <source> <object>\n";
    return 2;
  }
  const std::filesystem::path source_path(argv[1]);
  const std::filesystem::path object_path(argv[2]);
  const std::string source = readText(source_path);
  if (source.empty()) {
    std::cerr << "FAIL: empty Book 12 coverage source\n";
    return 1;
  }
  std::filesystem::create_directories(object_path.parent_path());
  std::filesystem::remove(object_path);
  auto input = lions::frontend::PackageCompilationInput::create(
      lions::frontend::packageCompilationSchemaVersion,
      lions::frontend::PackageInputMode::BuildSystem,
      "package-v1:book12/coverage-matrix", "book12/coverage-matrix",
      {{source_path.filename().string(), source}}, "x86_64-unknown-linux-gnu",
      lions::frontend::OptimizationLevel::O2, object_path.string());
  if (!input) {
    std::cerr << "FAIL: " << input.error().message << '\n';
    return 1;
  }
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  std::ostringstream dumps;
  auto result = lions::frontend::PackageCompiler::compile(
      input.value(), sources, diagnostics, lions::frontend::dumpMaskFor(
          lions::frontend::DumpKind::MIR), dumps);
  for (const lions::Diagnostic &diagnostic : consumer.diagnostics())
    dumps << "DIAGNOSTIC " << diagnostic.code << ": " << diagnostic.message << '\n';
  if (!result) {
    std::cerr << "FAIL: " << result.error().message << '\n' << dumps.str();
    return 1;
  }
  if (result.value().body_symbols.empty() || !std::filesystem::exists(object_path)) {
    std::cerr << "FAIL: coverage capsule emitted no bodies/object\n" << dumps.str();
    return 1;
  }
  for (std::size_t index = 0; index < result.value().body_symbols.size(); ++index)
    std::cout << "BODY " << index << ' ' << result.value().body_symbols[index] << '\n';
  std::cout << "PRODUCED Book 12 coverage capsule: bodies="
            << result.value().body_symbols.size() << '\n';
  return 0;
}
