// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Build/PackagePlanning.h"
#include "lions/Frontend/PackageCompilation.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace frontend = lions::frontend;
namespace build = lions::build;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

bool hasELFMagic(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary);
  char magic[4]{};
  input.read(magic, sizeof(magic));
  return input.gcount() == 4 && magic[0] == '\x7f' && magic[1] == 'E' && magic[2] == 'L' &&
         magic[3] == 'F';
}

struct CompilationEvidence final {
  std::uint64_t hir_hash = 0;
  std::uint64_t mir_hash = 0;
  std::vector<std::string> sources;
  std::vector<std::string> symbols;
};

CompilationEvidence compilePackage(std::vector<frontend::PackageSource> sources,
                                   frontend::OptimizationLevel optimization,
                                   const std::filesystem::path &output,
                                   std::string package_relative = "pipeline",
                                   std::size_t expected_bodies = 3) {
  auto module = build::ModuleIdentity::create({0, "book09", "", "", true});
  expect(static_cast<bool>(module), "pipeline fixture module identity is valid");
  if (!module) {
    return {};
  }
  auto identity = build::PackageIdentity::create(
      {0, std::move(module).value(), package_relative, build::PackageVariant::Normal});
  auto context = build::BuildContext::create(
      {0, "linux", "amd64", "go1.24", "gc", {}, false, "x86_64-unknown-linux-gnu", "debug"});
  expect(static_cast<bool>(identity) && static_cast<bool>(context),
         "pipeline fixture package identity and build context are valid");
  if (!identity || !context) {
    return {};
  }
  std::vector<build::SourceEntry> entries;
  entries.reserve(sources.size());
  for (auto &source : sources) {
    entries.push_back({std::move(source.relative_path), build::SourceEntryKind::RegularFile,
                       std::move(source.contents)});
  }
  auto selection = build::SourceSelection::create({0, identity.value(), context.value(), entries});
  expect(static_cast<bool>(selection) && selection.value().valid(),
         "source selection accepts the pipeline fixture");
  if (!selection || !selection.value().valid()) {
    return {};
  }
  build::SelectedPackageSourceProvider provider;
  const std::string import_path = "book09/" + package_relative;
  auto added = provider.addPackage(import_path, identity.value(), selection.value(), entries);
  expect(static_cast<bool>(added), "selected package enters the build provider");
  if (!added) {
    return {};
  }
  auto input = provider.compilationInput(import_path, "x86_64-unknown-linux-gnu", optimization,
                                         output.string());
  expect(static_cast<bool>(input),
         "Build projects persistent package selection into the Frontend DTO");
  if (!input) {
    return {};
  }

  lions::SourceManager source_manager;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(source_manager, consumer);
  std::ostringstream dumps;
  auto result =
      frontend::PackageCompiler::compile(input.value(), source_manager, diagnostics,
                                         frontend::dumpMaskFor(frontend::DumpKind::HIR) |
                                             frontend::dumpMaskFor(frontend::DumpKind::MIR),
                                         dumps);
  if (!result) {
    std::cerr << "PACKAGE ERROR: " << result.error().message << '\n';
    for (const auto &diagnostic : consumer.diagnostics()) {
      std::cerr << "DIAGNOSTIC " << diagnostic.code << ": " << diagnostic.message << '\n';
    }
  }
  expect(static_cast<bool>(result), "multi-file package reaches production object emission");
  expect(consumer.diagnostics().empty(), "valid package emits no diagnostic");
  expect(result &&
             result.value().ordered_sources == std::vector<std::string>({"a.go", "b.go", "c.go"}),
         "package DTO canonicalizes source order");
  expect(result && result.value().body_symbols.size() == expected_bodies,
         "all expected cross-file bodies reach executable HIR");
  expect(dumps.str().find("typed-hir-v1") != std::string::npos &&
             dumps.str().find("mir-core-v1") != std::string::npos,
         "authoritative typed HIR and verified MIR remain inspectable");
  expect(hasELFMagic(output), "package compiler publishes an ELF object");
  if (!result) {
    return {};
  }
  return {result.value().typed_hir_semantic_hash, result.value().mir_semantic_hash,
          result.value().ordered_sources, result.value().body_symbols};
}

void testGlobalsAndInitialization(const std::filesystem::path &directory) {
  const std::vector<frontend::PackageSource> sources = {
      {"a.go", "package global\nvar Seed = 40\n"},
      {"b.go", "package global\nfunc init() { Seed = Seed + 1 }\n"},
      {"c.go", "package global\nfunc Answer() int { return Seed + 1 }\n"},
  };
  const CompilationEvidence o0 = compilePackage(sources, frontend::OptimizationLevel::O0,
                                                directory / "book09-global-o0.o", "global", 2);
  const CompilationEvidence o2 = compilePackage(sources, frontend::OptimizationLevel::O2,
                                                directory / "book09-global-o2.o", "global", 2);
  expect(o0.hir_hash != 0 && o0.hir_hash == o2.hir_hash && o0.mir_hash == o2.mir_hash,
         "global/init package semantics are stable across O0 and O2");
}

void testThirdMultiFilePackage(const std::filesystem::path &directory) {
  const std::vector<frontend::PackageSource> sources = {
      {"a.go", "package helpers\nfunc one() int { return 1 }\n"},
      {"b.go", "package helpers\nfunc fortyOne() int { return 41 }\n"},
      {"c.go", "package helpers\nfunc Answer() int { return fortyOne() + one() }\n"},
  };
  const CompilationEvidence o0 = compilePackage(sources, frontend::OptimizationLevel::O0,
                                                directory / "book09-helpers-o0.o", "helpers", 3);
  const CompilationEvidence o2 = compilePackage(sources, frontend::OptimizationLevel::O2,
                                                directory / "book09-helpers-o2.o", "helpers", 3);
  expect(o0.hir_hash != 0 && o0.hir_hash == o2.hir_hash && o0.mir_hash == o2.mir_hash,
         "third multi-file package semantics are stable across O0 and O2");
}

std::vector<frontend::PackageSource> fixtureSources() {
  return {
      {"c.go", "package pipeline\nfunc Answer() int { return add(20, 22) }\n"},
      {"a.go", "package pipeline\nfunc add(a int, b int) int { return a + b }\n"},
      {"b.go", "package pipeline\nfunc identity(value int) int { return value }\n"},
  };
}

void testPackagePipeline(const std::filesystem::path &directory) {
  const auto o0 = directory / "book09-package-o0.o";
  const auto o0_reversed = directory / "book09-package-o0-reversed.o";
  const auto o2 = directory / "book09-package-o2.o";
  static_cast<void>(std::remove(o0.string().c_str()));
  static_cast<void>(std::remove(o0_reversed.string().c_str()));
  static_cast<void>(std::remove(o2.string().c_str()));

  const CompilationEvidence baseline =
      compilePackage(fixtureSources(), frontend::OptimizationLevel::O0, o0);
  auto reversed_sources = fixtureSources();
  std::reverse(reversed_sources.begin(), reversed_sources.end());
  const CompilationEvidence reversed =
      compilePackage(std::move(reversed_sources), frontend::OptimizationLevel::O0, o0_reversed);
  const CompilationEvidence optimized =
      compilePackage(fixtureSources(), frontend::OptimizationLevel::O2, o2);
  expect(baseline.hir_hash != 0 && baseline.hir_hash == reversed.hir_hash &&
             baseline.hir_hash == optimized.hir_hash,
         "typed HIR semantic identity is independent of input order and optimization");
  expect(baseline.mir_hash != 0 && baseline.mir_hash == reversed.mir_hash &&
             baseline.mir_hash == optimized.mir_hash,
         "MIR semantic identity is independent of input order and optimization");
  expect(baseline.symbols == reversed.symbols && baseline.symbols == optimized.symbols,
         "stable package symbols are independent of input order and optimization");
}

void testFailClosed(const std::filesystem::path &directory) {
  const auto output = directory / "book09-package-invalid.o";
  static_cast<void>(std::remove(output.string().c_str()));
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v0:test/book09-invalid", "book09/invalid",
      {{"good.go", "package invalid\nfunc Good() int { return 1 }\n"},
       {"bad.go", "package invalid\nfunc Bad() int { return missing }\n"}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O0, output.string());
  expect(static_cast<bool>(input), "invalid program still forms a structural package DTO");
  if (!input) {
    return;
  }
  lions::SourceManager source_manager;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(source_manager, consumer);
  std::ostringstream dumps;
  auto result =
      frontend::PackageCompiler::compile(input.value(), source_manager, diagnostics, 0, dumps);
  expect(!result && result.error().code == frontend::PackageCompilationErrorCode::SemanticFailure,
         "one bad file stops the package at the semantic boundary");
  expect(!consumer.diagnostics().empty(), "semantic package failure is diagnosed");
  expect(!std::filesystem::exists(output),
         "failed package compilation publishes no partial object");
}

void testUnsupportedInitializationFailsClosed(const std::filesystem::path &directory) {
  const auto output = directory / "book09-package-dynamic-init.o";
  static_cast<void>(std::remove(output.string().c_str()));
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v0:test/book09-dynamic-init", "book09/dynamic-init",
      {{"a.go", "package dynamicinit\nfunc seed() int { return 42 }\n"},
       {"b.go", "package dynamicinit\nvar Seed = seed()\n"},
       {"c.go", "package dynamicinit\nfunc Answer() int { return Seed }\n"}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O0, output.string());
  expect(static_cast<bool>(input), "dynamic initializer fixture forms a structural package DTO");
  if (!input) {
    return;
  }
  lions::SourceManager source_manager;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(source_manager, consumer);
  std::ostringstream dumps;
  auto result =
      frontend::PackageCompiler::compile(input.value(), source_manager, diagnostics, 0, dumps);
  expect(!result && result.error().code == frontend::PackageCompilationErrorCode::HIRFailure,
         "unsupported dynamic package initialization fails at the executable HIR boundary");
  expect(!std::filesystem::exists(output),
         "unsupported package initialization publishes no object");
}

void testInputValidation() {
  auto duplicate = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "identity", "path", {{"same.go", "package p\n"}, {"same.go", "package p\n"}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O0, "same.o");
  expect(!duplicate, "duplicate source paths are rejected before source registration");
  auto case_collision = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "identity", "path", {{"case.go", "package p\n"}, {"Case.go", "package p\n"}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O0, "case.o");
  expect(!case_collision, "case-colliding source paths are rejected deterministically");
  auto escape = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "identity", "path", {{"../escape.go", "package p\n"}}, "x86_64-unknown-linux-gnu",
      frontend::OptimizationLevel::O0, "escape.o");
  expect(!escape, "source paths cannot escape the package root");
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: lions-book09-package-pipeline-tests <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path directory(argv[1]);
  testInputValidation();
  testPackagePipeline(directory);
  testGlobalsAndInitialization(directory);
  testThirdMultiFilePackage(directory);
  testFailClosed(directory);
  testUnsupportedInitializationFailsClosed(directory);
  if (failures != 0) {
    std::cerr << failures << " Book 9 package pipeline assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 9 package pipeline: multi-file O0/O2, order exact, fail closed\n";
  return 0;
}
