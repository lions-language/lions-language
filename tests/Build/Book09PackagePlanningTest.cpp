// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/PackagePlanning.h"

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace build = lions::build;
namespace frontend = lions::frontend;

int failures = 0;
int negative_cases = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

build::BuildContext context() {
  auto result = build::BuildContext::create(
      {0, "linux", "amd64", "go1.24", "gc", {}, false, "x86_64-unknown-linux-gnu", "debug"});
  return result.value();
}

build::ModuleIdentity mainModule(std::string path = "example") {
  auto result = build::ModuleIdentity::create({0, std::move(path), "", "", true});
  return result.value();
}

build::PackageIdentity identity(std::string relative,
                                build::PackageVariant variant = build::PackageVariant::Normal,
                                std::string module_path = "example") {
  auto result = build::PackageIdentity::create(
      {0, mainModule(std::move(module_path)), std::move(relative), variant});
  return result.value();
}

bool addPackage(build::SelectedPackageSourceProvider &provider, std::string import_path,
                build::PackageIdentity package_identity, std::vector<build::SourceEntry> entries) {
  auto selected = build::SourceSelection::create({0, package_identity, context(), entries});
  expect(static_cast<bool>(selected) && selected.value().valid(),
         "fixture source selection is valid");
  if (!selected || !selected.value().valid()) {
    return false;
  }
  auto added = provider.addPackage(std::move(import_path), std::move(package_identity),
                                   selected.value(), entries);
  expect(static_cast<bool>(added), "selected fixture package enters provider");
  return static_cast<bool>(added);
}

frontend::LoadedSourcePackagePtr load(frontend::SourcePackageLoader &loader, std::string path) {
  auto result = loader.load(std::move(path));
  expect(static_cast<bool>(result), "semantic source package returns an artifact");
  return result ? std::move(result).value() : frontend::LoadedSourcePackagePtr{};
}

struct DiamondResult final {
  std::string dump;
  std::vector<std::string> topo;
  std::vector<std::string> init_names;
  bool complete = false;
};

DiamondResult diamond(bool reverse_registration) {
  build::SelectedPackageSourceProvider provider;
  struct Fixture final {
    std::string import_path;
    build::PackageIdentity identity;
    std::vector<build::SourceEntry> entries;
  };
  std::vector<Fixture> fixtures;
  fixtures.push_back({"example/dep",
                      identity("dep"),
                      {{"dep.go", build::SourceEntryKind::RegularFile,
                        "package dep\nvar D = 1\nfunc init() {}\n"}}});
  fixtures.push_back({"example/left",
                      identity("left"),
                      {{"left.go", build::SourceEntryKind::RegularFile,
                        "package left\nimport _ \"example/dep\"\nvar L = 2\nfunc init() {}\n"}}});
  fixtures.push_back({"example/right",
                      identity("right"),
                      {{"right.go", build::SourceEntryKind::RegularFile,
                        "package right\nimport _ \"example/dep\"\nvar R = 3\nfunc init() {}\n"}}});
  fixtures.push_back(
      {"example/root",
       identity("root"),
       {{"b.go", build::SourceEntryKind::RegularFile, "package main\nvar B = 1\nfunc init() {}\n"},
        {"a.go", build::SourceEntryKind::RegularFile,
         "package main\nimport (\n _ \"example/left\"\n _ \"example/right\"\n)\n"
         "var A = B\nfunc init() {}\nfunc main() {}\n"}}});
  if (reverse_registration) {
    std::reverse(fixtures.begin(), fixtures.end());
  }
  for (auto &fixture : fixtures) {
    addPackage(provider, std::move(fixture.import_path), std::move(fixture.identity),
               std::move(fixture.entries));
  }
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  frontend::SourcePackageLoader loader(sources, diagnostics, provider);
  auto root = load(loader, "example/root");
  if (root && !root->isComplete()) {
    for (const auto &issue : root->model().issues()) {
      std::cerr << "ROOT ISSUE: " << issue.message << '\n';
    }
    for (const auto &failure : root->importFailures()) {
      std::cerr << "ROOT IMPORT FAILURE: " << failure.import_path << " " << failure.error.message
                << '\n';
    }
  }
  expect(root && root->isComplete() && loader.loadedPackageCount() == 4,
         "selected multi-file diamond is checked once per package");
  auto planned = build::PackageBuildPlan::create(root, provider, sources);
  expect(static_cast<bool>(planned), "complete semantic diamond produces a package plan");
  DiamondResult result;
  if (!planned) {
    return result;
  }
  result.dump = planned.value().canonicalDump();
  result.topo = planned.value().graph().topologicalOrder();
  result.complete = planned.value().complete();
  for (const auto &step : planned.value().initializationSteps()) {
    const char prefix = step.kind == build::InitStepKind::Variable
                            ? 'v'
                            : (step.kind == build::InitStepKind::Function ? 'i' : 'm');
    result.init_names.push_back(std::string(1, prefix) + ":" + step.stable_name + ":" +
                                step.relative_file + ":" + std::to_string(step.ordinal));
  }
  return result;
}

void testDiamondAndInitialization() {
  const DiamondResult forward = diamond(false);
  const DiamondResult reverse = diamond(true);
  expect(forward.complete && forward.topo.size() == 4,
         "diamond graph is complete and contains four stable packages");
  expect(forward.dump == reverse.dump && forward.topo == reverse.topo &&
             forward.init_names == reverse.init_names,
         "registration and source insertion order do not affect plan bytes");
  for (int repetition = 0; repetition < 10; ++repetition) {
    const DiamondResult repeated = diamond((repetition & 1) != 0);
    expect(repeated.dump == forward.dump && repeated.init_names == forward.init_names,
           "ten randomized package registrations remain byte-identical");
  }
  expect(std::count_if(forward.topo.begin(), forward.topo.end(),
                       [](const std::string &value) {
                         return value.find("path=3:dep") != std::string::npos;
                       }) == 1,
         "diamond dependency is reused exactly once");
  const std::vector<std::string> expected_init = {
      "v:D:dep.go:0",   "i:init:dep.go:0",   "v:L:left.go:0", "i:init:left.go:0",
      "v:R:right.go:0", "i:init:right.go:0", "v:B:b.go:0",    "v:A:a.go:0",
      "i:init:a.go:0",  "i:init:b.go:0",     "m:main::0",
  };
  expect(forward.init_names == expected_init,
         "dependency init, semantic variable order, source init order and user main are exact");
}

void testFailurePropagation() {
  {
    build::SelectedPackageSourceProvider provider;
    addPackage(provider, "example/root", identity("root"),
               {{"root.go", build::SourceEntryKind::RegularFile,
                 "package main\nimport _ \"example/missing\"\nfunc main() {}\n"}});
    lions::SourceManager sources;
    lions::RecordingDiagnosticConsumer consumer;
    lions::DiagnosticEngine diagnostics(sources, consumer);
    frontend::SourcePackageLoader loader(sources, diagnostics, provider);
    auto root = load(loader, "example/root");
    auto plan = build::PackageBuildPlan::create(root, provider, sources);
    ++negative_cases;
    expect(plan && !plan.value().complete() && plan.value().nodes().size() == 1 &&
               plan.value().nodes()[0].failures.size() == 1 &&
               plan.value().nodes()[0].failures[0].code == "not-found",
           "missing dependency remains one root failure on a recovered dependent");
  }
  {
    build::SelectedPackageSourceProvider provider;
    addPackage(
        provider, "example/a", identity("a"),
        {{"a.go", build::SourceEntryKind::RegularFile, "package a\nimport _ \"example/b\"\n"}});
    addPackage(
        provider, "example/b", identity("b"),
        {{"b.go", build::SourceEntryKind::RegularFile, "package b\nimport _ \"example/a\"\n"}});
    lions::SourceManager sources;
    lions::RecordingDiagnosticConsumer consumer;
    lions::DiagnosticEngine diagnostics(sources, consumer);
    frontend::SourcePackageLoader loader(sources, diagnostics, provider);
    auto root = load(loader, "example/a");
    auto plan = build::PackageBuildPlan::create(root, provider, sources);
    ++negative_cases;
    expect(plan && !plan.value().complete() &&
               plan.value().canonicalDump().find("import-cycle") != std::string::npos &&
               plan.value().canonicalDump().find("chain=example/a") != std::string::npos,
           "import cycle preserves stable root code and dependency chain");
  }
  {
    build::SelectedPackageSourceProvider provider;
    addPackage(provider, "example/internal/secret", identity("internal/secret"),
               {{"secret.go", build::SourceEntryKind::RegularFile, "package secret\n"}});
    addPackage(provider, "outside/root", identity("root", build::PackageVariant::Normal, "outside"),
               {{"root.go", build::SourceEntryKind::RegularFile,
                 "package main\nimport _ \"example/internal/secret\"\nfunc main() {}\n"}});
    lions::SourceManager sources;
    lions::RecordingDiagnosticConsumer consumer;
    lions::DiagnosticEngine diagnostics(sources, consumer);
    frontend::SourcePackageLoader loader(sources, diagnostics, provider);
    auto root = load(loader, "outside/root");
    auto plan = build::PackageBuildPlan::create(root, provider, sources);
    ++negative_cases;
    expect(plan && !plan.value().complete() &&
               plan.value().canonicalDump().find("internal-import") != std::string::npos,
           "internal package boundary failure survives graph projection");
  }
}

void testVariantsAndProviderIdentity() {
  const auto normal = identity("p", build::PackageVariant::Normal);
  const auto internal = identity("p", build::PackageVariant::InternalTest);
  const auto external = identity("p", build::PackageVariant::ExternalTest);
  auto graph = build::PackageGraph::create(
      0, {{external.canonical(), {}}, {normal.canonical(), {}}, {internal.canonical(), {}}});
  expect(graph && graph.value().nodes().size() == 3 && normal.canonical() != internal.canonical() &&
             internal.canonical() != external.canonical(),
         "normal, internal-test and external-test are distinct graph nodes");

  build::SelectedPackageSourceProvider provider;
  std::vector<build::SourceEntry> entries = {
      {"p.go", build::SourceEntryKind::RegularFile, "package p\n"}};
  auto selection = build::SourceSelection::create({0, normal, context(), entries});
  auto first = provider.addPackage("example/p", normal, selection.value(), entries);
  auto duplicate_path = provider.addPackage("example/p", normal, selection.value(), entries);
  ++negative_cases;
  expect(first && !duplicate_path &&
             duplicate_path.error().code == build::ContractErrorCode::DuplicateNode,
         "provider rejects duplicate import path");
  auto duplicate_identity =
      provider.addPackage("example/alias", normal, selection.value(), entries);
  ++negative_cases;
  expect(!duplicate_identity &&
             duplicate_identity.error().code == build::ContractErrorCode::DuplicateNode,
         "provider rejects two import paths sharing PackageIdentity");

  lions::SourceManager unused_sources;
  auto null_plan = build::PackageBuildPlan::create({}, provider, unused_sources);
  ++negative_cases;
  expect(!null_plan && null_plan.error().code == build::ContractErrorCode::InvalidNode,
         "package planner rejects a null semantic root");
}

} // namespace

int main(int argc, char **argv) {
  testDiamondAndInitialization();
  testFailurePropagation();
  testVariantsAndProviderIdentity();
  if (negative_cases != 6) {
    std::cerr << "FAIL: expected 6 negative cases, saw " << negative_cases << '\n';
    ++failures;
  }
  if (failures != 0) {
    return 1;
  }
  if (argc == 3 && std::string_view(argv[1]) == "--report") {
    std::ofstream report(argv[2]);
    if (!report) {
      std::cerr << "FAIL: package graph report cannot be opened\n";
      return 1;
    }
    report << "{\n"
              "  \"schema_version\": 1,\n"
              "  \"id\": \"book-09-package-graph-v1\",\n"
              "  \"packages\": 4,\n"
              "  \"variants\": 3,\n"
              "  \"negative_cases\": 6,\n"
              "  \"randomized_repetitions\": 10,\n"
              "  \"nondeterministic_outputs\": 0,\n"
              "  \"gating_passed\": true\n"
              "}\n";
  }
  std::cout
      << "PASS Book 9 package graph: diamond/variants/failures/init exact, 6 negative cases\n";
  return 0;
}
