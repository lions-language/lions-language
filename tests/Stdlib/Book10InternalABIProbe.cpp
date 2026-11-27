// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/CommandWorkflow.h"
#include "lions/Build/LocalBuild.h"

#include <filesystem>
#include <iostream>
#include <string>

namespace {

constexpr const char *inventory_digest =
    "32195b9389b3c4cbe7456d69c8f205add557bffb180cb3fd4799692cb12198b3";

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 5) {
    std::cerr << "usage: probe <source-root> <archive> <cache> <linker>\n";
    return 2;
  }
  auto context = lions::build::BuildContext::create(
      {lions::build::persistentIdentitySchemaVersion,
       "linux",
       "amd64",
       "go1.24",
       "lions",
       {"goexperiment.aliastypeparams", "goexperiment.coverageredesign",
        "goexperiment.regabiargs", "goexperiment.regabiwrappers",
        "goexperiment.spinbitmutex", "goexperiment.swissmap",
        "goexperiment.synchashtriemap"},
       false,
       "x86_64-unknown-linux-gnu",
       "release"});
  if (!context) {
    std::cout << "PROBE status=context-failure code=LION-STDLIB-PROBE-CONTEXT message="
              << context.error().message << '\n';
    return 0;
  }
  auto plan = lions::build::PackageCommandPlan::loadStandardLibrary(
      {lions::build::commandWorkflowSchemaVersion, std::filesystem::path(argv[1]),
       "internal/abi", inventory_digest, std::move(context).value(),
       lions::build::PackageVariant::Normal, true});
  if (!plan) {
    std::cout << "PROBE status=plan-failure code=" << plan.error().stable_code
              << " message=" << plan.error().message << '\n';
    return 0;
  }
  lions::build::LocalBuildOptions options;
  options.output_path = std::filesystem::path(argv[2]);
  options.cache_directory = std::filesystem::path(argv[3]);
  options.linker = argv[4];
  options.optimization = lions::frontend::OptimizationLevel::O2;
  options.timeout_seconds = 120;
  auto built = lions::build::LocalProductionBuild::execute(plan.value(), std::move(options),
                                                            std::cerr);
  if (!built) {
    std::cout << "PROBE status=build-failure code=" << built.error().stable_code
              << " message=" << built.error().message << '\n';
    return 0;
  }
  std::cout << "PROBE status=success packages=" << built.value().packages.size()
            << " root=" << built.value().root_import_path << '\n';
  return 0;
}
