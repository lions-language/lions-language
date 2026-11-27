// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Driver/WorkflowDriver.h"

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Basic/TextDiagnostic.h"
#include "lions/Basic/Version.h"
#include "lions/Build/ActionIdentity.h"
#include "lions/Build/ArtifactCache.h"
#include "lions/Build/CommandWorkflow.h"
#include "lions/Build/LocalBuild.h"
#include "lions/Frontend/PackageCompilation.h"
#include "lions/Stdlib/SDK.h"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef LIONS_DEFAULT_LINKER_PATH
#define LIONS_DEFAULT_LINKER_PATH "clang++"
#endif

namespace lions::driver {
namespace {

namespace build = lions::build;
namespace frontend = lions::frontend;

struct WorkflowOptions final {
  bool json = false;
  bool dry_run = false;
  bool offline = false;
  bool vendor = false;
  std::string output;
  std::string cache;
  std::string linker = LIONS_DEFAULT_LINKER_PATH;
  std::string target = "x86_64-unknown-linux-gnu";
  frontend::OptimizationLevel optimization = frontend::OptimizationLevel::O2;
  std::vector<std::string> tags;
  std::string provider;
  std::string bindir;
  unsigned timeout_seconds = 120;
  std::vector<std::string> positional;
  std::vector<std::string> program_arguments;
};

struct OptionValue final {
  bool matched = false;
  bool valid = false;
  std::string value;
  std::string error;
};

bool startsWith(std::string_view value, std::string_view prefix) {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

std::string jsonQuote(std::string_view value) {
  std::ostringstream output;
  output << '"';
  for (const unsigned char byte : value) {
    switch (byte) {
    case '"': output << "\\\""; break;
    case '\\': output << "\\\\"; break;
    case '\n': output << "\\n"; break;
    case '\r': output << "\\r"; break;
    case '\t': output << "\\t"; break;
    default:
      if (byte < 0x20U) {
        output << "\\u" << std::hex << std::setw(4) << std::setfill('0')
               << static_cast<unsigned>(byte) << std::dec;
      } else {
        output << static_cast<char>(byte);
      }
      break;
    }
  }
  output << '"';
  return output.str();
}

std::optional<frontend::OptimizationLevel> parseOptimization(std::string_view value) {
  if (value == "-O0") return frontend::OptimizationLevel::O0;
  if (value == "-O1") return frontend::OptimizationLevel::O1;
  if (value == "-O2") return frontend::OptimizationLevel::O2;
  if (value == "-O3") return frontend::OptimizationLevel::O3;
  if (value == "-Os") return frontend::OptimizationLevel::Os;
  if (value == "-Oz") return frontend::OptimizationLevel::Oz;
  return std::nullopt;
}

std::optional<unsigned> parseUnsigned(std::string_view value) {
  if (value.empty()) return std::nullopt;
  unsigned result = 0;
  for (const char byte : value) {
    if (byte < '0' || byte > '9' || result > (1000000U - static_cast<unsigned>(byte - '0')) / 10U) {
      return std::nullopt;
    }
    result = result * 10U + static_cast<unsigned>(byte - '0');
  }
  return result;
}

void appendTags(std::vector<std::string> &tags, std::string_view value) {
  for (std::size_t begin = 0; begin <= value.size();) {
    const std::size_t comma = value.find(',', begin);
    const std::string_view tag = value.substr(
        begin, comma == std::string_view::npos ? value.size() - begin : comma - begin);
    if (!tag.empty()) tags.emplace_back(tag);
    if (comma == std::string_view::npos) break;
    begin = comma + 1;
  }
}

Result<WorkflowOptions, std::string>
parseOptions(const std::vector<std::string_view> &arguments) {
  WorkflowOptions options;
  bool option_mode = true;
  for (std::size_t index = 1; index < arguments.size(); ++index) {
    const std::string_view argument = arguments[index];
    if (option_mode && argument == "--") {
      option_mode = false;
      for (++index; index < arguments.size(); ++index) {
        options.program_arguments.emplace_back(arguments[index]);
      }
      break;
    }
    if (!option_mode || argument.empty() || argument.front() != '-' || argument == "-") {
      options.positional.emplace_back(argument);
      continue;
    }
    if (argument == "--json") { options.json = true; continue; }
    if (argument == "--dry-run" || argument == "-n") { options.dry_run = true; continue; }
    if (argument == "--offline") { options.offline = true; continue; }
    if (argument == "--vendor") { options.vendor = true; continue; }
    if (startsWith(argument, "--go=")) {
      options.positional.emplace_back(argument);
      continue;
    }
    const auto value = [&](std::string_view name) -> OptionValue {
      if (argument == name) {
        if (index + 1 == arguments.size()) {
          return {true, false, {}, "option '" + std::string(name) + "' requires a value"};
        }
        return {true, true, std::string(arguments[++index]), {}};
      }
      const std::string prefix = std::string(name) + "=";
      if (startsWith(argument, prefix)) {
        return {true, true, std::string(argument.substr(prefix.size())), {}};
      }
      return {};
    };
    bool matched = false;
    for (const std::string_view name : {"--output", "--cache", "--linker", "--target",
                                       "--tags", "--provider", "--bindir", "--timeout"}) {
      auto parsed = value(name);
      if (!parsed.matched) continue;
      if (!parsed.valid) return Result<WorkflowOptions, std::string>::failure(parsed.error);
      matched = true;
      if (name == "--output") options.output = parsed.value;
      else if (name == "--cache") options.cache = parsed.value;
      else if (name == "--linker") options.linker = parsed.value;
      else if (name == "--target") options.target = parsed.value;
      else if (name == "--tags") appendTags(options.tags, parsed.value);
      else if (name == "--provider") options.provider = parsed.value;
      else if (name == "--bindir") options.bindir = parsed.value;
      else {
        auto timeout = parseUnsigned(parsed.value);
        if (!timeout || *timeout == 0) {
          return Result<WorkflowOptions, std::string>::failure("--timeout requires a positive integer");
        }
        options.timeout_seconds = *timeout;
      }
      break;
    }
    if (matched) continue;
    if (argument == "-o") {
      if (index + 1 == arguments.size())
        return Result<WorkflowOptions, std::string>::failure("-o requires a value");
      options.output = std::string(arguments[++index]);
      continue;
    }
    if (startsWith(argument, "-o") && argument.size() > 2) {
      options.output = std::string(argument.substr(2));
      continue;
    }
    if (startsWith(argument, "-O")) {
      auto optimization = parseOptimization(argument);
      if (!optimization)
        return Result<WorkflowOptions, std::string>::failure("invalid optimization level");
      options.optimization = *optimization;
      continue;
    }
    return Result<WorkflowOptions, std::string>::failure("unknown workflow option '" +
                                                          std::string(argument) + "'");
  }
  std::sort(options.tags.begin(), options.tags.end());
  options.tags.erase(std::unique(options.tags.begin(), options.tags.end()), options.tags.end());
  return Result<WorkflowOptions, std::string>::success(std::move(options));
}

Result<build::BuildContext, std::string> makeContext(const WorkflowOptions &options) {
  auto context = build::BuildContext::create(
      {build::persistentIdentitySchemaVersion, "linux", "amd64", "go1.24", "lions",
       options.tags, false, options.target,
       std::string(frontend::optimizationLevelName(options.optimization))});
  if (!context) return Result<build::BuildContext, std::string>::failure(context.error().message);
  return Result<build::BuildContext, std::string>::success(std::move(context).value());
}

Result<std::vector<build::PackageCommandPlan>, std::string>
loadPlans(std::string_view pattern, const WorkflowOptions &options,
          build::PackageVariant variant = build::PackageVariant::Normal) {
  auto directories = build::discoverPackageDirectories(std::filesystem::current_path(), pattern);
  if (!directories)
    return Result<std::vector<build::PackageCommandPlan>, std::string>::failure(
        directories.error().message);
  auto context = makeContext(options);
  if (!context) return Result<std::vector<build::PackageCommandPlan>, std::string>::failure(
      context.error());
  std::vector<build::PackageCommandPlan> plans;
  for (const auto &directory : directories.value()) {
    auto plan = build::PackageCommandPlan::load(
        {build::commandWorkflowSchemaVersion, directory, context.value(), variant});
    if (!plan)
      return Result<std::vector<build::PackageCommandPlan>, std::string>::failure(
          std::string(build::commandWorkflowErrorCodeName(plan.error().code)) + ": " +
          plan.error().message);
    plans.push_back(std::move(plan).value());
  }
  return Result<std::vector<build::PackageCommandPlan>, std::string>::success(std::move(plans));
}

struct BuildEvidence final {
  std::string package;
  std::string plan_digest;
  std::string action_id;
  std::string cache_state;
  std::string object_digest;
  std::string executable_digest;
  std::string link_action_id;
  std::string link_cache_state;
  std::vector<std::string> linker_argv;
  bool executable = false;
  std::size_t package_count = 0;
  std::vector<build::LocalPackageEvidence> package_actions;
};

Result<BuildEvidence, std::string>
buildExecutable(const build::PackageCommandPlan &plan, const WorkflowOptions &options,
                const std::filesystem::path &output, std::ostream &standard_error) {
  const std::filesystem::path cache_path = options.cache.empty()
                                               ? plan.moduleRoot() / ".lions-cache"
                                               : std::filesystem::path(options.cache);
  build::LocalBuildOptions local_options;
  local_options.cache_directory = cache_path;
  local_options.output_path = output;
  local_options.linker = options.linker;
  local_options.optimization = options.optimization;
  local_options.timeout_seconds = options.timeout_seconds;
  auto built = build::LocalProductionBuild::execute(plan, std::move(local_options), standard_error);
  if (!built)
    return Result<BuildEvidence, std::string>::failure(built.error().stable_code + ": " +
                                                       built.error().message);
  const auto root = std::find_if(
      built.value().packages.begin(), built.value().packages.end(), [&](const auto &package) {
        return package.package_identity == plan.identity().canonical();
      });
  if (root == built.value().packages.end())
    return Result<BuildEvidence, std::string>::failure(
        "local production build returned no root package evidence");
  return Result<BuildEvidence, std::string>::success(
      {plan.importPath(), built.value().package_plan_digest, root->action_id, root->cache_state,
       root->object_content_digest, built.value().executable_content_digest,
       built.value().link_action_id, built.value().link_cache_state,
       built.value().linker_argv, built.value().executable, built.value().packages.size(),
       built.value().packages});
}

std::string basename(std::string_view path) {
  const std::size_t slash = path.rfind('/');
  return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

void printBuildJSON(std::ostream &output, const BuildEvidence &evidence,
                    const std::filesystem::path &path) {
  output << "{\"schema_version\":1,\"event\":\"build\",\"package\":"
         << jsonQuote(evidence.package) << ",\"plan_digest\":"
         << jsonQuote(evidence.plan_digest) << ",\"action_id\":"
         << jsonQuote(evidence.action_id) << ",\"cache\":"
         << jsonQuote(evidence.cache_state) << ",\"object_digest\":"
         << jsonQuote(evidence.object_digest) << ",\"executable_digest\":"
         << jsonQuote(evidence.executable_digest) << ",\"link_action_id\":"
         << jsonQuote(evidence.link_action_id) << ",\"link_cache\":"
         << jsonQuote(evidence.link_cache_state) << ",\"output\":"
         << jsonQuote(path.generic_string()) << ",\"packages\":" << evidence.package_count
         << ",\"package_actions\":[";
  for (std::size_t index = 0; index < evidence.package_actions.size(); ++index) {
    if (index != 0) output << ',';
    const auto &action = evidence.package_actions[index];
    output << "{\"package\":" << jsonQuote(action.import_path)
           << ",\"identity\":" << jsonQuote(action.package_identity)
           << ",\"action_id\":" << jsonQuote(action.action_id)
           << ",\"cache\":" << jsonQuote(action.cache_state)
           << ",\"export_abi\":" << jsonQuote(action.export_abi_digest)
           << ",\"archive_digest\":" << jsonQuote(action.archive_content_digest)
           << ",\"object_digest\":" << jsonQuote(action.object_content_digest)
           << ",\"dependencies\":[";
    for (std::size_t dependency = 0; dependency < action.dependencies.size(); ++dependency) {
      if (dependency != 0) output << ',';
      output << jsonQuote(action.dependencies[dependency]);
    }
    output << "]}";
  }
  output << "]}\n";
}

int commandError(std::ostream &error, std::string message, int code = 1) {
  error << "lion: error: " << message << '\n';
  return code;
}

int runStdlib(const std::vector<std::string_view> &arguments, std::ostream &output,
              std::ostream &error) {
  if (arguments.size() < 2 || arguments[1] != "bootstrap")
    return commandError(error, "stdlib requires the 'bootstrap' action in Book 10 S1", 2);
  stdlib::SDKBootstrapOptions options;
  options.linker = LIONS_DEFAULT_LINKER_PATH;
  bool json = false;
  for (std::size_t index = 2; index < arguments.size(); ++index) {
    const std::string_view argument = arguments[index];
    if (argument == "--json") {
      json = true;
      continue;
    }
    const auto value = [&](std::string_view name) -> OptionValue {
      if (argument == name) {
        if (index + 1 == arguments.size())
          return {true, false, {}, "option '" + std::string(name) + "' requires a value"};
        return {true, true, std::string(arguments[++index]), {}};
      }
      const std::string prefix = std::string(name) + "=";
      if (startsWith(argument, prefix))
        return {true, true, std::string(argument.substr(prefix.size())), {}};
      return {};
    };
    bool matched = false;
    for (const std::string_view name : {"--inventory", "--go-root", "--sdk", "--linker",
                                       "--timeout"}) {
      auto parsed = value(name);
      if (!parsed.matched) continue;
      if (!parsed.valid) return commandError(error, parsed.error, 2);
      matched = true;
      if (name == "--inventory") options.inventory_path = parsed.value;
      else if (name == "--go-root") options.go_source_root = parsed.value;
      else if (name == "--sdk") options.output_sdk = parsed.value;
      else if (name == "--linker") options.linker = parsed.value;
      else {
        auto timeout = parseUnsigned(parsed.value);
        if (!timeout || *timeout == 0)
          return commandError(error, "--timeout requires a positive integer", 2);
        options.timeout_seconds = *timeout;
      }
      break;
    }
    if (!matched)
      return commandError(error, "unknown stdlib option '" + std::string(argument) + "'", 2);
  }
  auto built = stdlib::FoundationSDKBootstrap::execute(std::move(options), error);
  if (!built)
    return commandError(error, built.error().stable_code + ": " + built.error().message);
  if (!json) {
    output << "stdlib SDK: " << built.value().manifest_path.generic_string()
           << "\nmanifest sha256: " << built.value().manifest_digest << '\n';
    return 0;
  }
  output << "{\"schema_version\":1,\"event\":\"stdlib-bootstrap\",\"inventory_digest\":"
         << jsonQuote(built.value().inventory_digest) << ",\"go_revision\":"
         << jsonQuote(built.value().go_revision) << ",\"target\":"
         << jsonQuote(built.value().target) << ",\"manifest\":"
         << jsonQuote(built.value().manifest_path.generic_string()) << ",\"manifest_digest\":"
         << jsonQuote(built.value().manifest_digest) << ",\"packages\":[";
  for (std::size_t index = 0; index < built.value().packages.size(); ++index) {
    if (index != 0) output << ',';
    const auto &package = built.value().packages[index];
    output << "{\"import_path\":" << jsonQuote(package.import_path)
           << ",\"action_id\":" << jsonQuote(package.action_id)
           << ",\"export_abi_digest\":" << jsonQuote(package.export_abi_digest)
           << ",\"archive_digest\":" << jsonQuote(package.archive_digest)
           << ",\"object_digest\":" << jsonQuote(package.object_digest)
           << ",\"cache\":" << jsonQuote(package.cache_state) << '}';
  }
  output << "]}\n";
  return 0;
}

int runBuildLike(std::string_view command, const WorkflowOptions &options,
                 std::ostream &output, std::ostream &error) {
  const std::string pattern = options.positional.empty() ? "." : options.positional.front();
  if (options.positional.size() > 1)
    return commandError(error, std::string(command) + " accepts one package pattern", 2);
  auto plans = loadPlans(pattern, options);
  if (!plans) return commandError(error, plans.error());
  if (plans.value().size() != 1)
    return commandError(error, std::string(command) + " requires exactly one main package");
  auto &plan = plans.value().front();
  std::filesystem::path target;
  if (command == "install") {
    const std::filesystem::path bindir = options.bindir.empty() ? "bin" : options.bindir;
    target = bindir / basename(plan.manifest().module_path);
  } else if (command == "run") {
    target = std::filesystem::temp_directory_path() /
             ("lion-run-" + std::to_string(static_cast<unsigned long long>(::getpid())));
  } else {
    target = options.output.empty() ? std::filesystem::path("a.out")
                                    : std::filesystem::path(options.output);
  }
  if (options.dry_run) {
    if (options.json)
      output << "{\"schema_version\":1,\"event\":\"plan\",\"command\":"
             << jsonQuote(command) << ",\"package\":" << jsonQuote(plan.importPath())
             << ",\"plan_digest\":" << jsonQuote(plan.digest()) << "}\n";
    else output << plan.canonical();
    return 0;
  }
  auto built = buildExecutable(plan, options, target, error);
  if (!built) return commandError(error, built.error());
  if ((command == "run" || command == "install") && !built.value().executable)
    return commandError(error, std::string(command) + " requires a main package");
  if (options.json) printBuildJSON(output, built.value(), target);
  if (command != "run") return 0;
  build::ControlledToolRequest request;
  request.program = target.string();
  request.arguments = options.program_arguments;
  request.working_directory = std::filesystem::current_path();
  request.timeout_seconds = options.timeout_seconds;
  auto executed = build::runControlledTool(request);
  std::filesystem::remove(target);
  if (!executed) return commandError(error, executed.error().message);
  output << executed.value().standard_output;
  error << executed.value().standard_error;
  return executed.value().exit_code;
}

int runList(const WorkflowOptions &options, std::ostream &output, std::ostream &error) {
  const std::string pattern = options.positional.empty() ? "." : options.positional.front();
  if (options.positional.size() > 1) return commandError(error, "list accepts one package pattern", 2);
  auto plans = loadPlans(pattern, options);
  if (!plans) return commandError(error, plans.error());
  for (const auto &plan : plans.value()) {
    if (options.json) {
      output << "{\"schema_version\":1,\"event\":\"package\",\"import_path\":"
             << jsonQuote(plan.importPath()) << ",\"variant\":\"normal\",\"files\":[";
      for (std::size_t index = 0; index < plan.sources().size(); ++index) {
        if (index != 0) output << ',';
        output << jsonQuote(plan.sources()[index].relative_path);
      }
      output << "],\"plan_digest\":" << jsonQuote(plan.digest()) << "}\n";
    } else {
      output << plan.importPath() << '\n';
    }
  }
  return 0;
}

int runEnv(const WorkflowOptions &options, std::ostream &output, std::ostream &error) {
  if (!options.positional.empty()) return commandError(error, "env accepts no positional arguments", 2);
  if (options.json) {
    output << "{\"schema_version\":1,\"event\":\"env\",\"GOOS\":\"linux\","
              "\"GOARCH\":\"amd64\",\"GOVERSION\":\"go1.24.6\",\"TARGET\":"
           << jsonQuote(options.target) << ",\"GOPROXY\":\"off\"}\n";
  } else {
    output << "GOOS=linux\nGOARCH=amd64\nGOVERSION=go1.24.6\nTARGET=" << options.target
           << "\nGOPROXY=off\n";
  }
  return 0;
}

int runTest(const WorkflowOptions &options, std::ostream &output, std::ostream &error) {
  const std::string pattern = options.positional.empty() ? "." : options.positional.front();
  auto plans = loadPlans(pattern, options);
  if (!plans) return commandError(error, plans.error());
  if (plans.value().size() != 1) return commandError(error, "test requires one package in Book 09");
  auto test_plan = build::TestCommandPlan::create(plans.value().front());
  if (!test_plan) return commandError(error, test_plan.error().message);
  if (options.json || options.dry_run) {
    output << "{\"schema_version\":1,\"event\":\"test-plan\",\"package\":"
           << jsonQuote(plans.value().front().importPath()) << ",\"provider\":"
           << jsonQuote(test_plan.value().providerContract()) << ",\"digest\":"
           << jsonQuote(test_plan.value().digest()) << ",\"variants\":[";
    for (std::size_t index = 0; index < test_plan.value().actions().size(); ++index) {
      if (index != 0) output << ',';
      output << jsonQuote(build::packageVariantName(test_plan.value().actions()[index].variant));
    }
    output << "]}\n";
  }
  if (options.dry_run) return 0;
  if (options.provider.empty())
    return commandError(error, "provider-unavailable/book-10: testing provider was not supplied");
  build::ControlledToolRequest request;
  request.program = options.provider;
  request.arguments = {"--contract", test_plan.value().providerContract(), "--plan-digest",
                       test_plan.value().digest()};
  request.working_directory = plans.value().front().packageDirectory();
  request.timeout_seconds = options.timeout_seconds;
  auto result = build::runControlledTool(request);
  if (!result) return commandError(error, result.error().message);
  output << result.value().standard_output;
  error << result.value().standard_error;
  return result.value().exit_code;
}

std::string expandGenerate(std::string value, const build::GenerateDirective &directive,
                           std::string_view package_name) {
  const std::map<std::string, std::string, std::less<>> variables = {
      {"$DOLLAR", "$"}, {"$GOFILE", directive.relative_file},
      {"$GOLINE", std::to_string(directive.line)}, {"$GOPACKAGE", std::string(package_name)}};
  for (const auto &[name, replacement] : variables) {
    for (std::size_t found = value.find(name); found != std::string::npos;
         found = value.find(name, found + replacement.size())) {
      value.replace(found, name.size(), replacement);
    }
  }
  return value;
}

int runGenerate(const WorkflowOptions &options, const DriverEnvironment &environment,
                std::ostream &output, std::ostream &error) {
  const std::string pattern = options.positional.empty() ? "." : options.positional.front();
  auto plans = loadPlans(pattern, options);
  if (!plans) return commandError(error, plans.error());
  std::size_t count = 0;
  for (const auto &plan : plans.value()) {
    auto directives = build::GenerateDirectiveScanner::scan(plan);
    if (!directives) return commandError(error, directives.error().message);
    for (const auto &directive : directives.value()) {
      ++count;
      std::vector<std::string> argv = directive.argv;
      if (directive.redirected_go) argv.front() = environment.executable_path;
      for (auto &argument : argv)
        argument = expandGenerate(std::move(argument), directive, plan.selection().packageName());
      if (options.json || options.dry_run) {
        output << "{\"schema_version\":1,\"event\":\"generate\",\"file\":"
               << jsonQuote(directive.relative_file) << ",\"line\":" << directive.line
               << ",\"program\":" << jsonQuote(argv.front())
               << ",\"redirected_go\":" << (directive.redirected_go ? "true" : "false")
               << "}\n";
      }
      if (options.dry_run) continue;
      build::ControlledToolRequest request;
      request.program = argv.front();
      request.arguments.assign(argv.begin() + 1, argv.end());
      request.working_directory = plan.packageDirectory();
      request.environment = {{"GOFILE", directive.relative_file},
                             {"GOLINE", std::to_string(directive.line)},
                             {"GOPACKAGE", plan.selection().packageName()}, {"DOLLAR", "$"}};
      request.timeout_seconds = options.timeout_seconds;
      auto executed = build::runControlledTool(request);
      if (!executed) return commandError(error, executed.error().message);
      output << executed.value().standard_output;
      error << executed.value().standard_error;
      if (executed.value().exit_code != 0) return executed.value().exit_code;
    }
  }
  if (options.json && count == 0)
    output << "{\"schema_version\":1,\"event\":\"generate-empty\"}\n";
  return 0;
}

int runMutation(std::string_view command, const WorkflowOptions &options,
                std::ostream &output, std::ostream &error) {
  Result<build::ManifestMutationPlan, build::CommandWorkflowError> plan =
      Result<build::ManifestMutationPlan, build::CommandWorkflowError>::failure(
          {build::CommandWorkflowErrorCode::InvalidInput, "LION-WORKFLOW-MUTATION-SYNTAX",
           "unsupported mutation syntax"});
  const auto cwd = std::filesystem::current_path();
  if (command == "mod" && options.positional.size() == 2 && options.positional[0] == "edit" &&
      startsWith(options.positional[1], "--go=")) {
    const auto lion = cwd / "lion.mod";
    const bool lions = std::filesystem::is_regular_file(lion);
    plan = build::ManifestMutationPlan::replaceDirective(
        lions ? lion : cwd / "go.mod",
        lions ? build::ManifestFormat::LionsModule : build::ManifestFormat::GoModule, "go",
        options.positional[1].substr(5));
  } else if (command == "work" && options.positional.size() == 2 &&
             options.positional[0] == "use") {
    plan = build::ManifestMutationPlan::appendWorkspaceUse(cwd / "go.work",
                                                           options.positional[1]);
  } else if (command == "work" && options.positional.size() == 2 &&
             options.positional[0] == "edit" && startsWith(options.positional[1], "--go=")) {
    plan = build::ManifestMutationPlan::replaceDirective(
        cwd / "go.work", build::ManifestFormat::GoWorkspace, "go",
        options.positional[1].substr(5));
  }
  if (!plan) return commandError(error, plan.error().message, 2);
  if (options.json)
    output << "{\"schema_version\":1,\"event\":\"manifest-mutation\",\"path\":"
           << jsonQuote(plan.value().path().filename().generic_string())
           << ",\"before_digest\":" << jsonQuote(plan.value().beforeDigest())
           << ",\"after_digest\":" << jsonQuote(plan.value().afterDigest())
           << ",\"committed\":" << (options.dry_run ? "false" : "true") << "}\n";
  else output << plan.value().unifiedDiff();
  if (options.dry_run) return 0;
  auto committed = plan.value().commit();
  if (!committed) return commandError(error, committed.error().message);
  return 0;
}

} // namespace

bool isWorkflowSubcommand(std::string_view argument) noexcept {
  static const std::set<std::string_view> commands = {
      "build", "run", "install", "list", "env", "test", "generate", "mod", "work",
      "stdlib"};
  return commands.find(argument) != commands.end();
}

int runWorkflowCommand(const std::vector<std::string_view> &arguments,
                       std::ostream &standard_output, std::ostream &standard_error,
                       const DriverEnvironment &environment) {
  if (arguments.empty() || !isWorkflowSubcommand(arguments.front()))
    return commandError(standard_error, "unknown workflow command", 2);
  if (arguments.front() == "stdlib")
    return runStdlib(arguments, standard_output, standard_error);
  auto options = parseOptions(arguments);
  if (!options) return commandError(standard_error, options.error(), 2);
  const std::string_view command = arguments.front();
  if (command == "build" || command == "run" || command == "install")
    return runBuildLike(command, options.value(), standard_output, standard_error);
  if (command == "list") return runList(options.value(), standard_output, standard_error);
  if (command == "env") return runEnv(options.value(), standard_output, standard_error);
  if (command == "test") return runTest(options.value(), standard_output, standard_error);
  if (command == "generate")
    return runGenerate(options.value(), environment, standard_output, standard_error);
  return runMutation(command, options.value(), standard_output, standard_error);
}

} // namespace lions::driver
