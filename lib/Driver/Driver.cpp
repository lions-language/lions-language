// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Driver/Driver.h"
#include "lions/Driver/WorkflowDriver.h"

#include "lions/Basic/TextDiagnostic.h"
#include "lions/Basic/Version.h"
#include "lions/Frontend/CompilationSession.h"
#include "lions/Frontend/FrontendAction.h"

#include <array>
#include <exception>
#include <iomanip>
#include <limits>
#include <ostream>
#include <utility>

namespace lions::driver {
namespace {

using frontend::CompilerInvocationOptions;
using frontend::DumpKind;
using frontend::OptimizationLevel;

DriverError error(DriverErrorCode code, std::string_view argument, std::string message) {
  return DriverError{code, std::string(argument), std::move(message)};
}

bool startsWith(std::string_view value, std::string_view prefix) noexcept {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

Result<OptimizationLevel, DriverError> parseOptimization(std::string_view argument) {
  if (argument == "-O0") {
    return Result<OptimizationLevel, DriverError>::success(OptimizationLevel::O0);
  }
  if (argument == "-O1") {
    return Result<OptimizationLevel, DriverError>::success(OptimizationLevel::O1);
  }
  if (argument == "-O2") {
    return Result<OptimizationLevel, DriverError>::success(OptimizationLevel::O2);
  }
  if (argument == "-O3") {
    return Result<OptimizationLevel, DriverError>::success(OptimizationLevel::O3);
  }
  if (argument == "-Os") {
    return Result<OptimizationLevel, DriverError>::success(OptimizationLevel::Os);
  }
  if (argument == "-Oz") {
    return Result<OptimizationLevel, DriverError>::success(OptimizationLevel::Oz);
  }
  return Result<OptimizationLevel, DriverError>::failure(
      error(DriverErrorCode::InvalidOptimizationLevel, argument,
            "invalid optimization level '" + std::string(argument) +
                "'; expected -O0, -O1, -O2, -O3, -Os, or -Oz"));
}

Result<DumpKind, DriverError> parseDumpKind(std::string_view value) {
  if (value == "tokens") {
    return Result<DumpKind, DriverError>::success(DumpKind::Tokens);
  }
  if (value == "syntax") {
    return Result<DumpKind, DriverError>::success(DumpKind::Syntax);
  }
  if (value == "semantic") {
    return Result<DumpKind, DriverError>::success(DumpKind::Semantic);
  }
  if (value == "ast") {
    return Result<DumpKind, DriverError>::success(DumpKind::AST);
  }
  if (value == "hir") {
    return Result<DumpKind, DriverError>::success(DumpKind::HIR);
  }
  if (value == "mir") {
    return Result<DumpKind, DriverError>::success(DumpKind::MIR);
  }
  if (value == "llvm") {
    return Result<DumpKind, DriverError>::success(DumpKind::LLVM);
  }
  return Result<DumpKind, DriverError>::failure(
      error(DriverErrorCode::InvalidDumpKind, value,
            "invalid dump kind '" + std::string(value) +
                "'; expected tokens, syntax, semantic, ast, hir, mir, or llvm"));
}

Result<DiagnosticColorMode, DriverError> parseDiagnosticColor(std::string_view value) {
  if (value == "auto") {
    return Result<DiagnosticColorMode, DriverError>::success(DiagnosticColorMode::Auto);
  }
  if (value == "always") {
    return Result<DiagnosticColorMode, DriverError>::success(DiagnosticColorMode::Always);
  }
  if (value == "never") {
    return Result<DiagnosticColorMode, DriverError>::success(DiagnosticColorMode::Never);
  }
  return Result<DiagnosticColorMode, DriverError>::failure(
      error(DriverErrorCode::InvalidDiagnosticColor, value,
            "invalid diagnostic color mode '" + std::string(value) +
                "'; expected auto, always, or never"));
}

Result<std::uint32_t, DriverError> parseUnsigned(std::string_view value, DriverErrorCode error_code,
                                                 std::string_view option_name) {
  if (value.empty()) {
    return Result<std::uint32_t, DriverError>::failure(
        error(error_code, value,
              "argument '" + std::string(option_name) + "' requires an unsigned decimal integer"));
  }

  std::uint32_t result = 0;
  for (const char character : value) {
    if (character < '0' || character > '9') {
      return Result<std::uint32_t, DriverError>::failure(
          error(error_code, value,
                "invalid value '" + std::string(value) + "' for '" + std::string(option_name) +
                    "'; expected an unsigned decimal integer"));
    }
    const std::uint32_t digit = static_cast<std::uint32_t>(character - '0');
    if (result > (std::numeric_limits<std::uint32_t>::max() - digit) / 10U) {
      return Result<std::uint32_t, DriverError>::failure(
          error(error_code, value,
                "value '" + std::string(value) + "' for '" + std::string(option_name) +
                    "' is too large"));
    }
    result = result * 10U + digit;
  }
  return Result<std::uint32_t, DriverError>::success(result);
}

Result<std::uint32_t, DriverError> parseDiagnosticTabWidth(std::string_view value) {
  auto parsed = parseUnsigned(value, DriverErrorCode::InvalidDiagnosticTabWidth, "--tab-width");
  if (!parsed) {
    return parsed;
  }
  if (parsed.value() == 0 || parsed.value() > 16) {
    return Result<std::uint32_t, DriverError>::failure(
        error(DriverErrorCode::InvalidDiagnosticTabWidth, value,
              "invalid diagnostic tab width '" + std::string(value) +
                  "'; expected an integer between 1 and 16"));
  }
  return parsed;
}

Result<frontend::DumpMask, DriverError> parseDumpList(std::string_view value,
                                                      frontend::DumpMask initial) {
  if (value.empty()) {
    return Result<frontend::DumpMask, DriverError>::failure(
        error(DriverErrorCode::InvalidDumpKind, value, "--dump requires at least one dump kind"));
  }

  frontend::DumpMask dumps = initial;
  std::size_t offset = 0;
  while (offset <= value.size()) {
    const std::size_t comma = value.find(',', offset);
    const std::size_t end = comma == std::string_view::npos ? value.size() : comma;
    const std::string_view item = value.substr(offset, end - offset);
    auto parsed = parseDumpKind(item);
    if (!parsed) {
      return Result<frontend::DumpMask, DriverError>::failure(parsed.error());
    }
    dumps |= frontend::dumpMaskFor(parsed.value());
    if (comma == std::string_view::npos) {
      break;
    }
    offset = comma + 1;
  }
  return Result<frontend::DumpMask, DriverError>::success(dumps);
}

std::string defaultOutputFor(std::string_view input) {
  const std::size_t slash = input.find_last_of("/\\");
  std::string_view basename = slash == std::string_view::npos ? input : input.substr(slash + 1);
  const std::size_t dot = basename.find_last_of('.');
  if (dot != std::string_view::npos && dot != 0) {
    basename = basename.substr(0, dot);
  }
  if (basename.empty() || basename == "." || basename == ".." || basename == "-") {
    return "a.o";
  }
  return std::string(basename) + ".o";
}

} // namespace

CompilationResult Driver::buildCompilation(const std::vector<std::string_view> &arguments) const {
  CompilerInvocationOptions invocation_options;
  bool parse_options = true;
  bool print_plan = false;
  bool help = false;
  bool version = false;
  bool output_was_specified = false;

  for (std::size_t index = 0; index < arguments.size(); ++index) {
    const std::string_view argument = arguments[index];
    if (parse_options && argument == "--") {
      parse_options = false;
      continue;
    }
    if (!parse_options || argument.empty() || argument.front() != '-' || argument == "-") {
      invocation_options.inputs.emplace_back(argument);
      continue;
    }

    if (argument == "-h" || argument == "--help") {
      help = true;
      continue;
    }
    if (argument == "--version") {
      version = true;
      continue;
    }
    if (argument == "--print-plan") {
      print_plan = true;
      continue;
    }
    if (argument == "--syntax-only") {
      invocation_options.action = frontend::FrontendActionKind::SyntaxOnly;
      continue;
    }
    if (argument == "--semantic-only") {
      invocation_options.action = frontend::FrontendActionKind::SemanticOnly;
      continue;
    }
    if (argument == "--go-types-test-environment") {
      invocation_options.go_types_test_environment = true;
      continue;
    }
    if (argument == "-o" || argument == "--output") {
      if (index + 1 == arguments.size()) {
        return CompilationResult::failure(
            error(DriverErrorCode::MissingArgumentValue, argument,
                  "argument '" + std::string(argument) + "' requires a value"));
      }
      invocation_options.output = std::string(arguments[++index]);
      output_was_specified = true;
      continue;
    }
    if (startsWith(argument, "-o") && argument.size() > 2) {
      invocation_options.output = std::string(argument.substr(2));
      output_was_specified = true;
      continue;
    }
    if (startsWith(argument, "--output=")) {
      invocation_options.output = std::string(argument.substr(9));
      output_was_specified = true;
      continue;
    }
    if (argument == "--target") {
      if (index + 1 == arguments.size()) {
        return CompilationResult::failure(error(DriverErrorCode::MissingArgumentValue, argument,
                                                "argument '--target' requires a value"));
      }
      invocation_options.target_triple = std::string(arguments[++index]);
      continue;
    }
    if (startsWith(argument, "--target=")) {
      invocation_options.target_triple = std::string(argument.substr(9));
      continue;
    }
    if (argument == "--color") {
      if (index + 1 == arguments.size()) {
        return CompilationResult::failure(error(DriverErrorCode::MissingArgumentValue, argument,
                                                "argument '--color' requires a value"));
      }
      auto parsed = parseDiagnosticColor(arguments[++index]);
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.diagnostics.color = parsed.value();
      continue;
    }
    if (startsWith(argument, "--color=")) {
      auto parsed = parseDiagnosticColor(argument.substr(8));
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.diagnostics.color = parsed.value();
      continue;
    }
    if (argument == "--error-limit") {
      if (index + 1 == arguments.size()) {
        return CompilationResult::failure(error(DriverErrorCode::MissingArgumentValue, argument,
                                                "argument '--error-limit' requires a value"));
      }
      auto parsed =
          parseUnsigned(arguments[++index], DriverErrorCode::InvalidErrorLimit, "--error-limit");
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.diagnostics.error_limit = parsed.value();
      continue;
    }
    if (startsWith(argument, "--error-limit=")) {
      auto parsed =
          parseUnsigned(argument.substr(14), DriverErrorCode::InvalidErrorLimit, "--error-limit");
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.diagnostics.error_limit = parsed.value();
      continue;
    }
    if (argument == "--tab-width") {
      if (index + 1 == arguments.size()) {
        return CompilationResult::failure(error(DriverErrorCode::MissingArgumentValue, argument,
                                                "argument '--tab-width' requires a value"));
      }
      auto parsed = parseDiagnosticTabWidth(arguments[++index]);
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.diagnostics.tab_width = parsed.value();
      continue;
    }
    if (startsWith(argument, "--tab-width=")) {
      auto parsed = parseDiagnosticTabWidth(argument.substr(12));
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.diagnostics.tab_width = parsed.value();
      continue;
    }
    if (startsWith(argument, "--dump=")) {
      auto parsed = parseDumpList(argument.substr(7), invocation_options.dumps);
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.dumps = parsed.value();
      continue;
    }
    if (startsWith(argument, "-O")) {
      auto parsed = parseOptimization(argument);
      if (!parsed) {
        return CompilationResult::failure(parsed.error());
      }
      invocation_options.optimization = parsed.value();
      continue;
    }

    return CompilationResult::failure(error(DriverErrorCode::UnknownArgument, argument,
                                            "unknown argument '" + std::string(argument) +
                                                "'; use --help to list supported options"));
  }

  if (help && version) {
    return CompilationResult::failure(error(DriverErrorCode::ConflictingRequest, "--help/--version",
                                            "--help and --version cannot be requested together"));
  }
  if (help) {
    return CompilationResult::success(Compilation(DriverRequest::PrintHelp, false, {}));
  }
  if (version) {
    return CompilationResult::success(Compilation(DriverRequest::PrintVersion, false, {}));
  }
  if (invocation_options.inputs.empty()) {
    return CompilationResult::failure(error(
        DriverErrorCode::MissingInput, {}, "no input files; use --help to see the command syntax"));
  }
  if (output_was_specified && invocation_options.output.empty()) {
    return CompilationResult::failure(
        error(DriverErrorCode::EmptyOutput, "--output", "output path must not be empty"));
  }
  if (!output_was_specified) {
    invocation_options.output = defaultOutputFor(invocation_options.inputs.front());
  }
  if (invocation_options.target_triple.empty()) {
    return CompilationResult::failure(
        error(DriverErrorCode::EmptyTarget, "--target", "target triple must not be empty"));
  }

  auto invocation = frontend::CompilerInvocationFactory::create(std::move(invocation_options));
  if (!invocation) {
    DriverErrorCode code = DriverErrorCode::EmptyInput;
    switch (invocation.error().code) {
    case frontend::InvocationErrorCode::InvalidAction:
      code = DriverErrorCode::InvalidAction;
      break;
    case frontend::InvocationErrorCode::InvalidOptimizationLevel:
      code = DriverErrorCode::InvalidOptimizationLevel;
      break;
    case frontend::InvocationErrorCode::MissingInput:
      code = DriverErrorCode::MissingInput;
      break;
    case frontend::InvocationErrorCode::EmptyInput:
      code = DriverErrorCode::EmptyInput;
      break;
    case frontend::InvocationErrorCode::EmptyOutput:
      code = DriverErrorCode::EmptyOutput;
      break;
    case frontend::InvocationErrorCode::EmptyTarget:
      code = DriverErrorCode::EmptyTarget;
      break;
    case frontend::InvocationErrorCode::InvalidDumpMask:
      return CompilationResult::failure(
          error(DriverErrorCode::InvalidDumpKind, "--dump", invocation.error().message));
    case frontend::InvocationErrorCode::InvalidDiagnosticColor:
      return CompilationResult::failure(
          error(DriverErrorCode::InvalidDiagnosticColor, "--color", invocation.error().message));
    case frontend::InvocationErrorCode::InvalidDiagnosticTabWidth:
      return CompilationResult::failure(error(DriverErrorCode::InvalidDiagnosticTabWidth,
                                              "--tab-width", invocation.error().message));
    }
    return CompilationResult::failure(error(code, {}, invocation.error().message));
  }

  std::vector<FrontendJob> jobs;
  jobs.emplace_back(std::move(invocation).value());
  return CompilationResult::success(
      Compilation(DriverRequest::ExecuteJobs, print_plan, std::move(jobs)));
}

int Driver::run(const std::vector<std::string_view> &arguments, std::ostream &standard_output,
                std::ostream &standard_error, DriverEnvironment environment) const {
  try {
    if (!arguments.empty() && isWorkflowSubcommand(arguments.front())) {
      return runWorkflowCommand(arguments, standard_output, standard_error, environment);
    }
    auto compilation_result = buildCompilation(arguments);
    if (!compilation_result) {
      standard_error << "lion: error: " << compilation_result.error().message << '\n';
      return static_cast<int>(DriverExitCode::CommandLineError);
    }

    const Compilation &compilation = compilation_result.value();
    switch (compilation.request()) {
    case DriverRequest::PrintHelp:
      printHelp(standard_output);
      return static_cast<int>(DriverExitCode::Success);
    case DriverRequest::PrintVersion:
      printVersion(standard_output);
      return static_cast<int>(DriverExitCode::Success);
    case DriverRequest::ExecuteJobs:
      break;
    }

    if (compilation.shouldPrintPlan()) {
      printPlan(compilation, standard_output);
      return static_cast<int>(DriverExitCode::Success);
    }

    for (const FrontendJob &job : compilation.jobs()) {
      const DiagnosticOptions &diagnostic_options = job.invocation().diagnosticOptions();
      bool show_colors = false;
      switch (diagnostic_options.color) {
      case DiagnosticColorMode::Auto:
        show_colors = environment.standard_error_supports_color;
        break;
      case DiagnosticColorMode::Always:
        show_colors = true;
        break;
      case DiagnosticColorMode::Never:
        break;
      }
      TextDiagnosticOptions text_options;
      text_options.show_colors = show_colors;
      text_options.tab_width = diagnostic_options.tab_width;
      TextDiagnosticConsumer diagnostic_consumer(standard_error, text_options);
      frontend::CompilationSession session(job.invocation(), diagnostic_consumer);
      frontend::FrontendResult result = frontend::frontendSuccess();
      switch (job.invocation().action()) {
      case frontend::FrontendActionKind::EmitObject: {
        frontend::EmitObjectAction action(standard_output);
        result = session.executeAction(action);
        break;
      }
      case frontend::FrontendActionKind::SyntaxOnly: {
        frontend::SyntaxOnlyAction action(standard_output);
        result = session.executeAction(action);
        break;
      }
      case frontend::FrontendActionKind::SemanticOnly: {
        frontend::SemanticOnlyAction action(standard_output);
        result = session.executeAction(action);
        break;
      }
      }
      if (!result) {
        if (!session.diagnostics().hadError()) {
          standard_error << "lion: error: " << result.error().message << '\n';
        }
        return static_cast<int>(DriverExitCode::CompilationFailure);
      }
    }
    return static_cast<int>(DriverExitCode::Success);
  } catch (const std::exception &exception) {
    standard_error << "lion: internal compiler error: unhandled exception: " << exception.what()
                   << '\n';
    return static_cast<int>(DriverExitCode::InternalFailure);
  } catch (...) {
    standard_error << "lion: internal compiler error: unknown non-standard exception\n";
    return static_cast<int>(DriverExitCode::InternalFailure);
  }
}

void Driver::printHelp(std::ostream &output) {
  output << "OVERVIEW: Lions Go-source-compatible compiler\n\n"
            "USAGE: lion [options] <input.go>...\n"
            "       lion <build|run|install|list|env|test|generate|mod|work> [options] [package]\n"
            "       lion stdlib bootstrap --inventory=<file> --go-root=<dir> --sdk=<dir>\n\n"
            "OPTIONS:\n"
            "  -h, --help             Display this help\n"
            "      --version          Display the Lions version\n"
            "      --syntax-only      Parse complete Go 1.24 syntax; do not run Sema/codegen\n"
            "      --semantic-only    Parse and type-check one command-line package\n"
            "      --go-types-test-environment\n"
            "                         Enable the pinned go/types test universe/import stubs\n"
            "  -o <file>              Write output to <file>\n"
            "      --target=<triple>  Select the compilation target\n"
            "      --color=<mode>     Set diagnostics to auto, always, or never\n"
            "      --error-limit=<n>  Stop after n errors; 0 disables the limit\n"
            "      --tab-width=<n>    Set diagnostic tab width to 1..16 (default: 8)\n"
            "  -O0|-O1|-O2|-O3|-Os|-Oz\n"
            "                         Select optimization level (default: -O2)\n"
            "      --dump=<kind>      Request tokens, syntax, semantic, ast, hir, mir, or llvm dump;\n"
            "                         repeat or use a comma-separated list\n"
            "      --print-plan       Print the driver job without executing it\n"
            "      --                 Treat remaining arguments as input paths\n";
}

void Driver::printVersion(std::ostream &output) { output << "lion " << getLionsVersion() << '\n'; }

void Driver::printPlan(const Compilation &compilation, std::ostream &output) {
  constexpr std::array dump_kinds{
      DumpKind::Tokens, DumpKind::Syntax, DumpKind::Semantic, DumpKind::AST,
      DumpKind::HIR,    DumpKind::MIR,    DumpKind::LLVM,
  };

  for (std::size_t index = 0; index < compilation.jobs().size(); ++index) {
    const auto &invocation = compilation.jobs()[index].invocation();
    output << "job " << index << "\n"
           << "  action: " << frontend::frontendActionKindName(invocation.action()) << "\n"
           << "  target: " << std::quoted(invocation.target().triple()) << "\n"
           << "  optimization: " << frontend::optimizationLevelName(invocation.optimization())
           << "\n"
           << "  diagnostics: color="
           << diagnosticColorModeName(invocation.diagnosticOptions().color)
           << ",error-limit=" << invocation.diagnosticOptions().error_limit
           << ",tab-width=" << invocation.diagnosticOptions().tab_width << "\n"
           << "  output: " << std::quoted(invocation.output()) << "\n"
           << "  inputs:";
    for (const std::string &input : invocation.inputs()) {
      output << ' ' << std::quoted(input);
    }
    output << "\n  dumps:";
    bool any_dump = false;
    for (DumpKind kind : dump_kinds) {
      if (invocation.shouldDump(kind)) {
        output << (any_dump ? "," : " ") << frontend::dumpKindName(kind);
        any_dump = true;
      }
    }
    if (!any_dump) {
      output << " none";
    }
    output << '\n';
  }
}

} // namespace lions::driver
