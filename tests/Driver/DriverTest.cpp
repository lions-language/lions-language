// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Driver/Driver.h"

#include <initializer_list>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <string_view>
#include <vector>

namespace {

using lions::DiagnosticColorMode;
using lions::driver::Driver;
using lions::driver::DriverEnvironment;
using lions::driver::DriverErrorCode;
using lions::driver::DriverExitCode;
using lions::driver::DriverRequest;
using lions::frontend::DumpKind;
using lions::frontend::OptimizationLevel;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::vector<std::string_view> arguments(std::initializer_list<std::string_view> values) {
  return std::vector<std::string_view>(values);
}

void testFullCompilePlan() {
  Driver driver;
  const auto args = arguments({
      "-O3",
      "--target=aarch64-unknown-linux-gnu",
      "--dump=tokens,mir",
      "--dump=llvm",
      "--color=always",
      "--error-limit=0",
      "--tab-width=4",
      "-o",
      "pkg.o",
      "a.go",
      "b.go",
  });
  auto result = driver.buildCompilation(args);
  expect(result.hasValue(), "valid arguments build a compilation");
  if (!result) {
    return;
  }
  const auto &compilation = result.value();
  expect(compilation.request() == DriverRequest::ExecuteJobs,
         "compile arguments produce an execute-jobs request");
  expect(compilation.jobs().size() == 1, "one package command produces one frontend job");
  const auto &invocation = compilation.jobs().front().invocation();
  expect(invocation.inputs() == std::vector<std::string>({"a.go", "b.go"}),
         "all package inputs are frozen into the invocation");
  expect(invocation.output() == "pkg.o", "explicit output is preserved");
  expect(invocation.target().triple() == "aarch64-unknown-linux-gnu",
         "target configuration is distinct from driver mode");
  expect(invocation.optimization() == OptimizationLevel::O3, "optimization level is typed");
  expect(invocation.shouldDump(DumpKind::Tokens) && invocation.shouldDump(DumpKind::MIR) &&
             invocation.shouldDump(DumpKind::LLVM) && !invocation.shouldDump(DumpKind::AST),
         "repeatable and comma-separated dump options form one mask");
  expect(invocation.diagnosticOptions().color == DiagnosticColorMode::Always &&
             invocation.diagnosticOptions().error_limit == 0 &&
             invocation.diagnosticOptions().tab_width == 4,
         "diagnostic policy is typed and frozen into the invocation");
}

void testDefaultsAndOptionTerminator() {
  Driver driver;
  const auto defaults = arguments({"src/main.go"});
  auto default_result = driver.buildCompilation(defaults);
  expect(default_result.hasValue(), "one input is a valid compilation");
  if (default_result) {
    const auto &invocation = default_result.value().jobs().front().invocation();
    expect(invocation.output() == "main.o",
           "default output is derived without touching the filesystem");
    expect(invocation.target().triple() == "x86_64-unknown-linux-gnu",
           "Book 1 target is the default target configuration");
    expect(invocation.optimization() == OptimizationLevel::O2,
           "production default optimization is O2");
    expect(invocation.diagnosticOptions().color == DiagnosticColorMode::Auto &&
               invocation.diagnosticOptions().error_limit == 10 &&
               invocation.diagnosticOptions().tab_width == 8,
           "diagnostic defaults are auto color, ten errors, and eight-column tabs");
  }

  const auto terminated = arguments({"--", "-generated.go"});
  auto terminated_result = driver.buildCompilation(terminated);
  expect(terminated_result.hasValue() &&
             terminated_result.value().jobs().front().invocation().inputs().front() ==
                 "-generated.go",
         "-- permits an input path beginning with a dash");
}

void testInvalidArguments() {
  Driver driver;

  const auto no_input_args = arguments({});
  auto no_input = driver.buildCompilation(no_input_args);
  expect(!no_input && no_input.error().code == DriverErrorCode::MissingInput,
         "missing input is a stable command-line error");

  const auto unknown_args = arguments({"--unknown", "main.go"});
  auto unknown = driver.buildCompilation(unknown_args);
  expect(!unknown && unknown.error().code == DriverErrorCode::UnknownArgument,
         "unknown option is rejected");

  const auto bad_optimization_args = arguments({"-Ofast", "main.go"});
  auto bad_optimization = driver.buildCompilation(bad_optimization_args);
  expect(!bad_optimization &&
             bad_optimization.error().code == DriverErrorCode::InvalidOptimizationLevel,
         "unsupported optimization spelling is rejected");

  const auto bad_dump_args = arguments({"--dump=ast,", "main.go"});
  auto bad_dump = driver.buildCompilation(bad_dump_args);
  expect(!bad_dump && bad_dump.error().code == DriverErrorCode::InvalidDumpKind,
         "empty item in dump list is rejected");

  const auto missing_value_args = arguments({"-o"});
  auto missing_value = driver.buildCompilation(missing_value_args);
  expect(!missing_value && missing_value.error().code == DriverErrorCode::MissingArgumentValue,
         "option missing its value is rejected before input validation");

  const auto empty_output_args = arguments({"--output=", "main.go"});
  auto empty_output = driver.buildCompilation(empty_output_args);
  expect(!empty_output && empty_output.error().code == DriverErrorCode::EmptyOutput,
         "explicit empty output is rejected");

  const auto empty_target_args = arguments({"--target=", "main.go"});
  auto empty_target = driver.buildCompilation(empty_target_args);
  expect(!empty_target && empty_target.error().code == DriverErrorCode::EmptyTarget,
         "explicit empty target is rejected");

  const auto conflict_args = arguments({"--help", "--version"});
  auto conflict = driver.buildCompilation(conflict_args);
  expect(!conflict && conflict.error().code == DriverErrorCode::ConflictingRequest,
         "help and version modes cannot silently shadow each other");

  const auto bad_color_args = arguments({"--color=sometimes", "main.go"});
  auto bad_color = driver.buildCompilation(bad_color_args);
  expect(!bad_color && bad_color.error().code == DriverErrorCode::InvalidDiagnosticColor,
         "unknown diagnostic color policy is rejected");

  const auto bad_limit_args = arguments({"--error-limit=4294967296", "main.go"});
  auto bad_limit = driver.buildCompilation(bad_limit_args);
  expect(!bad_limit && bad_limit.error().code == DriverErrorCode::InvalidErrorLimit,
         "overflowing error limits are rejected without wrapping");

  const auto bad_tab_args = arguments({"--tab-width=0", "main.go"});
  auto bad_tab = driver.buildCompilation(bad_tab_args);
  expect(!bad_tab && bad_tab.error().code == DriverErrorCode::InvalidDiagnosticTabWidth,
         "diagnostic tab width zero is rejected");
}

void testExecutionAndOutputRouting() {
  Driver driver;
  std::ostringstream output;
  std::ostringstream error;

  const auto help_args = arguments({"--help"});
  int status = driver.run(help_args, output, error);
  expect(status == static_cast<int>(DriverExitCode::Success) &&
             output.str().find("USAGE: lion") != std::string::npos && error.str().empty(),
         "help succeeds on stdout without an error diagnostic");

  output.str({});
  output.clear();
  error.str({});
  error.clear();
  const auto plan_args = arguments({"--print-plan", "--dump=hir", "-Os", "main.go"});
  status = driver.run(plan_args, output, error);
  expect(status == static_cast<int>(DriverExitCode::Success) &&
             output.str().find("action: emit-object") != std::string::npos &&
             output.str().find("optimization: Os") != std::string::npos &&
             output.str().find("diagnostics: color=auto,error-limit=10,tab-width=8") !=
                 std::string::npos &&
             output.str().find("dumps: hir") != std::string::npos && error.str().empty(),
         "print-plan observes the typed job without executing frontend work");

  output.str({});
  output.clear();
  error.str({});
  error.clear();
  const auto compile_args = arguments({"main.go"});
  status = driver.run(compile_args, output, error);
  expect(status == static_cast<int>(DriverExitCode::CompilationFailure) && output.str().empty() &&
             error.str().find("lion: error[L1001]: unable to open source file 'main.go'") == 0 &&
             error.str().find("lion: error:") == std::string::npos,
         "source loading failures remain honest compilation failures");

  output.str({});
  output.clear();
  error.str({});
  error.clear();
  status = driver.run(compile_args, output, error, DriverEnvironment{true});
  expect(status == static_cast<int>(DriverExitCode::CompilationFailure) &&
             error.str().find("\x1b[1;31merror\x1b[0m[L1001]") != std::string::npos,
         "auto color follows the driver's explicit terminal capability");

  output.str({});
  output.clear();
  error.str({});
  error.clear();
  const auto invalid_args = arguments({"--bad"});
  status = driver.run(invalid_args, output, error);
  expect(status == static_cast<int>(DriverExitCode::CommandLineError) && output.str().empty() &&
             error.str().find("lion: error: unknown argument") == 0,
         "command-line errors use exit 2 and stderr");
}

class ThrowingStreamBuffer final : public std::streambuf {
protected:
  int_type overflow(int_type) override { throw std::runtime_error("injected stream failure"); }
};

void testInternalFailureBoundary() {
  Driver driver;
  ThrowingStreamBuffer buffer;
  std::ostream broken_output(&buffer);
  broken_output.exceptions(std::ios::badbit);
  std::ostringstream error;
  const int status = driver.run(arguments({"--help"}), broken_output, error);
  expect(status == static_cast<int>(DriverExitCode::InternalFailure) &&
             error.str() == "lion: internal compiler error: unhandled exception: "
                            "injected stream failure\n",
         "the Driver composition root converts an unhandled exception into exit 70 and an ICE");
}

} // namespace

int main() {
  testFullCompilePlan();
  testDefaultsAndOptionTerminator();
  testInvalidArguments();
  testExecutionAndOutputRouting();
  testInternalFailureBoundary();
  if (failures != 0) {
    std::cerr << failures << " driver test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS driver parsing/job/execution tests\n";
  return 0;
}
