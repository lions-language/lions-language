// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_DRIVER_DRIVER_H
#define LIONS_DRIVER_DRIVER_H

#include "lions/Basic/Result.h"
#include "lions/Frontend/CompilerInvocation.h"

#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::driver {

enum class DriverRequest : std::uint8_t {
  ExecuteJobs,
  PrintHelp,
  PrintVersion,
};

enum class DriverErrorCode : std::uint8_t {
  InvalidAction,
  MissingArgumentValue,
  MissingInput,
  UnknownArgument,
  InvalidOptimizationLevel,
  InvalidDumpKind,
  ConflictingRequest,
  EmptyInput,
  EmptyOutput,
  EmptyTarget,
  InvalidDiagnosticColor,
  InvalidErrorLimit,
  InvalidDiagnosticTabWidth,
};

struct DriverError final {
  DriverErrorCode code;
  std::string argument;
  std::string message;
};

enum class DriverExitCode : int {
  Success = 0,
  CompilationFailure = 1,
  CommandLineError = 2,
  InternalFailure = 70,
};

class FrontendJob final {
public:
  explicit FrontendJob(frontend::CompilerInvocation invocation)
      : invocation_(std::move(invocation)) {}

  FrontendJob(const FrontendJob &) = default;
  FrontendJob(FrontendJob &&) noexcept = default;
  FrontendJob &operator=(const FrontendJob &) = delete;
  FrontendJob &operator=(FrontendJob &&) = delete;

  [[nodiscard]] const frontend::CompilerInvocation &invocation() const noexcept {
    return invocation_;
  }

private:
  frontend::CompilerInvocation invocation_;
};

class Compilation final {
public:
  Compilation(DriverRequest request, bool print_plan, std::vector<FrontendJob> jobs)
      : request_(request), print_plan_(print_plan), jobs_(std::move(jobs)) {}

  Compilation(const Compilation &) = default;
  Compilation(Compilation &&) noexcept = default;
  Compilation &operator=(const Compilation &) = delete;
  Compilation &operator=(Compilation &&) = delete;

  [[nodiscard]] DriverRequest request() const noexcept { return request_; }
  [[nodiscard]] bool shouldPrintPlan() const noexcept { return print_plan_; }
  [[nodiscard]] const std::vector<FrontendJob> &jobs() const noexcept { return jobs_; }

private:
  DriverRequest request_;
  bool print_plan_;
  std::vector<FrontendJob> jobs_;
};

using CompilationResult = Result<Compilation, DriverError>;

struct DriverEnvironment final {
  bool standard_error_supports_color = false;
  std::string executable_path = "lion";
};

class Driver final {
public:
  [[nodiscard]] CompilationResult
  buildCompilation(const std::vector<std::string_view> &arguments) const;

  [[nodiscard]] int run(const std::vector<std::string_view> &arguments,
                        std::ostream &standard_output, std::ostream &standard_error,
                        DriverEnvironment environment = {}) const;

  static void printHelp(std::ostream &output);
  static void printVersion(std::ostream &output);

private:
  static void printPlan(const Compilation &compilation, std::ostream &output);
};

} // namespace lions::driver

#endif
