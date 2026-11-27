// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Driver/Driver.h"

#include <iostream>
#include <string_view>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
#endif

int main(int argc, const char *const *argv) {
  std::vector<std::string_view> arguments;
  arguments.reserve(static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
  for (int index = 1; index < argc; ++index) {
    arguments.emplace_back(argv[index]);
  }

  lions::driver::Driver driver;
  lions::driver::DriverEnvironment environment;
  environment.executable_path = argc > 0 ? argv[0] : "lion";
#if defined(__unix__) || defined(__APPLE__)
  environment.standard_error_supports_color = ::isatty(STDERR_FILENO) == 1;
#endif
  return driver.run(arguments, std::cout, std::cerr, environment);
}
