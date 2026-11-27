// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_DRIVER_WORKFLOWDRIVER_H
#define LIONS_DRIVER_WORKFLOWDRIVER_H

#include "lions/Driver/Driver.h"

#include <iosfwd>
#include <string_view>
#include <vector>

namespace lions::driver {

[[nodiscard]] bool isWorkflowSubcommand(std::string_view argument) noexcept;

[[nodiscard]] int runWorkflowCommand(const std::vector<std::string_view> &arguments,
                                     std::ostream &standard_output,
                                     std::ostream &standard_error,
                                     const DriverEnvironment &environment);

} // namespace lions::driver

#endif
