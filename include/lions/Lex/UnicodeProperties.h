// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_LEX_UNICODEPROPERTIES_H
#define LIONS_LEX_UNICODEPROPERTIES_H

#include <string_view>

namespace lions::lex {

// Uses the same pinned Go 1.24.6 / Unicode 15.0.0 tables as identifier
// lexing. Invalid UTF-8 and the blank identifier are not exported.
[[nodiscard]] bool isGoExportedIdentifier(std::string_view identifier) noexcept;

} // namespace lions::lex

#endif
