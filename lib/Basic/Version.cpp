// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Version.h"

#include "lions/Config/Version.inc"

std::string_view lions::getLionsVersion() noexcept { return LIONS_VERSION_STRING; }
