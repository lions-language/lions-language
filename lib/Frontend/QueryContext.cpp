// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/QueryContext.h"

std::string lions::frontend::QueryContext::formatFrame(std::string_view name,
                                                       std::string_view key) {
  std::string frame(name);
  frame += '(';
  frame += key;
  frame += ')';
  return frame;
}
