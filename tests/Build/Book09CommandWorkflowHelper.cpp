// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstdlib>
#include <iostream>
#include <string_view>

int main(int argument_count, char **arguments) {
  if (argument_count >= 2 && std::string_view(arguments[1]) == "--generate-helper") {
    if (argument_count != 6) {
      std::cerr << "generate helper received the wrong argv\n";
      return 3;
    }
    const char *file = std::getenv("GOFILE");
    const char *line = std::getenv("GOLINE");
    const char *package = std::getenv("GOPACKAGE");
    const char *dollar = std::getenv("DOLLAR");
    if (file == nullptr || line == nullptr || package == nullptr || dollar == nullptr ||
        std::string_view(arguments[2]) != file || std::string_view(arguments[3]) != line ||
        std::string_view(arguments[4]) != package || std::string_view(arguments[5]) != dollar) {
      std::cerr << "generate helper environment and expanded argv differ\n";
      return 4;
    }
    std::cout << "generate-helper file=" << file << " line=" << line
              << " package=" << package << " dollar=" << dollar << '\n';
    return 0;
  }
  if (argument_count == 5 && std::string_view(arguments[1]) == "--contract" &&
      std::string_view(arguments[2]) == "book10-testing-provider-v0" &&
      std::string_view(arguments[3]) == "--plan-digest" &&
      std::string_view(arguments[4]).size() == 64) {
    std::cout << "test-provider contract=book10-testing-provider-v0 digest-bytes=64\n";
    return 0;
  }
  std::cerr << "workflow helper received an unsupported request\n";
  return 2;
}
