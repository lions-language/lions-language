// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size);
extern "C" void __sanitizer_set_death_callback(void (*)()) __attribute__((weak));

namespace {

int artifact_fd = -1;
const std::uint8_t *current_data = nullptr;
std::size_t current_size = 0;

void saveCrashingInput() noexcept {
  if (artifact_fd < 0 || current_data == nullptr)
    return;
  static_cast<void>(::lseek(artifact_fd, 0, SEEK_SET));
  static_cast<void>(::ftruncate(artifact_fd, 0));
  std::size_t written = 0;
  while (written < current_size) {
    const ssize_t count = ::write(artifact_fd, current_data + written, current_size - written);
    if (count <= 0)
      break;
    written += static_cast<std::size_t>(count);
  }
  static_cast<void>(::fsync(artifact_fd));
}

std::uint64_t random(std::uint64_t &state) noexcept {
  state ^= state << 13;
  state ^= state >> 7;
  state ^= state << 17;
  return state;
}

[[noreturn]] void usage(std::string_view message) {
  std::cerr << "error: " << message << '\n'
            << "usage: structured-fuzzer --seed N --seconds N --max-input-bytes N "
               "--artifact-dir DIR CORPUS...\n";
  std::exit(2);
}

std::uint64_t parseUnsigned(const char *text, std::string_view name) {
  char *end = nullptr;
  const auto value = std::strtoull(text, &end, 0);
  if (text[0] == '\0' || end == nullptr || *end != '\0')
    usage("invalid " + std::string(name));
  return static_cast<std::uint64_t>(value);
}

std::string readFile(const std::string &path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream)
    usage("cannot read corpus file " + path);
  return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

void mutate(std::string &input, std::uint64_t &state, std::size_t limit) {
  constexpr std::string_view alphabet =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+-*/%&|^<>=!~"
      "()[]{}.,;:\"'` \t\n\r";
  const std::uint32_t edits = 1 + static_cast<std::uint32_t>(random(state) % 8);
  for (std::uint32_t edit = 0; edit < edits; ++edit) {
    const std::uint32_t operation = static_cast<std::uint32_t>(random(state) % 5);
    const std::size_t position = input.empty() ? 0 : random(state) % (input.size() + 1);
    if (operation == 0 && !input.empty() && position < input.size()) {
      input.erase(position, 1);
    } else if (operation <= 2 && input.size() < limit) {
      const char byte = operation == 1 ? alphabet[random(state) % alphabet.size()]
                                       : static_cast<char>(random(state) & 0xffU);
      input.insert(input.begin() + static_cast<std::ptrdiff_t>(position), byte);
    } else if (operation == 3 && !input.empty() && position < input.size()) {
      input[position] = static_cast<char>(random(state) & 0xffU);
    } else if (input.size() + 2 <= limit) {
      constexpr std::string_view pairs[] = {"()", "[]", "{}", "\"\"", "//", "/*"};
      const auto pair = pairs[random(state) % (sizeof(pairs) / sizeof(pairs[0]))];
      input.insert(position, pair);
    }
  }
}

} // namespace

int main(int argc, char **argv) {
  std::uint64_t seed = 0;
  std::uint64_t seconds = 0;
  std::size_t max_input_bytes = 4096;
  std::string artifact_dir;
  std::vector<std::string> corpus_paths;
  for (int index = 1; index < argc; ++index) {
    const std::string_view argument(argv[index]);
    if (argument == "--seed" && index + 1 < argc)
      seed = parseUnsigned(argv[++index], "seed");
    else if (argument == "--seconds" && index + 1 < argc)
      seconds = parseUnsigned(argv[++index], "seconds");
    else if (argument == "--max-input-bytes" && index + 1 < argc)
      max_input_bytes = static_cast<std::size_t>(parseUnsigned(argv[++index], "max input bytes"));
    else if (argument == "--artifact-dir" && index + 1 < argc)
      artifact_dir = argv[++index];
    else if (!argument.empty() && argument.front() != '-')
      corpus_paths.emplace_back(argument);
    else
      usage("unknown or incomplete option " + std::string(argument));
  }
  if (seed == 0 || seconds == 0 || max_input_bytes == 0 || artifact_dir.empty() ||
      corpus_paths.empty())
    usage("all options and at least one corpus file are required");

  std::vector<std::string> corpus;
  for (const auto &path : corpus_paths) {
    std::string input = readFile(path);
    if (input.size() > max_input_bytes)
      input.resize(max_input_bytes);
    corpus.push_back(std::move(input));
  }
  const std::string artifact_path = artifact_dir + "/crash-input.go";
  artifact_fd = ::open(artifact_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (artifact_fd < 0)
    usage("cannot create crash artifact");
  if (__sanitizer_set_death_callback != nullptr) {
    __sanitizer_set_death_callback(saveCrashingInput);
  }

  std::uint64_t state = seed;
  std::uint64_t iterations = 0;
  const auto started = std::chrono::steady_clock::now();
  const auto deadline = started + std::chrono::seconds(seconds);
  do {
    std::string input = corpus[random(state) % corpus.size()];
    mutate(input, state, max_input_bytes);
    current_data = reinterpret_cast<const std::uint8_t *>(input.data());
    current_size = input.size();
    static_cast<void>(LLVMFuzzerTestOneInput(current_data, current_size));
    current_data = nullptr;
    current_size = 0;
    ++iterations;
  } while (std::chrono::steady_clock::now() < deadline);

  static_cast<void>(::close(artifact_fd));
  artifact_fd = -1;
  static_cast<void>(::unlink(artifact_path.c_str()));
  const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started);
  std::cout << "PASS structured fuzz seed=" << seed << " iterations=" << iterations
            << " seconds=" << elapsed.count() << '\n';
  return 0;
}
