// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <time.h>

extern "C" std::int64_t lionsBenchInteger(std::int64_t, std::int64_t)
    asm("lions$book05$2Fbench$2Dinteger");
extern "C" std::int64_t lionsBenchBranch(std::int64_t, std::int64_t)
    asm("lions$book05$2Fbench$2Dbranch");
extern "C" std::int64_t lionsBenchCall(std::int64_t, std::int64_t)
    asm("lions$book05$2Fbench$2Dcall");

namespace {

using Kernel = std::int64_t (*)(std::int64_t, std::int64_t);

bool parseSigned(const char *text, std::int64_t &value) {
  errno = 0;
  char *end = nullptr;
  const long long parsed = std::strtoll(text, &end, 10);
  if (errno != 0 || end == text || *end != '\0') {
    return false;
  }
  value = static_cast<std::int64_t>(parsed);
  return true;
}

bool parseUnsigned(const char *text, std::uint64_t &value) {
  errno = 0;
  char *end = nullptr;
  const unsigned long long parsed = std::strtoull(text, &end, 0);
  if (errno != 0 || end == text || *end != '\0') {
    return false;
  }
  value = static_cast<std::uint64_t>(parsed);
  return true;
}

std::uint64_t nanoseconds(const timespec &start, const timespec &finish) {
  const auto seconds = static_cast<std::uint64_t>(finish.tv_sec - start.tv_sec);
  const auto start_nanoseconds = static_cast<std::uint64_t>(start.tv_nsec);
  const auto finish_nanoseconds = static_cast<std::uint64_t>(finish.tv_nsec);
  if (finish_nanoseconds >= start_nanoseconds) {
    return seconds * 1000000000ULL + finish_nanoseconds - start_nanoseconds;
  }
  return (seconds - 1U) * 1000000000ULL +
         (1000000000ULL + finish_nanoseconds - start_nanoseconds);
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 4) {
    std::fprintf(stderr, "usage: %s <integer|branch|call> <iterations> <seed>\n", argv[0]);
    return 2;
  }
  Kernel kernel = nullptr;
  const char *benchmark = nullptr;
  if (std::strcmp(argv[1], "integer") == 0) {
    kernel = lionsBenchInteger;
    benchmark = "BenchmarkBook05IntegerMix";
  } else if (std::strcmp(argv[1], "branch") == 0) {
    kernel = lionsBenchBranch;
    benchmark = "BenchmarkBook05BranchMix";
  } else if (std::strcmp(argv[1], "call") == 0) {
    kernel = lionsBenchCall;
    benchmark = "BenchmarkBook05CallMultiReturn";
  } else {
    std::fprintf(stderr, "unknown benchmark kernel: %s\n", argv[1]);
    return 2;
  }
  std::int64_t iterations = 0;
  std::uint64_t seed_bits = 0;
  if (!parseSigned(argv[2], iterations) || iterations <= 0 ||
      !parseUnsigned(argv[3], seed_bits)) {
    std::fprintf(stderr, "invalid benchmark iterations or seed\n");
    return 2;
  }
  timespec start{};
  timespec finish{};
  if (clock_gettime(CLOCK_MONOTONIC_RAW, &start) != 0) {
    return 3;
  }
  const std::int64_t checksum =
      kernel(static_cast<std::int64_t>(seed_bits), iterations);
  if (clock_gettime(CLOCK_MONOTONIC_RAW, &finish) != 0) {
    return 3;
  }
  const std::uint64_t elapsed = nanoseconds(start, finish);
  const double nanoseconds_per_operation =
      static_cast<double>(elapsed) / static_cast<double>(iterations);
  std::printf("checksum=%" PRIu64 "\n", static_cast<std::uint64_t>(checksum));
  std::printf("%s %" PRId64 " %.9f ns/op\n", benchmark, iterations,
              nanoseconds_per_operation);
  return 0;
}
