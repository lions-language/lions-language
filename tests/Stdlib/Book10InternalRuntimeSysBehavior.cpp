// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstdint>
#include <cstdio>

extern "C" std::int64_t trailingZeros32(std::uint32_t)
    asm("lions$internal$2Fruntime$2Fsys$2ETrailingZeros32");
extern "C" std::int64_t trailingZeros64(std::uint64_t)
    asm("lions$internal$2Fruntime$2Fsys$2ETrailingZeros64");
extern "C" std::int64_t trailingZeros8(std::uint8_t)
    asm("lions$internal$2Fruntime$2Fsys$2ETrailingZeros8");
extern "C" std::int64_t len64(std::uint64_t)
    asm("lions$internal$2Fruntime$2Fsys$2ELen64");
extern "C" std::int64_t onesCount64(std::uint64_t)
    asm("lions$internal$2Fruntime$2Fsys$2EOnesCount64");
extern "C" std::int64_t leadingZeros64(std::uint64_t)
    asm("lions$internal$2Fruntime$2Fsys$2ELeadingZeros64");
extern "C" std::int64_t leadingZeros8(std::uint8_t)
    asm("lions$internal$2Fruntime$2Fsys$2ELeadingZeros8");
extern "C" std::int64_t len8(std::uint8_t)
    asm("lions$internal$2Fruntime$2Fsys$2ELen8");
extern "C" std::uint64_t bswap64(std::uint64_t)
    asm("lions$internal$2Fruntime$2Fsys$2EBswap64");
extern "C" std::uint32_t bswap32(std::uint32_t)
    asm("lions$internal$2Fruntime$2Fsys$2EBswap32");
extern "C" void prefetch(std::uintptr_t)
    asm("lions$internal$2Fruntime$2Fsys$2EPrefetch");
extern "C" void prefetchStreamed(std::uintptr_t)
    asm("lions$internal$2Fruntime$2Fsys$2EPrefetchStreamed");
extern "C" bool enableDIT() asm("lions$internal$2Fruntime$2Fsys$2EEnableDIT");
extern "C" bool ditEnabled() asm("lions$internal$2Fruntime$2Fsys$2EDITEnabled");
extern "C" void disableDIT() asm("lions$internal$2Fruntime$2Fsys$2EDisableDIT");
extern "C" bool ditSupported asm("lions$internal$2Fruntime$2Fsys$2EDITSupported");

int main() {
  if (trailingZeros32(0) != 32 || trailingZeros32(1) != 0 ||
      trailingZeros32(8) != 3 || trailingZeros32(0x80000000U) != 31)
    return 1;
  if (trailingZeros64(0) != 64 || trailingZeros64(1) != 0 ||
      trailingZeros64(16) != 4 ||
      trailingZeros64(UINT64_C(0x8000000000000000)) != 63)
    return 2;
  if (trailingZeros8(0) != 8 || trailingZeros8(1) != 0 ||
      trailingZeros8(128) != 7)
    return 3;

  const std::int64_t len_zero = len64(0);
  const std::int64_t len_one = len64(1);
  const std::int64_t len_32 = len64(UINT64_C(0xffffffff));
  const std::int64_t len_64 = len64(UINT64_MAX);
  if (len_zero != 0 || len_one != 1 || len_32 != 32 || len_64 != 64) {
    std::fprintf(stderr, "len64 values=%lld,%lld,%lld,%lld\n",
                 static_cast<long long>(len_zero), static_cast<long long>(len_one),
                 static_cast<long long>(len_32), static_cast<long long>(len_64));
    return 4;
  }
  if (leadingZeros64(0) != 64 || leadingZeros64(1) != 63 ||
      leadingZeros64(UINT64_MAX) != 0)
    return 5;
  if (len8(0) != 0 || len8(1) != 1 || len8(127) != 7 || len8(255) != 8)
    return 6;
  if (leadingZeros8(0) != 8 || leadingZeros8(1) != 7 || leadingZeros8(255) != 0)
    return 7;

  if (onesCount64(0) != 0 || onesCount64(1) != 1 ||
      onesCount64(UINT64_C(0xaaaaaaaaaaaaaaaa)) != 32 ||
      onesCount64(UINT64_MAX) != 64)
    return 8;
  if (bswap64(UINT64_C(0x0102030405060708)) !=
          UINT64_C(0x0807060504030201) ||
      bswap64(0) != 0 || bswap32(UINT32_C(0x01020304)) != UINT32_C(0x04030201) ||
      bswap32(0) != 0)
    return 9;

  prefetch(0);
  prefetchStreamed(0);
  if (ditSupported || enableDIT() || ditEnabled())
    return 10;
  disableDIT();
  if (ditEnabled())
    return 11;

  std::printf("runtime-sys-ok vectors=39\n");
  return 0;
}
