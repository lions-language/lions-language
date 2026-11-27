// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/GCABI.h"

#include <cstddef>
#include <cstdint>
#include <iostream>

namespace {

namespace gcabi = lions::runtime::gcabi;

int failures = 0;

void expect(bool condition, const char *message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

} // namespace

int main() {
  gcabi::StackMapHeader header;
  header.site_count = 1;
  header.root_count = 2;
  expect(gcabi::validHeader(header), "default header is the v0 candidate");

  gcabi::StackMapSite site;
  site.patchpoint_id = 0x7000000000000001ULL;
  site.function_id = 0x7f89a310d2e40911ULL;
  site.safepoint_id = 1;
  site.root_count = 2;
  expect(gcabi::validSite(header, site), "site root range is bounded by the header");

  gcabi::StackMapRoot direct;
  direct.local_id = 3;
  direct.location_index = 0;
  expect(gcabi::validRoot(direct), "direct root has one physical location");

  gcabi::StackMapRoot interior;
  interior.local_id = 4;
  interior.base_local_id = 3;
  interior.location_index = 2;
  interior.base_location_index = 1;
  interior.kind = gcabi::RootKind::Interior;
  interior.flags = gcabi::RootBaseAlsoLive;
  expect(gcabi::validRoot(interior), "interior root carries an explicit base relation");

  std::uint32_t rejected = 0;
  auto bad_header = header;
  ++bad_header.version;
  rejected += !gcabi::validHeader(bad_header);
  bad_header = header;
  bad_header.magic ^= 1U;
  rejected += !gcabi::validHeader(bad_header);
  bad_header = header;
  --bad_header.header_size;
  rejected += !gcabi::validHeader(bad_header);
  bad_header = header;
  --bad_header.site_size;
  rejected += !gcabi::validHeader(bad_header);

  auto bad_site = site;
  bad_site.patchpoint_id = 0;
  rejected += !gcabi::validSite(header, bad_site);
  bad_site = site;
  bad_site.function_id = 0;
  rejected += !gcabi::validSite(header, bad_site);
  bad_site = site;
  bad_site.safepoint_id = 0;
  rejected += !gcabi::validSite(header, bad_site);
  bad_site = site;
  bad_site.first_root = 1;
  rejected += !gcabi::validSite(header, bad_site);
  bad_site = site;
  bad_site.flags = static_cast<std::uint32_t>(
      gcabi::SiteRelocatesStackPointers) << 1U;
  rejected += !gcabi::validSite(header, bad_site);

  auto bad_root = direct;
  bad_root.local_id = 0;
  rejected += !gcabi::validRoot(bad_root);
  bad_root = direct;
  bad_root.base_local_id = 2;
  rejected += !gcabi::validRoot(bad_root);
  bad_root = interior;
  bad_root.base_location_index = 0xffffU;
  rejected += !gcabi::validRoot(bad_root);
  bad_root = interior;
  bad_root.reserved = 1;
  rejected += !gcabi::validRoot(bad_root);

  expect(rejected == 13, "all 13 malformed header/site/root mutations fail closed");
  expect(sizeof(gcabi::StackMapHeader) == 24 && sizeof(gcabi::StackMapSite) == 32 &&
             sizeof(gcabi::StackMapRoot) == 16 &&
             offsetof(gcabi::StackMapSite, function_id) == 8 &&
             offsetof(gcabi::StackMapRoot, location_index) == 8,
         "candidate wire sizes and offsets are exact");

  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 7 slice 01 ABI: 3 records, 13 invalid mutations rejected\n";
  return 0;
}
