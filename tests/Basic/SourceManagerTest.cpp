// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/SourceManager.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using lions::FileID;
using lions::SourceBufferKind;
using lions::SourceErrorCode;
using lions::SourceLocation;
using lions::SourceManager;
using lions::SourceManagerOptions;
using lions::SourceOrigin;
using lions::SourceOriginKind;
using lions::SourceSpan;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void testIdentityLocationsAndLines() {
  SourceManager manager;
  expect(manager.fileCount() == 0, "a SourceManager starts empty");

  const std::string text = "a\nx\xC3\xA9z\n";
  auto first = manager.addVirtualFile("same.go", text);
  auto second = manager.addVirtualFile("same.go", "package second\n");
  expect(first.hasValue() && second.hasValue(), "virtual buffers can be registered");
  if (!first || !second) {
    return;
  }
  expect(first.value() != second.value(),
         "equal display names still receive distinct source-instance FileIDs");
  expect(first.value().value() == 1 && second.value().value() == 2,
         "FileIDs are monotonic within one manager");

  auto buffer = manager.getBuffer(first.value());
  expect(buffer.hasValue(), "a valid FileID resolves to its buffer");
  if (buffer) {
    expect(buffer.value().get().kind() == SourceBufferKind::Virtual,
           "in-memory test input remains marked virtual");
    expect(buffer.value().get().physicalPath().empty(),
           "a virtual buffer does not invent a physical path");
    expect(buffer.value().get().lineCount() == 3,
           "a trailing LF creates an empty final physical line");
  }

  auto z = manager.getLocation(first.value(), 5);
  auto eof = manager.getLocation(first.value(), text.size());
  expect(z.hasValue() && eof.hasValue(), "ordinary and EOF byte offsets are valid locations");
  if (z) {
    auto position = manager.resolve(z.value());
    expect(position.hasValue() && position.value().line == 2 && position.value().byte_column == 4,
           "UTF-8 source columns count bytes and remain 1-based");
    expect(position.hasValue() && position.value().source_name == "same.go",
           "resolved positions retain their source name");
  }
  if (eof) {
    auto position = manager.resolve(eof.value());
    expect(position.hasValue() && position.value().line == 3 && position.value().byte_column == 1,
           "EOF after LF resolves to the first column of the final empty line");
  }

  auto line_two = manager.getLineText(first.value(), 2);
  auto line_three = manager.getLineText(first.value(), 3);
  expect(line_two.hasValue() && line_two.value() == std::string_view(text).substr(2, 4),
         "line text excludes its LF while preserving UTF-8 bytes");
  expect(line_three.hasValue() && line_three.value().empty(),
         "the final empty line can be queried");

  auto out_of_range = manager.getLocation(first.value(), text.size() + 1);
  auto invalid_file = manager.getLocation(FileID{}, 0);
  auto invalid_line = manager.getLineText(first.value(), 0);
  expect(!out_of_range && out_of_range.error().code == SourceErrorCode::OffsetOutOfRange,
         "locations past EOF are rejected structurally");
  expect(!invalid_file && invalid_file.error().code == SourceErrorCode::InvalidFileID,
         "FileID zero remains the invalid sentinel");
  expect(!invalid_line && invalid_line.error().code == SourceErrorCode::InvalidLineNumber,
         "line zero is rejected because public line numbers are 1-based");

  auto crlf = manager.addVirtualFile("crlf.go", "a\r\nb");
  auto crlf_second_line = crlf ? manager.getLocation(crlf.value(), 3)
                               : lions::SourceResult<SourceLocation>::failure(
                                     lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  auto crlf_position = crlf_second_line
                           ? manager.resolve(crlf_second_line.value())
                           : lions::SourceResult<lions::SourcePosition>::failure(
                                 lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  auto crlf_first_line = crlf ? manager.getLineText(crlf.value(), 1)
                              : lions::SourceResult<std::string_view>::failure(
                                    lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  expect(crlf_position.hasValue() && crlf_position.value().line == 2 &&
             crlf_position.value().byte_column == 1,
         "CRLF advances one physical line after its LF byte");
  expect(crlf_first_line.hasValue() && crlf_first_line.value() == "a",
         "line text removes the CRLF terminator without changing stored bytes");

  auto empty = manager.addVirtualFile("empty.go", "");
  auto empty_eof = empty ? manager.getLocation(empty.value(), 0)
                         : lions::SourceResult<SourceLocation>::failure(
                               lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  auto empty_position = empty_eof
                            ? manager.resolve(empty_eof.value())
                            : lions::SourceResult<lions::SourcePosition>::failure(
                                  lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  expect(empty_position.hasValue() && empty_position.value().line == 1 &&
             empty_position.value().byte_column == 1,
         "an empty source still has a resolvable EOF at line 1 column 1");
}

void testSpansAndStableViews() {
  SourceManager manager;
  auto file = manager.addVirtualFile("span.go", "012345\n");
  expect(file.hasValue(), "span fixture registers");
  if (!file) {
    return;
  }
  auto begin = manager.getLocation(file.value(), 1);
  auto end = manager.getLocation(file.value(), 4);
  auto eof = manager.getLocation(file.value(), 7);
  expect(begin && end && eof, "span endpoints resolve");
  if (!begin || !end || !eof) {
    return;
  }

  auto span = manager.getSpan(begin.value(), end.value());
  auto empty = manager.getSpan(eof.value(), eof.value());
  expect(span.hasValue() && manager.slice(span.value()).hasValue() &&
             manager.slice(span.value()).value() == "123",
         "SourceSpan uses a byte-oriented half-open interval");
  expect(empty.hasValue() && empty.value().isEmpty() && manager.slice(empty.value()).hasValue() &&
             manager.slice(empty.value()).value().empty(),
         "an empty span at EOF is valid");

  auto reversed = manager.getSpan(end.value(), begin.value());
  auto other = manager.addVirtualFile("other.go", "x");
  auto other_location = other ? manager.getLocation(other.value(), 0)
                              : lions::SourceResult<SourceLocation>::failure(
                                    lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  auto cross_file = other_location ? manager.getSpan(begin.value(), other_location.value())
                                   : lions::SourceResult<SourceSpan>::failure(lions::SourceError{
                                         SourceErrorCode::InvalidFileID, "fixture"});
  expect(!reversed && reversed.error().code == SourceErrorCode::ReversedSpan,
         "reversed spans are rejected");
  expect(!cross_file && cross_file.error().code == SourceErrorCode::CrossFileSpan,
         "one span cannot silently cross buffers");

  auto original_contents = manager.getContents(file.value());
  expect(original_contents.hasValue(), "contents can be borrowed");
  if (!original_contents) {
    return;
  }
  const char *original_data = original_contents.value().data();
  for (int index = 0; index < 128; ++index) {
    auto added = manager.addVirtualFile("small-" + std::to_string(index), "x");
    expect(added.hasValue(), "later virtual buffers register");
  }
  expect(original_contents.value().data() == original_data &&
             original_contents.value() == "012345\n",
         "borrowed contents remain stable after the file table grows");
}

void testOriginChainsAndValidation() {
  SourceManager manager;
  auto root = manager.addVirtualFile("root.go", "import \"dep\"\n");
  expect(root.hasValue(), "root source registers");
  if (!root) {
    return;
  }
  auto import_site = manager.getLocation(root.value(), 0);
  auto imported = import_site
                      ? manager.addVirtualFile("dep.go", "include",
                                               SourceOrigin::importedAt(import_site.value()))
                      : lions::SourceResult<FileID>::failure(
                            lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  expect(imported.hasValue(), "an import origin accepts an existing trigger location");
  if (!imported) {
    return;
  }
  auto include_site = manager.getLocation(imported.value(), 3);
  auto included = include_site
                      ? manager.addVirtualFile("fragment.inc", "fragment",
                                               SourceOrigin::includedAt(include_site.value()))
                      : lions::SourceResult<FileID>::failure(
                            lions::SourceError{SourceErrorCode::InvalidFileID, "fixture"});
  expect(included.hasValue(), "an include origin accepts an existing trigger location");
  if (included) {
    auto chain = manager.getOriginChain(included.value());
    expect(chain.hasValue() && chain.value() == std::vector<FileID>({root.value(), imported.value(),
                                                                     included.value()}),
           "origin chains are returned root-to-leaf without conflating import and include");
    auto included_buffer = manager.getBuffer(included.value());
    expect(included_buffer.hasValue() &&
               included_buffer.value().get().origin().kind() == SourceOriginKind::Include,
           "the immediate origin kind remains inspectable");
  }

  auto missing_trigger =
      manager.addVirtualFile("bad.go", "bad", SourceOrigin::importedAt(SourceLocation{}));
  expect(!missing_trigger && missing_trigger.error().code == SourceErrorCode::InvalidSourceOrigin,
         "non-direct origins require a valid trigger in the same manager");
}

void testPhysicalFilesAndLimits(std::string_view fixture_path) {
  SourceManager manager;
  auto physical = manager.loadFile(std::string(fixture_path));
  auto physical_again = manager.loadFile(std::string(fixture_path));
  expect(physical.hasValue(), "a physical source file is read in binary mode");
  expect(physical_again.hasValue() && physical.hasValue() &&
             physical_again.value() != physical.value(),
         "loading one physical path twice preserves two source-instance identities");
  if (physical) {
    auto buffer = manager.getBuffer(physical.value());
    expect(buffer.hasValue() && buffer.value().get().kind() == SourceBufferKind::Physical,
           "disk-backed bytes remain marked physical");
    expect(buffer.hasValue() && buffer.value().get().physicalPath() == fixture_path,
           "the supplied physical path remains available without hidden canonicalization");
    expect(buffer.hasValue() &&
               buffer.value().get().contents().find("package fixture") != std::string_view::npos,
           "physical file content is owned by the manager");
  }

  auto missing = manager.loadFile(std::string(fixture_path) + ".missing");
  expect(!missing && missing.error().code == SourceErrorCode::FileOpenFailed,
         "a missing physical file has a structured open failure");

  SourceManagerOptions byte_options;
  byte_options.max_file_bytes = 4;
  SourceManager byte_limited(byte_options);
  auto virtual_too_large = byte_limited.addVirtualFile("large.go", "12345");
  auto physical_too_large = byte_limited.loadFile(std::string(fixture_path));
  expect(!virtual_too_large && virtual_too_large.error().code == SourceErrorCode::FileTooLarge,
         "virtual sources honor the configured byte limit");
  expect(!physical_too_large && physical_too_large.error().code == SourceErrorCode::FileTooLarge,
         "physical reads stop at the configured byte limit");

  SourceManagerOptions file_options;
  file_options.max_files = 1;
  SourceManager file_limited(file_options);
  auto allowed = file_limited.addVirtualFile("one.go", "");
  auto denied = file_limited.addVirtualFile("two.go", "");
  expect(allowed.hasValue() && !denied && denied.error().code == SourceErrorCode::TooManyFiles,
         "FileID allocation fails closed at the configured file limit");

  auto empty_name = manager.addVirtualFile("", "content");
  expect(!empty_name && empty_name.error().code == SourceErrorCode::EmptyName,
         "anonymous virtual sources require an explicit display name");
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: lions-basic-unit-tests <physical-source-fixture>\n";
    return 2;
  }
  testIdentityLocationsAndLines();
  testSpansAndStableViews();
  testOriginChainsAndValidation();
  testPhysicalFilesAndLimits(argv[1]);
  if (failures != 0) {
    std::cerr << failures << " SourceManager test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS SourceManager identity/location/span/origin tests\n";
  return 0;
}
