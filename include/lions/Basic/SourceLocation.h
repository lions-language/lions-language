// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_SOURCELOCATION_H
#define LIONS_BASIC_SOURCELOCATION_H

#include <cstdint>

namespace lions {

class SourceManager;

// A source-instance identity allocated by one SourceManager. The numeric value
// is not a persistent file identity and must not cross compilation sessions.
class FileID final {
public:
  constexpr FileID() noexcept = default;

  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr bool isInvalid() const noexcept { return !isValid(); }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }

  friend constexpr bool operator==(FileID, FileID) noexcept = default;

private:
  friend class SourceManager;
  explicit constexpr FileID(std::uint32_t value) noexcept : value_(value) {}

  std::uint32_t value_ = 0;
};

class SourceLocation final {
public:
  constexpr SourceLocation() noexcept = default;

  [[nodiscard]] constexpr bool isValid() const noexcept { return file_.isValid(); }
  [[nodiscard]] constexpr bool isInvalid() const noexcept { return !isValid(); }
  [[nodiscard]] constexpr FileID file() const noexcept { return file_; }
  [[nodiscard]] constexpr std::uint32_t offset() const noexcept { return offset_; }

  friend constexpr bool operator==(SourceLocation, SourceLocation) noexcept = default;

private:
  friend class SourceManager;
  constexpr SourceLocation(FileID file, std::uint32_t offset) noexcept
      : file_(file), offset_(offset) {}

  FileID file_;
  std::uint32_t offset_ = 0;
};

// A byte range in one source buffer. The end location is excluded, and may be
// the EOF offset. Valid instances are created by SourceManager after it checks
// both endpoints.
class SourceSpan final {
public:
  constexpr SourceSpan() noexcept = default;

  [[nodiscard]] constexpr bool isValid() const noexcept {
    return begin_.isValid() && end_.isValid();
  }
  [[nodiscard]] constexpr bool isInvalid() const noexcept { return !isValid(); }
  [[nodiscard]] constexpr bool isEmpty() const noexcept { return isValid() && begin_ == end_; }
  [[nodiscard]] constexpr SourceLocation begin() const noexcept { return begin_; }
  [[nodiscard]] constexpr SourceLocation end() const noexcept { return end_; }

  friend constexpr bool operator==(SourceSpan, SourceSpan) noexcept = default;

private:
  friend class SourceManager;
  constexpr SourceSpan(SourceLocation begin, SourceLocation end) noexcept
      : begin_(begin), end_(end) {}

  SourceLocation begin_;
  SourceLocation end_;
};

static_assert(sizeof(FileID) == 4, "FileID must remain a compact scalar identity");
static_assert(sizeof(SourceLocation) == 8, "SourceLocation must remain a compact file/offset pair");
static_assert(sizeof(SourceSpan) == 16, "SourceSpan must remain two compact locations");

} // namespace lions

#endif
