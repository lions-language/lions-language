// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_SOURCEMANAGER_H
#define LIONS_BASIC_SOURCEMANAGER_H

#include "lions/Basic/Result.h"
#include "lions/Basic/SourceLocation.h"

#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace lions {

enum class SourceBufferKind : std::uint8_t {
  Physical,
  Virtual,
};

// Source origin records why a source instance entered this compilation. It is
// deliberately independent of whether the bytes came from disk or memory.
enum class SourceOriginKind : std::uint8_t {
  Direct,
  Import,
  Include,
  Generated,
};

class SourceOrigin final {
public:
  [[nodiscard]] static constexpr SourceOrigin direct() noexcept { return SourceOrigin{}; }
  [[nodiscard]] static constexpr SourceOrigin importedAt(SourceLocation trigger) noexcept {
    return SourceOrigin(SourceOriginKind::Import, trigger);
  }
  [[nodiscard]] static constexpr SourceOrigin includedAt(SourceLocation trigger) noexcept {
    return SourceOrigin(SourceOriginKind::Include, trigger);
  }
  [[nodiscard]] static constexpr SourceOrigin generatedAt(SourceLocation trigger) noexcept {
    return SourceOrigin(SourceOriginKind::Generated, trigger);
  }

  [[nodiscard]] constexpr SourceOriginKind kind() const noexcept { return kind_; }
  [[nodiscard]] constexpr SourceLocation trigger() const noexcept { return trigger_; }

private:
  constexpr SourceOrigin() noexcept = default;
  constexpr SourceOrigin(SourceOriginKind kind, SourceLocation trigger) noexcept
      : kind_(kind), trigger_(trigger) {}

  SourceOriginKind kind_ = SourceOriginKind::Direct;
  SourceLocation trigger_;
};

enum class SourceErrorCode : std::uint8_t {
  EmptyName,
  TooManyFiles,
  FileTooLarge,
  FileOpenFailed,
  FileReadFailed,
  InvalidFileID,
  OffsetOutOfRange,
  CrossFileSpan,
  ReversedSpan,
  InvalidSourceOrigin,
  InvalidLineNumber,
};

struct SourceError final {
  SourceErrorCode code;
  std::string message;
};

template <typename Value> using SourceResult = Result<Value, SourceError>;

inline constexpr std::uint32_t kMaximumSourceFileBytes =
    std::numeric_limits<std::uint32_t>::max() - 1;

struct SourceManagerOptions final {
  // One value is reserved so even an all-newline file has a representable
  // 1-based line count.
  std::uint32_t max_file_bytes = kMaximumSourceFileBytes;
  std::uint32_t max_files = std::numeric_limits<std::uint32_t>::max();
};

class SourceBuffer final {
public:
  SourceBuffer(const SourceBuffer &) = delete;
  SourceBuffer(SourceBuffer &&) = delete;
  SourceBuffer &operator=(const SourceBuffer &) = delete;
  SourceBuffer &operator=(SourceBuffer &&) = delete;

  [[nodiscard]] FileID id() const noexcept { return id_; }
  [[nodiscard]] SourceBufferKind kind() const noexcept { return kind_; }
  [[nodiscard]] std::string_view name() const noexcept { return name_; }
  [[nodiscard]] std::string_view physicalPath() const noexcept { return physical_path_; }
  [[nodiscard]] std::string_view contents() const noexcept { return contents_; }
  [[nodiscard]] std::uint32_t size() const noexcept {
    return static_cast<std::uint32_t>(contents_.size());
  }
  [[nodiscard]] std::uint32_t lineCount() const noexcept {
    return static_cast<std::uint32_t>(line_starts_.size());
  }
  [[nodiscard]] SourceOrigin origin() const noexcept { return origin_; }

private:
  friend class SourceManager;
  struct PresumedEntry final {
    std::uint32_t applies_at;
    std::uint32_t physical_line;
    std::uint32_t physical_column;
    std::string source_name;
    std::uint32_t line;
    std::uint32_t byte_column;
  };
  SourceBuffer(FileID id, SourceBufferKind kind, std::string name, std::string physical_path,
               std::string contents, SourceOrigin origin, std::vector<std::uint32_t> line_starts);

  FileID id_;
  SourceBufferKind kind_;
  std::string name_;
  std::string physical_path_;
  std::string contents_;
  SourceOrigin origin_;
  std::vector<std::uint32_t> line_starts_;
  std::vector<PresumedEntry> presumed_entries_;
};

struct SourcePosition final {
  FileID file;
  std::uint32_t offset;
  // Physical line and byte column are 1-based. Display columns are a
  // diagnostic-rendering concern.
  std::uint32_t line;
  std::uint32_t byte_column;
  std::string_view source_name;
};

struct PresumedSourcePosition final {
  SourcePosition physical;
  std::string_view source_name;
  std::uint32_t line;
  // A //line form without an explicit column deliberately resolves to 0,
  // matching Go's token.Position contract.
  std::uint32_t byte_column;
};

class SourceManager final {
public:
  explicit SourceManager(SourceManagerOptions options = {});

  SourceManager(const SourceManager &) = delete;
  SourceManager(SourceManager &&) = delete;
  SourceManager &operator=(const SourceManager &) = delete;
  SourceManager &operator=(SourceManager &&) = delete;
  ~SourceManager();

  [[nodiscard]] SourceResult<FileID> addVirtualFile(std::string name, std::string contents,
                                                    SourceOrigin origin = SourceOrigin::direct());
  [[nodiscard]] SourceResult<FileID> loadFile(std::string path,
                                              SourceOrigin origin = SourceOrigin::direct());

  [[nodiscard]] std::size_t fileCount() const noexcept { return files_.size(); }
  // Returned references and views remain valid until this manager is
  // destroyed. SourceBuffer contents never change after registration.
  [[nodiscard]] SourceResult<std::reference_wrapper<const SourceBuffer>>
  getBuffer(FileID file) const;
  [[nodiscard]] SourceResult<std::string_view> getContents(FileID file) const;
  [[nodiscard]] SourceResult<SourceLocation> getLocation(FileID file, std::uint64_t offset) const;
  [[nodiscard]] SourceResult<SourceSpan> getSpan(SourceLocation begin, SourceLocation end) const;
  [[nodiscard]] SourceResult<std::string_view> slice(SourceSpan span) const;
  [[nodiscard]] SourceResult<SourcePosition> resolve(SourceLocation location) const;
  [[nodiscard]] SourceResult<bool> addPresumedLocation(SourceLocation applies_at,
                                                       std::string source_name, std::uint32_t line,
                                                       std::uint32_t byte_column);
  [[nodiscard]] SourceResult<PresumedSourcePosition> resolvePresumed(SourceLocation location) const;
  [[nodiscard]] SourceResult<std::string_view> getLineText(FileID file, std::uint32_t line) const;
  [[nodiscard]] SourceResult<std::vector<FileID>> getOriginChain(FileID file) const;

private:
  [[nodiscard]] SourceResult<FileID> addBuffer(SourceBufferKind kind, std::string name,
                                               std::string physical_path, std::string contents,
                                               SourceOrigin origin);
  [[nodiscard]] SourceResult<std::reference_wrapper<const SourceBuffer>>
  checkedBuffer(FileID file) const;
  [[nodiscard]] SourceResult<SourceLocation> validateLocation(SourceLocation location) const;
  [[nodiscard]] SourceResult<SourceOrigin> validateOrigin(SourceOrigin origin) const;

  SourceManagerOptions options_;
  std::vector<std::unique_ptr<SourceBuffer>> files_;
};

} // namespace lions

#endif
