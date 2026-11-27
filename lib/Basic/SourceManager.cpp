// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/SourceManager.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <utility>

namespace lions {
namespace {

SourceError error(SourceErrorCode code, std::string message) {
  return SourceError{code, std::move(message)};
}

std::vector<std::uint32_t> findLineStarts(std::string_view contents) {
  std::vector<std::uint32_t> starts{0};
  for (std::size_t offset = 0; offset < contents.size(); ++offset) {
    if (contents[offset] == '\n') {
      starts.push_back(static_cast<std::uint32_t>(offset + 1));
    }
  }
  return starts;
}

} // namespace

SourceBuffer::SourceBuffer(FileID id, SourceBufferKind kind, std::string name,
                           std::string physical_path, std::string contents, SourceOrigin origin,
                           std::vector<std::uint32_t> line_starts)
    : id_(id), kind_(kind), name_(std::move(name)), physical_path_(std::move(physical_path)),
      contents_(std::move(contents)), origin_(origin), line_starts_(std::move(line_starts)) {}

SourceManager::SourceManager(SourceManagerOptions options) : options_(options) {
  options_.max_file_bytes = std::min(options_.max_file_bytes, kMaximumSourceFileBytes);
}

SourceManager::~SourceManager() = default;

SourceResult<FileID> SourceManager::addVirtualFile(std::string name, std::string contents,
                                                   SourceOrigin origin) {
  return addBuffer(SourceBufferKind::Virtual, std::move(name), {}, std::move(contents), origin);
}

SourceResult<FileID> SourceManager::loadFile(std::string path, SourceOrigin origin) {
  if (path.empty()) {
    return SourceResult<FileID>::failure(
        error(SourceErrorCode::EmptyName, "source file path must not be empty"));
  }

  auto valid_origin = validateOrigin(origin);
  if (!valid_origin) {
    return SourceResult<FileID>::failure(valid_origin.error());
  }
  if (files_.size() >= options_.max_files) {
    return SourceResult<FileID>::failure(error(
        SourceErrorCode::TooManyFiles, "source file limit exceeded while loading '" + path + "'"));
  }

  std::ifstream stream(path, std::ios::binary);
  if (!stream.is_open()) {
    return SourceResult<FileID>::failure(
        error(SourceErrorCode::FileOpenFailed, "unable to open source file '" + path + "'"));
  }

  std::string contents;
  std::array<char, 64 * 1024> block{};
  while (stream) {
    stream.read(block.data(), static_cast<std::streamsize>(block.size()));
    const std::streamsize count = stream.gcount();
    if (count > 0) {
      const auto byte_count = static_cast<std::size_t>(count);
      if (contents.size() > options_.max_file_bytes ||
          byte_count > options_.max_file_bytes - contents.size()) {
        return SourceResult<FileID>::failure(
            error(SourceErrorCode::FileTooLarge,
                  "source file '" + path + "' exceeds the configured byte limit"));
      }
      contents.append(block.data(), byte_count);
    }
  }
  if (!stream.eof()) {
    return SourceResult<FileID>::failure(
        error(SourceErrorCode::FileReadFailed, "failed while reading source file '" + path + "'"));
  }

  std::string display_name = path;
  return addBuffer(SourceBufferKind::Physical, std::move(display_name), std::move(path),
                   std::move(contents), origin);
}

SourceResult<FileID> SourceManager::addBuffer(SourceBufferKind kind, std::string name,
                                              std::string physical_path, std::string contents,
                                              SourceOrigin origin) {
  if (name.empty()) {
    return SourceResult<FileID>::failure(
        error(SourceErrorCode::EmptyName, "source buffer name must not be empty"));
  }
  if (files_.size() >= options_.max_files) {
    return SourceResult<FileID>::failure(error(
        SourceErrorCode::TooManyFiles, "source file limit exceeded while adding '" + name + "'"));
  }
  if (contents.size() > options_.max_file_bytes) {
    return SourceResult<FileID>::failure(
        error(SourceErrorCode::FileTooLarge,
              "source buffer '" + name + "' exceeds the configured byte limit"));
  }
  auto valid_origin = validateOrigin(origin);
  if (!valid_origin) {
    return SourceResult<FileID>::failure(valid_origin.error());
  }

  const auto next_value = static_cast<std::uint32_t>(files_.size() + 1);
  const FileID id(next_value);
  auto line_starts = findLineStarts(contents);
  files_.push_back(std::unique_ptr<SourceBuffer>(
      new SourceBuffer(id, kind, std::move(name), std::move(physical_path), std::move(contents),
                       origin, std::move(line_starts))));
  return SourceResult<FileID>::success(id);
}

SourceResult<std::reference_wrapper<const SourceBuffer>>
SourceManager::checkedBuffer(FileID file) const {
  if (file.isInvalid() || file.value() > files_.size()) {
    return SourceResult<std::reference_wrapper<const SourceBuffer>>::failure(
        error(SourceErrorCode::InvalidFileID, "source location has an invalid FileID"));
  }
  return SourceResult<std::reference_wrapper<const SourceBuffer>>::success(
      std::cref(*files_[file.value() - 1]));
}

SourceResult<std::reference_wrapper<const SourceBuffer>>
SourceManager::getBuffer(FileID file) const {
  return checkedBuffer(file);
}

SourceResult<std::string_view> SourceManager::getContents(FileID file) const {
  auto buffer = checkedBuffer(file);
  if (!buffer) {
    return SourceResult<std::string_view>::failure(buffer.error());
  }
  return SourceResult<std::string_view>::success(buffer.value().get().contents());
}

SourceResult<SourceLocation> SourceManager::getLocation(FileID file, std::uint64_t offset) const {
  auto buffer = checkedBuffer(file);
  if (!buffer) {
    return SourceResult<SourceLocation>::failure(buffer.error());
  }
  if (offset > buffer.value().get().size()) {
    return SourceResult<SourceLocation>::failure(
        error(SourceErrorCode::OffsetOutOfRange,
              "source offset " + std::to_string(offset) + " is past the end of '" +
                  std::string(buffer.value().get().name()) + "'"));
  }
  return SourceResult<SourceLocation>::success(
      SourceLocation(file, static_cast<std::uint32_t>(offset)));
}

SourceResult<SourceLocation> SourceManager::validateLocation(SourceLocation location) const {
  if (location.isInvalid()) {
    return SourceResult<SourceLocation>::failure(
        error(SourceErrorCode::InvalidFileID, "source location is invalid"));
  }
  return getLocation(location.file(), location.offset());
}

SourceResult<SourceSpan> SourceManager::getSpan(SourceLocation begin, SourceLocation end) const {
  auto valid_begin = validateLocation(begin);
  if (!valid_begin) {
    return SourceResult<SourceSpan>::failure(valid_begin.error());
  }
  auto valid_end = validateLocation(end);
  if (!valid_end) {
    return SourceResult<SourceSpan>::failure(valid_end.error());
  }
  if (begin.file() != end.file()) {
    return SourceResult<SourceSpan>::failure(
        error(SourceErrorCode::CrossFileSpan, "a SourceSpan cannot cross source file boundaries"));
  }
  if (begin.offset() > end.offset()) {
    return SourceResult<SourceSpan>::failure(
        error(SourceErrorCode::ReversedSpan, "SourceSpan begin is after its end"));
  }
  return SourceResult<SourceSpan>::success(SourceSpan(begin, end));
}

SourceResult<std::string_view> SourceManager::slice(SourceSpan span) const {
  if (span.isInvalid()) {
    return SourceResult<std::string_view>::failure(
        error(SourceErrorCode::InvalidFileID, "cannot slice an invalid SourceSpan"));
  }
  auto checked_span = getSpan(span.begin(), span.end());
  if (!checked_span) {
    return SourceResult<std::string_view>::failure(checked_span.error());
  }
  auto contents = getContents(span.begin().file());
  if (!contents) {
    return SourceResult<std::string_view>::failure(contents.error());
  }
  return SourceResult<std::string_view>::success(
      contents.value().substr(span.begin().offset(), span.end().offset() - span.begin().offset()));
}

SourceResult<SourcePosition> SourceManager::resolve(SourceLocation location) const {
  auto valid_location = validateLocation(location);
  if (!valid_location) {
    return SourceResult<SourcePosition>::failure(valid_location.error());
  }
  auto buffer_result = checkedBuffer(location.file());
  const SourceBuffer &buffer = buffer_result.value().get();
  const auto line_iterator =
      std::upper_bound(buffer.line_starts_.begin(), buffer.line_starts_.end(), location.offset());
  const auto line_index = static_cast<std::size_t>(line_iterator - buffer.line_starts_.begin() - 1);
  const std::uint32_t line_start = buffer.line_starts_[line_index];
  return SourceResult<SourcePosition>::success(SourcePosition{
      location.file(),
      location.offset(),
      static_cast<std::uint32_t>(line_index + 1),
      location.offset() - line_start + 1,
      buffer.name(),
  });
}

SourceResult<bool> SourceManager::addPresumedLocation(SourceLocation applies_at,
                                                      std::string source_name, std::uint32_t line,
                                                      std::uint32_t byte_column) {
  if (line == 0) {
    return SourceResult<bool>::failure(
        error(SourceErrorCode::InvalidLineNumber, "presumed source line must be positive"));
  }
  auto physical = resolve(applies_at);
  if (!physical) {
    return SourceResult<bool>::failure(physical.error());
  }
  SourceBuffer &buffer = *files_[applies_at.file().value() - 1];
  if (!buffer.presumed_entries_.empty() &&
      buffer.presumed_entries_.back().applies_at >= applies_at.offset()) {
    return SourceResult<bool>::failure(error(
        SourceErrorCode::ReversedSpan, "presumed source locations must be added in source order"));
  }
  buffer.presumed_entries_.push_back(SourceBuffer::PresumedEntry{
      applies_at.offset(), physical.value().line, physical.value().byte_column,
      std::move(source_name), line, byte_column});
  return SourceResult<bool>::success(true);
}

SourceResult<PresumedSourcePosition> SourceManager::resolvePresumed(SourceLocation location) const {
  auto physical = resolve(location);
  if (!physical) {
    return SourceResult<PresumedSourcePosition>::failure(physical.error());
  }
  SourceBuffer &buffer = *files_[location.file().value() - 1];
  const SourceBuffer::PresumedEntry *selected = nullptr;
  for (const SourceBuffer::PresumedEntry &entry : buffer.presumed_entries_) {
    if (entry.applies_at > location.offset())
      break;
    selected = &entry;
  }
  if (selected == nullptr) {
    return SourceResult<PresumedSourcePosition>::success(
        PresumedSourcePosition{physical.value(), physical.value().source_name,
                               physical.value().line, physical.value().byte_column});
  }
  const std::uint32_t line_delta = physical.value().line - selected->physical_line;
  std::uint32_t column = selected->byte_column;
  if (column != 0 && line_delta == 0) {
    column += physical.value().byte_column - selected->physical_column;
  } else if (column != 0) {
    column = physical.value().byte_column;
  }
  return SourceResult<PresumedSourcePosition>::success(PresumedSourcePosition{
      physical.value(), selected->source_name, selected->line + line_delta, column});
}

SourceResult<std::string_view> SourceManager::getLineText(FileID file, std::uint32_t line) const {
  auto buffer_result = checkedBuffer(file);
  if (!buffer_result) {
    return SourceResult<std::string_view>::failure(buffer_result.error());
  }
  const SourceBuffer &buffer = buffer_result.value().get();
  if (line == 0 || line > buffer.line_starts_.size()) {
    return SourceResult<std::string_view>::failure(
        error(SourceErrorCode::InvalidLineNumber, "line " + std::to_string(line) +
                                                      " is outside source buffer '" +
                                                      std::string(buffer.name()) + "'"));
  }

  const std::size_t start = buffer.line_starts_[line - 1];
  std::size_t end = line < buffer.line_starts_.size() ? buffer.line_starts_[line] : buffer.size();
  if (end > start && buffer.contents_[end - 1] == '\n') {
    --end;
  }
  if (end > start && buffer.contents_[end - 1] == '\r') {
    --end;
  }
  return SourceResult<std::string_view>::success(buffer.contents().substr(start, end - start));
}

SourceResult<SourceOrigin> SourceManager::validateOrigin(SourceOrigin origin) const {
  if (origin.kind() == SourceOriginKind::Direct) {
    if (origin.trigger().isValid()) {
      return SourceResult<SourceOrigin>::failure(
          error(SourceErrorCode::InvalidSourceOrigin,
                "a directly supplied source buffer cannot have a trigger location"));
    }
    return SourceResult<SourceOrigin>::success(origin);
  }
  if (origin.trigger().isInvalid()) {
    return SourceResult<SourceOrigin>::failure(
        error(SourceErrorCode::InvalidSourceOrigin,
              "an imported, included, or generated source buffer requires a trigger location"));
  }
  auto trigger = validateLocation(origin.trigger());
  if (!trigger) {
    return SourceResult<SourceOrigin>::failure(
        error(SourceErrorCode::InvalidSourceOrigin,
              "source origin trigger is not a valid location in this SourceManager"));
  }
  return SourceResult<SourceOrigin>::success(origin);
}

SourceResult<std::vector<FileID>> SourceManager::getOriginChain(FileID file) const {
  auto buffer_result = checkedBuffer(file);
  if (!buffer_result) {
    return SourceResult<std::vector<FileID>>::failure(buffer_result.error());
  }

  std::vector<FileID> chain;
  FileID current = file;
  while (true) {
    const SourceBuffer &buffer = *files_[current.value() - 1];
    chain.push_back(current);
    if (buffer.origin().kind() == SourceOriginKind::Direct) {
      break;
    }
    current = buffer.origin().trigger().file();
  }
  std::reverse(chain.begin(), chain.end());
  return SourceResult<std::vector<FileID>>::success(std::move(chain));
}

} // namespace lions
