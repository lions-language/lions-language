// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/ArtifactCache.h"

#include "llvm/ADT/SmallString.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/ToolOutputFile.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <unistd.h>

namespace lions::build {
namespace {

constexpr std::array<std::uint8_t, 10> kEntryMagic = {'L', 'I', 'O', 'N', 'C',
                                                      'A', 'C', 'H', 'E', 0};
constexpr std::size_t kEntryBytes = 10 + 4 + 1 + 32 + 32 + 8;

ArtifactCacheError cacheError(ArtifactCacheErrorCode code, std::string message) {
  return ArtifactCacheError{code, std::move(message)};
}

template <typename Value>
Result<Value, ArtifactCacheError> failure(ArtifactCacheErrorCode code, std::string message) {
  return Result<Value, ArtifactCacheError>::failure(cacheError(code, std::move(message)));
}

bool validArtifactKind(ArtifactKind kind) noexcept {
  return static_cast<std::uint8_t>(kind) <= static_cast<std::uint8_t>(ArtifactKind::Trace);
}

bool validDigest(std::string_view digest) {
  return static_cast<bool>(Digest256::create(std::string(digest)));
}

std::uint8_t hexValue(char character) {
  if (character >= '0' && character <= '9') {
    return static_cast<std::uint8_t>(character - '0');
  }
  return static_cast<std::uint8_t>(character - 'a' + 10);
}

std::array<std::uint8_t, 32> digestBytes(std::string_view digest) {
  std::array<std::uint8_t, 32> result{};
  for (std::size_t index = 0; index < result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>((hexValue(digest[index * 2]) << 4U) |
                                              hexValue(digest[index * 2 + 1]));
  }
  return result;
}

std::string digestString(const std::uint8_t *bytes) {
  constexpr std::string_view digits = "0123456789abcdef";
  std::string result;
  result.reserve(64);
  for (std::size_t index = 0; index < 32; ++index) {
    result.push_back(digits[bytes[index] >> 4U]);
    result.push_back(digits[bytes[index] & 0x0fU]);
  }
  return result;
}

void appendU32(std::vector<std::uint8_t> &bytes, std::uint32_t value) {
  for (unsigned shift = 0; shift < 32; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
  }
}

void appendU64(std::vector<std::uint8_t> &bytes, std::uint64_t value) {
  for (unsigned shift = 0; shift < 64; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
  }
}

std::uint32_t readU32(const std::uint8_t *bytes) {
  std::uint32_t result = 0;
  for (std::size_t index = 0; index < 4; ++index) {
    result |= static_cast<std::uint32_t>(bytes[index]) << (index * 8U);
  }
  return result;
}

std::uint64_t readU64(const std::uint8_t *bytes) {
  std::uint64_t result = 0;
  for (std::size_t index = 0; index < 8; ++index) {
    result |= static_cast<std::uint64_t>(bytes[index]) << (index * 8U);
  }
  return result;
}

std::vector<std::uint8_t> entryBytes(const ActionIdentity &action, ArtifactKind kind,
                                     std::string_view content_digest, std::size_t size) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(kEntryBytes);
  bytes.insert(bytes.end(), kEntryMagic.begin(), kEntryMagic.end());
  appendU32(bytes, artifactCacheSchemaVersion);
  bytes.push_back(static_cast<std::uint8_t>(kind));
  const auto action_bytes = digestBytes(action.digest().hexadecimal());
  const auto content_bytes = digestBytes(content_digest);
  bytes.insert(bytes.end(), action_bytes.begin(), action_bytes.end());
  bytes.insert(bytes.end(), content_bytes.begin(), content_bytes.end());
  appendU64(bytes, size);
  return bytes;
}

Result<std::vector<std::uint8_t>, ArtifactCacheError> readFile(const std::string &path,
                                                               std::size_t limit) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) {
    return failure<std::vector<std::uint8_t>>(ArtifactCacheErrorCode::ReadFailed,
                                              "cannot open cache file '" + path + "'");
  }
  const std::streamoff size = input.tellg();
  if (size < 0 || static_cast<std::uint64_t>(size) > limit) {
    return failure<std::vector<std::uint8_t>>(ArtifactCacheErrorCode::ResourceLimit,
                                              "cache file exceeds configured limit");
  }
  input.seekg(0);
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  if (!bytes.empty()) {
    input.read(reinterpret_cast<char *>(bytes.data()), size);
  }
  if (!input) {
    return failure<std::vector<std::uint8_t>>(ArtifactCacheErrorCode::ReadFailed,
                                              "cannot read cache file '" + path + "'");
  }
  return Result<std::vector<std::uint8_t>, ArtifactCacheError>::success(std::move(bytes));
}

ArtifactCacheStatus writeAtomic(const std::string &path, ArrayRef<std::uint8_t> bytes) {
  int descriptor = -1;
  llvm::SmallString<256> temporary;
  const std::error_code create_error =
      llvm::sys::fs::createUniqueFile(path + ".tmp-%%%%%%", descriptor, temporary);
  if (create_error) {
    return failure<bool>(ArtifactCacheErrorCode::PublicationFailed,
                         "cannot create cache temporary: " + create_error.message());
  }
  {
    llvm::ToolOutputFile output(temporary, descriptor);
    output.os().write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    output.os().flush();
    if (output.os().has_error()) {
      output.os().clear_error();
      return failure<bool>(ArtifactCacheErrorCode::PublicationFailed,
                           "cannot write cache temporary");
    }
    if (::fsync(descriptor) != 0) {
      return failure<bool>(ArtifactCacheErrorCode::PublicationFailed,
                           "cannot synchronize cache temporary: " +
                               std::string(std::strerror(errno)));
    }
    output.keep();
  }
  const std::error_code rename_error = llvm::sys::fs::rename(temporary, path);
  if (rename_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure<bool>(ArtifactCacheErrorCode::PublicationFailed,
                         "cannot publish cache file: " + rename_error.message());
  }
  return ArtifactCacheStatus::success(true);
}

class FileLease final {
public:
  FileLease() = default;
  FileLease(const FileLease &) = delete;
  FileLease &operator=(const FileLease &) = delete;
  FileLease(FileLease &&other) noexcept : descriptor_(other.descriptor_) { other.descriptor_ = -1; }
  FileLease &operator=(FileLease &&other) noexcept {
    if (this != &other) {
      release();
      descriptor_ = other.descriptor_;
      other.descriptor_ = -1;
    }
    return *this;
  }
  ~FileLease() { release(); }

  [[nodiscard]] static Result<FileLease, ArtifactCacheError> acquire(const std::string &path) {
    int descriptor = -1;
    const std::error_code open_error = llvm::sys::fs::openFileForWrite(
        path, descriptor, llvm::sys::fs::CD_OpenAlways, llvm::sys::fs::OF_None);
    if (open_error) {
      return failure<FileLease>(ArtifactCacheErrorCode::LockFailed,
                                "cannot open cache lease: " + open_error.message());
    }
    const std::error_code lock_error = llvm::sys::fs::lockFile(descriptor);
    if (lock_error) {
      static_cast<void>(llvm::sys::fs::closeFile(descriptor));
      return failure<FileLease>(ArtifactCacheErrorCode::LockFailed,
                                "cannot acquire cache lease: " + lock_error.message());
    }
    FileLease lease;
    lease.descriptor_ = descriptor;
    return Result<FileLease, ArtifactCacheError>::success(std::move(lease));
  }

private:
  void release() noexcept {
    if (descriptor_ >= 0) {
      static_cast<void>(llvm::sys::fs::unlockFile(descriptor_));
      static_cast<void>(llvm::sys::fs::closeFile(descriptor_));
      descriptor_ = -1;
    }
  }

  int descriptor_ = -1;
};

std::string shard(std::string_view digest) { return std::string(digest.substr(0, 2)); }

} // namespace

ArtifactCacheOpenResult LocalArtifactCache::open(std::string root, ArtifactCacheOptions options) {
  if (root.empty() || options.maximum_artifact_bytes == 0 ||
      static_cast<std::uint8_t>(options.fault_mode) >
          static_cast<std::uint8_t>(CacheFaultMode::FailIndexPublication)) {
    return failure<std::unique_ptr<LocalArtifactCache>>(ArtifactCacheErrorCode::InvalidInput,
                                                        "artifact cache root/options are invalid");
  }
  const std::filesystem::path root_path(root);
  std::error_code error;
  if (!options.read_only) {
    for (const std::string_view directory : {"index", "objects", "locks", "quarantine"}) {
      std::filesystem::create_directories(root_path / "v0" / directory, error);
      if (error) {
        return failure<std::unique_ptr<LocalArtifactCache>>(
            ArtifactCacheErrorCode::OpenFailed,
            "cannot create artifact cache layout: " + error.message());
      }
    }
  } else if (!std::filesystem::is_directory(root_path / "v0" / "index") ||
             !std::filesystem::is_directory(root_path / "v0" / "objects")) {
    return failure<std::unique_ptr<LocalArtifactCache>>(ArtifactCacheErrorCode::OpenFailed,
                                                        "readonly artifact cache layout is absent");
  }
  return ArtifactCacheOpenResult::success(
      std::unique_ptr<LocalArtifactCache>(new LocalArtifactCache(std::move(root), options)));
}

std::shared_ptr<std::mutex> LocalArtifactCache::actionMutex(std::string_view action_digest) {
  std::lock_guard<std::mutex> lock(mutex_table_mutex_);
  auto &weak = mutex_table_[std::string(action_digest)];
  std::shared_ptr<std::mutex> mutex = weak.lock();
  if (!mutex) {
    mutex = std::make_shared<std::mutex>();
    weak = mutex;
  }
  return mutex;
}

std::string LocalArtifactCache::entryPath(const ActionIdentity &action) const {
  const std::string &digest = action.digest().hexadecimal();
  return (std::filesystem::path(root_) / "v0" / "index" / shard(digest) / (digest + ".entry"))
      .string();
}

std::string LocalArtifactCache::contentPath(std::string_view content_digest) const {
  return (std::filesystem::path(root_) / "v0" / "objects" / shard(content_digest) /
          (std::string(content_digest) + ".data"))
      .string();
}

ArtifactCacheStatus LocalArtifactCache::quarantineFile(const std::string &path) {
  if (options_.read_only || !options_.quarantine_corruption || !std::filesystem::exists(path)) {
    return ArtifactCacheStatus::success(false);
  }
  const std::filesystem::path destination =
      std::filesystem::path(root_) / "v0" / "quarantine" /
      (std::filesystem::path(path).filename().string() + ".corrupt");
  const std::error_code rename_error = llvm::sys::fs::rename(path, destination.string());
  if (rename_error) {
    return failure<bool>(ArtifactCacheErrorCode::PublicationFailed,
                         "cannot quarantine corrupt cache file: " + rename_error.message());
  }
  return ArtifactCacheStatus::success(true);
}

CacheLookupResult LocalArtifactCache::lookupUnlocked(const ActionIdentity &action,
                                                     bool allow_quarantine) {
  const std::string entry_path = entryPath(action);
  if (!std::filesystem::exists(entry_path)) {
    return CacheLookupResult::success(CacheLookup{});
  }
  auto entry = readFile(entry_path, kEntryBytes);
  const auto corrupt = [&](std::string reason, std::string content_path = {}) {
    if (allow_quarantine && !options_.read_only && options_.quarantine_corruption) {
      auto quarantined_entry = quarantineFile(entry_path);
      if (!quarantined_entry) {
        return CacheLookupResult::failure(quarantined_entry.error());
      }
      if (!content_path.empty()) {
        auto quarantined_content = quarantineFile(content_path);
        if (!quarantined_content) {
          return CacheLookupResult::failure(quarantined_content.error());
        }
      }
    }
    CacheLookup result;
    result.state = CacheLookupState::Corrupt;
    result.reason = std::move(reason);
    return CacheLookupResult::success(std::move(result));
  };
  if (!entry || entry.value().size() != kEntryBytes ||
      !std::equal(kEntryMagic.begin(), kEntryMagic.end(), entry.value().begin()) ||
      readU32(entry.value().data() + 10) != artifactCacheSchemaVersion) {
    return corrupt("cache index entry is truncated, oversized, or incompatible");
  }
  const ArtifactKind kind = static_cast<ArtifactKind>(entry.value()[14]);
  const std::string action_digest = digestString(entry.value().data() + 15);
  const std::string content_digest = digestString(entry.value().data() + 47);
  const std::uint64_t size = readU64(entry.value().data() + 79);
  if (!validArtifactKind(kind) || action_digest != action.digest().hexadecimal() ||
      !validDigest(content_digest) || size > options_.maximum_artifact_bytes ||
      size > std::numeric_limits<std::size_t>::max()) {
    return corrupt("cache index identity, kind, or size is invalid");
  }
  const std::string content_path = contentPath(content_digest);
  auto content = readFile(content_path, options_.maximum_artifact_bytes);
  if (!content || content.value().size() != size ||
      contentIdentity(ArrayRef<std::uint8_t>(content.value().data(), content.value().size()))
              .hexadecimal() != content_digest) {
    return corrupt("cache content is missing, truncated, or has a bad digest", content_path);
  }
  CacheLookup result;
  result.state = CacheLookupState::Hit;
  result.artifact_kind = kind;
  result.content_digest = content_digest;
  result.bytes = std::move(content).value();
  return CacheLookupResult::success(std::move(result));
}

CacheLookupResult LocalArtifactCache::lookup(const ActionIdentity &action) {
  const std::shared_ptr<std::mutex> mutex = actionMutex(action.digest().hexadecimal());
  std::lock_guard<std::mutex> process_lock(*mutex);
  if (options_.read_only) {
    return lookupUnlocked(action, false);
  }
  const std::filesystem::path lock_path =
      std::filesystem::path(root_) / "v0" / "locks" / shard(action.digest().hexadecimal());
  std::error_code directory_error;
  std::filesystem::create_directories(lock_path, directory_error);
  if (directory_error) {
    return failure<CacheLookup>(ArtifactCacheErrorCode::LockFailed,
                                "cannot create cache lock shard");
  }
  auto lease = FileLease::acquire((lock_path / (action.digest().hexadecimal() + ".lock")).string());
  if (!lease) {
    return CacheLookupResult::failure(lease.error());
  }
  return lookupUnlocked(action, true);
}

CacheComputeResultValue LocalArtifactCache::putUnlocked(const ActionIdentity &action,
                                                        ArtifactKind kind,
                                                        std::vector<std::uint8_t> bytes,
                                                        CacheComputeState state) {
  if (!validArtifactKind(kind) || bytes.size() > options_.maximum_artifact_bytes) {
    return failure<CacheComputeResult>(ArtifactCacheErrorCode::ResourceLimit,
                                       "cache artifact kind or size is invalid");
  }
  const std::string content_digest =
      contentIdentity(ArrayRef<std::uint8_t>(bytes.data(), bytes.size())).hexadecimal();
  const std::string content_path = contentPath(content_digest);
  std::error_code directory_error;
  std::filesystem::create_directories(std::filesystem::path(content_path).parent_path(),
                                      directory_error);
  if (directory_error) {
    return failure<CacheComputeResult>(ArtifactCacheErrorCode::PublicationFailed,
                                       "cannot create cache content shard");
  }
  bool content_valid = false;
  if (std::filesystem::exists(content_path)) {
    auto existing = readFile(content_path, options_.maximum_artifact_bytes);
    content_valid = existing && existing.value() == bytes;
    if (!content_valid) {
      auto quarantined = quarantineFile(content_path);
      if (!quarantined) {
        return CacheComputeResultValue::failure(quarantined.error());
      }
    }
  }
  if (!content_valid) {
    if (options_.fault_mode == CacheFaultMode::FailContentPublication) {
      return failure<CacheComputeResult>(ArtifactCacheErrorCode::PublicationFailed,
                                         "injected cache content publication failure");
    }
    auto published = writeAtomic(content_path, ArrayRef<std::uint8_t>(bytes.data(), bytes.size()));
    if (!published) {
      return CacheComputeResultValue::failure(published.error());
    }
  }
  const std::string entry_path = entryPath(action);
  std::filesystem::create_directories(std::filesystem::path(entry_path).parent_path(),
                                      directory_error);
  if (directory_error) {
    return failure<CacheComputeResult>(ArtifactCacheErrorCode::PublicationFailed,
                                       "cannot create cache index shard");
  }
  if (options_.fault_mode == CacheFaultMode::FailIndexPublication) {
    return failure<CacheComputeResult>(ArtifactCacheErrorCode::PublicationFailed,
                                       "injected cache index publication failure");
  }
  const std::vector<std::uint8_t> index = entryBytes(action, kind, content_digest, bytes.size());
  auto published = writeAtomic(entry_path, ArrayRef<std::uint8_t>(index.data(), index.size()));
  if (!published) {
    return CacheComputeResultValue::failure(published.error());
  }
  return CacheComputeResultValue::success(
      CacheComputeResult{state, kind, content_digest, std::move(bytes)});
}

CacheComputeResultValue LocalArtifactCache::getOrCompute(const ActionIdentity &action,
                                                         ArtifactKind kind,
                                                         const CacheComputeProducer &producer) {
  if (!producer || !validArtifactKind(kind)) {
    return failure<CacheComputeResult>(ArtifactCacheErrorCode::InvalidInput,
                                       "cache computation request is invalid");
  }
  const std::shared_ptr<std::mutex> mutex = actionMutex(action.digest().hexadecimal());
  std::lock_guard<std::mutex> process_lock(*mutex);
  std::optional<FileLease> lease;
  if (!options_.read_only) {
    const std::filesystem::path lock_directory =
        std::filesystem::path(root_) / "v0" / "locks" / shard(action.digest().hexadecimal());
    std::error_code directory_error;
    std::filesystem::create_directories(lock_directory, directory_error);
    if (directory_error) {
      return failure<CacheComputeResult>(ArtifactCacheErrorCode::LockFailed,
                                         "cannot create cache lock shard");
    }
    auto acquired =
        FileLease::acquire((lock_directory / (action.digest().hexadecimal() + ".lock")).string());
    if (!acquired) {
      return CacheComputeResultValue::failure(acquired.error());
    }
    lease.emplace(std::move(acquired).value());
  }
  auto lookup = lookupUnlocked(action, !options_.read_only);
  if (!lookup) {
    return CacheComputeResultValue::failure(lookup.error());
  }
  if (lookup.value().state == CacheLookupState::Hit) {
    if (lookup.value().artifact_kind != kind) {
      return failure<CacheComputeResult>(ArtifactCacheErrorCode::FalseHit,
                                         "ActionID maps to a different artifact kind");
    }
    return CacheComputeResultValue::success(CacheComputeResult{CacheComputeState::Hit, kind,
                                                               lookup.value().content_digest,
                                                               std::move(lookup).value().bytes});
  }
  const bool recovered = lookup.value().state == CacheLookupState::Corrupt;
  auto produced = producer();
  if (!produced) {
    return CacheComputeResultValue::failure(produced.error());
  }
  if (options_.read_only) {
    if (produced.value().size() > options_.maximum_artifact_bytes) {
      return failure<CacheComputeResult>(ArtifactCacheErrorCode::ResourceLimit,
                                         "uncached artifact exceeds configured limit");
    }
    const std::string content_digest =
        contentIdentity(ArrayRef<std::uint8_t>(produced.value().data(), produced.value().size()))
            .hexadecimal();
    return CacheComputeResultValue::success(CacheComputeResult{
        CacheComputeState::ExecutedUncached, kind, content_digest, std::move(produced).value()});
  }
  return putUnlocked(action, kind, std::move(produced).value(),
                     recovered ? CacheComputeState::RecoveredCorruption
                               : CacheComputeState::ExecutedStored);
}

CacheComputeResultValue LocalArtifactCache::put(const ActionIdentity &action, ArtifactKind kind,
                                                std::vector<std::uint8_t> bytes) {
  if (options_.read_only) {
    return failure<CacheComputeResult>(ArtifactCacheErrorCode::ReadOnly,
                                       "cannot publish into a readonly artifact cache");
  }
  const std::shared_ptr<std::mutex> mutex = actionMutex(action.digest().hexadecimal());
  std::lock_guard<std::mutex> process_lock(*mutex);
  const std::filesystem::path lock_directory =
      std::filesystem::path(root_) / "v0" / "locks" / shard(action.digest().hexadecimal());
  std::error_code directory_error;
  std::filesystem::create_directories(lock_directory, directory_error);
  if (directory_error) {
    return failure<CacheComputeResult>(ArtifactCacheErrorCode::LockFailed,
                                       "cannot create cache lock shard");
  }
  auto lease =
      FileLease::acquire((lock_directory / (action.digest().hexadecimal() + ".lock")).string());
  if (!lease) {
    return CacheComputeResultValue::failure(lease.error());
  }
  auto existing = lookupUnlocked(action, true);
  if (!existing) {
    return CacheComputeResultValue::failure(existing.error());
  }
  const std::string proposed =
      contentIdentity(ArrayRef<std::uint8_t>(bytes.data(), bytes.size())).hexadecimal();
  if (existing.value().state == CacheLookupState::Hit) {
    if (existing.value().artifact_kind != kind || existing.value().content_digest != proposed) {
      return failure<CacheComputeResult>(ArtifactCacheErrorCode::FalseHit,
                                         "one ActionID produced different successful output");
    }
    return CacheComputeResultValue::success(CacheComputeResult{
        CacheComputeState::Hit, kind, proposed, std::move(existing).value().bytes});
  }
  return putUnlocked(action, kind, std::move(bytes),
                     existing.value().state == CacheLookupState::Corrupt
                         ? CacheComputeState::RecoveredCorruption
                         : CacheComputeState::ExecutedStored);
}

ArtifactCacheStatus LocalArtifactCache::clearQuarantine() {
  if (options_.read_only) {
    return failure<bool>(ArtifactCacheErrorCode::ReadOnly,
                         "cannot evict quarantine in readonly mode");
  }
  const std::filesystem::path quarantine = std::filesystem::path(root_) / "v0" / "quarantine";
  std::error_code error;
  for (const auto &entry : std::filesystem::directory_iterator(quarantine, error)) {
    if (error) {
      return failure<bool>(ArtifactCacheErrorCode::PublicationFailed,
                           "cannot enumerate cache quarantine");
    }
    if (!entry.is_regular_file()) {
      return failure<bool>(ArtifactCacheErrorCode::Corrupt,
                           "cache quarantine contains a non-file entry");
    }
    std::filesystem::remove(entry.path(), error);
    if (error) {
      return failure<bool>(ArtifactCacheErrorCode::PublicationFailed,
                           "cannot evict quarantined cache file");
    }
  }
  return ArtifactCacheStatus::success(true);
}

} // namespace lions::build
