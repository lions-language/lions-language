// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_ARTIFACTCACHE_H
#define LIONS_BUILD_ARTIFACTCACHE_H

#include "lions/Basic/Result.h"
#include "lions/Build/ActionIdentity.h"
#include "lions/Build/BuildContract.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::build {

inline constexpr std::uint32_t artifactCacheSchemaVersion = 0;

enum class CacheFaultMode : std::uint8_t {
  None,
  FailContentPublication,
  FailIndexPublication,
};

struct ArtifactCacheOptions final {
  bool read_only = false;
  bool quarantine_corruption = true;
  std::size_t maximum_artifact_bytes = 512U * 1024U * 1024U;
  CacheFaultMode fault_mode = CacheFaultMode::None;
};

enum class ArtifactCacheErrorCode : std::uint8_t {
  InvalidInput,
  OpenFailed,
  LockFailed,
  ReadFailed,
  ResourceLimit,
  Corrupt,
  ReadOnly,
  PublicationFailed,
  FalseHit,
  ProducerFailed,
};

struct ArtifactCacheError final {
  ArtifactCacheErrorCode code = ArtifactCacheErrorCode::InvalidInput;
  std::string message;
};

enum class CacheLookupState : std::uint8_t {
  Miss,
  Hit,
  Corrupt,
};

struct CacheLookup final {
  CacheLookupState state = CacheLookupState::Miss;
  ArtifactKind artifact_kind = ArtifactKind::Object;
  std::string content_digest;
  std::vector<std::uint8_t> bytes;
  std::string reason;
};

enum class CacheComputeState : std::uint8_t {
  Hit,
  ExecutedStored,
  ExecutedUncached,
  RecoveredCorruption,
};

struct CacheComputeResult final {
  CacheComputeState state = CacheComputeState::ExecutedStored;
  ArtifactKind artifact_kind = ArtifactKind::Object;
  std::string content_digest;
  std::vector<std::uint8_t> bytes;
};

using ArtifactCacheOpenResult =
    Result<std::unique_ptr<class LocalArtifactCache>, ArtifactCacheError>;
using CacheLookupResult = Result<CacheLookup, ArtifactCacheError>;
using CacheComputeProducer = std::function<Result<std::vector<std::uint8_t>, ArtifactCacheError>()>;
using CacheComputeResultValue = Result<CacheComputeResult, ArtifactCacheError>;
using ArtifactCacheStatus = Result<bool, ArtifactCacheError>;

class LocalArtifactCache final {
public:
  [[nodiscard]] static ArtifactCacheOpenResult open(std::string root,
                                                    ArtifactCacheOptions options = {});

  [[nodiscard]] CacheLookupResult lookup(const ActionIdentity &action);
  [[nodiscard]] CacheComputeResultValue getOrCompute(const ActionIdentity &action,
                                                     ArtifactKind kind,
                                                     const CacheComputeProducer &producer);
  [[nodiscard]] CacheComputeResultValue put(const ActionIdentity &action, ArtifactKind kind,
                                            std::vector<std::uint8_t> bytes);
  [[nodiscard]] ArtifactCacheStatus clearQuarantine();

  [[nodiscard]] std::string entryPath(const ActionIdentity &action) const;
  [[nodiscard]] std::string contentPath(std::string_view content_digest) const;
  [[nodiscard]] const std::string &root() const noexcept { return root_; }
  [[nodiscard]] const ArtifactCacheOptions &options() const noexcept { return options_; }

private:
  LocalArtifactCache(std::string root, ArtifactCacheOptions options)
      : root_(std::move(root)), options_(options) {}

  [[nodiscard]] std::shared_ptr<std::mutex> actionMutex(std::string_view action_digest);
  [[nodiscard]] CacheLookupResult lookupUnlocked(const ActionIdentity &action,
                                                 bool allow_quarantine);
  [[nodiscard]] CacheComputeResultValue putUnlocked(const ActionIdentity &action, ArtifactKind kind,
                                                    std::vector<std::uint8_t> bytes,
                                                    CacheComputeState state);
  [[nodiscard]] ArtifactCacheStatus quarantineFile(const std::string &path);

  std::string root_;
  ArtifactCacheOptions options_;
  std::mutex mutex_table_mutex_;
  std::map<std::string, std::weak_ptr<std::mutex>, std::less<>> mutex_table_;
};

} // namespace lions::build

#endif
