// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_ACTIONEXECUTOR_H
#define LIONS_BUILD_ACTIONEXECUTOR_H

#include "lions/Basic/Result.h"
#include "lions/Build/ActionIdentity.h"
#include "lions/Build/ArtifactCache.h"
#include "lions/Build/BuildContract.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace lions::build {

inline constexpr std::size_t maximumActionWorkers = 64;

class ActionCancellationToken final {
public:
  void cancel() noexcept { cancelled_.store(true, std::memory_order_release); }
  [[nodiscard]] bool isCancelled() const noexcept {
    return cancelled_.load(std::memory_order_acquire);
  }

private:
  std::atomic<bool> cancelled_{false};
};

enum class ActionWorkErrorCode : std::uint8_t {
  Failed,
  Cancelled,
};

struct ActionWorkError final {
  ActionWorkErrorCode code = ActionWorkErrorCode::Failed;
  std::string stable_code;
  std::string message;
};

using ActionWorkResult = Result<std::vector<std::uint8_t>, ActionWorkError>;
using ActionWork = std::function<ActionWorkResult(const ActionCancellationToken &)>;

struct ActionTask final {
  ActionIdentity identity;
  ArtifactKind artifact_kind = ArtifactKind::Object;
  ActionWork work;
};

enum class ActionExecutionState : std::uint8_t {
  CacheHit,
  Executed,
  ExecutedUncached,
  RecoveredCorruption,
  Failed,
  Incomplete,
  Cancelled,
};

[[nodiscard]] std::string_view actionExecutionStateName(ActionExecutionState state) noexcept;

struct ActionExecutionResult final {
  std::string action_id;
  ActionExecutionState state = ActionExecutionState::Failed;
  ActionKind action_kind = ActionKind::CompilePackage;
  ArtifactKind artifact_kind = ArtifactKind::Object;
  std::string logical_output;
  std::string content_digest;
  std::vector<std::uint8_t> bytes;
  std::string root_action;
  std::string stable_code;
  std::string message;
};

struct ActionExecutionReport final {
  std::size_t worker_bound = 0;
  std::size_t maximum_active_workers = 0;
  std::vector<ActionExecutionResult> actions;
};

enum class ActionExecutorErrorCode : std::uint8_t {
  InvalidWorkerBound,
  InvalidTaskSet,
};

struct ActionExecutorError final {
  ActionExecutorErrorCode code = ActionExecutorErrorCode::InvalidWorkerBound;
  std::string message;
};

using ActionExecutorCreateResult = Result<class ActionExecutor, ActionExecutorError>;
using ActionExecutionReportResult = Result<ActionExecutionReport, ActionExecutorError>;

class ActionExecutor final {
public:
  [[nodiscard]] static ActionExecutorCreateResult create(std::size_t worker_bound);

  [[nodiscard]] ActionExecutionReportResult
  execute(const ActionGraph &graph, std::vector<ActionTask> tasks, LocalArtifactCache &cache,
          const ActionCancellationToken &cancellation) const;

  [[nodiscard]] std::size_t workerBound() const noexcept { return worker_bound_; }

private:
  explicit ActionExecutor(std::size_t worker_bound) : worker_bound_(worker_bound) {}
  std::size_t worker_bound_;
};

} // namespace lions::build

#endif
