// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/ActionExecutor.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <exception>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace lions::build {
namespace {

ActionExecutorError executorError(ActionExecutorErrorCode code, std::string message) {
  return ActionExecutorError{code, std::move(message)};
}

template <typename Value>
Result<Value, ActionExecutorError> failure(ActionExecutorErrorCode code, std::string message) {
  return Result<Value, ActionExecutorError>::failure(executorError(code, std::move(message)));
}

bool validArtifactKind(ArtifactKind kind) noexcept {
  return static_cast<std::uint8_t>(kind) <= static_cast<std::uint8_t>(ArtifactKind::Trace);
}

bool validStableCode(std::string_view value) {
  return !value.empty() && value.size() <= 256 &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') || byte == '-';
         });
}

std::string actionKey(const Digest256 &digest) { return "action-sha256:" + digest.hexadecimal(); }

std::string cacheStableCode(ArtifactCacheErrorCode code) {
  switch (code) {
  case ArtifactCacheErrorCode::InvalidInput:
    return "cache-invalid-input";
  case ArtifactCacheErrorCode::OpenFailed:
    return "cache-open-failed";
  case ArtifactCacheErrorCode::LockFailed:
    return "cache-lock-failed";
  case ArtifactCacheErrorCode::ReadFailed:
    return "cache-read-failed";
  case ArtifactCacheErrorCode::ResourceLimit:
    return "cache-resource-limit";
  case ArtifactCacheErrorCode::Corrupt:
    return "cache-corrupt";
  case ArtifactCacheErrorCode::ReadOnly:
    return "cache-readonly";
  case ArtifactCacheErrorCode::PublicationFailed:
    return "cache-publication-failed";
  case ArtifactCacheErrorCode::FalseHit:
    return "cache-false-hit";
  case ArtifactCacheErrorCode::ProducerFailed:
    return "producer-failed";
  }
  return "cache-unknown";
}

struct RuntimeNode final {
  RuntimeNode(ActionTask action_task, ActionKind kind, std::string output)
      : task(std::move(action_task)), action_kind(kind), logical_output(std::move(output)) {}

  ActionTask task;
  ActionKind action_kind = ActionKind::CompilePackage;
  std::string logical_output;
  std::vector<std::size_t> dependencies;
  std::vector<std::size_t> dependents;
  std::size_t remaining_dependencies = 0;
  bool running = false;
  bool terminal = false;
  ActionExecutionResult result;
};

} // namespace

std::string_view actionExecutionStateName(ActionExecutionState state) noexcept {
  switch (state) {
  case ActionExecutionState::CacheHit:
    return "cache-hit";
  case ActionExecutionState::Executed:
    return "executed";
  case ActionExecutionState::ExecutedUncached:
    return "executed-uncached";
  case ActionExecutionState::RecoveredCorruption:
    return "recovered-corruption";
  case ActionExecutionState::Failed:
    return "failed";
  case ActionExecutionState::Incomplete:
    return "incomplete";
  case ActionExecutionState::Cancelled:
    return "cancelled";
  }
  return "unknown";
}

ActionExecutorCreateResult ActionExecutor::create(std::size_t worker_bound) {
  if (worker_bound == 0 || worker_bound > maximumActionWorkers) {
    return failure<ActionExecutor>(ActionExecutorErrorCode::InvalidWorkerBound,
                                   "action worker bound must be in [1, 64]");
  }
  return ActionExecutorCreateResult::success(ActionExecutor(worker_bound));
}

ActionExecutionReportResult
ActionExecutor::execute(const ActionGraph &graph, std::vector<ActionTask> tasks,
                        LocalArtifactCache &cache,
                        const ActionCancellationToken &cancellation) const {
  if (tasks.size() != graph.nodes().size()) {
    return failure<ActionExecutionReport>(ActionExecutorErrorCode::InvalidTaskSet,
                                          "ActionGraph and task count differ");
  }

  std::map<std::string, ActionTask, std::less<>> tasks_by_id;
  for (ActionTask &task : tasks) {
    const std::string id = actionKey(task.identity.digest());
    if (!task.work || !validArtifactKind(task.artifact_kind) ||
        !tasks_by_id.emplace(id, std::move(task)).second) {
      return failure<ActionExecutionReport>(ActionExecutorErrorCode::InvalidTaskSet,
                                            "task callback, artifact kind, or identity is invalid");
    }
  }

  std::vector<RuntimeNode> nodes;
  nodes.reserve(graph.nodes().size());
  std::map<std::string, std::size_t, std::less<>> node_by_id;
  for (const ActionNodeInput &node : graph.nodes()) {
    const std::string id = actionKey(node.action_id);
    auto task = tasks_by_id.find(id);
    if (task == tasks_by_id.end() || task->second.identity.kind() != node.kind) {
      return failure<ActionExecutionReport>(ActionExecutorErrorCode::InvalidTaskSet,
                                            "task identity/kind does not match ActionGraph");
    }
    const std::size_t index = nodes.size();
    node_by_id.emplace(id, index);
    RuntimeNode runtime(std::move(task->second), node.kind, node.logical_output);
    runtime.result.action_id = id;
    runtime.result.action_kind = node.kind;
    runtime.result.artifact_kind = runtime.task.artifact_kind;
    runtime.result.logical_output = node.logical_output;
    nodes.push_back(std::move(runtime));
  }
  for (std::size_t index = 0; index < graph.nodes().size(); ++index) {
    for (const std::string &dependency : graph.nodes()[index].dependencies) {
      auto found = node_by_id.find(dependency);
      if (found == node_by_id.end()) {
        return failure<ActionExecutionReport>(ActionExecutorErrorCode::InvalidTaskSet,
                                              "validated graph dependency cannot be resolved");
      }
      nodes[index].dependencies.push_back(found->second);
      nodes[found->second].dependents.push_back(index);
    }
    nodes[index].remaining_dependencies = nodes[index].dependencies.size();
  }

  std::mutex mutex;
  std::condition_variable ready_changed;
  std::set<std::string, std::less<>> ready;
  std::size_t terminal_count = 0;
  std::size_t active_workers = 0;
  std::size_t maximum_active_workers = 0;
  for (std::size_t index = 0; index < nodes.size(); ++index) {
    if (nodes[index].remaining_dependencies == 0) {
      ready.insert(nodes[index].result.action_id);
    }
  }

  const auto setCancelled = [&](RuntimeNode &node) {
    node.terminal = true;
    node.result.state = ActionExecutionState::Cancelled;
    node.result.root_action = node.result.action_id;
    node.result.stable_code = "cancelled";
    node.result.message = "action did not start because execution was cancelled";
    ++terminal_count;
  };

  const auto finishAndReleaseDependents = [&](std::size_t completed_index) {
    std::vector<std::size_t> completed{completed_index};
    while (!completed.empty()) {
      const std::size_t parent_index = completed.back();
      completed.pop_back();
      for (std::size_t dependent_index : nodes[parent_index].dependents) {
        RuntimeNode &dependent = nodes[dependent_index];
        if (dependent.terminal || dependent.running) {
          continue;
        }
        if (dependent.remaining_dependencies != 0) {
          --dependent.remaining_dependencies;
        }
        if (dependent.remaining_dependencies != 0) {
          continue;
        }
        std::optional<std::string> failure_root;
        std::string failure_code;
        std::string failure_message;
        bool dependency_cancelled = false;
        for (std::size_t dependency_index : dependent.dependencies) {
          const ActionExecutionResult &dependency = nodes[dependency_index].result;
          if (dependency.state == ActionExecutionState::Cancelled) {
            dependency_cancelled = true;
          } else if (dependency.state == ActionExecutionState::Failed ||
                     dependency.state == ActionExecutionState::Incomplete) {
            const std::string candidate =
                dependency.root_action.empty() ? dependency.action_id : dependency.root_action;
            if (!failure_root || candidate < *failure_root) {
              failure_root = candidate;
              failure_code = dependency.stable_code;
              failure_message = dependency.message;
            }
          }
        }
        if (dependency_cancelled) {
          setCancelled(dependent);
          dependent.result.message = "action dependency was cancelled";
          completed.push_back(dependent_index);
        } else if (failure_root) {
          dependent.terminal = true;
          dependent.result.state = ActionExecutionState::Incomplete;
          dependent.result.root_action = *failure_root;
          dependent.result.stable_code = failure_code;
          dependent.result.message = failure_message;
          ++terminal_count;
          completed.push_back(dependent_index);
        } else {
          ready.insert(dependent.result.action_id);
        }
      }
    }
  };

  const auto cancelPending = [&]() {
    if (!cancellation.isCancelled()) {
      return;
    }
    ready.clear();
    for (RuntimeNode &node : nodes) {
      if (!node.terminal && !node.running) {
        setCancelled(node);
      }
    }
  };

  const auto worker = [&]() {
    for (;;) {
      std::size_t index = 0;
      {
        std::unique_lock<std::mutex> lock(mutex);
        cancelPending();
        ready_changed.wait_for(lock, std::chrono::milliseconds(5), [&] {
          return !ready.empty() || terminal_count == nodes.size() || cancellation.isCancelled();
        });
        cancelPending();
        if (terminal_count == nodes.size()) {
          return;
        }
        if (ready.empty()) {
          continue;
        }
        const auto first = ready.begin();
        index = node_by_id.find(*first)->second;
        ready.erase(first);
        nodes[index].running = true;
        ++active_workers;
        maximum_active_workers = std::max(maximum_active_workers, active_workers);
      }

      std::optional<ActionWorkError> work_error;
      CacheComputeResultValue computed =
          cache.getOrCompute(nodes[index].task.identity, nodes[index].task.artifact_kind, [&]() {
            try {
              ActionWorkResult result = nodes[index].task.work(cancellation);
              if (!result) {
                work_error = std::move(result).error();
                return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
                    ArtifactCacheError{ArtifactCacheErrorCode::ProducerFailed,
                                       work_error->message});
              }
              return Result<std::vector<std::uint8_t>, ArtifactCacheError>::success(
                  std::move(result).value());
            } catch (const std::exception &error) {
              work_error =
                  ActionWorkError{ActionWorkErrorCode::Failed, "producer-exception", error.what()};
            } catch (...) {
              work_error = ActionWorkError{ActionWorkErrorCode::Failed, "producer-exception",
                                           "producer raised an unknown exception"};
            }
            return Result<std::vector<std::uint8_t>, ArtifactCacheError>::failure(
                ArtifactCacheError{ArtifactCacheErrorCode::ProducerFailed, work_error->message});
          });

      {
        std::lock_guard<std::mutex> lock(mutex);
        RuntimeNode &node = nodes[index];
        node.running = false;
        --active_workers;
        node.terminal = true;
        ++terminal_count;
        if (computed) {
          node.result.content_digest = computed.value().content_digest;
          node.result.bytes = std::move(computed).value().bytes;
          switch (computed.value().state) {
          case CacheComputeState::Hit:
            node.result.state = ActionExecutionState::CacheHit;
            break;
          case CacheComputeState::ExecutedStored:
            node.result.state = ActionExecutionState::Executed;
            break;
          case CacheComputeState::ExecutedUncached:
            node.result.state = ActionExecutionState::ExecutedUncached;
            break;
          case CacheComputeState::RecoveredCorruption:
            node.result.state = ActionExecutionState::RecoveredCorruption;
            break;
          }
        } else if (work_error) {
          if (work_error->code == ActionWorkErrorCode::Cancelled) {
            node.result.state = ActionExecutionState::Cancelled;
            node.result.root_action = node.result.action_id;
            node.result.stable_code = "cancelled";
          } else {
            node.result.state = ActionExecutionState::Failed;
            node.result.root_action = node.result.action_id;
            node.result.stable_code = validStableCode(work_error->stable_code)
                                          ? work_error->stable_code
                                          : "producer-invalid-error";
          }
          node.result.message =
              work_error->message.empty() ? "action producer failed" : work_error->message;
        } else {
          node.result.state = ActionExecutionState::Failed;
          node.result.root_action = node.result.action_id;
          node.result.stable_code = cacheStableCode(computed.error().code);
          node.result.message = computed.error().message;
        }
        finishAndReleaseDependents(index);
      }
      ready_changed.notify_all();
    }
  };

  const std::size_t actual_workers =
      std::min(worker_bound_, std::max<std::size_t>(1, nodes.size()));
  std::vector<std::thread> workers;
  workers.reserve(actual_workers);
  for (std::size_t index = 0; index < actual_workers; ++index) {
    workers.emplace_back(worker);
  }
  for (std::thread &thread : workers) {
    thread.join();
  }

  ActionExecutionReport report;
  report.worker_bound = worker_bound_;
  report.maximum_active_workers = maximum_active_workers;
  report.actions.reserve(nodes.size());
  for (const std::string &id : graph.topologicalOrder()) {
    report.actions.push_back(std::move(nodes[node_by_id.find(id)->second].result));
  }
  return ActionExecutionReportResult::success(std::move(report));
}

} // namespace lions::build
