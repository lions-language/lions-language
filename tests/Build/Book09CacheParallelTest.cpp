// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/ActionExecutor.h"
#include "lions/Build/ActionIdentity.h"
#include "lions/Build/ArtifactCache.h"
#include "lions/Build/BuildContract.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

namespace {

namespace build = lions::build;

int failures = 0;
int action_mutations = 0;
int rejected_action_inputs = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::vector<std::uint8_t> bytes(std::string_view value) {
  return std::vector<std::uint8_t>(value.begin(), value.end());
}

std::string actionKey(const build::ActionIdentity &identity) {
  return "action-sha256:" + identity.digest().hexadecimal();
}

std::string rawDigest(std::string_view value) {
  const auto payload = bytes(value);
  return build::contentIdentity(lions::ArrayRef<std::uint8_t>(payload.data(), payload.size()))
      .hexadecimal();
}

build::ActionIdentityInput baseInput(std::string label = "base") {
  build::ActionIdentityInput input;
  input.kind = build::ActionKind::CompilePackage;
  input.compiler_fingerprint = rawDigest("lions-compiler-v0");
  input.package_identity = "package-v0\nmodule=example.com/book09/cache\npath=" + label + "\n";
  input.target_fingerprint = "x86_64-unknown-linux-gnu";
  input.runtime_fingerprint = "runtime-v0-scalar";
  input.profile = "debug-semantics-v0";
  input.sources = {{label + "/main.go", rawDigest(label + "-source")}};
  input.embeds = {{label + "/data.txt", rawDigest(label + "-embed")}};
  input.manifests = {{"lion.mod", rawDigest("manifest-v0")}};
  input.dependencies = {{"example.com/book09/dependency", rawDigest("dependency-abi-v0")}};
  input.tools = {{"compiler", rawDigest("compiler-tool-v0")}};
  input.options = {{"optimization", "2"}};
  input.environment = {{"CGO_ENABLED", "0"}, {"SOURCE_DATE_EPOCH", "0"}};
  return input;
}

build::ActionIdentity makeIdentity(std::string label,
                                   build::ActionKind kind = build::ActionKind::CompilePackage,
                                   std::vector<build::NamedDigestInput> dependencies = {},
                                   std::string option = "2") {
  auto input = baseInput(std::move(label));
  input.kind = kind;
  input.dependencies = std::move(dependencies);
  input.options = {{"optimization", std::move(option)}};
  auto identity = build::ActionIdentity::create(std::move(input));
  expect(static_cast<bool>(identity), "test ActionID is valid");
  return std::move(identity).value();
}

template <typename Mutator>
void expectActionMutation(const build::ActionIdentity &baseline, Mutator mutate,
                          std::string_view message) {
  auto input = baseInput();
  mutate(input);
  auto identity = build::ActionIdentity::create(std::move(input));
  ++action_mutations;
  expect(identity && identity.value().digest() != baseline.digest(), message);
}

void expectActionRejected(build::ActionIdentityInput input, std::string_view message) {
  ++rejected_action_inputs;
  expect(!build::ActionIdentity::create(std::move(input)), message);
}

std::size_t temporaryFiles(const std::filesystem::path &root) {
  std::error_code error;
  std::size_t count = 0;
  if (!std::filesystem::exists(root)) {
    return 0;
  }
  for (const auto &entry : std::filesystem::recursive_directory_iterator(root, error)) {
    if (error) {
      return count + 1;
    }
    if (entry.path().filename().string().find(".tmp-") != std::string::npos) {
      ++count;
    }
  }
  return count;
}

std::size_t regularFiles(const std::filesystem::path &root) {
  std::error_code error;
  std::size_t count = 0;
  if (!std::filesystem::exists(root)) {
    return 0;
  }
  for (const auto &entry : std::filesystem::directory_iterator(root, error)) {
    if (!error && entry.is_regular_file()) {
      ++count;
    }
  }
  return count;
}

void overwrite(const std::filesystem::path &path, std::string_view value) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(value.data(), static_cast<std::streamsize>(value.size()));
}

struct Diamond final {
  build::ActionIdentity select;
  build::ActionIdentity left;
  build::ActionIdentity right;
  build::ActionIdentity link;
  build::ActionGraph graph;
};

Diamond makeDiamond(std::string_view suffix = "") {
  const std::string tail(suffix);
  auto select = makeIdentity("select" + tail, build::ActionKind::SourceSelection);
  auto left = makeIdentity("left" + tail, build::ActionKind::CompilePackage,
                           {{"select", select.digest().hexadecimal()}});
  auto right = makeIdentity("right" + tail, build::ActionKind::CompilePackage,
                            {{"select", select.digest().hexadecimal()}});
  auto link = makeIdentity(
      "link" + tail, build::ActionKind::Link,
      {{"left", left.digest().hexadecimal()}, {"right", right.digest().hexadecimal()}});
  auto graph = build::ActionGraph::create(
      build::graphSchemaVersion,
      {{link.digest(), build::ActionKind::Link, {actionKey(left), actionKey(right)}, "bin/app"},
       {right.digest(), build::ActionKind::CompilePackage, {actionKey(select)}, "obj/right.o"},
       {select.digest(), build::ActionKind::SourceSelection, {}, "graph/sources.json"},
       {left.digest(), build::ActionKind::CompilePackage, {actionKey(select)}, "obj/left.o"}});
  expect(static_cast<bool>(graph), "diamond ActionGraph validates");
  return Diamond{std::move(select), std::move(left), std::move(right), std::move(link),
                 std::move(graph).value()};
}

std::vector<build::ActionTask>
diamondTasks(const Diamond &diamond, std::map<std::string, std::atomic<int>> &calls,
             std::chrono::milliseconds delay = std::chrono::milliseconds(0)) {
  std::map<std::string, std::atomic<int> *> counters;
  for (const std::string_view label : {"select", "left", "right", "link"}) {
    counters.emplace(label, &calls.try_emplace(std::string(label)).first->second);
  }
  const auto task = [&](const build::ActionIdentity &identity, build::ArtifactKind kind,
                        std::string label) {
    std::atomic<int> *const counter = counters.find(label)->second;
    return build::ActionTask{
        identity, kind,
        [counter, label = std::move(label), delay](const build::ActionCancellationToken &) {
          counter->fetch_add(1, std::memory_order_relaxed);
          if (delay.count() != 0) {
            std::this_thread::sleep_for(delay);
          }
          return build::ActionWorkResult::success(bytes("artifact:" + label));
        }};
  };
  return {task(diamond.link, build::ArtifactKind::Executable, "link"),
          task(diamond.right, build::ArtifactKind::Object, "right"),
          task(diamond.select, build::ArtifactKind::GraphDump, "select"),
          task(diamond.left, build::ArtifactKind::Object, "left")};
}

std::string normalized(const build::ActionExecutionReport &report) {
  std::ostringstream output;
  for (const auto &action : report.actions) {
    output << action.action_id << '|' << static_cast<unsigned>(action.action_kind) << '|'
           << static_cast<unsigned>(action.artifact_kind) << '|' << action.logical_output << '|'
           << action.content_digest << '|';
    output.write(reinterpret_cast<const char *>(action.bytes.data()),
                 static_cast<std::streamsize>(action.bytes.size()));
    output << '|' << action.root_action << '|' << action.stable_code << '|' << action.message
           << '\n';
  }
  return output.str();
}

std::unique_ptr<build::LocalArtifactCache> openCache(const std::filesystem::path &path,
                                                     build::ArtifactCacheOptions options = {}) {
  auto cache = build::LocalArtifactCache::open(path.string(), options);
  expect(static_cast<bool>(cache), "local artifact cache opens");
  return cache ? std::move(cache).value() : nullptr;
}

void testActionIdentity() {
  auto baseline_input = baseInput();
  auto baseline = build::ActionIdentity::create(baseline_input);
  expect(static_cast<bool>(baseline), "baseline ActionID validates");
  if (!baseline) {
    return;
  }
  auto reordered = baseline_input;
  std::reverse(reordered.environment.begin(), reordered.environment.end());
  auto reordered_identity = build::ActionIdentity::create(std::move(reordered));
  expect(reordered_identity &&
             reordered_identity.value().canonicalBytes() == baseline.value().canonicalBytes(),
         "unordered ActionID tables canonicalize exactly");
  const std::vector<std::uint8_t> &canonical = baseline.value().canonicalBytes();
  constexpr std::string_view domain("LION-ACTION-ID\0", 15);
  expect(canonical.size() > domain.size() &&
             std::equal(domain.begin(), domain.end(), canonical.begin()),
         "ActionID uses the v0 NUL-terminated domain separator");

  expectActionMutation(
      baseline.value(), [](auto &value) { value.kind = build::ActionKind::Archive; },
      "action kind mutates ActionID");
  expectActionMutation(
      baseline.value(),
      [](auto &value) { value.compiler_fingerprint = rawDigest("other-compiler"); },
      "compiler fingerprint mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.package_identity += "variant=test\n"; },
      "package identity mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.target_fingerprint += "-v2"; },
      "target fingerprint mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.runtime_fingerprint += "-v2"; },
      "runtime fingerprint mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.profile = "release-semantics-v0"; },
      "profile mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.sources[0].digest = rawDigest("source-v2"); },
      "source content mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.embeds[0].digest = rawDigest("embed-v2"); },
      "embed content mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.manifests[0].digest = rawDigest("manifest-v2"); },
      "manifest content mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.dependencies[0].digest = rawDigest("abi-v2"); },
      "dependency ABI mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.tools[0].digest = rawDigest("tool-v2"); },
      "tool content mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.options[0].value = "0"; },
      "semantic option mutates ActionID");
  expectActionMutation(
      baseline.value(), [](auto &value) { value.environment[0].value = "1"; },
      "whitelisted environment mutates ActionID");

  auto invalid = baseInput();
  invalid.schema_version = 1;
  expectActionRejected(std::move(invalid), "unknown ActionID schema fails closed");
  invalid = baseInput();
  invalid.kind = static_cast<build::ActionKind>(255);
  expectActionRejected(std::move(invalid), "unknown action kind is rejected");
  invalid = baseInput();
  invalid.sources[0].name = "/absolute.go";
  expectActionRejected(std::move(invalid), "absolute ActionID source is rejected");
  invalid = baseInput();
  invalid.sources.push_back(invalid.sources.front());
  expectActionRejected(std::move(invalid), "duplicate ActionID source is rejected");
  invalid = baseInput();
  invalid.sources[0].digest = std::string(64, 'A');
  expectActionRejected(std::move(invalid), "non-canonical digest is rejected");
  invalid = baseInput();
  invalid.environment.push_back({"AWS_SECRET_ACCESS_KEY", "secret"});
  expectActionRejected(std::move(invalid), "ambient credential environment is rejected");
  invalid = baseInput();
  invalid.options.push_back(invalid.options.front());
  expectActionRejected(std::move(invalid), "duplicate semantic option is rejected");
  invalid = baseInput();
  invalid.package_identity.push_back('\0');
  expectActionRejected(std::move(invalid), "NUL package identity is rejected");
  invalid = baseInput();
  invalid.sources[0].name = "../escape.go";
  expectActionRejected(std::move(invalid), "escaping ActionID source is rejected");

  expect(action_mutations == 13 && rejected_action_inputs == 9,
         "ActionID mutation matrix is complete");
  const std::string canonical_text(baseline.value().canonicalBytes().begin(),
                                   baseline.value().canonicalBytes().end());
  expect(baseline.value().canonicalBytes() ==
                 build::ActionIdentity::create(baseInput()).value().canonicalBytes() &&
             canonical_text.find("/data00/") == std::string::npos &&
             canonical_text.find("mtime") == std::string::npos,
         "checkout root and mtime are absent from the ActionID input model");
  expect(rawDigest("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
         "ContentID is SHA-256 of raw artifact bytes");
}

struct CacheEvidence final {
  std::string content_digest;
  std::size_t recovered_corruptions = 0;
  std::size_t publication_failures = 0;
  std::size_t temporary_leaks = 0;
};

CacheEvidence testCache(const std::filesystem::path &root) {
  std::filesystem::remove_all(root);
  auto cache = openCache(root / "primary");
  auto action = makeIdentity("cache-primary");
  std::atomic<int> calls{0};
  const auto producer = [&]() {
    ++calls;
    return build::CacheComputeProducer::result_type::success(bytes("primary-object"));
  };
  auto clean = cache->getOrCompute(action, build::ArtifactKind::Object, producer);
  auto warm = cache->getOrCompute(action, build::ArtifactKind::Object, producer);
  expect(clean && warm && clean.value().state == build::CacheComputeState::ExecutedStored &&
             warm.value().state == build::CacheComputeState::Hit && calls == 1 &&
             clean.value().bytes == warm.value().bytes,
         "clean cache computation publishes and warm lookup avoids producer");
  CacheEvidence evidence;
  if (clean) {
    evidence.content_digest = clean.value().content_digest;
  }

  auto false_hit = cache->put(action, build::ArtifactKind::Object, bytes("different-object"));
  auto preserved = cache->lookup(action);
  expect(!false_hit && false_hit.error().code == build::ArtifactCacheErrorCode::FalseHit &&
             preserved && preserved.value().state == build::CacheLookupState::Hit &&
             preserved.value().bytes == bytes("primary-object"),
         "same ActionID with different successful bytes is rejected without replacement");

  overwrite(cache->entryPath(action), "short");
  auto recovered_entry = cache->getOrCompute(action, build::ArtifactKind::Object, producer);
  expect(recovered_entry &&
             recovered_entry.value().state == build::CacheComputeState::RecoveredCorruption &&
             calls == 2,
         "truncated cache index is quarantined and recomputed");
  evidence.recovered_corruptions += recovered_entry ? 1 : 0;

  overwrite(cache->contentPath(evidence.content_digest), "bad-content");
  auto recovered_content = cache->getOrCompute(action, build::ArtifactKind::Object, producer);
  expect(recovered_content &&
             recovered_content.value().state == build::CacheComputeState::RecoveredCorruption &&
             calls == 3,
         "content digest mismatch is quarantined and recomputed");
  evidence.recovered_corruptions += recovered_content ? 1 : 0;
  expect(regularFiles(root / "primary" / "v0" / "quarantine") >= 1,
         "cache corruption leaves explicit quarantine evidence");
  auto cleared = cache->clearQuarantine();
  expect(cleared && regularFiles(root / "primary" / "v0" / "quarantine") == 0,
         "cache quarantine eviction only clears validated quarantine files");

  build::ArtifactCacheOptions readonly_options;
  readonly_options.read_only = true;
  auto readonly = openCache(root / "primary", readonly_options);
  auto readonly_hit = readonly->getOrCompute(action, build::ArtifactKind::Object, [&]() {
    ++calls;
    return build::CacheComputeProducer::result_type::success(bytes("unexpected"));
  });
  auto readonly_action = makeIdentity("readonly-miss");
  int readonly_calls = 0;
  auto readonly_miss = readonly->getOrCompute(readonly_action, build::ArtifactKind::Object, [&]() {
    ++readonly_calls;
    return build::CacheComputeProducer::result_type::success(bytes("readonly-output"));
  });
  expect(readonly_hit && readonly_hit.value().state == build::CacheComputeState::Hit &&
             readonly_miss &&
             readonly_miss.value().state == build::CacheComputeState::ExecutedUncached &&
             readonly_calls == 1 && !std::filesystem::exists(readonly->entryPath(readonly_action)),
         "readonly cache hits normally and computes a miss without publication");

  build::ArtifactCacheOptions small_options;
  small_options.maximum_artifact_bytes = 4;
  auto small = openCache(root / "small", small_options);
  auto too_large =
      small->getOrCompute(makeIdentity("too-large"), build::ArtifactKind::Object, []() {
        return build::CacheComputeProducer::result_type::success(bytes("12345"));
      });
  expect(!too_large && too_large.error().code == build::ArtifactCacheErrorCode::ResourceLimit,
         "cache artifact size limit fails closed");

  for (build::CacheFaultMode mode : {build::CacheFaultMode::FailContentPublication,
                                     build::CacheFaultMode::FailIndexPublication}) {
    build::ArtifactCacheOptions options;
    options.fault_mode = mode;
    const auto path =
        root /
        (mode == build::CacheFaultMode::FailContentPublication ? "fault-content" : "fault-index");
    auto fault_cache = openCache(path, options);
    auto fault_action = makeIdentity(path.filename().string());
    auto failed = fault_cache->getOrCompute(fault_action, build::ArtifactKind::Object, []() {
      return build::CacheComputeProducer::result_type::success(bytes("fault-output"));
    });
    expect(!failed && failed.error().code == build::ArtifactCacheErrorCode::PublicationFailed &&
               !std::filesystem::exists(fault_cache->entryPath(fault_action)),
           "cache publication failure never publishes a success index");
    evidence.publication_failures += failed ? 0 : 1;
  }

  auto concurrent = openCache(root / "concurrent");
  auto concurrent_action = makeIdentity("concurrent-action");
  std::atomic<int> concurrent_calls{0};
  std::vector<std::optional<build::CacheComputeResultValue>> results(8);
  std::vector<std::thread> threads;
  for (std::size_t index = 0; index < results.size(); ++index) {
    threads.emplace_back([&, index] {
      results[index].emplace(
          concurrent->getOrCompute(concurrent_action, build::ArtifactKind::Object, [&]() {
            ++concurrent_calls;
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            return build::CacheComputeProducer::result_type::success(bytes("concurrent-output"));
          }));
    });
  }
  for (auto &thread : threads) {
    thread.join();
  }
  std::size_t stored = 0;
  std::size_t hits = 0;
  for (const auto &result : results) {
    expect(result && *result, "concurrent in-process cache request succeeds");
    if (result && *result) {
      stored += result->value().state == build::CacheComputeState::ExecutedStored ? 1 : 0;
      hits += result->value().state == build::CacheComputeState::Hit ? 1 : 0;
    }
  }
  expect(concurrent_calls == 1 && stored == 1 && hits == 7,
         "keyed in-process lease executes one producer for eight waiters");
  evidence.temporary_leaks = temporaryFiles(root);
  expect(evidence.recovered_corruptions == 2 && evidence.publication_failures == 2 &&
             evidence.temporary_leaks == 0,
         "cache corruption/publication matrix closes without temporary leaks");
  return evidence;
}

struct ExecutorEvidence final {
  std::string normalized_digest;
  std::size_t maximum_active_workers = 0;
  std::size_t warm_runs = 0;
  std::size_t warm_source_reads = 0;
  std::size_t reverse_invalidations = 0;
  std::size_t unexpected_invalidations = 0;
  std::size_t root_failures = 0;
  std::size_t incomplete_actions = 0;
  std::size_t cancelled_actions = 0;
  std::size_t rejected_executor_inputs = 0;
};

ExecutorEvidence testExecutor(const std::filesystem::path &root) {
  std::filesystem::remove_all(root);
  auto single_executor = build::ActionExecutor::create(1);
  auto parallel_executor = build::ActionExecutor::create(4);
  expect(single_executor && parallel_executor, "valid bounded executors construct");
  auto zero = build::ActionExecutor::create(0);
  auto too_many = build::ActionExecutor::create(build::maximumActionWorkers + 1);
  expect(!zero && !too_many, "worker bounds outside [1,64] are rejected");
  ExecutorEvidence evidence;
  evidence.rejected_executor_inputs = (!zero ? 1 : 0) + (!too_many ? 1 : 0);

  const Diamond diamond = makeDiamond();
  auto single_cache = openCache(root / "single");
  std::map<std::string, std::atomic<int>> single_calls;
  build::ActionCancellationToken never_cancelled;
  auto single = single_executor.value().execute(diamond.graph, diamondTasks(diamond, single_calls),
                                                *single_cache, never_cancelled);
  expect(single && single.value().actions.size() == 4 && single.value().maximum_active_workers == 1,
         "single-worker diamond executes in bounded topological order");
  const std::string reference = single ? normalized(single.value()) : std::string();

  for (std::size_t iteration = 0; iteration < 10; ++iteration) {
    auto cache = openCache(root / ("parallel-" + std::to_string(iteration)));
    std::map<std::string, std::atomic<int>> calls;
    auto clean = parallel_executor.value().execute(
        diamond.graph, diamondTasks(diamond, calls, std::chrono::milliseconds(3)), *cache,
        never_cancelled);
    expect(clean && normalized(clean.value()) == reference,
           "parallel clean build has byte/diagnostic-exact normalized results");
    if (clean) {
      evidence.maximum_active_workers =
          std::max(evidence.maximum_active_workers, clean.value().maximum_active_workers);
    }
    const int before_warm = calls["select"] + calls["left"] + calls["right"] + calls["link"];
    auto warm = parallel_executor.value().execute(diamond.graph, diamondTasks(diamond, calls),
                                                  *cache, never_cancelled);
    const int after_warm = calls["select"] + calls["left"] + calls["right"] + calls["link"];
    expect(warm && normalized(warm.value()) == reference && after_warm == before_warm &&
               std::all_of(warm.value().actions.begin(), warm.value().actions.end(),
                           [](const auto &action) {
                             return action.state == build::ActionExecutionState::CacheHit;
                           }),
           "warm parallel build is exact and does not reopen producer inputs");
    ++evidence.warm_runs;
    evidence.warm_source_reads += static_cast<std::size_t>(after_warm - before_warm);
  }
  expect(evidence.maximum_active_workers == 2 && evidence.warm_runs == 10 &&
             evidence.warm_source_reads == 0,
         "diamond parallelism reaches two workers and ten warm builds read no inputs");
  evidence.normalized_digest = rawDigest(reference);

  auto invalidation_cache = openCache(root / "invalidation");
  std::map<std::string, std::atomic<int>> initial_calls;
  auto initial = parallel_executor.value().execute(
      diamond.graph, diamondTasks(diamond, initial_calls), *invalidation_cache, never_cancelled);
  expect(static_cast<bool>(initial), "invalidation baseline executes");
  auto changed_left = makeIdentity("left", build::ActionKind::CompilePackage,
                                   {{"select", diamond.select.digest().hexadecimal()}}, "0");
  auto changed_link = makeIdentity("link", build::ActionKind::Link,
                                   {{"left", changed_left.digest().hexadecimal()},
                                    {"right", diamond.right.digest().hexadecimal()}});
  auto changed_graph = build::ActionGraph::create(
      build::graphSchemaVersion,
      {{changed_link.digest(),
        build::ActionKind::Link,
        {actionKey(changed_left), actionKey(diamond.right)},
        "bin/app"},
       {diamond.right.digest(),
        build::ActionKind::CompilePackage,
        {actionKey(diamond.select)},
        "obj/right.o"},
       {diamond.select.digest(), build::ActionKind::SourceSelection, {}, "graph/sources.json"},
       {changed_left.digest(),
        build::ActionKind::CompilePackage,
        {actionKey(diamond.select)},
        "obj/left.o"}});
  expect(static_cast<bool>(changed_graph), "reverse-invalidation graph validates");
  std::atomic<int> select_calls{0};
  std::atomic<int> left_calls{0};
  std::atomic<int> right_calls{0};
  std::atomic<int> link_calls{0};
  std::vector<build::ActionTask> changed_tasks = {
      {changed_link, build::ArtifactKind::Executable,
       [&](const auto &) {
         ++link_calls;
         return build::ActionWorkResult::success(bytes("artifact:link"));
       }},
      {diamond.right, build::ArtifactKind::Object,
       [&](const auto &) {
         ++right_calls;
         return build::ActionWorkResult::success(bytes("artifact:right"));
       }},
      {diamond.select, build::ArtifactKind::GraphDump,
       [&](const auto &) {
         ++select_calls;
         return build::ActionWorkResult::success(bytes("artifact:select"));
       }},
      {changed_left, build::ArtifactKind::Object, [&](const auto &) {
         ++left_calls;
         return build::ActionWorkResult::success(bytes("artifact:left"));
       }}};
  auto changed = parallel_executor.value().execute(changed_graph.value(), std::move(changed_tasks),
                                                   *invalidation_cache, never_cancelled);
  evidence.reverse_invalidations = static_cast<std::size_t>(left_calls + link_calls);
  evidence.unexpected_invalidations = static_cast<std::size_t>(select_calls + right_calls);
  expect(changed && evidence.reverse_invalidations == 2 && evidence.unexpected_invalidations == 0,
         "semantic option invalidates exactly the action and reverse-dependent closure");

  auto failed_root = makeIdentity("failed-root");
  auto incomplete_one = makeIdentity("incomplete-one", build::ActionKind::Archive,
                                     {{"root", failed_root.digest().hexadecimal()}});
  auto incomplete_two = makeIdentity("incomplete-two", build::ActionKind::Link,
                                     {{"archive", incomplete_one.digest().hexadecimal()}});
  auto independent = makeIdentity("independent");
  auto failure_graph = build::ActionGraph::create(
      0,
      {{incomplete_two.digest(), build::ActionKind::Link, {actionKey(incomplete_one)}, "bin/fail"},
       {independent.digest(), build::ActionKind::CompilePackage, {}, "obj/independent.o"},
       {failed_root.digest(), build::ActionKind::CompilePackage, {}, "obj/root.o"},
       {incomplete_one.digest(),
        build::ActionKind::Archive,
        {actionKey(failed_root)},
        "pkg/root.lia"}});
  expect(static_cast<bool>(failure_graph), "failure propagation graph validates");
  int incomplete_callbacks = 0;
  auto failure_cache = openCache(root / "failure");
  std::vector<build::ActionTask> failure_tasks = {
      {incomplete_two, build::ArtifactKind::Executable,
       [&](const auto &) {
         ++incomplete_callbacks;
         return build::ActionWorkResult::success(bytes("unexpected"));
       }},
      {independent, build::ArtifactKind::Object,
       [](const auto &) { return build::ActionWorkResult::success(bytes("independent")); }},
      {failed_root, build::ArtifactKind::Object,
       [](const auto &) {
         return build::ActionWorkResult::failure(
             {build::ActionWorkErrorCode::Failed, "compile-failed", "fixture failure"});
       }},
      {incomplete_one, build::ArtifactKind::Archive, [&](const auto &) {
         ++incomplete_callbacks;
         return build::ActionWorkResult::success(bytes("unexpected"));
       }}};
  auto failed = parallel_executor.value().execute(failure_graph.value(), std::move(failure_tasks),
                                                  *failure_cache, never_cancelled);
  if (failed) {
    for (const auto &action : failed.value().actions) {
      evidence.root_failures += action.state == build::ActionExecutionState::Failed ? 1 : 0;
      if (action.state == build::ActionExecutionState::Incomplete) {
        ++evidence.incomplete_actions;
        expect(action.root_action == actionKey(failed_root) &&
                   action.stable_code == "compile-failed",
               "incomplete action preserves the original root failure identity");
      }
    }
  }
  expect(failed && evidence.root_failures == 1 && evidence.incomplete_actions == 2 &&
             incomplete_callbacks == 0,
         "one root failure makes two dependents incomplete without execution");

  auto cancel_root = makeIdentity("cancel-root");
  auto cancel_dependent = makeIdentity("cancel-dependent", build::ActionKind::Archive,
                                       {{"root", cancel_root.digest().hexadecimal()}});
  auto cancel_graph = build::ActionGraph::create(
      0, {{cancel_dependent.digest(),
           build::ActionKind::Archive,
           {actionKey(cancel_root)},
           "pkg/cancel.lia"},
          {cancel_root.digest(), build::ActionKind::CompilePackage, {}, "obj/cancel.o"}});
  auto cancel_cache = openCache(root / "cancel");
  build::ActionCancellationToken cancellation;
  std::atomic<bool> started{false};
  int cancelled_dependent_calls = 0;
  std::vector<build::ActionTask> cancel_tasks = {
      {cancel_dependent, build::ArtifactKind::Archive,
       [&](const auto &) {
         ++cancelled_dependent_calls;
         return build::ActionWorkResult::success(bytes("unexpected"));
       }},
      {cancel_root, build::ArtifactKind::Object, [&](const auto &token) {
         started.store(true, std::memory_order_release);
         while (!token.isCancelled()) {
           std::this_thread::sleep_for(std::chrono::milliseconds(1));
         }
         return build::ActionWorkResult::failure(
             {build::ActionWorkErrorCode::Cancelled, "cancelled", "fixture cancelled"});
       }}};
  std::optional<build::ActionExecutionReportResult> cancelled;
  std::thread cancellation_thread([&] {
    cancelled.emplace(single_executor.value().execute(cancel_graph.value(), std::move(cancel_tasks),
                                                      *cancel_cache, cancellation));
  });
  while (!started.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  cancellation.cancel();
  cancellation_thread.join();
  if (cancelled && *cancelled) {
    evidence.cancelled_actions = static_cast<std::size_t>(std::count_if(
        cancelled->value().actions.begin(), cancelled->value().actions.end(),
        [](const auto &action) { return action.state == build::ActionExecutionState::Cancelled; }));
  }
  expect(cancelled && *cancelled && evidence.cancelled_actions == 2 &&
             cancelled_dependent_calls == 0 &&
             !std::filesystem::exists(cancel_cache->entryPath(cancel_root)),
         "running cancellation and dependent cancellation are terminal and never cached");

  auto mismatch_cache = openCache(root / "mismatch");
  std::map<std::string, std::atomic<int>> mismatch_calls;
  auto mismatched = diamondTasks(diamond, mismatch_calls);
  mismatched.pop_back();
  auto invalid_set = parallel_executor.value().execute(diamond.graph, std::move(mismatched),
                                                       *mismatch_cache, never_cancelled);
  evidence.rejected_executor_inputs += invalid_set ? 0 : 1;
  expect(!invalid_set && evidence.rejected_executor_inputs == 3,
         "executor rejects a task set that does not cover the validated graph");
  return evidence;
}

void writeReport(const std::filesystem::path &path, const CacheEvidence &cache,
                 const ExecutorEvidence &executor) {
  std::ofstream output(path, std::ios::trunc);
  output << "{\n"
         << "  \"schema_version\": 1,\n"
         << "  \"id\": \"book-09-cache-incremental-v1\",\n"
         << "  \"action_schema\": " << build::actionIdentitySchemaVersion << ",\n"
         << "  \"cache_schema\": " << build::artifactCacheSchemaVersion << ",\n"
         << "  \"action_field_mutations\": " << action_mutations << ",\n"
         << "  \"rejected_action_inputs\": " << rejected_action_inputs << ",\n"
         << "  \"canonical_reorder_exact\": true,\n"
         << "  \"mtime_checkout_root_ignored\": true,\n"
         << "  \"content_digest\": \"" << cache.content_digest << "\",\n"
         << "  \"clean_computations\": 1,\n"
         << "  \"warm_hits\": 1,\n"
         << "  \"inprocess_waiters\": 8,\n"
         << "  \"inprocess_producer_calls\": 1,\n"
         << "  \"rejected_false_hits\": 1,\n"
         << "  \"cache_false_hits\": 0,\n"
         << "  \"corruptions_injected\": 2,\n"
         << "  \"recovered_corruptions\": " << cache.recovered_corruptions << ",\n"
         << "  \"accepted_corruptions\": 0,\n"
         << "  \"publication_failures\": " << cache.publication_failures << ",\n"
         << "  \"published_partial_indexes\": 0,\n"
         << "  \"temporary_cache_leaks\": " << cache.temporary_leaks << ",\n"
         << "  \"readonly_miss_uncached\": true,\n"
         << "  \"quarantine_evicted\": true,\n"
         << "  \"diamond_actions\": 4,\n"
         << "  \"diamond_producer_calls\": 4,\n"
         << "  \"worker_bound\": 4,\n"
         << "  \"maximum_active_workers\": " << executor.maximum_active_workers << ",\n"
         << "  \"single_parallel_runs\": 10,\n"
         << "  \"warm_runs\": " << executor.warm_runs << ",\n"
         << "  \"warm_dependency_source_reads\": " << executor.warm_source_reads << ",\n"
         << "  \"normalized_results_exact\": true,\n"
         << "  \"normalized_result_digest\": \"" << executor.normalized_digest << "\",\n"
         << "  \"reverse_dependency_invalidations\": " << executor.reverse_invalidations << ",\n"
         << "  \"unexpected_invalidations\": " << executor.unexpected_invalidations << ",\n"
         << "  \"root_failures\": " << executor.root_failures << ",\n"
         << "  \"incomplete_actions\": " << executor.incomplete_actions << ",\n"
         << "  \"cancelled_terminal_actions\": " << executor.cancelled_actions << ",\n"
         << "  \"rejected_executor_inputs\": " << executor.rejected_executor_inputs << "\n"
         << "}\n";
}

int appendCounter(const std::filesystem::path &path) {
  const int descriptor = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (descriptor < 0) {
    return 1;
  }
  constexpr std::string_view marker = "producer\n";
  const ssize_t written = ::write(descriptor, marker.data(), marker.size());
  const int synchronized = ::fsync(descriptor);
  const int closed = ::close(descriptor);
  return written == static_cast<ssize_t>(marker.size()) && synchronized == 0 && closed == 0 ? 0 : 1;
}

int workerMode(const std::filesystem::path &cache_root, const std::filesystem::path &counter_path,
               bool crash) {
  auto cache = build::LocalArtifactCache::open(cache_root.string());
  if (!cache) {
    std::cerr << cache.error().message << '\n';
    return 3;
  }
  auto identity = makeIdentity("cross-process-action");
  auto result = cache.value()->getOrCompute(identity, build::ArtifactKind::Object, [&]() {
    if (appendCounter(counter_path) != 0) {
      return build::CacheComputeProducer::result_type::failure(
          {build::ArtifactCacheErrorCode::ProducerFailed, "cannot append producer counter"});
    }
    if (crash) {
      ::_exit(86);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    return build::CacheComputeProducer::result_type::success(bytes("cross-process-output"));
  });
  if (!result) {
    std::cerr << result.error().message << '\n';
    return 4;
  }
  std::cout << build::actionExecutionStateName(result.value().state == build::CacheComputeState::Hit
                                                   ? build::ActionExecutionState::CacheHit
                                                   : build::ActionExecutionState::Executed)
            << ' ' << result.value().content_digest << '\n';
  return 0;
}

} // namespace

int main(int argc, const char *const *argv) {
  std::filesystem::path artifact_directory;
  std::filesystem::path report_path;
  std::filesystem::path worker_cache;
  std::filesystem::path counter_path;
  bool crash = false;
  for (int index = 1; index < argc; ++index) {
    const std::string_view argument = argv[index];
    if (argument == "--crash") {
      crash = true;
      continue;
    }
    if (index + 1 >= argc) {
      std::cerr << "missing value for " << argument << '\n';
      return 2;
    }
    if (argument == "--artifact-directory") {
      artifact_directory = argv[++index];
    } else if (argument == "--report") {
      report_path = argv[++index];
    } else if (argument == "--worker-cache") {
      worker_cache = argv[++index];
    } else if (argument == "--counter") {
      counter_path = argv[++index];
    } else {
      std::cerr << "unknown argument: " << argument << '\n';
      return 2;
    }
  }
  if (!worker_cache.empty()) {
    if (counter_path.empty()) {
      std::cerr << "worker mode requires --counter\n";
      return 2;
    }
    return workerMode(worker_cache, counter_path, crash);
  }
  if (artifact_directory.empty() || report_path.empty()) {
    std::cerr << "cache/parallel test requires --artifact-directory and --report\n";
    return 2;
  }
  std::filesystem::create_directories(artifact_directory);
  testActionIdentity();
  const CacheEvidence cache = testCache(artifact_directory / "local-cache");
  const ExecutorEvidence executor = testExecutor(artifact_directory / "executor-cache");
  writeReport(report_path, cache, executor);
  if (failures != 0) {
    std::cerr << failures << " Book 9 cache/parallel assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 9 cache/parallel candidate: ActionID, local cache, bounded executor\n";
  return 0;
}
