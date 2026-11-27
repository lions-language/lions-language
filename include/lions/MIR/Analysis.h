// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_MIR_ANALYSIS_H
#define LIONS_MIR_ANALYSIS_H

#include "lions/MIR/Core.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace lions::mir::core {

class LocalSet final {
public:
  LocalSet() = default;
  explicit LocalSet(std::size_t local_count, bool value = false)
      : bits_(local_count, value ? 1U : 0U) {}

  [[nodiscard]] bool contains(LocalID local) const noexcept;
  void insert(LocalID local) noexcept;
  void erase(LocalID local) noexcept;
  [[nodiscard]] bool unite(const LocalSet &other) noexcept;
  [[nodiscard]] bool intersect(const LocalSet &other) noexcept;
  [[nodiscard]] std::vector<LocalID> values() const;
  [[nodiscard]] std::size_t size() const noexcept { return bits_.size(); }
  friend bool operator==(const LocalSet &, const LocalSet &) noexcept = default;

private:
  std::vector<std::uint8_t> bits_;
};

struct NaturalLoop final {
  BasicBlockID header;
  std::vector<BasicBlockID> latches;
  std::vector<BasicBlockID> blocks;
};

struct IrreducibleRegion final {
  std::vector<BasicBlockID> blocks;
  std::vector<BasicBlockID> entries;
};

struct CfgInfo final {
  hir::typed::BodyID body;
  std::uint64_t revision = 0;
  std::vector<std::vector<BasicBlockID>> successors;
  std::vector<std::vector<BasicBlockID>> predecessors;
  std::vector<bool> reachable;
  std::vector<BasicBlockID> reverse_postorder;
  std::vector<BasicBlockID> immediate_dominator;
  std::vector<BasicBlockID> immediate_post_dominator;
  std::vector<NaturalLoop> natural_loops;
  std::vector<IrreducibleRegion> irreducible_regions;

  [[nodiscard]] bool matches(const Body &candidate) const noexcept;
  [[nodiscard]] bool dominates(BasicBlockID dominator, BasicBlockID block) const noexcept;
};

class CfgAnalysis final {
public:
  [[nodiscard]] static CfgInfo run(const Body &body);
};

struct InitializationIssue final {
  BasicBlockID block;
  std::size_t statement_index = 0;
  LocalID local;
  SourceInfoID source;
  std::string message;
};

struct DefiniteInitializationResult final {
  hir::typed::BodyID body;
  std::uint64_t revision = 0;
  std::vector<LocalSet> live_in;
  std::vector<LocalSet> initialized_in;
  std::vector<InitializationIssue> issues;

  [[nodiscard]] bool matches(const Body &candidate) const noexcept;
};

class DefiniteInitializationAnalysis final {
public:
  [[nodiscard]] static DefiniteInitializationResult run(const Body &body,
                                                        const CfgInfo &cfg);
};

enum class EscapeReasonKind : std::uint8_t {
  Return,
  HeapStore,
  ClosureCapture,
  InterfaceBox,
  DeferRecord,
  GoroutineLaunch,
  ForeignCall,
  UnknownCall,
};

[[nodiscard]] std::string_view escapeReasonName(EscapeReasonKind reason) noexcept;

struct EscapeReason final {
  EscapeReasonKind kind = EscapeReasonKind::UnknownCall;
  LocalID allocation;
  LocalID through;
  BasicBlockID block;
  SourceInfoID source;
};

struct EscapeDecision final {
  LocalID local;
  AllocationPlacement placement = AllocationPlacement::Stack;
  std::vector<EscapeReason> reasons;
};

struct EscapeResult final {
  hir::typed::BodyID body;
  std::uint64_t revision = 0;
  std::vector<EscapeDecision> decisions;
  std::vector<std::vector<LocalID>> points_to;

  [[nodiscard]] const EscapeDecision *decision(LocalID local) const noexcept;
  [[nodiscard]] bool matches(const Body &candidate) const noexcept;
};

class EscapeAnalysis final {
public:
  [[nodiscard]] static EscapeResult run(const Body &body);
  static void apply(Body &body, const EscapeResult &result);
  [[nodiscard]] static VerificationResult verifyHeapToStack(const Body &body,
                                                            const EscapeResult &result);
};

enum class RootKind : std::uint8_t {
  Direct,
  Interior,
  ConservativeUnknown,
  Aggregate,
};

struct RootEntry final {
  LocalID local;
  RootKind kind = RootKind::Direct;
  LocalID base;
};

struct RootSet final {
  SafepointID id;
  BasicBlockID block;
  SourceInfoID source;
  RuntimeOp operation = RuntimeOp::SafepointPoll;
  std::vector<RootEntry> roots;
};

struct LivenessResult final {
  hir::typed::BodyID body;
  std::uint64_t revision = 0;
  std::vector<LocalSet> live_in;
  std::vector<LocalSet> live_out;
  std::vector<RootSet> root_sets;

  [[nodiscard]] bool matches(const Body &candidate) const noexcept;
};

class LivenessAnalysis final {
public:
  [[nodiscard]] static Result<LivenessResult, VerificationError>
  run(const Body &body, const CfgInfo &cfg);
};

enum class PassKind : std::uint8_t {
  SimplifyCfg,
  ConstantPropagation,
  CopyPropagation,
  DeadStoreElimination,
  EliminateBoundsChecks,
};

[[nodiscard]] std::string_view passName(PassKind pass) noexcept;

struct ChangeSummary final {
  bool cfg = false;
  bool locals = false;
  bool rvalues = false;
  bool effects = false;
  bool source_info = false;
  bool safepoints = false;
  std::uint32_t statements_removed = 0;
  std::uint32_t blocks_removed = 0;

  [[nodiscard]] bool changed() const noexcept;
};

struct PassRecord final {
  std::string name;
  std::uint64_t revision_before = 0;
  std::uint64_t revision_after = 0;
  std::uint64_t hash_before = 0;
  std::uint64_t hash_after = 0;
  ChangeSummary changes;
  std::vector<std::string> invalidated_analyses;
};

struct PassOutcome final {
  Body body;
  std::vector<PassRecord> records;
};

struct PassFailure final {
  std::string pass;
  VerificationError error;
  std::uint64_t last_valid_revision = 0;
  std::uint64_t last_valid_hash = 0;
};

using PassResult = Result<PassOutcome, PassFailure>;

class PassManager final {
public:
  [[nodiscard]] static PassResult run(Body body, const std::vector<PassKind> &passes);
};

struct InstanceKey final {
  hir::typed::DefID generic;
  std::vector<sema::TypeID> receiver_arguments;
  std::vector<sema::TypeID> type_arguments;

  friend bool operator==(const InstanceKey &, const InstanceKey &) noexcept = default;
  friend bool operator<(const InstanceKey &left, const InstanceKey &right) noexcept;
};

enum class InstanceState : std::uint8_t {
  Building,
  Complete,
  Failed,
};

struct InstanceRecord final {
  InstanceID id;
  InstanceKey key;
  InstanceState state = InstanceState::Building;
  std::string symbol;
};

enum class InstanceErrorCode : std::uint8_t {
  InvalidKey,
  ResourceLimit,
  ForeignDefinition,
};

struct InstanceError final {
  InstanceErrorCode code;
  std::string message;
};

using InstanceResult = Result<InstanceID, InstanceError>;

class InstanceCollector final {
public:
  explicit InstanceCollector(hir::typed::PackageOwner owner,
                             std::size_t maximum_instances = 4096)
      : owner_(owner), maximum_instances_(maximum_instances) {}

  [[nodiscard]] InstanceResult request(InstanceKey key);
  [[nodiscard]] bool complete(InstanceID instance) noexcept;
  [[nodiscard]] const InstanceRecord *record(InstanceID instance) const noexcept;
  [[nodiscard]] const std::vector<InstanceRecord> &records() const noexcept { return records_; }

private:
  hir::typed::PackageOwner owner_;
  std::size_t maximum_instances_;
  std::map<InstanceKey, InstanceID> identities_;
  std::vector<InstanceRecord> records_;
};

struct SerializedEnvelope final {
  std::uint32_t version = 0;
  std::uint64_t semantic_hash = 0;
  std::uint64_t debug_hash = 0;
  std::string payload;
};

enum class CodecErrorCode : std::uint8_t {
  InvalidMagic,
  UnsupportedVersion,
  MalformedHeader,
  HashMismatch,
};

struct CodecError final {
  CodecErrorCode code;
  std::string message;
};

class ExperimentalCodec final {
public:
  [[nodiscard]] static std::string encode(const Body &body);
  [[nodiscard]] static Result<SerializedEnvelope, CodecError> inspect(std::string_view bytes);
};

} // namespace lions::mir::core

#endif
