// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/MIR/Analysis.h"

#include <algorithm>
#include <charconv>
#include <deque>
#include <iomanip>
#include <limits>
#include <optional>
#include <sstream>
#include <stack>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace lions::mir::core {

namespace {

std::size_t indexOf(LocalID id) noexcept { return id.value() - 1; }
std::size_t indexOf(BasicBlockID id) noexcept { return id.value() - 1; }

template <typename Callback> void visitPlaceUse(const Place &place, Callback callback) {
  if (place.kind == PlaceKind::Local) {
    callback(place.local);
  }
  for (const Projection &projection : place.projections) {
    if (projection.kind == ProjectionKind::Index && projection.index_local.isValid())
      callback(projection.index_local);
  }
}

template <typename Callback> void visitOperandUse(const Operand &operand, Callback callback) {
  if (operand.kind != OperandKind::Constant) {
    visitPlaceUse(operand.place, callback);
  }
}

template <typename Callback> void visitRvalueUses(const Rvalue &value, Callback callback) {
  for (const Operand &operand : value.operands) {
    visitOperandUse(operand, callback);
  }
  if (value.kind == RvalueKind::AddressOf || value.kind == RvalueKind::SliceFromArray) {
    visitPlaceUse(value.address_source, callback);
  }
}

template <typename Callback>
void visitTerminatorUses(const Terminator &terminator, Callback callback) {
  if (terminator.kind == TerminatorKind::SwitchInt) {
    visitOperandUse(terminator.condition, callback);
  }
  for (const Operand &argument : terminator.arguments) {
    visitOperandUse(argument, callback);
  }
  for (const Place &destination : terminator.destinations) {
    if (!destination.projections.empty()) {
      visitPlaceUse(destination, callback);
    }
  }
  for (const SelectCase &select_case : terminator.select_cases) {
    visitOperandUse(select_case.channel, callback);
    if (select_case.operation == SelectCaseOperation::Send) {
      visitOperandUse(select_case.send_value, callback);
    } else {
      if (!select_case.receive_value.projections.empty())
        visitPlaceUse(select_case.receive_value, callback);
      if (!select_case.receive_ok.projections.empty())
        visitPlaceUse(select_case.receive_ok, callback);
    }
  }
}

template <typename Callback>
void visitTerminatorDefs(const Terminator &terminator, Callback callback) {
  for (const Place &destination : terminator.destinations) {
    if (destination.kind == PlaceKind::Local && destination.projections.empty())
      callback(destination.local);
  }
  for (const SelectCase &select_case : terminator.select_cases) {
    if (select_case.operation != SelectCaseOperation::Receive)
      continue;
    if (select_case.receive_value.kind == PlaceKind::Local &&
        select_case.receive_value.projections.empty())
      callback(select_case.receive_value.local);
    if (select_case.receive_ok.kind == PlaceKind::Local &&
        select_case.receive_ok.projections.empty())
      callback(select_case.receive_ok.local);
  }
}

void dfsRpo(const Body &body, BasicBlockID block, std::vector<bool> &visited,
            std::vector<BasicBlockID> &postorder) {
  if (visited[indexOf(block)]) {
    return;
  }
  visited[indexOf(block)] = true;
  const BasicBlock *current = body.block(block);
  if (current != nullptr) {
    for (const Edge &edge : current->terminator.edges) {
      dfsRpo(body, edge.target, visited, postorder);
    }
  }
  postorder.push_back(block);
}

using BlockSet = std::set<BasicBlockID>;

BlockSet intersection(const BlockSet &left, const BlockSet &right) {
  BlockSet result;
  std::set_intersection(left.begin(), left.end(), right.begin(), right.end(),
                        std::inserter(result, result.begin()));
  return result;
}

std::vector<BlockSet> dominatorSets(const Body &body, const CfgInfo &cfg, bool post) {
  const std::size_t count = body.blocks.size();
  std::vector<bool> eligible(count, false);
  std::vector<BasicBlockID> roots;
  if (!post) {
    eligible = cfg.reachable;
    roots.push_back(body.entry);
  } else {
    std::deque<BasicBlockID> queue;
    for (const BasicBlock &block : body.blocks) {
      if (cfg.reachable[indexOf(block.id)] && cfg.successors[indexOf(block.id)].empty()) {
        roots.push_back(block.id);
        eligible[indexOf(block.id)] = true;
        queue.push_back(block.id);
      }
    }
    while (!queue.empty()) {
      const BasicBlockID current = queue.front();
      queue.pop_front();
      for (BasicBlockID predecessor : cfg.predecessors[indexOf(current)]) {
        if (!eligible[indexOf(predecessor)]) {
          eligible[indexOf(predecessor)] = true;
          queue.push_back(predecessor);
        }
      }
    }
  }
  BlockSet all;
  for (const BasicBlock &block : body.blocks) {
    if (eligible[indexOf(block.id)]) {
      all.insert(block.id);
    }
  }
  std::vector<BlockSet> sets(count);
  for (const BasicBlock &block : body.blocks) {
    if (!eligible[indexOf(block.id)]) {
      continue;
    }
    const bool root = std::find(roots.begin(), roots.end(), block.id) != roots.end();
    sets[indexOf(block.id)] = root ? BlockSet{block.id} : all;
  }
  bool changed = true;
  while (changed) {
    changed = false;
    for (const BasicBlock &block : body.blocks) {
      if (!eligible[indexOf(block.id)] ||
          std::find(roots.begin(), roots.end(), block.id) != roots.end()) {
        continue;
      }
      const auto &incoming =
          post ? cfg.successors[indexOf(block.id)] : cfg.predecessors[indexOf(block.id)];
      std::optional<BlockSet> joined;
      for (BasicBlockID candidate : incoming) {
        if (!eligible[indexOf(candidate)]) {
          continue;
        }
        joined = joined.has_value() ? intersection(*joined, sets[indexOf(candidate)])
                                    : std::optional<BlockSet>(sets[indexOf(candidate)]);
      }
      BlockSet next = joined.value_or(BlockSet{});
      next.insert(block.id);
      if (next != sets[indexOf(block.id)]) {
        sets[indexOf(block.id)] = std::move(next);
        changed = true;
      }
    }
  }
  return sets;
}

std::vector<BasicBlockID> immediateFromSets(const Body &body, const std::vector<BlockSet> &sets) {
  std::vector<BasicBlockID> result(body.blocks.size());
  for (const BasicBlock &block : body.blocks) {
    const BlockSet &set = sets[indexOf(block.id)];
    BasicBlockID best;
    std::size_t best_depth = 0;
    for (BasicBlockID candidate : set) {
      if (candidate == block.id) {
        continue;
      }
      const std::size_t depth = sets[indexOf(candidate)].size();
      if (!best.isValid() || depth > best_depth ||
          (depth == best_depth && candidate.value() < best.value())) {
        best = candidate;
        best_depth = depth;
      }
    }
    result[indexOf(block.id)] = best;
  }
  return result;
}

void findIrreducible(const Body &body, CfgInfo &cfg) {
  const std::size_t count = body.blocks.size();
  std::vector<int> discovery(count, -1);
  std::vector<int> low(count, -1);
  std::vector<bool> on_stack(count, false);
  std::vector<BasicBlockID> stack;
  int next = 0;
  std::function<void(BasicBlockID)> visit = [&](BasicBlockID block) {
    const std::size_t index = indexOf(block);
    discovery[index] = low[index] = next++;
    stack.push_back(block);
    on_stack[index] = true;
    for (BasicBlockID successor : cfg.successors[index]) {
      if (!cfg.reachable[indexOf(successor)]) {
        continue;
      }
      if (discovery[indexOf(successor)] == -1) {
        visit(successor);
        low[index] = std::min(low[index], low[indexOf(successor)]);
      } else if (on_stack[indexOf(successor)]) {
        low[index] = std::min(low[index], discovery[indexOf(successor)]);
      }
    }
    if (low[index] != discovery[index]) {
      return;
    }
    std::vector<BasicBlockID> component;
    while (!stack.empty()) {
      const BasicBlockID member = stack.back();
      stack.pop_back();
      on_stack[indexOf(member)] = false;
      component.push_back(member);
      if (member == block) {
        break;
      }
    }
    const bool cyclic = component.size() > 1 ||
                        std::find(cfg.successors[index].begin(), cfg.successors[index].end(),
                                  block) != cfg.successors[index].end();
    if (!cyclic) {
      return;
    }
    std::set<BasicBlockID> members(component.begin(), component.end());
    std::set<BasicBlockID> entries;
    for (BasicBlockID member : component) {
      for (BasicBlockID predecessor : cfg.predecessors[indexOf(member)]) {
        if (members.count(predecessor) == 0) {
          entries.insert(member);
        }
      }
    }
    if (entries.size() > 1) {
      std::sort(component.begin(), component.end());
      cfg.irreducible_regions.push_back(IrreducibleRegion{
          std::move(component), std::vector<BasicBlockID>(entries.begin(), entries.end())});
    }
  };
  for (BasicBlockID block : cfg.reverse_postorder) {
    if (discovery[indexOf(block)] == -1) {
      visit(block);
    }
  }
}

struct InitState final {
  LocalSet live;
  LocalSet initialized;
};

InitState transferInitialization(const BasicBlock &block, InitState state,
                                 std::vector<InitializationIssue> *issues) {
  const auto check = [&](LocalID local, std::size_t statement, SourceInfoID source) {
    if (issues != nullptr && (!state.live.contains(local) || !state.initialized.contains(local))) {
      issues->push_back(InitializationIssue{block.id, statement, local, source,
                                            !state.live.contains(local)
                                                ? "use of storage outside StorageLive/Dead lifetime"
                                                : "use before definite initialization"});
    }
  };
  for (std::size_t index = 0; index < block.statements.size(); ++index) {
    const Statement &statement = block.statements[index];
    if (statement.kind == StatementKind::StorageLive) {
      state.live.insert(statement.storage_local);
      state.initialized.erase(statement.storage_local);
    } else if (statement.kind == StatementKind::StorageDead) {
      state.live.erase(statement.storage_local);
      state.initialized.erase(statement.storage_local);
    } else if (statement.kind == StatementKind::Assign) {
      visitRvalueUses(statement.value,
                      [&](LocalID local) { check(local, index, statement.source); });
      if (statement.destination.kind == PlaceKind::Local &&
          !statement.destination.projections.empty()) {
        check(statement.destination.local, index, statement.source);
      } else if (statement.destination.kind == PlaceKind::Local) {
        if (issues != nullptr && !state.live.contains(statement.destination.local)) {
          issues->push_back(InitializationIssue{block.id, index, statement.destination.local,
                                                statement.source,
                                                "assignment to storage outside its lifetime"});
        }
        state.initialized.insert(statement.destination.local);
      }
    } else if (statement.kind == StatementKind::Evaluate) {
      visitRvalueUses(statement.value,
                      [&](LocalID local) { check(local, index, statement.source); });
    }
  }
  visitTerminatorUses(block.terminator, [&](LocalID local) {
    check(local, block.statements.size(), block.terminator.source);
  });
  visitTerminatorDefs(block.terminator,
                      [&](LocalID local) { state.initialized.insert(local); });
  return state;
}

void collectAddressFlow(const Body &body, std::vector<std::set<LocalID>> &points_to) {
  bool changed = true;
  while (changed) {
    changed = false;
    for (const BasicBlock &block : body.blocks) {
      for (const Statement &statement : block.statements) {
        if (statement.kind != StatementKind::Assign ||
            statement.destination.kind != PlaceKind::Local ||
            !statement.destination.projections.empty()) {
          continue;
        }
        const LocalID destination = statement.destination.local;
        if (statement.value.kind == RvalueKind::AddressOf &&
            statement.value.address_source.kind == PlaceKind::Local) {
          changed |=
              points_to[indexOf(destination)].insert(statement.value.address_source.local).second;
        } else if (statement.value.kind == RvalueKind::Use &&
                   statement.value.operands.size() == 1 &&
                   statement.value.operands[0].kind != OperandKind::Constant &&
                   statement.value.operands[0].place.kind == PlaceKind::Local) {
          const LocalID source = statement.value.operands[0].place.local;
          const std::size_t before = points_to[indexOf(destination)].size();
          points_to[indexOf(destination)].insert(points_to[indexOf(source)].begin(),
                                                 points_to[indexOf(source)].end());
          changed |= before != points_to[indexOf(destination)].size();
        }
      }
    }
  }
}

EscapeReasonKind sinkReason(const Terminator &terminator) noexcept {
  if (terminator.kind == TerminatorKind::Return) {
    return EscapeReasonKind::Return;
  }
  if (terminator.kind == TerminatorKind::Call) {
    return EscapeReasonKind::UnknownCall;
  }
  if (terminator.kind != TerminatorKind::Runtime) {
    return EscapeReasonKind::UnknownCall;
  }
  switch (terminator.runtime_op) {
  case RuntimeOp::MakeClosure:
    return EscapeReasonKind::ClosureCapture;
  case RuntimeOp::InterfaceBox:
    return EscapeReasonKind::InterfaceBox;
  case RuntimeOp::RegisterDefer:
    return EscapeReasonKind::DeferRecord;
  case RuntimeOp::Spawn:
    return EscapeReasonKind::GoroutineLaunch;
  case RuntimeOp::ForeignCall:
    return EscapeReasonKind::ForeignCall;
  default:
    return EscapeReasonKind::UnknownCall;
  }
}

bool isEscapeSink(const Terminator &terminator) noexcept {
  if (terminator.kind == TerminatorKind::Return || terminator.kind == TerminatorKind::Call) {
    return true;
  }
  if (terminator.kind != TerminatorKind::Runtime) {
    return false;
  }
  switch (terminator.runtime_op) {
  case RuntimeOp::MakeClosure:
  case RuntimeOp::InterfaceBox:
  case RuntimeOp::RegisterDefer:
  case RuntimeOp::Spawn:
  case RuntimeOp::ForeignCall:
    return true;
  default:
    return false;
  }
}

void livenessUsesDefs(const BasicBlock &block, LocalSet &uses, LocalSet &defs) {
  const auto use = [&](LocalID local) {
    if (!defs.contains(local)) {
      uses.insert(local);
    }
  };
  for (const Statement &statement : block.statements) {
    if (statement.kind == StatementKind::Assign) {
      visitRvalueUses(statement.value, use);
      if (statement.destination.kind == PlaceKind::Local &&
          !statement.destination.projections.empty()) {
        use(statement.destination.local);
      } else if (statement.destination.kind == PlaceKind::Local) {
        defs.insert(statement.destination.local);
      }
    } else if (statement.kind == StatementKind::Evaluate) {
      visitRvalueUses(statement.value, use);
    } else if (statement.kind == StatementKind::StorageDead) {
      defs.insert(statement.storage_local);
    }
  }
  visitTerminatorUses(block.terminator, use);
  visitTerminatorDefs(block.terminator, [&](LocalID local) { defs.insert(local); });
}

bool operandConstant(const Operand &operand, Constant &constant) {
  if (operand.kind != OperandKind::Constant) {
    return false;
  }
  constant = operand.constant;
  return true;
}

std::optional<Constant> foldRvalue(const Rvalue &value) {
  if (value.kind == RvalueKind::Use && value.operands.size() == 1 &&
      value.operands[0].kind == OperandKind::Constant) {
    return value.operands[0].constant;
  }
  if (value.kind == RvalueKind::Unary && value.operands.size() == 1) {
    Constant operand;
    if (!operandConstant(value.operands[0], operand)) {
      return std::nullopt;
    }
    if (value.unary == UnaryOperator::LogicalNot && operand.kind == ConstantKind::Boolean) {
      return Constant::booleanValue(value.type, !operand.boolean);
    }
    if (operand.kind == ConstantKind::Integer) {
      return Constant::integerValue(
          value.type, value.unary == UnaryOperator::Negate ? -operand.integer : ~operand.integer);
    }
  }
  if (value.kind != RvalueKind::Binary || value.operands.size() != 2) {
    return std::nullopt;
  }
  Constant left;
  Constant right;
  if (!operandConstant(value.operands[0], left) || !operandConstant(value.operands[1], right)) {
    return std::nullopt;
  }
  if (left.kind == ConstantKind::Boolean && right.kind == ConstantKind::Boolean) {
    switch (value.binary) {
    case BinaryOperator::Equal:
      return Constant::booleanValue(value.type, left.boolean == right.boolean);
    case BinaryOperator::NotEqual:
      return Constant::booleanValue(value.type, left.boolean != right.boolean);
    case BinaryOperator::LogicalAnd:
      return Constant::booleanValue(value.type, left.boolean && right.boolean);
    case BinaryOperator::LogicalOr:
      return Constant::booleanValue(value.type, left.boolean || right.boolean);
    default:
      return std::nullopt;
    }
  }
  if (left.kind != ConstantKind::Integer || right.kind != ConstantKind::Integer) {
    return std::nullopt;
  }
  switch (value.binary) {
  case BinaryOperator::Add:
    return Constant::integerValue(value.type, left.integer + right.integer);
  case BinaryOperator::Subtract:
    return Constant::integerValue(value.type, left.integer - right.integer);
  case BinaryOperator::Multiply:
    return Constant::integerValue(value.type, left.integer * right.integer);
  case BinaryOperator::Divide:
    if (right.integer == 0) {
      return std::nullopt;
    }
    if (left.integer == std::numeric_limits<std::int64_t>::min() && right.integer == -1) {
      return Constant::integerValue(value.type, left.integer);
    }
    return Constant::integerValue(value.type, left.integer / right.integer);
  case BinaryOperator::Remainder:
    if (right.integer == 0) {
      return std::nullopt;
    }
    if (left.integer == std::numeric_limits<std::int64_t>::min() && right.integer == -1) {
      return Constant::integerValue(value.type, 0);
    }
    return Constant::integerValue(value.type, left.integer % right.integer);
  case BinaryOperator::BitwiseXor:
    return Constant::integerValue(
        value.type, static_cast<std::int64_t>(static_cast<std::uint64_t>(left.integer) ^
                                             static_cast<std::uint64_t>(right.integer)));
  case BinaryOperator::BitwiseAnd:
    return Constant::integerValue(
        value.type, static_cast<std::int64_t>(static_cast<std::uint64_t>(left.integer) &
                                             static_cast<std::uint64_t>(right.integer)));
  case BinaryOperator::BitwiseAndNot:
    return Constant::integerValue(
        value.type, static_cast<std::int64_t>(static_cast<std::uint64_t>(left.integer) &
                                             ~static_cast<std::uint64_t>(right.integer)));
  case BinaryOperator::BitwiseOr:
    return Constant::integerValue(
        value.type, static_cast<std::int64_t>(static_cast<std::uint64_t>(left.integer) |
                                             static_cast<std::uint64_t>(right.integer)));
  case BinaryOperator::ShiftRight: {
    const std::uint64_t shift = static_cast<std::uint64_t>(right.integer);
    if (shift >= value.type.integer_bits)
      return Constant::integerValue(
          value.type, value.type.integer_signed && left.integer < 0 ? -1 : 0);
    return Constant::integerValue(
        value.type,
        value.type.integer_signed
            ? left.integer >> shift
            : static_cast<std::int64_t>(static_cast<std::uint64_t>(left.integer) >> shift));
  }
  case BinaryOperator::ShiftLeft: {
    const std::uint64_t shift = static_cast<std::uint64_t>(right.integer);
    return Constant::integerValue(
        value.type, shift >= value.type.integer_bits
                        ? 0
                        : static_cast<std::int64_t>(
                              static_cast<std::uint64_t>(left.integer) << shift));
  }
  case BinaryOperator::Equal:
    return Constant::booleanValue(value.type, left.integer == right.integer);
  case BinaryOperator::NotEqual:
    return Constant::booleanValue(value.type, left.integer != right.integer);
  case BinaryOperator::Less:
    return Constant::booleanValue(value.type, left.integer < right.integer);
  case BinaryOperator::LessEqual:
    return Constant::booleanValue(value.type, left.integer <= right.integer);
  case BinaryOperator::Greater:
    return Constant::booleanValue(value.type, left.integer > right.integer);
  case BinaryOperator::GreaterEqual:
    return Constant::booleanValue(value.type, left.integer >= right.integer);
  case BinaryOperator::LogicalAnd:
  case BinaryOperator::LogicalOr:
    return std::nullopt;
  }
  return std::nullopt;
}

void replaceOperandConstant(Operand &operand,
                            const std::vector<std::optional<Constant>> &constants) {
  if (operand.kind == OperandKind::Constant || operand.place.kind != PlaceKind::Local ||
      !operand.place.projections.empty()) {
    return;
  }
  const std::optional<Constant> &known = constants[indexOf(operand.place.local)];
  if (known.has_value()) {
    operand = Operand::fromConstant(*known);
  }
}

void replaceRvalueConstants(Rvalue &value, const std::vector<std::optional<Constant>> &constants) {
  for (Operand &operand : value.operands) {
    replaceOperandConstant(operand, constants);
  }
}

ChangeSummary constantPropagation(Body &body) {
  ChangeSummary summary;
  for (BasicBlock &block : body.blocks) {
    std::vector<std::optional<Constant>> constants(body.locals.size());
    for (Statement &statement : block.statements) {
      if (statement.kind != StatementKind::Assign) {
        if (statement.kind == StatementKind::Evaluate) {
          replaceRvalueConstants(statement.value, constants);
        }
        continue;
      }
      replaceRvalueConstants(statement.value, constants);
      const auto folded = foldRvalue(statement.value);
      if (folded.has_value()) {
        const bool already = statement.value.kind == RvalueKind::Use &&
                             statement.value.operands.size() == 1 &&
                             statement.value.operands[0].kind == OperandKind::Constant;
        statement.value = Rvalue::use(Operand::fromConstant(*folded));
        summary.rvalues |= !already;
      }
      if (statement.destination.kind == PlaceKind::Local &&
          statement.destination.projections.empty()) {
        constants[indexOf(statement.destination.local)] = foldRvalue(statement.value);
      } else {
        std::fill(constants.begin(), constants.end(), std::nullopt);
      }
    }
    replaceOperandConstant(block.terminator.condition, constants);
    for (Operand &argument : block.terminator.arguments) {
      replaceOperandConstant(argument, constants);
    }
  }
  return summary;
}

void replaceOperandCopy(Operand &operand, const std::vector<std::optional<Place>> &copies) {
  if (operand.kind == OperandKind::Constant || operand.place.kind != PlaceKind::Local ||
      !operand.place.projections.empty()) {
    return;
  }
  const std::optional<Place> &copy = copies[indexOf(operand.place.local)];
  if (copy.has_value()) {
    const OperandKind kind = operand.kind;
    operand = kind == OperandKind::Move ? Operand::move(*copy) : Operand::copy(*copy);
  }
}

ChangeSummary copyPropagation(Body &body) {
  ChangeSummary summary;
  for (BasicBlock &block : body.blocks) {
    std::vector<std::optional<Place>> copies(body.locals.size());
    for (Statement &statement : block.statements) {
      if (statement.kind != StatementKind::Assign) {
        continue;
      }
      for (Operand &operand : statement.value.operands) {
        const LocalID before = operand.place.local;
        replaceOperandCopy(operand, copies);
        summary.rvalues |= operand.kind != OperandKind::Constant && before != operand.place.local;
      }
      if (statement.destination.kind == PlaceKind::Local &&
          statement.destination.projections.empty()) {
        const LocalID destination = statement.destination.local;
        copies[indexOf(destination)].reset();
        if (statement.value.kind == RvalueKind::Use && statement.value.operands.size() == 1 &&
            statement.value.operands[0].kind != OperandKind::Constant) {
          copies[indexOf(destination)] = statement.value.operands[0].place;
        }
        for (auto &candidate : copies) {
          if (candidate.has_value() && candidate->local == destination) {
            candidate.reset();
          }
        }
      } else {
        std::fill(copies.begin(), copies.end(), std::nullopt);
      }
    }
    replaceOperandCopy(block.terminator.condition, copies);
    for (Operand &argument : block.terminator.arguments) {
      replaceOperandCopy(argument, copies);
    }
  }
  return summary;
}

ChangeSummary deadStoreElimination(Body &body) {
  ChangeSummary summary;
  const CfgInfo cfg = CfgAnalysis::run(body);
  const auto liveness_result = LivenessAnalysis::run(body, cfg);
  for (BasicBlock &block : body.blocks) {
    LocalSet live = liveness_result ? liveness_result.value().live_out[indexOf(block.id)]
                                    : LocalSet(body.locals.size());
    visitTerminatorUses(block.terminator, [&](LocalID local) { live.insert(local); });
    for (std::size_t reverse = block.statements.size(); reverse != 0; --reverse) {
      Statement &statement = block.statements[reverse - 1];
      if (statement.kind == StatementKind::Assign &&
          statement.destination.kind == PlaceKind::Local &&
          statement.destination.projections.empty()) {
        const LocalID destination = statement.destination.local;
        const LocalDecl *decl = body.local(destination);
        if (!live.contains(destination) && statement.value.effects.empty() && decl != nullptr &&
            decl->role != LocalRole::Return && decl->role != LocalRole::Parameter) {
          statement.kind = StatementKind::Nop;
          ++summary.statements_removed;
          summary.rvalues = true;
          continue;
        }
        live.erase(destination);
        visitRvalueUses(statement.value, [&](LocalID local) { live.insert(local); });
      } else if (statement.kind == StatementKind::Evaluate) {
        visitRvalueUses(statement.value, [&](LocalID local) { live.insert(local); });
      }
    }
    block.statements.erase(std::remove_if(block.statements.begin(), block.statements.end(),
                                          [](const Statement &statement) {
                                            return statement.kind == StatementKind::Nop;
                                          }),
                           block.statements.end());
  }
  return summary;
}

void remapBlocks(Body &body, const std::vector<bool> &keep, ChangeSummary &summary) {
  std::vector<BasicBlockID> remap(body.blocks.size());
  std::vector<BasicBlock> retained;
  for (const BasicBlock &block : body.blocks) {
    if (keep[indexOf(block.id)]) {
      remap[indexOf(block.id)] = BasicBlockID(static_cast<std::uint32_t>(retained.size() + 1));
      retained.push_back(block);
    }
  }
  for (BasicBlock &block : retained) {
    block.id = remap[indexOf(block.id)];
    for (Edge &edge : block.terminator.edges) {
      edge.target = remap[indexOf(edge.target)];
    }
  }
  summary.blocks_removed += static_cast<std::uint32_t>(body.blocks.size() - retained.size());
  summary.cfg |= retained.size() != body.blocks.size();
  body.entry = remap[indexOf(body.entry)];
  body.blocks = std::move(retained);
}

ChangeSummary simplifyCfg(Body &body) {
  ChangeSummary summary;
  for (BasicBlock &block : body.blocks) {
    Terminator &terminator = block.terminator;
    if (terminator.kind != TerminatorKind::SwitchInt ||
        terminator.condition.kind != OperandKind::Constant) {
      continue;
    }
    const Constant &condition = terminator.condition.constant;
    const std::int64_t value =
        condition.kind == ConstantKind::Boolean ? (condition.boolean ? 1 : 0) : condition.integer;
    std::size_t chosen = terminator.switch_values.size();
    for (std::size_t index = 0; index < terminator.switch_values.size(); ++index) {
      if (terminator.switch_values[index] == value) {
        chosen = index;
        break;
      }
    }
    const BasicBlockID target = terminator.edges[chosen].target;
    terminator = Terminator::goTo(target, terminator.source);
    summary.cfg = true;
  }
  CfgInfo cfg = CfgAnalysis::run(body);
  if (std::count(cfg.reachable.begin(), cfg.reachable.end(), true) !=
      static_cast<std::ptrdiff_t>(body.blocks.size())) {
    remapBlocks(body, cfg.reachable, summary);
  }
  return summary;
}

ChangeSummary eliminateBoundsChecks(Body &body) {
  static_cast<void>(body);
  ChangeSummary summary;
  return summary;
}

std::string instanceSymbol(InstanceID id, const InstanceKey &key) {
  std::ostringstream stream;
  stream << "_L" << key.generic.owner().value() << '_' << key.generic.index() << "_I" << id.value();
  for (sema::TypeID type : key.receiver_arguments) {
    stream << "_R" << type.value();
  }
  for (sema::TypeID type : key.type_arguments) {
    stream << "_T" << type.value();
  }
  return stream.str();
}

std::optional<std::uint64_t> parseHex(std::string_view value) {
  std::uint64_t result = 0;
  const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result, 16);
  if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) {
    return std::nullopt;
  }
  return result;
}

} // namespace

bool LocalSet::contains(LocalID local) const noexcept {
  return local.isValid() && local.value() <= bits_.size() && bits_[indexOf(local)] != 0;
}

void LocalSet::insert(LocalID local) noexcept {
  if (local.isValid() && local.value() <= bits_.size()) {
    bits_[indexOf(local)] = 1;
  }
}

void LocalSet::erase(LocalID local) noexcept {
  if (local.isValid() && local.value() <= bits_.size()) {
    bits_[indexOf(local)] = 0;
  }
}

bool LocalSet::unite(const LocalSet &other) noexcept {
  bool changed = false;
  for (std::size_t index = 0; index < bits_.size(); ++index) {
    const std::uint8_t next = static_cast<std::uint8_t>(bits_[index] | other.bits_[index]);
    changed |= next != bits_[index];
    bits_[index] = next;
  }
  return changed;
}

bool LocalSet::intersect(const LocalSet &other) noexcept {
  bool changed = false;
  for (std::size_t index = 0; index < bits_.size(); ++index) {
    const std::uint8_t next = static_cast<std::uint8_t>(bits_[index] & other.bits_[index]);
    changed |= next != bits_[index];
    bits_[index] = next;
  }
  return changed;
}

std::vector<LocalID> LocalSet::values() const {
  std::vector<LocalID> result;
  for (std::size_t index = 0; index < bits_.size(); ++index) {
    if (bits_[index] != 0) {
      result.push_back(LocalID(static_cast<std::uint32_t>(index + 1)));
    }
  }
  return result;
}

bool CfgInfo::matches(const Body &candidate) const noexcept {
  return body == candidate.id && revision == candidate.revision;
}

bool CfgInfo::dominates(BasicBlockID dominator, BasicBlockID block) const noexcept {
  if (!dominator.isValid() || !block.isValid() || block.value() > reachable.size() ||
      dominator.value() > reachable.size() || !reachable[indexOf(block)]) {
    return false;
  }
  BasicBlockID current = block;
  while (current.isValid()) {
    if (current == dominator) {
      return true;
    }
    current = immediate_dominator[indexOf(current)];
  }
  return false;
}

CfgInfo CfgAnalysis::run(const Body &body) {
  CfgInfo result;
  result.body = body.id;
  result.revision = body.revision;
  result.successors.resize(body.blocks.size());
  result.predecessors.resize(body.blocks.size());
  result.reachable.resize(body.blocks.size(), false);
  for (const BasicBlock &block : body.blocks) {
    auto &successors = result.successors[indexOf(block.id)];
    for (const Edge &edge : block.terminator.edges) {
      successors.push_back(edge.target);
      result.predecessors[indexOf(edge.target)].push_back(block.id);
    }
  }
  std::vector<BasicBlockID> postorder;
  dfsRpo(body, body.entry, result.reachable, postorder);
  result.reverse_postorder.assign(postorder.rbegin(), postorder.rend());
  const auto dominators = dominatorSets(body, result, false);
  result.immediate_dominator = immediateFromSets(body, dominators);
  result.immediate_post_dominator = immediateFromSets(body, dominatorSets(body, result, true));

  std::map<BasicBlockID, NaturalLoop> loops;
  for (const BasicBlock &block : body.blocks) {
    if (!result.reachable[indexOf(block.id)]) {
      continue;
    }
    for (BasicBlockID successor : result.successors[indexOf(block.id)]) {
      if (!result.dominates(successor, block.id)) {
        continue;
      }
      NaturalLoop &loop = loops[successor];
      loop.header = successor;
      loop.latches.push_back(block.id);
      BlockSet members{successor, block.id};
      std::vector<BasicBlockID> worklist{block.id};
      while (!worklist.empty()) {
        const BasicBlockID current = worklist.back();
        worklist.pop_back();
        for (BasicBlockID predecessor : result.predecessors[indexOf(current)]) {
          if (members.insert(predecessor).second && predecessor != successor) {
            worklist.push_back(predecessor);
          }
        }
      }
      loop.blocks.assign(members.begin(), members.end());
    }
  }
  for (auto &[header, loop] : loops) {
    static_cast<void>(header);
    std::sort(loop.latches.begin(), loop.latches.end());
    loop.latches.erase(std::unique(loop.latches.begin(), loop.latches.end()), loop.latches.end());
    result.natural_loops.push_back(std::move(loop));
  }
  findIrreducible(body, result);
  return result;
}

bool DefiniteInitializationResult::matches(const Body &candidate) const noexcept {
  return body == candidate.id && revision == candidate.revision;
}

DefiniteInitializationResult DefiniteInitializationAnalysis::run(const Body &body,
                                                                 const CfgInfo &cfg) {
  DefiniteInitializationResult result;
  result.body = body.id;
  result.revision = body.revision;
  result.live_in.assign(body.blocks.size(), LocalSet(body.locals.size()));
  result.initialized_in.assign(body.blocks.size(), LocalSet(body.locals.size()));
  std::vector<std::optional<InitState>> states(body.blocks.size());
  InitState entry{LocalSet(body.locals.size()), LocalSet(body.locals.size())};
  for (const LocalDecl &local : body.locals) {
    if (local.role == LocalRole::Parameter || local.role == LocalRole::Return ||
        local.role == LocalRole::RuntimeState) {
      entry.live.insert(local.id);
    }
    if (local.role == LocalRole::Parameter || local.role == LocalRole::RuntimeState) {
      entry.initialized.insert(local.id);
    }
  }
  states[indexOf(body.entry)] = entry;
  std::deque<BasicBlockID> worklist{body.entry};
  while (!worklist.empty()) {
    const BasicBlockID block_id = worklist.front();
    worklist.pop_front();
    const InitState output =
        transferInitialization(*body.block(block_id), *states[indexOf(block_id)], nullptr);
    for (BasicBlockID successor : cfg.successors[indexOf(block_id)]) {
      if (successor == body.entry) {
        continue;
      }
      auto &state = states[indexOf(successor)];
      bool changed = false;
      if (!state.has_value()) {
        state = output;
        changed = true;
      } else {
        changed |= state->live.intersect(output.live);
        changed |= state->initialized.intersect(output.initialized);
      }
      if (changed) {
        worklist.push_back(successor);
      }
    }
  }
  for (const BasicBlock &block : body.blocks) {
    if (!cfg.reachable[indexOf(block.id)] || !states[indexOf(block.id)].has_value()) {
      continue;
    }
    result.live_in[indexOf(block.id)] = states[indexOf(block.id)]->live;
    result.initialized_in[indexOf(block.id)] = states[indexOf(block.id)]->initialized;
    static_cast<void>(transferInitialization(block, *states[indexOf(block.id)], &result.issues));
  }
  return result;
}

std::string_view escapeReasonName(EscapeReasonKind reason) noexcept {
  switch (reason) {
  case EscapeReasonKind::Return:
    return "return";
  case EscapeReasonKind::HeapStore:
    return "heap-store";
  case EscapeReasonKind::ClosureCapture:
    return "closure-capture";
  case EscapeReasonKind::InterfaceBox:
    return "interface-box";
  case EscapeReasonKind::DeferRecord:
    return "defer-record";
  case EscapeReasonKind::GoroutineLaunch:
    return "goroutine-launch";
  case EscapeReasonKind::ForeignCall:
    return "foreign-call";
  case EscapeReasonKind::UnknownCall:
    return "unknown-call";
  }
  return "invalid";
}

const EscapeDecision *EscapeResult::decision(LocalID local) const noexcept {
  return !local.isValid() || local.value() > decisions.size() ? nullptr
                                                              : &decisions[indexOf(local)];
}

bool EscapeResult::matches(const Body &candidate) const noexcept {
  return body == candidate.id && revision == candidate.revision;
}

EscapeResult EscapeAnalysis::run(const Body &body) {
  EscapeResult result;
  result.body = body.id;
  result.revision = body.revision;
  result.points_to.resize(body.locals.size());
  std::vector<std::set<LocalID>> points_to(body.locals.size());
  collectAddressFlow(body, points_to);
  result.decisions.reserve(body.locals.size());
  for (const LocalDecl &local : body.locals) {
    result.decisions.push_back(EscapeDecision{local.id, AllocationPlacement::Stack, {}});
  }
  const auto mark = [&](LocalID through, EscapeReasonKind reason, const BasicBlock &block,
                        SourceInfoID source) {
    if (!through.isValid()) {
      return;
    }
    for (LocalID allocation : points_to[indexOf(through)]) {
      EscapeDecision &decision = result.decisions[indexOf(allocation)];
      decision.placement = AllocationPlacement::Heap;
      decision.reasons.push_back(EscapeReason{reason, allocation, through, block.id, source});
    }
  };
  for (const BasicBlock &block : body.blocks) {
    for (const Statement &statement : block.statements) {
      if (statement.kind == StatementKind::Assign &&
          statement.destination.kind == PlaceKind::Local &&
          !statement.destination.projections.empty()) {
        for (const Operand &operand : statement.value.operands) {
          if (operand.kind != OperandKind::Constant && operand.place.kind == PlaceKind::Local) {
            mark(operand.place.local, EscapeReasonKind::HeapStore, block, statement.source);
          }
        }
      }
    }
    if (isEscapeSink(block.terminator)) {
      const EscapeReasonKind reason = sinkReason(block.terminator);
      for (const Operand &argument : block.terminator.arguments) {
        if (argument.kind != OperandKind::Constant && argument.place.kind == PlaceKind::Local) {
          mark(argument.place.local, reason, block, block.terminator.source);
        }
      }
    }
  }
  for (std::size_t index = 0; index < points_to.size(); ++index) {
    result.points_to[index].assign(points_to[index].begin(), points_to[index].end());
  }
  for (EscapeDecision &decision : result.decisions) {
    std::sort(decision.reasons.begin(), decision.reasons.end(),
              [](const EscapeReason &left, const EscapeReason &right) {
                return std::tie(left.block, left.source, left.through) <
                       std::tie(right.block, right.source, right.through);
              });
  }
  return result;
}

void EscapeAnalysis::apply(Body &body, const EscapeResult &result) {
  if (!result.matches(body)) {
    return;
  }
  for (const EscapeDecision &decision : result.decisions) {
    if (LocalDecl *local = body.local(decision.local)) {
      local->placement = decision.placement;
      local->address_taken =
          std::any_of(result.points_to.begin(), result.points_to.end(), [&](const auto &pointees) {
            return std::find(pointees.begin(), pointees.end(), decision.local) != pointees.end();
          });
    }
  }
  ++body.revision;
  body.phase = Phase::Analyzed;
}

VerificationResult EscapeAnalysis::verifyHeapToStack(const Body &body, const EscapeResult &result) {
  if (result.body != body.id ||
      (result.revision != body.revision && result.revision + 1 != body.revision)) {
    return Result<bool, VerificationError>::failure(
        VerificationError{VerificationErrorCode::InvalidRevision,
                          "escape result does not belong to this MIR body revision",
                          {},
                          {},
                          {}});
  }
  for (const EscapeDecision &decision : result.decisions) {
    if (decision.reasons.empty()) {
      continue;
    }
    const LocalDecl *local = body.local(decision.local);
    if (local != nullptr && local->placement == AllocationPlacement::Stack) {
      return Result<bool, VerificationError>::failure(VerificationError{
          VerificationErrorCode::HeapPointsToStack,
          "heap-visible pointer reaches a moving-stack allocation through " +
              std::string(escapeReasonName(decision.reasons.front().kind)),
          decision.reasons.front().block, decision.local, decision.reasons.front().source});
    }
  }
  return Result<bool, VerificationError>::success(true);
}

bool LivenessResult::matches(const Body &candidate) const noexcept {
  return body == candidate.id && revision == candidate.revision;
}

Result<LivenessResult, VerificationError> LivenessAnalysis::run(const Body &body,
                                                                const CfgInfo &cfg) {
  LivenessResult result;
  result.body = body.id;
  result.revision = body.revision;
  result.live_in.assign(body.blocks.size(), LocalSet(body.locals.size()));
  result.live_out.assign(body.blocks.size(), LocalSet(body.locals.size()));
  std::vector<LocalSet> uses(body.blocks.size(), LocalSet(body.locals.size()));
  std::vector<LocalSet> defs(body.blocks.size(), LocalSet(body.locals.size()));
  for (const BasicBlock &block : body.blocks) {
    livenessUsesDefs(block, uses[indexOf(block.id)], defs[indexOf(block.id)]);
  }
  bool changed = true;
  while (changed) {
    changed = false;
    for (auto iterator = cfg.reverse_postorder.rbegin(); iterator != cfg.reverse_postorder.rend();
         ++iterator) {
      const BasicBlockID block = *iterator;
      LocalSet output(body.locals.size());
      for (BasicBlockID successor : cfg.successors[indexOf(block)]) {
        static_cast<void>(output.unite(result.live_in[indexOf(successor)]));
      }
      LocalSet input = output;
      for (LocalID definition : defs[indexOf(block)].values()) {
        input.erase(definition);
      }
      static_cast<void>(input.unite(uses[indexOf(block)]));
      if (!(output == result.live_out[indexOf(block)]) ||
          !(input == result.live_in[indexOf(block)])) {
        result.live_out[indexOf(block)] = std::move(output);
        result.live_in[indexOf(block)] = std::move(input);
        changed = true;
      }
    }
  }
  std::uint32_t next_safepoint = 1;
  for (const BasicBlock &block : body.blocks) {
    if (!block.terminator.effects.contains(Effect::MaySafepoint) &&
        !block.terminator.effects.contains(Effect::MayBlock)) {
      continue;
    }
    LocalSet live = result.live_out[indexOf(block.id)];
    // Runtime destinations are defined by the safepointing operation.  A value
    // used after the call is live-out, but its pre-call storage is not yet a GC
    // root and must not be relocated back over the provider result.
    visitTerminatorDefs(block.terminator, [&](LocalID local) { live.erase(local); });
    visitTerminatorUses(block.terminator, [&](LocalID local) { live.insert(local); });
    RootSet root;
    root.id = SafepointID(next_safepoint++);
    root.block = block.id;
    root.source = block.terminator.source;
    root.operation = block.terminator.kind == TerminatorKind::Runtime ? block.terminator.runtime_op
                                                                      : RuntimeOp::IndirectCall;
    for (LocalID id : live.values()) {
      const LocalDecl *local = body.local(id);
      if (local == nullptr || local->pointer_shape == PointerShape::None ||
          local->placement == AllocationPlacement::Heap) {
        continue;
      }
      RootEntry entry;
      entry.local = id;
      switch (local->pointer_shape) {
      case PointerShape::Managed:
        entry.kind = RootKind::Direct;
        break;
      case PointerShape::Interior:
        if (body.local(local->interior_base) == nullptr) {
          return Result<LivenessResult, VerificationError>::failure(
              VerificationError{VerificationErrorCode::MissingInteriorBase,
                                "live interior pointer at safepoint has no base relation", block.id,
                                id, block.terminator.source});
        }
        entry.kind = RootKind::Interior;
        entry.base = local->interior_base;
        break;
      case PointerShape::UnsafeUnknown:
        entry.kind = RootKind::ConservativeUnknown;
        break;
      case PointerShape::Aggregate:
        entry.kind = RootKind::Aggregate;
        break;
      case PointerShape::None:
        break;
      }
      root.roots.push_back(entry);
    }
    result.root_sets.push_back(std::move(root));
  }
  return Result<LivenessResult, VerificationError>::success(std::move(result));
}

std::string_view passName(PassKind pass) noexcept {
  switch (pass) {
  case PassKind::SimplifyCfg:
    return "simplify-cfg";
  case PassKind::ConstantPropagation:
    return "constant-propagation";
  case PassKind::CopyPropagation:
    return "copy-propagation";
  case PassKind::DeadStoreElimination:
    return "dead-store-elimination";
  case PassKind::EliminateBoundsChecks:
    return "eliminate-bounds-checks";
  }
  return "invalid";
}

bool ChangeSummary::changed() const noexcept {
  return cfg || locals || rvalues || effects || source_info || safepoints ||
         statements_removed != 0 || blocks_removed != 0;
}

PassResult PassManager::run(Body body, const std::vector<PassKind> &passes) {
  auto initial = Verifier::verify(body);
  if (!initial) {
    return PassResult::failure(
        PassFailure{"<input>", initial.error(), body.revision, semanticHash(body)});
  }
  const auto initial_initialization =
      DefiniteInitializationAnalysis::run(body, CfgAnalysis::run(body));
  if (!initial_initialization.issues.empty()) {
    const InitializationIssue &issue = initial_initialization.issues.front();
    return PassResult::failure(
        PassFailure{"<input>",
                    VerificationError{VerificationErrorCode::UseBeforeInitialization, issue.message,
                                      issue.block, issue.local, issue.source},
                    body.revision, semanticHash(body)});
  }
  PassOutcome outcome;
  for (PassKind pass : passes) {
    Body candidate = body;
    PassRecord record;
    record.name = std::string(passName(pass));
    record.revision_before = body.revision;
    record.hash_before = semanticHash(body);
    switch (pass) {
    case PassKind::SimplifyCfg:
      record.changes = simplifyCfg(candidate);
      break;
    case PassKind::ConstantPropagation:
      record.changes = constantPropagation(candidate);
      break;
    case PassKind::CopyPropagation:
      record.changes = copyPropagation(candidate);
      break;
    case PassKind::DeadStoreElimination:
      record.changes = deadStoreElimination(candidate);
      break;
    case PassKind::EliminateBoundsChecks:
      record.changes = eliminateBoundsChecks(candidate);
      break;
    }
    if (record.changes.changed()) {
      ++candidate.revision;
    }
    if (record.changes.cfg) {
      record.invalidated_analyses = {"cfg", "dominance", "dataflow", "liveness"};
    } else if (record.changes.rvalues || record.changes.effects) {
      record.invalidated_analyses = {"constants", "escape", "liveness"};
    }
    auto verified = Verifier::verify(candidate);
    if (!verified) {
      return PassResult::failure(
          PassFailure{record.name, verified.error(), body.revision, semanticHash(body)});
    }
    const auto initialization =
        DefiniteInitializationAnalysis::run(candidate, CfgAnalysis::run(candidate));
    if (!initialization.issues.empty()) {
      const InitializationIssue &issue = initialization.issues.front();
      return PassResult::failure(
          PassFailure{record.name,
                      VerificationError{VerificationErrorCode::UseBeforeInitialization,
                                        issue.message, issue.block, issue.local, issue.source},
                      body.revision, semanticHash(body)});
    }
    record.revision_after = candidate.revision;
    record.hash_after = semanticHash(candidate);
    body = std::move(candidate);
    outcome.records.push_back(std::move(record));
  }
  body.phase = Phase::Optimized;
  auto final = Verifier::verify(body);
  if (!final) {
    return PassResult::failure(
        PassFailure{"<phase-transition>", final.error(), body.revision, semanticHash(body)});
  }
  outcome.body = std::move(body);
  return PassResult::success(std::move(outcome));
}

bool operator<(const InstanceKey &left, const InstanceKey &right) noexcept {
  if (left.generic != right.generic) {
    return left.generic < right.generic;
  }
  const auto less_types = [](const std::vector<sema::TypeID> &first,
                             const std::vector<sema::TypeID> &second) {
    return std::lexicographical_compare(
        first.begin(), first.end(), second.begin(), second.end(),
        [](sema::TypeID lhs, sema::TypeID rhs) { return lhs.value() < rhs.value(); });
  };
  if (left.receiver_arguments != right.receiver_arguments) {
    return less_types(left.receiver_arguments, right.receiver_arguments);
  }
  return less_types(left.type_arguments, right.type_arguments);
}

InstanceResult InstanceCollector::request(InstanceKey key) {
  if (!key.generic.isValid() || key.type_arguments.empty() ||
      std::any_of(key.type_arguments.begin(), key.type_arguments.end(),
                  [](sema::TypeID type) { return !type.isValid(); }) ||
      std::any_of(key.receiver_arguments.begin(), key.receiver_arguments.end(),
                  [](sema::TypeID type) { return !type.isValid(); })) {
    return InstanceResult::failure(
        InstanceError{InstanceErrorCode::InvalidKey,
                      "generic instance key requires a definition and concrete TypeIDs"});
  }
  if (key.generic.owner() != owner_) {
    return InstanceResult::failure(InstanceError{InstanceErrorCode::ForeignDefinition,
                                                 "Book 4 monomorphization is package-local"});
  }
  const auto found = identities_.find(key);
  if (found != identities_.end()) {
    return InstanceResult::success(found->second);
  }
  if (records_.size() >= maximum_instances_) {
    return InstanceResult::failure(
        InstanceError{InstanceErrorCode::ResourceLimit,
                      "generic instance worklist exceeded its structural-growth limit"});
  }
  const InstanceID id(static_cast<std::uint32_t>(records_.size() + 1));
  InstanceRecord record{id, std::move(key), InstanceState::Building, {}};
  record.symbol = instanceSymbol(id, record.key);
  identities_.emplace(record.key, id);
  records_.push_back(std::move(record));
  return InstanceResult::success(id);
}

bool InstanceCollector::complete(InstanceID instance) noexcept {
  if (!instance.isValid() || instance.value() > records_.size()) {
    return false;
  }
  records_[instance.value() - 1].state = InstanceState::Complete;
  return true;
}

const InstanceRecord *InstanceCollector::record(InstanceID instance) const noexcept {
  return !instance.isValid() || instance.value() > records_.size()
             ? nullptr
             : &records_[instance.value() - 1];
}

std::string ExperimentalCodec::encode(const Body &body) {
  std::ostringstream stream;
  stream << "LIONS-MIR-NONPRODUCTION\nversion=1\nsemantic=" << std::hex << std::setw(16)
         << std::setfill('0') << semanticHash(body) << "\ndebug=" << std::setw(16)
         << debugHash(body) << std::dec << "\n\n"
         << stableDump(body, true);
  return stream.str();
}

Result<SerializedEnvelope, CodecError> ExperimentalCodec::inspect(std::string_view bytes) {
  constexpr std::string_view magic = "LIONS-MIR-NONPRODUCTION\n";
  if (bytes.size() < magic.size() || bytes.substr(0, magic.size()) != magic) {
    return Result<SerializedEnvelope, CodecError>::failure(
        CodecError{CodecErrorCode::InvalidMagic, "experimental MIR envelope magic is missing"});
  }
  const std::size_t header_end = bytes.find("\n\n", magic.size());
  if (header_end == std::string_view::npos) {
    return Result<SerializedEnvelope, CodecError>::failure(CodecError{
        CodecErrorCode::MalformedHeader, "experimental MIR envelope header is incomplete"});
  }
  SerializedEnvelope result;
  std::size_t cursor = magic.size();
  while (cursor < header_end) {
    const std::size_t end = bytes.find('\n', cursor);
    const std::string_view line = bytes.substr(cursor, end - cursor);
    const std::size_t separator = line.find('=');
    if (separator == std::string_view::npos) {
      return Result<SerializedEnvelope, CodecError>::failure(
          CodecError{CodecErrorCode::MalformedHeader,
                     "experimental MIR envelope contains a malformed header field"});
    }
    const std::string_view name = line.substr(0, separator);
    const std::string_view value = line.substr(separator + 1);
    if (name == "version") {
      std::uint32_t version = 0;
      const auto parsed = std::from_chars(value.data(), value.data() + value.size(), version);
      if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) {
        return Result<SerializedEnvelope, CodecError>::failure(
            CodecError{CodecErrorCode::MalformedHeader, "MIR version is not an integer"});
      }
      result.version = version;
    } else if (name == "semantic") {
      const auto hash = parseHex(value);
      if (!hash.has_value()) {
        return Result<SerializedEnvelope, CodecError>::failure(
            CodecError{CodecErrorCode::MalformedHeader, "semantic hash is malformed"});
      }
      result.semantic_hash = *hash;
    } else if (name == "debug") {
      const auto hash = parseHex(value);
      if (!hash.has_value()) {
        return Result<SerializedEnvelope, CodecError>::failure(
            CodecError{CodecErrorCode::MalformedHeader, "debug hash is malformed"});
      }
      result.debug_hash = *hash;
    }
    cursor = end + 1;
  }
  if (result.version != 1) {
    return Result<SerializedEnvelope, CodecError>::failure(CodecError{
        CodecErrorCode::UnsupportedVersion, "unknown experimental MIR envelope version"});
  }
  result.payload = std::string(bytes.substr(header_end + 2));
  if (result.semantic_hash == 0 || result.debug_hash == 0 || result.payload.empty()) {
    return Result<SerializedEnvelope, CodecError>::failure(CodecError{
        CodecErrorCode::MalformedHeader, "experimental MIR envelope omits hash or payload"});
  }
  return Result<SerializedEnvelope, CodecError>::success(std::move(result));
}

} // namespace lions::mir::core
