// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/AdvancedSemantics.h"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <queue>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace lions::sema {
namespace {

StatementError statementError(StatementErrorCode code, std::string message,
                              std::optional<std::size_t> related = std::nullopt) {
  return StatementError{code, std::move(message), related};
}

const SemanticType *underlyingType(TypeID type, const TypeContext &types) {
  return types.type(types.underlying(type));
}

bool isAncestorBlock(std::uint32_t ancestor, std::uint32_t block, ArrayRef<std::uint32_t> parents) {
  std::size_t remaining = parents.size() + 1U;
  while (remaining-- != 0U) {
    if (block == ancestor) {
      return true;
    }
    if (block >= parents.size() || parents[block] == block) {
      return false;
    }
    block = parents[block];
  }
  return false;
}

struct ParsedVersion final {
  unsigned major = 0;
  unsigned minor = 0;
};

std::optional<ParsedVersion> parseVersion(std::string_view version, bool allow_release_suffix) {
  const auto starts_with = [](std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
  };
  if (!starts_with(version, "go")) {
    return std::nullopt;
  }
  version.remove_prefix(2);
  const std::size_t separator = version.find('.');
  if (separator == std::string_view::npos || separator == 0U || separator + 1U == version.size()) {
    return std::nullopt;
  }
  ParsedVersion result;
  const char *major_begin = version.data();
  const char *major_end = version.data() + separator;
  const auto major = std::from_chars(major_begin, major_end, result.major);
  if (major.ec != std::errc{} || major.ptr != major_end ||
      (major_end - major_begin > 1 && *major_begin == '0')) {
    return std::nullopt;
  }
  const char *minor_begin = major_end + 1;
  const char *minor_end = minor_begin;
  while (minor_end != version.data() + version.size() && *minor_end >= '0' && *minor_end <= '9') {
    ++minor_end;
  }
  const auto minor = std::from_chars(minor_begin, minor_end, result.minor);
  if (minor_begin == minor_end || minor.ec != std::errc{} || minor.ptr != minor_end ||
      (minor_end - minor_begin > 1 && *minor_begin == '0')) {
    return std::nullopt;
  }
  if (minor_end != version.data() + version.size()) {
    if (!allow_release_suffix) {
      return std::nullopt;
    }
    const std::string_view suffix(
        minor_end, static_cast<std::size_t>(version.data() + version.size() - minor_end));
    std::string_view digits;
    if (starts_with(suffix, ".")) {
      digits = suffix.substr(1);
    } else if (starts_with(suffix, "rc")) {
      digits = suffix.substr(2);
    } else if (starts_with(suffix, "beta")) {
      digits = suffix.substr(4);
    } else if (starts_with(suffix, "alpha")) {
      digits = suffix.substr(5);
    } else {
      return std::nullopt;
    }
    if (digits.empty() ||
        std::any_of(digits.begin(), digits.end(),
                    [](char character) { return character < '0' || character > '9'; }) ||
        (digits.size() > 1U && digits.front() == '0')) {
      return std::nullopt;
    }
  }
  if (result.major != 1U) {
    return std::nullopt;
  }
  return result;
}

bool versionLess(const ParsedVersion &left, const ParsedVersion &right) {
  return left.major != right.major ? left.major < right.major : left.minor < right.minor;
}

} // namespace

Result<RangeResult, StatementError> checkRange(TypeID range_type, TypeContext &types) {
  TypeID original = range_type;
  const SemanticType *candidate = underlyingType(range_type, types);
  if (candidate != nullptr && candidate->kind == TypeKind::Pointer) {
    const SemanticType *element = underlyingType(candidate->element, types);
    if (element != nullptr && element->kind == TypeKind::Array) {
      candidate = element;
    }
  }
  if (candidate == nullptr) {
    return Result<RangeResult, StatementError>::failure(
        statementError(StatementErrorCode::InvalidRange, "range expression has no core type"));
  }
  switch (candidate->kind) {
  case TypeKind::Array:
    return Result<RangeResult, StatementError>::success(
        RangeResult{RangeKind::Array, types.basic(BasicKind::Int), candidate->element, 2});
  case TypeKind::Slice:
    return Result<RangeResult, StatementError>::success(
        RangeResult{RangeKind::Slice, types.basic(BasicKind::Int), candidate->element, 2});
  case TypeKind::Map:
    return Result<RangeResult, StatementError>::success(
        RangeResult{RangeKind::Map, candidate->key, candidate->element, 2});
  case TypeKind::Channel:
    if (candidate->channel_direction == ChannelDirection::SendOnly) {
      return Result<RangeResult, StatementError>::failure(statementError(
          StatementErrorCode::InvalidRange, "cannot range over a send-only channel"));
    }
    return Result<RangeResult, StatementError>::success(
        RangeResult{RangeKind::Channel, candidate->element, {}, 1});
  case TypeKind::Basic:
    if (types.isString(range_type)) {
      return Result<RangeResult, StatementError>::success(RangeResult{
          RangeKind::String, types.basic(BasicKind::Int), types.basic(BasicKind::Int32), 2});
    }
    if (types.isInteger(range_type)) {
      return Result<RangeResult, StatementError>::success(
          RangeResult{RangeKind::Integer, original, {}, 1});
    }
    break;
  case TypeKind::Signature: {
    const std::size_t parameter_count = candidate->elements.size() - candidate->result_count;
    if (parameter_count != 1U || candidate->result_count != 0U) {
      break;
    }
    const SemanticType *yield = underlyingType(candidate->elements.front(), types);
    if (yield == nullptr || yield->kind != TypeKind::Signature || yield->result_count != 1U) {
      break;
    }
    const std::size_t yield_parameters = yield->elements.size() - yield->result_count;
    if (yield_parameters > 2U || yield->elements.back() != types.basic(BasicKind::Bool)) {
      break;
    }
    return Result<RangeResult, StatementError>::success(RangeResult{
        RangeKind::IteratorFunction, yield_parameters >= 1U ? yield->elements[0] : TypeID{},
        yield_parameters >= 2U ? yield->elements[1] : TypeID{},
        static_cast<std::uint8_t>(yield_parameters)});
  }
  case TypeKind::Invalid:
  case TypeKind::Named:
  case TypeKind::Alias:
  case TypeKind::Pointer:
  case TypeKind::Struct:
  case TypeKind::Tuple:
  case TypeKind::Interface:
  case TypeKind::TypeParameter:
    break;
  }
  return Result<RangeResult, StatementError>::failure(
      statementError(StatementErrorCode::InvalidRange,
                     "cannot range over value of type " + types.format(range_type)));
}

Result<bool, StatementError> checkSend(TypeID channel, const Operand &value,
                                       const TypeContext &types) {
  const SemanticType *candidate = underlyingType(channel, types);
  if (candidate == nullptr || candidate->kind != TypeKind::Channel ||
      candidate->channel_direction == ChannelDirection::ReceiveOnly) {
    return Result<bool, StatementError>::failure(statementError(
        StatementErrorCode::InvalidSend, "send target must be a send-capable channel"));
  }
  if (!assignableTo(value, candidate->element, types)) {
    return Result<bool, StatementError>::failure(
        statementError(StatementErrorCode::InvalidSend,
                       "sent value is not assignable to the channel element type"));
  }
  return Result<bool, StatementError>::success(true);
}

Result<Operand, StatementError> checkReceive(TypeID channel, bool comma_ok,
                                             const TypeContext &types) {
  const SemanticType *candidate = underlyingType(channel, types);
  if (candidate == nullptr || candidate->kind != TypeKind::Channel ||
      candidate->channel_direction == ChannelDirection::SendOnly) {
    return Result<Operand, StatementError>::failure(statementError(
        StatementErrorCode::InvalidReceive, "receive source must be a receive-capable channel"));
  }
  Operand result;
  result.mode = comma_ok ? OperandMode::CommaOk : OperandMode::Value;
  result.type = candidate->element;
  return Result<Operand, StatementError>::success(std::move(result));
}

std::vector<StatementError> checkBranchTargets(ArrayRef<BranchUse> branches,
                                               ArrayRef<LabelTarget> labels,
                                               ArrayRef<LocalDeclarationPoint> declarations,
                                               ArrayRef<std::uint32_t> block_parents) {
  std::vector<StatementError> errors;
  std::unordered_map<std::string, std::size_t> label_by_name;
  std::vector<bool> used(labels.size(), false);
  for (std::size_t index = 0; index < labels.size(); ++index) {
    if (labels[index].name.empty() || labels[index].name == "_") {
      continue;
    }
    const auto [found, inserted] = label_by_name.emplace(labels[index].name, index);
    if (!inserted) {
      errors.push_back(statementError(StatementErrorCode::InvalidBranch,
                                      "duplicate label " + labels[index].name, found->second));
    }
  }

  for (std::size_t index = 0; index < branches.size(); ++index) {
    const BranchUse &branch = branches[index];
    if (branch.kind == BranchKind::Fallthrough) {
      if (!branch.label.empty() || !branch.in_switch || branch.final_switch_clause ||
          !branch.last_nonempty_statement) {
        errors.push_back(statementError(StatementErrorCode::InvalidBranch,
                                        "fallthrough must be the final non-empty statement of a "
                                        "non-final expression-switch clause",
                                        index));
      }
      continue;
    }
    if (branch.label.empty()) {
      const bool valid = branch.kind == BranchKind::Break
                             ? branch.in_loop || branch.in_switch || branch.in_select
                         : branch.kind == BranchKind::Continue ? branch.in_loop
                                                               : false;
      if (!valid) {
        errors.push_back(statementError(StatementErrorCode::InvalidBranch,
                                        "unlabeled branch has no enclosing target", index));
      }
      continue;
    }

    const auto found = label_by_name.find(branch.label);
    if (found == label_by_name.end()) {
      errors.push_back(statementError(StatementErrorCode::MissingLabel,
                                      "label " + branch.label + " is not declared", index));
      continue;
    }
    const std::size_t target_index = found->second;
    const LabelTarget &target = labels[target_index];
    used[target_index] = true;
    if (branch.kind == BranchKind::Break) {
      const bool target_kind = target.kind == LabelTargetKind::For ||
                               target.kind == LabelTargetKind::Switch ||
                               target.kind == LabelTargetKind::Select;
      if (!target_kind || !isAncestorBlock(target.block, branch.block, block_parents)) {
        errors.push_back(statementError(
            StatementErrorCode::InvalidBranch,
            "break label does not denote an enclosing for/switch/select", target_index));
      }
      continue;
    }
    if (branch.kind == BranchKind::Continue) {
      if (target.kind != LabelTargetKind::For ||
          !isAncestorBlock(target.block, branch.block, block_parents)) {
        errors.push_back(statementError(StatementErrorCode::InvalidBranch,
                                        "continue label does not denote an enclosing for statement",
                                        target_index));
      }
      continue;
    }
    if (!isAncestorBlock(target.block, branch.block, block_parents)) {
      errors.push_back(statementError(StatementErrorCode::JumpIntoBlock,
                                      "goto " + branch.label + " jumps into a block",
                                      target_index));
      continue;
    }
    if (branch.block == target.block && branch.order < target.order) {
      const auto declaration = std::find_if(
          declarations.begin(), declarations.end(), [&](const LocalDeclarationPoint &point) {
            return point.block == branch.block && branch.order < point.order &&
                   point.order <= target.order;
          });
      if (declaration != declarations.end()) {
        errors.push_back(
            statementError(StatementErrorCode::JumpOverDeclaration,
                           "goto " + branch.label + " jumps over a local variable declaration",
                           static_cast<std::size_t>(declaration - declarations.begin())));
      }
    }
  }
  for (std::size_t index = 0; index < labels.size(); ++index) {
    if (!labels[index].name.empty() && labels[index].name != "_" && !used[index]) {
      errors.push_back(statementError(StatementErrorCode::UnusedLabel,
                                      "label " + labels[index].name + " is declared but not used",
                                      index));
    }
  }
  return errors;
}

void InitializationGraph::addNode(InitializationNode node) {
  if (!node.object.isValid() || indices_.find(node.object.value()) != indices_.end()) {
    return;
  }
  indices_.emplace(node.object.value(), nodes_.size());
  nodes_.push_back(std::move(node));
  dependencies_.emplace_back();
}

void InitializationGraph::addDependency(ObjectID source, ObjectID dependency) {
  const auto found = indices_.find(source.value());
  if (found == indices_.end() || indices_.find(dependency.value()) == indices_.end()) {
    return;
  }
  std::vector<ObjectID> &dependencies = dependencies_[found->second];
  if (std::find(dependencies.begin(), dependencies.end(), dependency) == dependencies.end()) {
    dependencies.push_back(dependency);
  }
}

InitializationOrder InitializationGraph::compute() const {
  InitializationOrder result;
  std::vector<std::size_t> values;
  std::unordered_map<std::uint32_t, std::size_t> value_position;
  for (std::size_t index = 0; index < nodes_.size(); ++index) {
    if (!nodes_[index].function) {
      value_position.emplace(nodes_[index].object.value(), values.size());
      values.push_back(index);
    }
  }
  std::vector<std::set<std::size_t>> effective(values.size());
  for (std::size_t position = 0; position < values.size(); ++position) {
    const std::size_t source_index = values[position];
    // One value initializer only needs the reachable value set of each
    // function once. Removing a function after every DFS branch re-expanded
    // a diamond call graph exponentially (GOROOT/test/initexp.go).
    std::unordered_set<std::uint32_t> visited_functions;
    std::function<void(ObjectID)> collect = [&](ObjectID dependency) {
      const auto dependency_index = indices_.find(dependency.value());
      if (dependency_index == indices_.end()) {
        return;
      }
      const InitializationNode &node = nodes_[dependency_index->second];
      if (!node.function) {
        const auto value = value_position.find(node.object.value());
        if (value != value_position.end()) {
          effective[position].insert(value->second);
        }
        return;
      }
      if (!visited_functions.insert(node.object.value()).second) {
        return;
      }
      for (const ObjectID nested : dependencies_[dependency_index->second]) {
        collect(nested);
      }
    };
    for (const ObjectID dependency : dependencies_[source_index]) {
      collect(dependency);
    }
  }

  // All variables on the left of one n:1 declaration share one
  // initializer.  Give every member the union of the group's dependencies
  // so the initializer cannot be emitted when only an earlier member is
  // ready.  Dependencies within the same group are not real ordering edges.
  std::unordered_map<std::uint32_t, std::vector<std::size_t>> group_members;
  for (std::size_t position = 0; position < values.size(); ++position) {
    const std::uint32_t group = nodes_[values[position]].initializer_group;
    if (group != 0U) {
      group_members[group].push_back(position);
    }
  }
  for (const auto &[group, members] : group_members) {
    std::set<std::size_t> combined;
    for (const std::size_t member : members) {
      combined.insert(effective[member].begin(), effective[member].end());
    }
    if (members.size() > 1U) {
      for (auto iterator = combined.begin(); iterator != combined.end();) {
        if (nodes_[values[*iterator]].initializer_group == group) {
          iterator = combined.erase(iterator);
        } else {
          ++iterator;
        }
      }
    }
    for (const std::size_t member : members) {
      effective[member] = combined;
    }
  }

  std::vector<std::size_t> indegree(values.size());
  std::vector<std::vector<std::size_t>> dependents(values.size());
  for (std::size_t source = 0; source < effective.size(); ++source) {
    indegree[source] = effective[source].size();
    for (const std::size_t dependency : effective[source]) {
      dependents[dependency].push_back(source);
    }
  }
  const auto later = [&](std::size_t left, std::size_t right) {
    const InitializationNode &lhs = nodes_[values[left]];
    const InitializationNode &rhs = nodes_[values[right]];
    return lhs.source_order != rhs.source_order ? lhs.source_order > rhs.source_order
                                                : lhs.object.value() > rhs.object.value();
  };
  std::priority_queue<std::size_t, std::vector<std::size_t>, decltype(later)> ready(later);
  for (std::size_t index = 0; index < indegree.size(); ++index) {
    if (indegree[index] == 0U) {
      ready.push(index);
    }
  }
  std::unordered_set<std::uint32_t> emitted_groups;
  std::size_t processed = 0;
  while (!ready.empty()) {
    const std::size_t position = ready.top();
    ready.pop();
    ++processed;
    const InitializationNode &node = nodes_[values[position]];
    if (node.has_initializer) {
      const std::size_t group = node.initializer_group;
      if (group == 0U || emitted_groups.insert(static_cast<std::uint32_t>(group)).second) {
        result.objects.push_back(node.object);
      }
    }
    for (const std::size_t dependent : dependents[position]) {
      if (--indegree[dependent] == 0U) {
        ready.push(dependent);
      }
    }
  }
  if (processed == values.size()) {
    return result;
  }

  std::vector<std::uint8_t> color(values.size());
  std::vector<std::size_t> stack;
  std::function<bool(std::size_t)> find_cycle = [&](std::size_t current) {
    color[current] = 1;
    stack.push_back(current);
    for (const std::size_t dependency : effective[current]) {
      if (indegree[dependency] == 0U) {
        continue;
      }
      if (color[dependency] == 0U && find_cycle(dependency)) {
        return true;
      }
      if (color[dependency] == 1U) {
        const auto begin = std::find(stack.begin(), stack.end(), dependency);
        for (auto iterator = begin; iterator != stack.end(); ++iterator) {
          result.cycle.push_back(nodes_[values[*iterator]].object);
        }
        result.cycle.push_back(nodes_[values[dependency]].object);
        return true;
      }
    }
    stack.pop_back();
    color[current] = 2;
    return false;
  };
  std::vector<std::size_t> remaining;
  for (std::size_t index = 0; index < values.size(); ++index) {
    if (indegree[index] != 0U) {
      remaining.push_back(index);
    }
  }
  std::sort(remaining.begin(), remaining.end(), [&](std::size_t left, std::size_t right) {
    return nodes_[values[left]].source_order < nodes_[values[right]].source_order;
  });
  for (const std::size_t candidate : remaining) {
    if (color[candidate] == 0U && find_cycle(candidate)) {
      break;
    }
  }
  return result;
}

std::vector<EntryError> checkEntryFunctions(std::string_view package_name,
                                            ArrayRef<EntryFunction> functions,
                                            const TypeContext &types) {
  std::vector<EntryError> errors;
  std::size_t main_count = 0;
  for (std::size_t index = 0; index < functions.size(); ++index) {
    const EntryFunction &function = functions[index];
    const SemanticType *signature = types.type(types.unalias(function.signature));
    const bool empty_signature = signature != nullptr && signature->kind == TypeKind::Signature &&
                                 signature->elements.empty() && !signature->variadic;
    if (function.name == "init" &&
        (!empty_signature || function.has_receiver || function.generic)) {
      errors.push_back(EntryError{
          EntryErrorCode::InvalidInit,
          "func init must have no receiver, type parameters, parameters, or results", index});
    }
    if (package_name == "main" && function.name == "main") {
      ++main_count;
      if (!empty_signature || function.has_receiver || function.generic) {
        errors.push_back(EntryError{
            EntryErrorCode::InvalidMain,
            "func main must have no receiver, type parameters, parameters, or results", index});
      }
    }
  }
  if (package_name == "main" && main_count == 0U) {
    errors.push_back(
        EntryError{EntryErrorCode::MissingMain, "package main has no func main", std::nullopt});
  }
  return errors;
}

Result<std::string, EntryError>
effectiveLanguageVersion(std::string_view module_version,
                         std::optional<std::string_view> file_version) {
  const auto module = parseVersion(module_version, true);
  if (!module) {
    return Result<std::string, EntryError>::failure(
        EntryError{EntryErrorCode::InvalidLanguageVersion,
                   "module Go version is not a valid go1.N version", std::nullopt});
  }
  const ParsedVersion current{1, 24};
  if (versionLess(current, *module)) {
    return Result<std::string, EntryError>::failure(
        EntryError{EntryErrorCode::InvalidLanguageVersion,
                   "module requires a newer Go language version than go1.24", std::nullopt});
  }
  ParsedVersion effective = *module;
  if (file_version) {
    const auto file = parseVersion(*file_version, false);
    if (!file) {
      return Result<std::string, EntryError>::failure(
          EntryError{EntryErrorCode::InvalidLanguageVersion,
                     "file Go version is not a valid go1.N version", std::nullopt});
    }
    const ParsedVersion go1_21{1, 21};
    effective = versionLess(*file, go1_21) ? go1_21 : *file;
  }
  if (versionLess(current, effective)) {
    return Result<std::string, EntryError>::failure(
        EntryError{EntryErrorCode::InvalidLanguageVersion,
                   "file requires a newer Go language version than go1.24", std::nullopt});
  }
  return Result<std::string, EntryError>::success("go" + std::to_string(effective.major) + "." +
                                                  std::to_string(effective.minor));
}

} // namespace lions::sema
