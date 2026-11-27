// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/SyntaxParser.h"
#include "lions/Sema/PackageModel.h"

#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using lions::ArrayRef;
using lions::FileID;
using lions::RecordingDiagnosticConsumer;
using lions::SourceManager;
using lions::parse::SyntaxKind;
using namespace lions::sema;

struct Query final {
  std::string_view kind;
  std::string_view name;
};

struct CaseSpec final {
  std::string_view id;
  std::string_view source;
  ArrayRef<Query> queries;
};

struct CaseResult final {
  std::string id;
  bool accepted = false;
  std::string category = "none";
  std::vector<std::pair<std::string, std::string>> facts;
};

template <typename Element, std::size_t Size>
ArrayRef<Element> ref(const std::array<Element, Size> &values) {
  return ArrayRef<Element>(values.data(), values.size());
}

std::optional<std::string> readFile(std::string_view path) {
  std::ifstream input(std::string(path), std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

std::string pathText(ArrayRef<std::uint32_t> path) {
  std::ostringstream stream;
  for (std::size_t index = 0; index < path.size(); ++index) {
    if (index != 0U) {
      stream << '.';
    }
    stream << path[index];
  }
  return stream.str();
}

std::string selectionKindName(SelectionKind kind) {
  switch (kind) {
  case SelectionKind::FieldValue:
    return "field-value";
  case SelectionKind::MethodValue:
    return "method-value";
  case SelectionKind::MethodExpression:
    return "method-expression";
  }
  return "unknown";
}

bool containsText(std::string_view text, std::string_view needle) {
  return text.find(needle) != std::string_view::npos;
}

std::string errorCategory(ArrayRef<PackageModelIssue> issues) {
  for (const PackageModelIssue &issue : issues) {
    if (containsText(issue.message, "duplicate case")) {
      return "duplicate-case";
    }
  }
  for (const PackageModelIssue &issue : issues) {
    if (containsText(issue.message, "type assertion") || containsText(issue.message, "asserted type") ||
        containsText(issue.message, "impossible assertion")) {
      return "impossible-assertion";
    }
  }
  for (const PackageModelIssue &issue : issues) {
    if (containsText(issue.message, "does not implement") ||
        containsText(issue.message, "missing method") ||
        containsText(issue.message, "pointer receiver")) {
      return "missing-method";
    }
  }
  for (const PackageModelIssue &issue : issues) {
    if (containsText(issue.message, "infer") || containsText(issue.message, "inference")) {
      return "inference";
    }
  }
  for (const PackageModelIssue &issue : issues) {
    if (containsText(issue.message, "send") || containsText(issue.message, "send-only") ||
        containsText(issue.message, "receive-only")) {
      return "invalid-send";
    }
  }
  for (const PackageModelIssue &issue : issues) {
    if (containsText(issue.message, "func init") || containsText(issue.message, "init function")) {
      return "invalid-init";
    }
  }
  return issues.empty() ? "none" : std::string(packageModelIssueKindName(issues.front().kind));
}

std::string tokenText(const lions::lex::TokenBuffer &tokens, const SourceManager &sources,
                      std::uint32_t token) {
  auto spelling = tokens.spelling(sources, token);
  return spelling ? std::string(spelling.value()) : std::string{};
}

const SemanticObject *packageObject(const SemanticPackageModel &model, std::string_view name) {
  const ObjectID id = model.scopeGraph().lookupLocal(model.scopeGraph().packageScope(), name);
  return model.scopeGraph().object(id);
}

void answerQuery(const Query &query, const lions::lex::TokenBuffer &tokens,
                 const lions::parse::SyntaxTree &tree, const SemanticPackageModel &model,
                 const SourceManager &sources, CaseResult &result) {
  const TypeContext &types = model.typeContext();
  if (query.kind == "constant") {
    const SemanticObject *object = packageObject(model, query.name);
    const ConstantValue *value = object == nullptr ? nullptr : model.constant(object->id);
    if (object != nullptr && value != nullptr) {
      result.facts.emplace_back("constant:" + std::string(query.name),
                                types.format(object->type) + ":" + value->format());
    }
    return;
  }
  if (query.kind == "object-type") {
    const SemanticObject *object = packageObject(model, query.name);
    if (object != nullptr) {
      result.facts.emplace_back("object-type:" + std::string(query.name),
                                types.format(object->type));
    }
    return;
  }
  if (query.kind == "selection") {
    for (std::uint32_t index = 0; index < tree.nodes().size(); ++index) {
      const auto &syntax = tree.nodes()[index];
      if (syntax.kind() != SyntaxKind::SelectorExpr ||
          tokenText(tokens, sources, syntax.firstToken()) != query.name) {
        continue;
      }
      if (const Selection *selection = model.selection(tokens.file(), index)) {
        result.facts.emplace_back(
            "selection:" + std::string(query.name),
            selectionKindName(selection->kind) + "|" +
                pathText(ArrayRef<std::uint32_t>(selection->index_path.data(),
                                                 selection->index_path.size())) +
                "|" + (selection->indirect ? "true" : "false"));
        return;
      }
    }
    return;
  }
  if (query.kind == "instance") {
    for (std::uint32_t index = 0; index < tree.nodes().size(); ++index) {
      const auto arguments = model.instanceArguments(tokens.file(), index);
      if (arguments.empty()) {
        continue;
      }
      std::string value;
      for (std::size_t argument = 0; argument < arguments.size(); ++argument) {
        if (argument != 0U) {
          value += ',';
        }
        value += types.format(arguments[argument]);
      }
      result.facts.emplace_back("instance:" + std::string(query.name), std::move(value));
      return;
    }
    return;
  }
  if (query.kind == "init-order") {
    std::string value;
    for (const ObjectID object_id : model.initializationOrder()) {
      const SemanticObject *object = model.scopeGraph().object(object_id);
      if (object == nullptr) {
        continue;
      }
      if (!value.empty()) {
        value += ',';
      }
      value += object->name;
    }
    result.facts.emplace_back("init-order:" + std::string(query.name), std::move(value));
  }
}

CaseResult runCase(const CaseSpec &specification) {
  CaseResult result{std::string(specification.id), false, "invalid-input", {}};
  const auto source = readFile(specification.source);
  if (!source) {
    return result;
  }

  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  auto file = sources.addVirtualFile(std::string(specification.source), *source);
  if (!file) {
    return result;
  }
  auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
  if (!lexed || !lexed.value().isComplete()) {
    result.category = "syntax";
    return result;
  }
  auto parsed = lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
  if (!parsed || !parsed.value().isComplete() || parsed.value().hadErrors()) {
    result.category = "syntax";
    return result;
  }

  std::vector<FileID> file_ids{file.value()};
  auto key = PackageQueryKey::create("book03/differential/" + std::string(specification.id),
                                     std::move(file_ids));
  if (!key) {
    return result;
  }
  const std::array<SemanticFileInput, 1> inputs{
      SemanticFileInput{&lexed.value(), &parsed.value().tree}};
  auto collected = collectFileObjects(std::move(key).value(), ref(inputs), sources);
  if (!collected) {
    return result;
  }
  SemanticPackageModel model = std::move(collected).value();
  auto checked = checkPackageSemantics(model, ref(inputs), sources);
  if (!checked) {
    return result;
  }
  result.accepted = checked.value();
  result.category = errorCategory(model.issues());
  for (const Query &query : specification.queries) {
    answerQuery(query, lexed.value(), parsed.value().tree, model, sources, result);
  }
  return result;
}

void printCase(const CaseResult &result) {
  std::cout << result.id << '\t' << (result.accepted ? "true" : "false") << '\t'
            << result.category;
  for (const auto &[name, value] : result.facts) {
    std::cout << '\t' << name << '=' << value;
  }
  std::cout << '\n';
}

constexpr std::array<Query, 0> no_queries{};
constexpr std::array<Query, 1> constant_queries{{{"constant", "K"}}};
constexpr std::array<Query, 2> selection_queries{
    {Query{"object-type", "Selection"}, Query{"selection", "M"}}};
constexpr std::array<Query, 2> generic_queries{
    {Query{"object-type", "GenericResult"}, Query{"instance", "Identity"}}};
constexpr std::array<Query, 1> init_queries{{{"init-order", "package"}}};

} // namespace

int main() {
  const std::array<CaseSpec, 12> cases{{
      {"constant", "tests/Sema/Differential/constant.go", ref(constant_queries)},
      {"method-selection", "tests/Sema/Differential/method-selection.go", ref(selection_queries)},
      {"pointer-method", "tests/Sema/Differential/pointer-method.go", ref(no_queries)},
      {"assertion", "tests/Sema/Differential/assertion.go", ref(no_queries)},
      {"impossible-assertion", "tests/Sema/Differential/impossible-assertion.go", ref(no_queries)},
      {"duplicate-switch", "tests/Sema/Differential/duplicate-switch.go", ref(no_queries)},
      {"generic-instance", "tests/Sema/Differential/generic-instance.go", ref(generic_queries)},
      {"inference-conflict", "tests/Sema/Differential/inference-conflict.go", ref(no_queries)},
      {"range-function", "tests/Sema/Differential/range-function.go", ref(no_queries)},
      {"invalid-send", "tests/Sema/Differential/invalid-send.go", ref(no_queries)},
      {"init-order", "tests/Sema/Differential/init-order.go", ref(init_queries)},
      {"invalid-init", "tests/Sema/Differential/invalid-init.go", ref(no_queries)},
  }};
  for (const CaseSpec &specification : cases) {
    printCase(runCase(specification));
  }
  return 0;
}
