// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/SemanticCore.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/SourcePackageLoader.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/SyntaxParser.h"
#include "lions/Sema/PackageModel.h"

#include <array>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using lions::ArrayRef;
using lions::FileID;
using lions::RecordingDiagnosticConsumer;
using lions::SourceManager;
using lions::frontend::FileSystemPackageSourceProvider;
using lions::frontend::ImportedObjectLookupErrorCode;
using lions::frontend::InMemoryPackageSourceProvider;
using lions::frontend::PackageLoadState;
using lions::frontend::PackageSourceErrorCode;
using lions::frontend::SourcePackageFile;
using lions::frontend::SourcePackageLoader;
using namespace lions::sema;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <typename Element, std::size_t Size>
ArrayRef<Element> ref(const std::array<Element, Size> &values) {
  return ArrayRef<Element>(values.data(), values.size());
}

Operand value(TypeID type, bool addressable = false) {
  return Operand{addressable ? OperandMode::Variable : OperandMode::Value,
                 type,
                 {},
                 {},
                 {},
                 addressable,
                 false,
                 false};
}

Operand constant(TypeID type, ConstantValue constant_value) {
  return Operand{
      OperandMode::Constant, type, std::move(constant_value), {}, {}, false, false, false};
}

class ParsedFixture final {
public:
  ParsedFixture() : diagnostics(sources, consumer) {}

  void add(std::string name, std::string source) {
    auto file = sources.addVirtualFile(std::move(name), std::move(source));
    expect(file.hasValue(), "semantic source fixture registers");
    if (!file) {
      return;
    }
    auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
    expect(lexed && lexed.value().isComplete(), "semantic source fixture lexes completely");
    if (!lexed) {
      return;
    }
    auto parsed = lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
    expect(parsed && parsed.value().isComplete(), "semantic source fixture parses completely");
    if (!parsed) {
      return;
    }
    files.push_back(file.value());
    tokens.push_back(std::move(lexed).value());
    syntax.push_back(std::move(parsed).value().tree);
  }

  SemanticPackageModel collect(std::string path) {
    auto key = PackageQueryKey::create(std::move(path), files);
    expect(key.hasValue(), "semantic package fixture key is valid");
    std::vector<SemanticFileInput> inputs;
    for (std::size_t index = 0; index < files.size(); ++index) {
      inputs.push_back({&tokens[index], &syntax[index]});
    }
    auto model = collectFileObjects(
        std::move(key).value(), ArrayRef<SemanticFileInput>(inputs.data(), inputs.size()), sources);
    expect(model.hasValue(), "syntax tree projects into a semantic package model");
    if (!model) {
      std::abort();
    }
    return std::move(model).value();
  }

  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics;
  std::vector<FileID> files;
  std::vector<lions::lex::TokenBuffer> tokens;
  std::vector<lions::parse::SyntaxTree> syntax;
};

void chapter01() {
  ParsedFixture fixture;
  fixture.add("a.go", R"(package p
import fmt "example/fmt"
const A = 1
type T struct{ X int }
var V int
func F(a int) int {
  x := a
  { x := 2; _ = x }
L:
  return x
}
)");
  fixture.add("b.go", "package p\nvar W int\nvar V string\n");
  SemanticPackageModel model = fixture.collect("example/p");
  const ScopeGraph &scopes = model.scopeGraph();
  expect(model.packageName() == "p" && model.fileScopes().size() == 2,
         "package files share one package identity and retain distinct file scopes");
  expect(scopes.lookup(scopes.packageScope(), "A").isValid() &&
             scopes.lookup(scopes.packageScope(), "T").isValid() &&
             scopes.lookup(scopes.packageScope(), "F").isValid() &&
             scopes.lookup(scopes.packageScope(), "W").isValid(),
         "package declarations from ordered files enter the shared package scope");
  expect(scopes.lookupLocal(model.fileScopes()[0], "fmt").isValid() &&
             !scopes.lookupLocal(model.fileScopes()[1], "fmt").isValid(),
         "import names are file scoped");
  std::size_t functions = 0;
  std::size_t blocks = 0;
  std::size_t labels = 0;
  for (const SemanticScope &scope : scopes.scopes()) {
    functions += scope.kind == ScopeKind::Function;
    blocks += scope.kind == ScopeKind::Block;
    labels += scope.kind == ScopeKind::Label;
  }
  expect(functions == 1 && blocks >= 2 && labels == 1,
         "function, explicit block, and separate label scopes are projected");
  expect(model.hadErrors() && model.issues().size() == 1 &&
             model.issues().front().kind == PackageModelIssueKind::DuplicateDeclaration &&
             model.scopeGraph().object(model.issues().front().recovery_object)->recovered,
         "duplicate package declarations produce an explicit invalid-object recovery");

  ScopeGraph shadow;
  const ScopeID function = shadow.addScope(ScopeKind::Function, shadow.packageScope());
  auto outer = shadow.declareObject(function, ObjectKind::Variable, "x", {}, {}, 20);
  const ScopeID block = shadow.addScope(ScopeKind::Block, function);
  auto inner = shadow.declareObject(block, ObjectKind::Variable, "x", {}, {}, 40);
  expect(outer && inner && shadow.lookup(block, "x", 30) == outer.value() &&
             shadow.lookup(block, "x", 40) == inner.value(),
         "lookup honors declaration point before applying lexical shadowing");
  auto blank1 = shadow.declareObject(block, ObjectKind::Variable, "_");
  auto blank2 = shadow.declareObject(block, ObjectKind::Variable, "_");
  expect(blank1 && blank2 && !shadow.lookup(block, "_").isValid(),
         "blank declarations never bind and never conflict");
  expect(isExportedIdentifier("Name") && isExportedIdentifier("Ωmega") &&
             !isExportedIdentifier("name"),
         "export classification decodes the first Unicode rune");

  ParsedFixture lexical_fixture;
  lexical_fixture.add("scope.go", R"(package scope
func Bad(x int) { var x int }
func Implicit() {
  if y := 1; y > 0 { _ = y }
  y := 2
  _ = y
}
var Closure = func(z int) { var z int }
func Unnamed([]int, *int, func(int)) {}
)");
  SemanticPackageModel lexical_model = lexical_fixture.collect("example/scope");
  std::size_t duplicate_declarations = 0;
  std::size_t local_int_names = 0;
  std::vector<ScopeID> y_scopes;
  for (const PackageModelIssue &issue : lexical_model.issues()) {
    duplicate_declarations += issue.kind == PackageModelIssueKind::DuplicateDeclaration;
  }
  for (const SemanticObject &object : lexical_model.scopeGraph().objects()) {
    if (object.name == "int" && object.parent_scope != lexical_model.scopeGraph().universeScope()) {
      ++local_int_names;
    }
    if (object.name == "y") {
      y_scopes.push_back(object.parent_scope);
    }
  }
  expect(duplicate_declarations == 2 && local_int_names == 0 && y_scopes.size() == 2 &&
             y_scopes[0] != y_scopes[1],
         "parameters share the function-body block, unnamed composite parameters do not bind, "
         "and if-init declarations stay in their implicit scope");
  ParsedFixture blank_package_fixture;
  blank_package_fixture.add("blank.go", "package _\n");
  expect(blank_package_fixture.collect("example/blank").hadErrors(),
         "the blank identifier is rejected as a package name");
}

void chapter02(std::string_view physical_root) {
  InMemoryPackageSourceProvider provider;
  expect(
      provider.addPackage("example/common", {{"common.go", "package common\nvar X int\n"}}) &&
          provider.addPackage(
              "example/pathname",
              {{"named.go", "package actual\nvar Exported int\nvar hidden int\n"}}) &&
          provider.addPackage("example/left",
                              {{"left.go", "package left\nimport _ \"example/common\"\n"}}) &&
          provider.addPackage("example/right",
                              {{"right.go", "package right\nimport _ \"example/common\"\n"}}) &&
          provider.addPackage(
              "example/root",
              {{"root.go", "package root\nimport "
                           "(\n_ \"example/left\"\n_ \"example/right\"\n\"example/pathname\"\n)\n"
                           "var _ = actual.Exported\n"}}),
      "diamond import fixtures register");
  SourceManager sources;
  RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  SourcePackageLoader loader(sources, diagnostics, provider);
  auto root = loader.load("example/root");
  expect(root && root.value()->isComplete() && root.value()->imports().size() == 3 &&
             loader.loadedPackageCount() == 5,
         "diamond source import graph loads five canonical packages");
  if (root) {
    const auto left_common = root.value()->imports()[0]->imports()[0];
    const auto right_common = root.value()->imports()[1]->imports()[0];
    expect(left_common.get() == right_common.get(),
           "diamond edges reuse the same canonical package artifact");
    const FileID root_file = root.value()->model().key().files().front();
    auto imported = root.value()->lookupImportedObject(root_file, "actual", "Exported");
    auto hidden = root.value()->lookupImportedObject(root_file, "actual", "hidden");
    expect(
        root.value()
                ->model()
                .scopeGraph()
                .lookupLocal(root.value()->model().fileScopes().front(), "actual")
                .isValid() &&
            !root.value()
                 ->model()
                 .scopeGraph()
                 .lookupLocal(root.value()->model().fileScopes().front(), "pathname")
                 .isValid() &&
            imported && imported.value().package->importPath() == "example/pathname" && !hidden &&
            hidden.error().code == ImportedObjectLookupErrorCode::ObjectNotExported,
        "default imports bind the dependency package clause name and expose only exported members");
  }

  InMemoryPackageSourceProvider failures_provider;
  expect(
      failures_provider.addPackage("owner/internal/secret", {{"secret.go", "package secret\n"}}) &&
          failures_provider.addPackage("alias/one", {{"one.go", "package one\n"}}, "same") &&
          failures_provider.addPackage("alias/two", {{"two.go", "package two\n"}}, "same") &&
          failures_provider.addPackage(
              "outsider/root",
              {{"root.go",
                "package root\nimport "
                "(\n\"missing/p\"\n\"owner/internal/secret\"\n\"alias/one\"\n\"alias/two\"\n)\n"}}),
      "import recovery fixtures register");
  SourceManager failure_sources;
  RecordingDiagnosticConsumer failure_consumer;
  lions::DiagnosticEngine failure_diagnostics(failure_sources, failure_consumer);
  SourcePackageLoader failure_loader(failure_sources, failure_diagnostics, failures_provider);
  auto recovered = failure_loader.load("outsider/root");
  expect(recovered && recovered.value()->state() == PackageLoadState::Recovered &&
             recovered.value()->importFailures().size() == 3,
         "missing, internal, and duplicate canonical identities recover independently");
  if (recovered) {
    std::array<bool, 3> categories{};
    for (const auto &failure : recovered.value()->importFailures()) {
      categories[0] = categories[0] || failure.error.code == PackageSourceErrorCode::NotFound;
      categories[1] = categories[1] || failure.error.code == PackageSourceErrorCode::InternalImport;
      categories[2] =
          categories[2] || failure.error.code == PackageSourceErrorCode::DuplicateIdentity;
    }
    expect(categories[0] && categories[1] && categories[2],
           "import recovery preserves failure categories");
    const FileID failed_file = recovered.value()->model().key().files().front();
    auto unavailable = recovered.value()->lookupImportedObject(failed_file, "p", "X");
    expect(!unavailable &&
               unavailable.error().code == ImportedObjectLookupErrorCode::PackageUnavailable,
           "qualified lookup preserves a failed import as package-unavailable recovery");
  }

  InMemoryPackageSourceProvider cycle_provider;
  expect(cycle_provider.addPackage("cycle/a", {{"a.go", "package a\nimport \"cycle/b\"\n"}}) &&
             cycle_provider.addPackage("cycle/b", {{"b.go", "package b\nimport \"cycle/a\"\n"}}),
         "cycle fixtures register");
  SourceManager cycle_sources;
  RecordingDiagnosticConsumer cycle_consumer;
  lions::DiagnosticEngine cycle_diagnostics(cycle_sources, cycle_consumer);
  SourcePackageLoader cycle_loader(cycle_sources, cycle_diagnostics, cycle_provider);
  auto cycle = cycle_loader.load("cycle/a");
  expect(cycle && cycle.value()->state() == PackageLoadState::Recovered &&
             !cycle.value()->importFailures().empty() &&
             cycle.value()->imports()[0]->importFailures()[0].error.dependency_chain ==
                 std::vector<std::string>({"cycle/a", "cycle/b", "cycle/a"}),
         "A-B-A import cycle retains a closed deterministic chain");

  FileSystemPackageSourceProvider physical_provider{std::string(physical_root)};
  SourceManager physical_sources;
  RecordingDiagnosticConsumer physical_consumer;
  lions::DiagnosticEngine physical_diagnostics(physical_sources, physical_consumer);
  SourcePackageLoader physical_loader(physical_sources, physical_diagnostics, physical_provider);
  auto physical = physical_loader.load("example/fs");
  if (!physical) {
    std::cerr << "physical loader error: " << physical.error().message << '\n';
  } else if (!physical.value()->isComplete()) {
    std::cerr << "physical loader recovered: model-issues="
              << physical.value()->model().issues().size()
              << " import-failures=" << physical.value()->importFailures().size() << '\n';
    for (const auto &failure : physical.value()->importFailures()) {
      std::cerr << "  " << failure.import_path << ": " << failure.error.message << '\n';
    }
  }
  expect(physical && physical.value()->isComplete() && physical.value()->imports().size() == 1,
         "explicit source-root provider loads sorted physical Go source and its dependency");

  InMemoryPackageSourceProvider declaration_provider;
  expect(declaration_provider.addPackage(
             "example/declarations",
             {{"a.go", "package declarations\n"
                       "type Array [Count]int\n"
                       "type Forward = Later\n"
                       "var _ Forward\n"},
              {"z.go", "package declarations\n"
                       "const Count = 9\n"
                       "type Later struct { Value int }\n"}}),
         "cross-file declaration dependency fixture registers");
  SourceManager declaration_sources;
  RecordingDiagnosticConsumer declaration_consumer;
  lions::DiagnosticEngine declaration_diagnostics(declaration_sources,
                                                    declaration_consumer);
  SourcePackageLoader declaration_loader(declaration_sources, declaration_diagnostics,
                                          declaration_provider);
  auto declarations = declaration_loader.load("example/declarations");
  expect(declarations && declarations.value()->isComplete(),
         "cross-file constant array length and forward type alias complete independent of file order");
  if (declarations && declarations.value()->isComplete()) {
    const ScopeGraph &declaration_scopes = declarations.value()->model().scopeGraph();
    const SemanticObject *array = declaration_scopes.object(
        declaration_scopes.lookupLocal(declaration_scopes.packageScope(), "Array"));
    const SemanticObject *forward = declaration_scopes.object(
        declaration_scopes.lookupLocal(declaration_scopes.packageScope(), "Forward"));
    const SemanticType *array_underlying =
        array == nullptr
            ? nullptr
            : declarations.value()->model().typeContext().type(
                  declarations.value()->model().typeContext().underlying(array->type));
    expect(array_underlying != nullptr && array_underlying->kind == TypeKind::Array &&
               array_underlying->array_length == 9 && forward != nullptr &&
               declarations.value()->model().typeContext().type(forward->type)->kind ==
                   TypeKind::Alias,
           "cross-file declaration dependencies preserve the exact array length and alias kind");
  }

  InMemoryPackageSourceProvider pointer_selector_provider;
  expect(pointer_selector_provider.addPackage(
             "example/pointer-selector",
             {{"p.go", "package pointerselector\n"
                       "type S struct { F int }\n"
                       "func pointer() *S { return nil }\n"
                       "var Address = &pointer().F\n"}}),
         "pointer selector addressability fixture registers");
  expect(pointer_selector_provider.addPackage(
             "example/value-selector",
             {{"p.go", "package valueselector\n"
                       "type S struct { F int }\n"
                       "func value() S { return S{} }\n"
                       "var Address = &value().F\n"}}),
         "non-addressable value selector fixture registers");
  SourceManager pointer_selector_sources;
  RecordingDiagnosticConsumer pointer_selector_consumer;
  lions::DiagnosticEngine pointer_selector_diagnostics(pointer_selector_sources,
                                                        pointer_selector_consumer);
  SourcePackageLoader pointer_selector_loader(pointer_selector_sources,
                                               pointer_selector_diagnostics,
                                               pointer_selector_provider);
  auto pointer_selector = pointer_selector_loader.load("example/pointer-selector");
  auto value_selector = pointer_selector_loader.load("example/value-selector");
  expect(pointer_selector && pointer_selector.value()->isComplete(),
         "a field selected through a pointer-to-struct value is addressable");
  expect(value_selector && value_selector.value()->state() == PackageLoadState::Recovered &&
             std::any_of(value_selector.value()->model().issues().begin(),
                         value_selector.value()->model().issues().end(),
                         [](const PackageModelIssue &issue) {
                           return issue.message.find("unary operator is not defined") !=
                                  std::string::npos;
                         }),
         "a field selected from a non-addressable struct value remains non-addressable");
}

void chapter03() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  expect(types.pointerTo(integer) == types.pointerTo(integer) &&
             types.sliceOf(integer) == types.sliceOf(integer) &&
             types.arrayOf(4, integer) == types.arrayOf(4, integer),
         "unnamed pointer, slice, and array types are structurally interned");
  const TypeID first = types.named("example/p", "N");
  const TypeID second = types.named("example/p", "N");
  expect(first != second && types.setNamedUnderlying(first, integer) &&
             types.setNamedUnderlying(second, integer) && !types.identical(first, second),
         "defined types retain declaration identity even with equal spelling/underlying type");
  const TypeID alias = types.alias("example/p", "A", first);
  expect(types.identical(alias, first) && types.underlying(alias) == integer,
         "aliases disappear for identity and underlying-type queries");
  auto structure = types.structure({StructField{"X", integer, "json:\"x\"", false, false, {}}});
  expect(structure && types.isComparable(structure.value()) &&
             types.structure({StructField{"X", integer, "json:\"x\"", false, false, {}}}).value() ==
                 structure.value(),
         "struct identity includes field name, type, tag, and embedding bit");
  const TypeID signature = types.signature({integer}, {integer, types.basic(BasicKind::Bool)});
  expect(types.type(signature)->kind == TypeKind::Signature &&
             types.type(types.type(signature)->element)->kind == TypeKind::Tuple,
         "signature stores ordered parameter/result types and canonical multi-result tuple");
  expect(types.mapOf(types.sliceOf(integer), integer) == types.invalidType(),
         "non-comparable map key produces the canonical invalid type");
  expect(types.pointerTo(types.invalidType()) == types.invalidType() &&
             types.sliceOf(types.invalidType()) == types.invalidType() &&
             types.tuple({integer, types.invalidType()}) == types.invalidType(),
         "structural constructors propagate the canonical invalid type");
  auto foreign_hidden_a =
      types.structure({StructField{"hidden", integer, "a:/tag", false, false, "example/a"}});
  auto foreign_hidden_b =
      types.structure({StructField{"hidden", integer, "a:/tag", false, false, "example/b"}});
  auto tag_variant = types.structure(
      {StructField{"hidden", integer, "different:/tag", false, false, "example/a"}});
  expect(
      foreign_hidden_a && foreign_hidden_b && tag_variant &&
          foreign_hidden_a.value() != foreign_hidden_b.value() &&
          foreign_hidden_a.value() != tag_variant.value() &&
          types.identicalIgnoringTags(foreign_hidden_a.value(), tag_variant.value()),
      "struct identity length-prefixes tags and includes package identity for unexported fields");
  expect(types.signature({integer}, {}, true) == types.invalidType() &&
             types.signature({types.sliceOf(integer)}, {}, true) != types.invalidType(),
         "variadic signatures require a slice-typed final parameter");
  expect(!types.structure({StructField{"int", integer, {}, true, false, {}}}),
         "embedded fields reject non-named types");
  auto anonymous = types.structure({StructField{"Y", integer, {}, false, false, {}}});
  const TypeID structure_alias = types.alias("example/p", "EmbeddedAlias", anonymous.value());
  auto alias_embedding = types.structure({StructField{"", structure_alias, {}, true, false, {}}});
  const SemanticType *alias_embedding_type =
      alias_embedding ? types.type(alias_embedding.value()) : nullptr;
  expect(alias_embedding_type != nullptr &&
             alias_embedding_type->fields.front().name == "EmbeddedAlias",
         "embedded aliases retain their declared field name even when the target is unnamed");
  const TypeID pointer_alias = types.alias("example/p", "PointerAlias", types.pointerTo(integer));
  expect(!types.structure({StructField{"", pointer_alias, {}, true, false, {}}}),
         "an alias whose target is a pointer cannot be embedded");
  const TypeID constraint = types.interfaceType();
  expect(
      types.type(types.typeParameter("T", constraint))->kind == TypeKind::TypeParameter,
      "interface and type-parameter forms have stable representation without claiming type sets");
}

ObjectID declare(ScopeGraph &scopes, std::string name, ObjectKind kind = ObjectKind::TypeName) {
  auto object = scopes.declareObject(scopes.packageScope(), kind, std::move(name));
  expect(object.hasValue(), "declaration graph fixture object is declared");
  return object ? object.value() : ObjectID{};
}

void chapter04() {
  ScopeGraph scopes;
  const ObjectID a = declare(scopes, "A");
  const ObjectID b = declare(scopes, "B");
  const ObjectID x = declare(scopes, "x", ObjectKind::Variable);
  const ObjectID y = declare(scopes, "y", ObjectKind::Variable);
  const ObjectID z = declare(scopes, "Z");
  DeclarationGraph graph;
  graph.addDependency(a, b, DependencyKind::DirectType);
  graph.addDependency(b, a, DependencyKind::IndirectType);
  graph.addDependency(x, y, DependencyKind::Value);
  graph.addDependency(y, x, DependencyKind::Initialization);
  graph.addDependency(z, z, DependencyKind::DirectType);
  const auto cycles = graph.checkCycles();
  expect(cycles.size() == 3 && cycles[0].legal_recursive_type,
         "declaration SCC pass distinguishes an indirect recursive type cycle");
  expect(graph.node(a)->state == DeclarationState::Complete &&
             graph.node(b)->state == DeclarationState::Complete &&
             graph.node(x)->state == DeclarationState::InvalidCycle &&
             graph.node(y)->state == DeclarationState::InvalidCycle &&
             graph.node(z)->state == DeclarationState::InvalidCycle,
         "legal recursion completes while value and direct-size cycles recover independently");

  const ObjectID d = declare(scopes, "D");
  const ObjectID e = declare(scopes, "E");
  const ObjectID f = declare(scopes, "F");
  DeclarationGraph mixed;
  mixed.addDependency(d, e, DependencyKind::DirectType);
  mixed.addDependency(e, d, DependencyKind::DirectType);
  mixed.addDependency(e, f, DependencyKind::IndirectType);
  mixed.addDependency(f, e, DependencyKind::IndirectType);
  mixed.addDependency({}, d, DependencyKind::DirectType);
  const auto mixed_cycles = mixed.checkCycles();
  expect(mixed_cycles.size() == 1 && !mixed_cycles.front().legal_recursive_type &&
             mixed.node(d)->state == DeclarationState::InvalidCycle,
         "an indirect edge elsewhere in an SCC cannot legalize its direct-size subcycle");
}

void chapter05() {
  const ConstantValue tenth = ConstantValue::floating("0.1");
  const ConstantValue hexadecimal = ConstantValue::floating("0x1.fp+2");
  expect(tenth.format() == "1/10" && hexadecimal.format() == "31/4",
         "decimal and hexadecimal floating literals retain exact rational values");
  const ConstantValue huge = ConstantValue::integer("340282366920938463463374607431768211456");
  auto incremented =
      evaluateBinaryConstant(lions::lex::TokenKind::Plus, huge, ConstantValue::integer("1"));
  expect(incremented && incremented.value().format() == "340282366920938463463374607431768211457",
         "integer folding is arbitrary precision");
  auto third = evaluateBinaryConstant(lions::lex::TokenKind::Slash, ConstantValue::integer("1"),
                                      ConstantValue::integer("3"));
  auto floating_third = evaluateBinaryConstant(
      lions::lex::TokenKind::Slash, ConstantValue::floating("1.0"), ConstantValue::integer("3"));
  expect(third && third.value().format() == "0" && floating_third &&
             floating_third.value().format() == "1/3",
         "integer division truncates while floating constant division remains exact");
  auto one_plus_two_i = evaluateBinaryConstant(
      lions::lex::TokenKind::Plus, ConstantValue::integer("1"), ConstantValue::imaginary("2i"));
  auto three_plus_four_i = evaluateBinaryConstant(
      lions::lex::TokenKind::Plus, ConstantValue::integer("3"), ConstantValue::imaginary("4i"));
  auto product = evaluateBinaryConstant(lions::lex::TokenKind::Star, one_plus_two_i.value(),
                                        three_plus_four_i.value());
  expect(product && product.value().format() == "(-5)+(10)i",
         "complex constant folding keeps exact real and imaginary rationals");
  expect(iotaConstant(0).format() == "0" && iotaConstant(7).format() == "7",
         "iota is the exact zero-based ConstSpec index");
  TypeContext types;
  auto beyond_untyped_precision = evaluateBinaryConstant(
      lions::lex::TokenKind::ShiftLeft, ConstantValue::integer("1"), ConstantValue::integer("512"));
  expect(representable(ConstantValue::integer("127"), types.basic(BasicKind::Int8), types) &&
             !representable(ConstantValue::integer("128"), types.basic(BasicKind::Int8), types) &&
             !representable(ConstantValue::integer("-1"), types.basic(BasicKind::Uint8), types) &&
             beyond_untyped_precision &&
             !representable(beyond_untyped_precision.value(), types.basic(BasicKind::UntypedInt),
                            types),
         "integer representability rejects signed/unsigned overflow and the pinned untyped limit");
  auto rounded_tenth = convertConstantValue(tenth, types.basic(BasicKind::Float32), types);
  const ConstantValue below_float32_overflow =
      ConstantValue::integer("340282356779733661637539395458142568447");
  const ConstantValue at_float32_overflow =
      ConstantValue::integer("340282356779733661637539395458142568448");
  expect(rounded_tenth && rounded_tenth.value().format() == "13421773/134217728" &&
             representable(below_float32_overflow, types.basic(BasicKind::Float32), types) &&
             !representable(at_float32_overflow, types.basic(BasicKind::Float32), types),
         "float32 conversion rounds exactly and rejects the IEEE overflow midpoint");
  expect(!ConstantValue::floating("1e1000001").isValid() &&
             !ConstantValue::integer(std::string(10001, '9')).isValid() &&
             !ConstantValue::rune(std::string("\xC0\x80", 2)).isValid() &&
             !ConstantValue::rune(std::string("\xED\xA0\x80", 3)).isValid(),
         "constant parsing bounds hostile exponents/literals and rejects overlong/surrogate runes");
  expect(!evaluateBinaryConstant(lions::lex::TokenKind::Slash, ConstantValue::integer("1"),
                                 ConstantValue::integer("0")) &&
             !evaluateBinaryConstant(lions::lex::TokenKind::ShiftLeft, ConstantValue::integer("1"),
                                     ConstantValue::integer("-1")) &&
             !evaluateBinaryConstant(lions::lex::TokenKind::ShiftLeft, ConstantValue::integer("1"),
                                     ConstantValue::integer("1075")),
         "division by zero and invalid/beyond-types2-bound shifts recover as errors");
}

void chapter06() {
  TypeContext types;
  ExpressionTable table;
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID boolean = types.basic(BasicKind::Bool);
  const ExpressionID variable_id = table.record(value(integer, true));
  const ExpressionID type_id =
      table.record(Operand{OperandMode::Type, integer, {}, {}, {}, false, false, false});
  expect(table.lookup(variable_id)->mode == OperandMode::Variable &&
             table.lookup(type_id)->mode == OperandMode::Type && table.operands().size() == 2,
         "typed expression side table records stable operand mode/type facts");
  expect(checkExpressionContext(*table.lookup(variable_id), ExpressionContext::Value) &&
             checkExpressionContext(*table.lookup(type_id), ExpressionContext::Type) &&
             !checkExpressionContext(*table.lookup(type_id), ExpressionContext::Value),
         "value and type contexts classify the same syntax through operand mode");
  Operand invalid;
  expect(checkExpressionContext(invalid, ExpressionContext::Value) &&
             checkUnary(lions::lex::TokenKind::Minus, invalid, types),
         "invalid operands propagate without a second dependent error");
  const TypeID channel = types.channelOf(ChannelDirection::ReceiveOnly, integer);
  auto receive = checkUnary(lions::lex::TokenKind::Arrow, value(channel), types);
  expect(receive && receive.value().mode == OperandMode::CommaOk &&
             receive.value().type == integer &&
             checkExpressionContext(receive.value(), ExpressionContext::Statement),
         "receive operand carries its one-value/comma-ok dual mode and is statement-eligible");
  auto negated_receive =
      checkUnary(lions::lex::TokenKind::Minus, receive ? receive.value() : Operand{}, types);
  expect(receive && negated_receive &&
             !checkExpressionContext(negated_receive.value(), ExpressionContext::Statement),
         "a parent unary expression does not inherit statement eligibility from receive");
  auto address = checkUnary(lions::lex::TokenKind::Ampersand, value(integer, true), types);
  expect(address && types.type(address.value().type)->kind == TypeKind::Pointer &&
             types.type(address.value().type)->element == integer,
         "address operator interns a pointer to the addressable operand type");
  const TypeID function = types.signature({integer}, {boolean});
  expect(checkFunctionLiteral(function, types) &&
             !checkFunctionLiteral(types.sliceOf(integer), types),
         "function literal requires and preserves a signature type");
  const TypeID array = types.arrayOf(2, integer);
  auto indexed =
      checkIndex(value(array, true),
                 constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("1")), types);
  auto out_of_bounds =
      checkIndex(value(array, true),
                 constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("2")), types);
  auto negative_index =
      checkIndex(value(array, true),
                 constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("-1")), types);
  auto integral_float_index = checkIndex(
      value(array, true),
      constant(types.basic(BasicKind::UntypedFloat), ConstantValue::floating("1.0")), types);
  expect(
      indexed && indexed.value().mode == OperandMode::Variable && !out_of_bounds &&
          !negative_index && integral_float_index,
      "array index accepts integer-valued constants, checks bounds, and preserves addressability");
  const TypeID map = types.mapOf(types.basic(BasicKind::String), integer);
  auto map_index = checkIndex(value(map), value(types.basic(BasicKind::String)), types);
  expect(map_index && map_index.value().mode == OperandMode::MapIndex,
         "map index has its distinct assignment/comma-ok operand mode");
  auto sliced = checkSlice(
      value(array, true), constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("0")),
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("2")), std::nullopt,
      types);
  expect(sliced && types.type(sliced.value().type)->kind == TypeKind::Slice,
         "addressable array slicing constructs the canonical element slice type");
  expect(!checkSlice(value(array, true),
                     constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("-1")),
                     std::nullopt, std::nullopt, types) &&
             !checkSlice(value(array, true),
                         constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("3")),
                         std::nullopt, std::nullopt, types) &&
             checkSlice(Operand{}, std::nullopt, std::nullopt, std::nullopt, types),
         "slice constants reject negative/out-of-range bounds while invalid operands recover");
}

void chapter07() {
  TypeContext types;
  const TypeID untyped_int = types.basic(BasicKind::UntypedInt);
  auto folded =
      checkBinary(lions::lex::TokenKind::Star, constant(untyped_int, ConstantValue::integer("6")),
                  constant(untyped_int, ConstantValue::integer("7")), types);
  expect(folded && folded.value().mode == OperandMode::Constant &&
             folded.value().constant.format() == "42",
         "binary arithmetic checks operands and records its folded constant");
  auto comparison =
      checkBinary(lions::lex::TokenKind::Less, constant(untyped_int, ConstantValue::integer("1")),
                  constant(untyped_int, ConstantValue::integer("2")), types);
  expect(comparison && comparison.value().constant == ConstantValue::booleanValue(true),
         "ordered constant comparison yields untyped bool");
  expect(!checkBinary(lions::lex::TokenKind::Plus, value(types.basic(BasicKind::Bool)),
                      value(types.basic(BasicKind::Int)), types),
         "invalid mixed arithmetic operands are rejected");
  const TypeID named_integer = types.named("example/p", "N");
  expect(types.setNamedUnderlying(named_integer, types.basic(BasicKind::Int)) &&
             !checkBinary(lions::lex::TokenKind::Plus, value(named_integer),
                          value(types.basic(BasicKind::Int)), types),
         "binary arithmetic rejects distinct typed operands even with identical underlying types");
  const TypeID other_named_integer = types.named("example/p", "M");
  expect(types.setNamedUnderlying(other_named_integer, types.basic(BasicKind::Int)) &&
             !checkBinary(lions::lex::TokenKind::EqualEqual,
                          constant(named_integer, ConstantValue::integer("1")),
                          constant(other_named_integer, ConstantValue::integer("1")), types),
         "constant folding cannot bypass typed comparison compatibility");
  expect(
      !checkBinary(lions::lex::TokenKind::Slash, constant(untyped_int, ConstantValue::integer("1")),
                   constant(untyped_int, ConstantValue::integer("0")), types) &&
          !checkBinary(lions::lex::TokenKind::ShiftLeft,
                       constant(untyped_int, ConstantValue::integer("1")),
                       constant(untyped_int, ConstantValue::integer("-1")), types),
      "constant evaluator failures remain checker errors instead of degrading to runtime values");
  auto integer_quotient =
      checkBinary(lions::lex::TokenKind::Slash,
                  constant(types.basic(BasicKind::Int), ConstantValue::integer("3")),
                  constant(types.basic(BasicKind::Int), ConstantValue::integer("2")), types);
  auto floating_quotient =
      checkBinary(lions::lex::TokenKind::Slash,
                  constant(types.basic(BasicKind::Float32), ConstantValue::floating("3.0")),
                  constant(types.basic(BasicKind::Float32), ConstantValue::floating("2.0")), types);
  expect(integer_quotient && integer_quotient.value().constant.format() == "1" &&
             floating_quotient && floating_quotient.value().constant.format() == "3/2",
         "typed integer and floating-point constant division keep distinct semantics");
  auto unsigned_complement =
      checkUnary(lions::lex::TokenKind::Caret,
                 constant(types.basic(BasicKind::Uint8), ConstantValue::integer("0")), types);
  expect(unsigned_complement && unsigned_complement.value().constant.format() == "255" &&
             !checkBinary(lions::lex::TokenKind::Plus,
                          constant(types.basic(BasicKind::Int8), ConstantValue::integer("127")),
                          constant(types.basic(BasicKind::Int8), ConstantValue::integer("1")),
                          types),
         "typed constant complement uses its unsigned width and arithmetic overflow is rejected");
  auto shifted = checkBinary(
      lions::lex::TokenKind::ShiftLeft, constant(untyped_int, ConstantValue::integer("1")),
      constant(types.basic(BasicKind::Uint), ConstantValue::integer("2")), types);
  expect(shifted && shifted.value().type == untyped_int && shifted.value().constant.format() == "4",
         "shift result type is determined by the lhs rather than the shift-count type");
  expect(checkBinary(lions::lex::TokenKind::ShiftLeft,
                     constant(untyped_int, ConstantValue::integer("1")),
                     constant(untyped_int, ConstantValue::integer("511")), types) &&
             !checkBinary(lions::lex::TokenKind::ShiftLeft,
                          constant(untyped_int, ConstantValue::integer("1")),
                          constant(untyped_int, ConstantValue::integer("512")), types),
         "the checker enforces the pinned types2 512-bit untyped integer precision");
  const TypeID slice = types.sliceOf(types.basic(BasicKind::Int));
  expect(!checkBinary(lions::lex::TokenKind::EqualEqual, value(slice), value(slice), types),
         "non-comparable slice values cannot use equality");
  expect(checkBinary(lions::lex::TokenKind::Plus, Operand{}, value(slice), types).hasValue(),
         "an invalid child suppresses dependent operator diagnostics");
}

void chapter08() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID boolean = types.basic(BasicKind::Bool);
  const TypeID tuple = types.tuple({integer, boolean});
  const std::array<TypeID, 2> destinations{integer, boolean};
  const std::array<Operand, 1> tuple_source{value(tuple)};
  expect(checkAssignment(ref(destinations), ref(tuple_source), types).hasValue(),
         "multiple assignment expands one tuple-valued expression");
  const std::array<Operand, 1> comma_source{
      Operand{OperandMode::CommaOk, integer, {}, {}, {}, false, false, false}};
  expect(checkAssignment(ref(destinations), ref(comma_source), types).hasValue(),
         "comma-ok operand expands to value and bool");
  const std::array<TypeID, 1> one_destination{integer};
  const std::array<Operand, 1> map_source{
      Operand{OperandMode::MapIndex, integer, {}, {}, {}, false, false, false}};
  expect(checkAssignment(ref(one_destination), ref(comma_source), types) &&
             checkAssignment(ref(destinations), ref(map_source), types) &&
             checkAssignment(ref(one_destination), ref(map_source), types),
         "receive/map-index operands expand only when the assignment context requests two values");
  const std::array<AssignmentTarget, 2> blank_targets{AssignmentTarget{{}, true, true},
                                                      AssignmentTarget{boolean, false, true}};
  expect(checkAssignmentTargets(ref(blank_targets), ref(comma_source), types).hasValue(),
         "blank assignment consumes a value without imposing a destination type");
  auto converted =
      convertOperand(constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("127")),
                     types.basic(BasicKind::Int8), types);
  auto overflow =
      convertOperand(constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("128")),
                     types.basic(BasicKind::Int8), types);
  expect(converted && converted.value().type == types.basic(BasicKind::Int8) && !overflow,
         "constant conversion applies representability before changing type");
  Operand letter = constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("65"));
  auto string_conversion = convertOperand(letter, types.basic(BasicKind::String), types);
  expect(!assignableTo(letter, types.basic(BasicKind::String), types) && string_conversion &&
             string_conversion.value().constant.text == "A" &&
             convertibleTo(types.sliceOf(types.basic(BasicKind::Uint8)),
                           types.basic(BasicKind::String), types) &&
             !convertibleTo(types.sliceOf(integer), types.basic(BasicKind::String), types),
         "integer-to-string is explicit-only and string/slice conversion is limited to byte/rune");
  auto rounded =
      convertOperand(constant(types.basic(BasicKind::UntypedFloat), ConstantValue::floating("0.1")),
                     types.basic(BasicKind::Float32), types);
  ConstantValue complex_zero;
  complex_zero.kind = ConstantKind::Complex;
  complex_zero.real_numerator = "65";
  auto typed_complex_conversion =
      convertOperand(constant(types.basic(BasicKind::Complex128), complex_zero),
                     types.basic(BasicKind::Float64), types);
  expect(rounded && rounded.value().constant.format() == "13421773/134217728" &&
             !convertibleTo(types.basic(BasicKind::Complex128), types.basic(BasicKind::Float64),
                            types) &&
             typed_complex_conversion,
         "constant conversion rounds to the destination while non-constant complex-to-real is "
         "illegal");
  auto tagged_a = types.structure({StructField{"X", integer, "a", false, false, {}}});
  auto tagged_b = types.structure({StructField{"X", integer, "b", false, false, {}}});
  expect(
      tagged_a && tagged_b &&
          convertibleTo(types.pointerTo(tagged_a.value()), types.pointerTo(tagged_b.value()),
                        types) &&
          convertibleTo(types.sliceOf(integer), types.arrayOf(2, integer), types) &&
          convertibleTo(types.sliceOf(integer), types.pointerTo(types.arrayOf(2, integer)), types),
      "conversion ignores struct tags in pointer bases and supports Go 1.24 slice-to-array forms");
  const TypeID incomplete_a = types.named("example/p", "IncompleteA");
  const TypeID incomplete_b = types.named("example/p", "IncompleteB");
  expect(!convertibleTo(types.pointerTo(incomplete_a), types.pointerTo(incomplete_b), types),
         "two incomplete pointer bases cannot become convertible through the shared invalid "
         "sentinel");
  const TypeID arbitrary = types.named("unsafe", "ArbitraryType");
  expect(types.setNamedUnderlying(arbitrary, integer).hasValue(),
         "unsafe arbitrary type fixture completes");
  const TypeID unsafe_pointer = types.named("unsafe", "Pointer");
  expect(types.setNamedUnderlying(unsafe_pointer, types.pointerTo(arbitrary)).hasValue(),
         "unsafe pointer fixture completes");
  const TypeID integer_pointer = types.pointerTo(integer);
  const TypeID uintptr = types.basic(BasicKind::Uintptr);
  Operand nil;
  nil.mode = OperandMode::Nil;
  auto converted_nil = convertOperand(nil, integer_pointer, types);
  expect(convertibleTo(integer_pointer, unsafe_pointer, types) &&
             convertibleTo(unsafe_pointer, integer_pointer, types) &&
             convertibleTo(uintptr, unsafe_pointer, types) &&
             convertibleTo(unsafe_pointer, uintptr, types) &&
             !convertibleTo(integer, unsafe_pointer, types) && converted_nil &&
             converted_nil.value().type == integer_pointer,
         "unsafe.Pointer conversions and explicit nil-to-pointer conversion follow Go rules");
  Operand call_shaped_value = value(integer);
  call_shaped_value.call_result = true;
  call_shaped_value.statement_eligible = true;
  auto converted_call_shape = convertOperand(call_shaped_value, integer, types);
  expect(converted_call_shape && !converted_call_shape.value().call_result &&
             !converted_call_shape.value().statement_eligible,
         "an explicit conversion does not inherit call or statement provenance from its operand");
  ScopeGraph scopes;
  const ScopeID block = scopes.addScope(ScopeKind::Block, scopes.packageScope());
  const std::array<std::string, 2> first_names{"x", "_"};
  const std::array<Operand, 2> first_values{value(integer), value(integer)};
  auto first = checkShortDeclaration(scopes, block, ref(first_names), ref(first_values), types);
  const std::array<std::string, 1> repeated_names{"x"};
  const std::array<Operand, 1> repeated_values{value(integer)};
  auto repeated =
      checkShortDeclaration(scopes, block, ref(repeated_names), ref(repeated_values), types);
  auto constant_object = scopes.declareObject(block, ObjectKind::Constant, "c", integer);
  const std::array<std::string, 2> transactional_names{"newValue", "c"};
  const std::array<Operand, 2> transactional_values{value(integer), value(integer)};
  auto transactional = checkShortDeclaration(scopes, block, ref(transactional_names),
                                             ref(transactional_values), types);
  const std::array<std::string, 2> tuple_names{"tupleA", "tupleB"};
  const std::array<Operand, 1> tuple_values{value(tuple)};
  auto tuple_short =
      checkShortDeclaration(scopes, block, ref(tuple_names), ref(tuple_values), types);
  expect(first && !repeated && constant_object && !transactional &&
             !scopes.lookupLocal(block, "newValue").isValid() && tuple_short &&
             scopes.object(first.value().front())->type == integer,
         "short declaration requires at least one new non-blank name in the current block");
}

void chapter09() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  const TypeID boolean = types.basic(BasicKind::Bool);
  const TypeID slice = types.sliceOf(integer);
  const TypeID signature = types.signature({integer, boolean}, {integer});
  const std::array<Operand, 2> arguments{value(integer), value(boolean)};
  auto call = checkCall(signature, ref(arguments), false, types);
  expect(call && call.value().call_result && call.value().type == integer,
         "ordinary call checks signature arity/types and records result type");
  const std::array<Operand, 1> tuple_call_argument{value(types.tuple({integer, boolean}))};
  expect(checkCall(signature, ref(tuple_call_argument), false, types).hasValue(),
         "a sole multi-result call operand expands across ordinary call parameters");
  const TypeID variadic = types.signature({integer, slice}, {boolean}, true);
  const std::array<Operand, 3> variadic_arguments{value(integer), value(integer), value(integer)};
  expect(checkCall(variadic, ref(variadic_arguments), false, types) &&
             !checkCall(variadic, ref(arguments), true, types),
         "variadic calls distinguish element expansion from explicit ellipsis");
  const std::array<std::string_view, 18> builtin_names{
      "append", "cap", "clear", "close", "complex", "copy",  "delete",  "imag", "len",
      "make",   "max", "min",   "new",   "panic",   "print", "println", "real", "recover"};
  bool all_builtins = true;
  for (const std::string_view name : builtin_names) {
    all_builtins = all_builtins && lookupBuiltin(name).has_value();
  }
  expect(all_builtins && !lookupBuiltin("notBuiltin"),
         "the complete predeclared builtin vocabulary has stable IDs");
  const std::array<Operand, 2> append_arguments{value(slice), value(integer)};
  auto append = checkBuiltin(BuiltinKind::Append, ref(append_arguments), types);
  const std::array<Operand, 1> empty_append_arguments{value(slice)};
  auto empty_append = checkBuiltin(BuiltinKind::Append, ref(empty_append_arguments), types);
  const std::array<Operand, 1> new_arguments{
      Operand{OperandMode::Type, integer, {}, {}, {}, false, false, false}};
  auto allocated = checkBuiltin(BuiltinKind::New, ref(new_arguments), types);
  const std::array<Operand, 1> bad_close{
      value(types.channelOf(ChannelDirection::ReceiveOnly, integer))};
  expect(append && append.value().type == slice && empty_append &&
             empty_append.value().type == slice && allocated &&
             types.type(allocated.value().type)->kind == TypeKind::Pointer &&
             !checkBuiltin(BuiltinKind::Close, ref(bad_close), types),
         "builtin families enforce slice/allocation/channel-specific contracts");
  const TypeID bytes = types.sliceOf(types.basic(BasicKind::Uint8));
  const std::array<Operand, 2> append_string{value(bytes), value(types.basic(BasicKind::String))};
  expect(checkBuiltin(BuiltinKind::Append, ref(append_string), types, true).hasValue(),
         "append accepts the []byte plus string ellipsis special case");
  const TypeID named_slice = types.named("example/p", "Ints");
  expect(types.setNamedUnderlying(named_slice, slice).hasValue(),
         "named slice append fixture completes");
  const std::array<Operand, 2> named_append{value(named_slice), value(slice)};
  auto named_appended = checkBuiltin(BuiltinKind::Append, ref(named_append), types, true);
  expect(named_appended && named_appended.value().type == named_slice,
         "append ellipsis accepts an unnamed element slice and preserves the named destination");
  const std::array<Operand, 1> length_argument{
      constant(types.basic(BasicKind::UntypedString), ConstantValue::string("abc"))};
  auto length = checkBuiltin(BuiltinKind::Len, ref(length_argument), types);
  expect(length && length.value().mode == OperandMode::Constant &&
             length.value().type == types.basic(BasicKind::Int) &&
             length.value().constant.format() == "3" &&
             !checkExpressionContext(length.value(), ExpressionContext::Statement) &&
             !checkGoDeferCall(length.value()),
         "len is a typed int constant but remains expression-only in statement/go/defer context");
  const std::array<Operand, 1> array_length_argument{value(types.arrayOf(4, integer))};
  auto array_length = checkBuiltin(BuiltinKind::Len, ref(array_length_argument), types);
  auto evaluated_array_length =
      checkBuiltin(BuiltinKind::Len, ref(array_length_argument), types, false, false);
  expect(array_length && array_length.value().mode == OperandMode::Constant &&
             array_length.value().type == types.basic(BasicKind::Int) &&
             array_length.value().constant.format() == "4" && evaluated_array_length &&
             evaluated_array_length.value().mode == OperandMode::Value &&
             evaluated_array_length.value().type == types.basic(BasicKind::Int),
         "array len is constant only when its expression contains no call or receive");
  const TypeID map = types.mapOf(integer, boolean);
  const std::array<Operand, 3> invalid_make{
      Operand{OperandMode::Type, map, {}, {}, {}, false, false, false}, value(integer),
      value(integer)};
  expect(!checkBuiltin(BuiltinKind::Make, ref(invalid_make), types),
         "make enforces type-specific arity rather than one shared 1-3 range");
  const std::array<Operand, 2> negative_make{
      Operand{OperandMode::Type, slice, {}, {}, {}, false, false, false},
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("-1"))};
  const std::array<Operand, 3> reversed_make{
      Operand{OperandMode::Type, slice, {}, {}, {}, false, false, false},
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("3")),
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("2"))};
  expect(!checkBuiltin(BuiltinKind::Make, ref(negative_make), types) &&
             !checkBuiltin(BuiltinKind::Make, ref(reversed_make), types) &&
             !checkBuiltin(BuiltinKind::Len, ref(length_argument), types, true),
         "make rejects negative/reversed constants and non-append builtins reject ellipsis");
  const std::array<Operand, 1> nonvalue_print{
      Operand{OperandMode::Type, integer, {}, {}, {}, false, false, false}};
  const std::array<Operand, 1> nil_print{Operand{
      OperandMode::Nil, types.basic(BasicKind::UntypedNil), {}, {}, {}, false, false, false}};
  expect(!checkBuiltin(BuiltinKind::Print, ref(nonvalue_print), types) &&
             !checkBuiltin(BuiltinKind::Print, ref(nil_print), types),
         "print rejects type operands and untyped nil rather than accepting non-values");
  const std::array<Operand, 2> complex_arguments{
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("1")),
      constant(types.basic(BasicKind::Float32), ConstantValue::floating("2.0"))};
  auto complex_value = checkBuiltin(BuiltinKind::Complex, ref(complex_arguments), types);
  expect(complex_value && complex_value.value().type == types.basic(BasicKind::Complex64),
         "complex selects complex64 when either compatible typed component is float32");
  if (complex_value) {
    const std::array<Operand, 1> component_argument{complex_value.value()};
    auto real = checkBuiltin(BuiltinKind::Real, ref(component_argument), types);
    auto imaginary = checkBuiltin(BuiltinKind::Imag, ref(component_argument), types);
    expect(real && imaginary && real.value().mode == OperandMode::Constant &&
               imaginary.value().mode == OperandMode::Constant &&
               real.value().constant.format() == "1" && imaginary.value().constant.format() == "2",
           "real and imag preserve constant mode and extract rounded components");
  }
  const std::array<Operand, 3> extrema{
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("3")),
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("1")),
      constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("2"))};
  auto minimum = checkBuiltin(BuiltinKind::Min, ref(extrema), types);
  auto maximum = checkBuiltin(BuiltinKind::Max, ref(extrema), types);
  expect(minimum && maximum && minimum.value().mode == OperandMode::Constant &&
             minimum.value().constant.format() == "1" && maximum.value().constant.format() == "3",
         "min/max fold compatible constant argument lists");
  const std::array<Operand, 2> copy_arguments{value(slice), value(slice)};
  auto copied = checkBuiltin(BuiltinKind::Copy, ref(copy_arguments), types);
  expect(checkGoDeferCall(call.value()) && copied && checkGoDeferCall(copied.value()) &&
             !checkGoDeferCall(value(integer)),
         "go/defer require a checked statement-eligible ordinary or builtin call");
}

void chapter10() {
  TypeContext types;
  const TypeID integer = types.basic(BasicKind::Int);
  auto inner_struct = types.structure({StructField{"Value", integer, {}, false, false, {}}});
  const TypeID inner = types.named("example/p", "Inner");
  expect(inner_struct && types.setNamedUnderlying(inner, inner_struct.value()),
         "inner named struct fixture completes");
  const TypeID method_signature = types.signature({}, {integer});
  expect(types.addMethod(inner, Method{"M", method_signature, false, "example/p"}) &&
             types.addMethod(inner, Method{"P", method_signature, true, "example/p"}),
         "named receiver records value and pointer receiver methods");
  expect(!types.addMethod(inner, Method{"M", method_signature, false, "example/foreign"}) &&
             !types.addMethod(inner, Method{"hidden", method_signature, false, "example/foreign"}),
         "receiver methods use exported-name identity and reject foreign unexported identity");
  auto outer_struct = types.structure({StructField{"Inner", inner, {}, true, false, {}}});
  const TypeID outer = types.named("example/p", "Outer");
  expect(outer_struct && types.setNamedUnderlying(outer, outer_struct.value()),
         "outer embedded struct fixture completes");
  auto promoted = lookupFieldOrMethod(outer, "Value", false, false, types);
  auto method_value = lookupFieldOrMethod(outer, "M", false, false, types);
  auto method_expression = lookupFieldOrMethod(outer, "M", false, true, types);
  const SemanticType *method_expression_type =
      method_expression ? types.type(method_expression.value().type) : nullptr;
  expect(promoted && promoted.value().index_path == std::vector<std::uint32_t>({0, 0}) &&
             method_value && method_value.value().kind == SelectionKind::MethodValue &&
             method_expression &&
             method_expression.value().kind == SelectionKind::MethodExpression &&
             method_expression_type != nullptr && method_expression_type->elements.front() == outer,
         "selector BFS records promoted path and distinguishes method value/expression");
  auto shadow_struct = types.structure({StructField{"Inner", inner, {}, true, false, {}},
                                        StructField{"M", integer, {}, false, false, {}}});
  const TypeID shadow = types.named("example/p", "Shadow");
  auto shadowed_method =
      shadow_struct && types.setNamedUnderlying(shadow, shadow_struct.value())
          ? lookupFieldOrMethod(shadow, "M", false, false, types)
          : lions::Result<Selection, CheckError>::failure(
                CheckError{CheckErrorCode::InvalidSelector, "incomplete shadow fixture"});
  expect(shadowed_method && shadowed_method.value().kind == SelectionKind::FieldValue &&
             shadowed_method.value().index_path == std::vector<std::uint32_t>({1}),
         "a direct field shadows an embedded type's promoted method");
  expect(
      !lookupFieldOrMethod(outer, "P", false, false, types) &&
          lookupFieldOrMethod(outer, "P", true, false, types),
      "pointer receiver selection requires an addressable value when implicit address is needed");
  const TypeID pointer_inner = types.pointerTo(inner);
  auto pointer_expression = lookupFieldOrMethod(pointer_inner, "P", false, true, types);
  expect(!lookupFieldOrMethod(inner, "P", false, true, types) && pointer_expression &&
             types.type(pointer_expression.value().type)->elements.front() == pointer_inner &&
             !lookupFieldOrMethod(outer, "Inner", false, true, types),
         "method expressions honor method sets, prepend the receiver, and never select fields from "
         "types");
  auto left_struct = types.structure({StructField{"X", integer, {}, false, false, {}}});
  auto right_struct = types.structure({StructField{"X", integer, {}, false, false, {}}});
  const TypeID left = types.named("example/p", "Left");
  const TypeID right = types.named("example/p", "Right");
  expect(types.setNamedUnderlying(left, left_struct.value()) &&
             types.setNamedUnderlying(right, right_struct.value()),
         "ambiguous promotion fixtures complete");
  auto ambiguous_struct = types.structure({StructField{"Left", left, {}, true, false, {}},
                                           StructField{"Right", right, {}, true, false, {}}});
  const TypeID ambiguous = types.named("example/p", "Ambiguous");
  expect(ambiguous_struct && types.setNamedUnderlying(ambiguous, ambiguous_struct.value()) &&
             !lookupFieldOrMethod(ambiguous, "X", false, false, types),
         "two matches at the same minimum promotion depth are ambiguous");
  auto diamond_left_struct = types.structure({StructField{"Inner", inner, {}, true, false, {}}});
  auto diamond_right_struct = types.structure({StructField{"Inner", inner, {}, true, false, {}}});
  const TypeID diamond_left = types.named("example/p", "DiamondLeft");
  const TypeID diamond_right = types.named("example/p", "DiamondRight");
  expect(diamond_left_struct && diamond_right_struct &&
             types.setNamedUnderlying(diamond_left, diamond_left_struct.value()) &&
             types.setNamedUnderlying(diamond_right, diamond_right_struct.value()),
         "diamond promotion fixtures complete");
  auto diamond_struct =
      types.structure({StructField{"DiamondLeft", diamond_left, {}, true, false, {}},
                       StructField{"DiamondRight", diamond_right, {}, true, false, {}}});
  const TypeID diamond = types.named("example/p", "Diamond");
  expect(diamond_struct && types.setNamedUnderlying(diamond, diamond_struct.value()) &&
             !lookupFieldOrMethod(diamond, "Value", false, false, types),
         "the same embedded type reached through two paths remains an ambiguous selector");
  const std::vector<CompositeElement> direct_literal{
      CompositeElement{{}, "Inner", value(inner), true}};
  const std::vector<CompositeElement> promoted_literal{
      CompositeElement{{}, "Value", value(integer), true}};
  expect(checkCompositeLiteral(
             outer, ArrayRef<CompositeElement>(direct_literal.data(), direct_literal.size()),
             "example/p", types) &&
             !checkCompositeLiteral(
                 outer,
                 ArrayRef<CompositeElement>(promoted_literal.data(), promoted_literal.size()),
                 "example/p", types),
         "keyed struct literals accept direct fields but never selector promotion");
  auto private_struct =
      types.structure({StructField{"hidden", integer, {}, false, false, "example/foreign"}});
  const TypeID foreign = types.named("example/foreign", "Foreign");
  expect(private_struct && types.setNamedUnderlying(foreign, private_struct.value()),
         "foreign struct literal fixture completes");
  const std::vector<CompositeElement> private_literal{
      CompositeElement{{}, "hidden", value(integer), true}};
  expect(!checkCompositeLiteral(
             foreign, ArrayRef<CompositeElement>(private_literal.data(), private_literal.size()),
             "example/p", types),
         "foreign keyed literals cannot initialize unexported fields");
  expect(!lookupFieldOrMethod(foreign, "hidden", false, false, types, "example/p") &&
             lookupFieldOrMethod(foreign, "hidden", false, false, types, "example/foreign"),
         "selector lookup applies package identity to unexported foreign fields");
  expect(!types.structure({StructField{"X", integer, {}, false, false, {}},
                           StructField{"X", integer, {}, false, false, {}}}),
         "duplicate non-blank struct field names are rejected with invalid-type recovery");
  ConstantValue complex_one = ConstantValue::integer("1");
  complex_one.kind = ConstantKind::Complex;
  const TypeID complex_key_map = types.mapOf(types.basic(BasicKind::Complex128), integer);
  const std::vector<CompositeElement> duplicate_map_keys{
      CompositeElement{constant(types.basic(BasicKind::UntypedInt), ConstantValue::integer("1")),
                       {},
                       value(integer),
                       true},
      CompositeElement{constant(types.basic(BasicKind::UntypedComplex), std::move(complex_one)),
                       {},
                       value(integer),
                       true}};
  expect(!checkCompositeLiteral(
             complex_key_map,
             ArrayRef<CompositeElement>(duplicate_map_keys.data(), duplicate_map_keys.size()),
             "example/p", types),
         "map literal duplicate constants are compared after conversion to the key type");

  InMemoryPackageSourceProvider inferred_array_provider;
  expect(inferred_array_provider.addPackage(
             "example/inferred-array",
             {{"p.go", "package inferredarray\n"
                       "var Dense = [...]string{\"alpha\", \"beta\"}\n"
                       "var Sparse = [...]int{2: 7, 5: 9}\n"
                       "type Mode uint8\n"
                       "const ( ModeInvalid Mode = iota; ModeSet )\n"
                       "func Parse(text string) Mode {\n"
                       " var mode Mode\n"
                       " switch text { case \"set\": mode = ModeSet; default: mode = ModeInvalid }\n"
                       " return mode\n"
                       "}\n"}}) &&
             inferred_array_provider.addPackage(
                 "example/invalid-ellipsis",
                 {{"p.go", "package invalidellipsis\ntype Bad [...]int\n"}}),
         "inferred array fixtures register");
  SourceManager inferred_array_sources;
  RecordingDiagnosticConsumer inferred_array_consumer;
  lions::DiagnosticEngine inferred_array_diagnostics(inferred_array_sources,
                                                      inferred_array_consumer);
  SourcePackageLoader inferred_array_loader(inferred_array_sources,
                                            inferred_array_diagnostics,
                                            inferred_array_provider);
  auto inferred_array = inferred_array_loader.load("example/inferred-array");
  auto invalid_ellipsis = inferred_array_loader.load("example/invalid-ellipsis");
  const SemanticType *dense_type = nullptr;
  const SemanticType *sparse_type = nullptr;
  if (inferred_array && inferred_array.value()->isComplete()) {
    const SemanticPackageModel &inferred_model = inferred_array.value()->model();
    const ScopeGraph &inferred_scopes = inferred_model.scopeGraph();
    const SemanticObject *dense = inferred_scopes.object(
        inferred_scopes.lookupLocal(inferred_scopes.packageScope(), "Dense"));
    const SemanticObject *sparse = inferred_scopes.object(
        inferred_scopes.lookupLocal(inferred_scopes.packageScope(), "Sparse"));
    dense_type = dense == nullptr
                     ? nullptr
                     : inferred_model.typeContext().type(
                           inferred_model.typeContext().underlying(dense->type));
    sparse_type = sparse == nullptr
                      ? nullptr
                      : inferred_model.typeContext().type(
                            inferred_model.typeContext().underlying(sparse->type));
  }
  expect(inferred_array && inferred_array.value()->isComplete() && dense_type != nullptr &&
             dense_type->kind == TypeKind::Array && dense_type->array_length == 2U &&
             sparse_type != nullptr && sparse_type->kind == TypeKind::Array &&
             sparse_type->array_length == 6U,
         "ellipsis arrays infer length and switch default ignores body expression lists");
  expect(invalid_ellipsis && !invalid_ellipsis.value()->isComplete() &&
             std::any_of(invalid_ellipsis.value()->model().issues().begin(),
                         invalid_ellipsis.value()->model().issues().end(),
                         [](const PackageModelIssue &issue) {
                           return issue.message.find(
                                      "array length ellipsis is only valid in a composite literal") !=
                                  std::string::npos;
                         }),
         "array length ellipsis outside a composite literal fails closed");
}

} // namespace

int main(int argument_count, char **arguments) {
  if (argument_count < 2 || argument_count > 3) {
    std::cerr << "usage: lions-semantic-core-tests CHAPTER [SOURCE_ROOT]\n";
    return 2;
  }
  const std::string_view chapter = arguments[1];
  if (chapter == "01") {
    chapter01();
  } else if (chapter == "02" && argument_count == 3) {
    chapter02(arguments[2]);
  } else if (chapter == "03") {
    chapter03();
  } else if (chapter == "04") {
    chapter04();
  } else if (chapter == "05") {
    chapter05();
  } else if (chapter == "06") {
    chapter06();
  } else if (chapter == "07") {
    chapter07();
  } else if (chapter == "08") {
    chapter08();
  } else if (chapter == "09") {
    chapter09();
  } else if (chapter == "10") {
    chapter10();
  } else {
    std::cerr << "unknown or incomplete chapter arguments\n";
    return 2;
  }
  if (failures != 0) {
    std::cerr << failures << " semantic chapter assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 3 semantic core chapter " << chapter << '\n';
  return 0;
}
