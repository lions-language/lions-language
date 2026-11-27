// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/Sema.h"
#include "lions/AST/ASTContext.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/Parser.h"

#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

struct ParsedFixture final {
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics{sources, consumer, lions::DiagnosticOptions{0}};
  lions::ast::ASTContext ast;
  const lions::ast::File *root = nullptr;

  bool parse(std::string source) {
    auto file = sources.addVirtualFile("sema.go", std::move(source));
    if (!file) {
      return false;
    }
    auto tokens = lions::lex::Lexer::lex(sources, diagnostics, file.value());
    if (!tokens || tokens.value().hadErrors()) {
      return false;
    }
    auto parsed = lions::parse::Parser::parse(tokens.value(), sources, diagnostics, ast);
    if (!parsed) {
      return false;
    }
    root = parsed.value().root;
    return root != nullptr;
  }
};

void testValidScopesAndTypes() {
  ParsedFixture fixture;
  expect(fixture.parse("package main\n"
                       "func add(a int, b int) int {\n"
                       "  var x int = a + b\n"
                       "  x = x * 2\n"
                       "  return x\n"
                       "}\n"
                       "func ok(v bool) bool { return !v }\n"
                       "func main() { value := add(20, 22); (ok(value == 84)) }\n"),
         "valid Sema fixture parses");
  if (fixture.root == nullptr) {
    return;
  }
  auto analyzed = lions::sema::Sema::analyze(*fixture.root, fixture.sources, fixture.diagnostics);
  expect(analyzed.hasValue(), "valid AST produces a semantic model");
  if (!analyzed) {
    return;
  }
  expect(!analyzed.value().hadErrors() && analyzed.value().complete,
         "valid semantic analysis completes without errors");
  if (analyzed.value().hadErrors()) {
    for (const lions::Diagnostic &diagnostic : fixture.consumer.diagnostics()) {
      std::cerr << "observed " << diagnostic.code << ": " << diagnostic.message << '\n';
    }
  }
  expect(analyzed.value().model.packageName() == "main", "package identity is preserved");
  expect(analyzed.value().model.isValidForLowering(),
         "error-free semantic model is explicitly valid for lowering");
  expect(analyzed.value().model.symbols().size() == 10,
         "functions, parameters, locals, and builtin constants receive stable symbols");
  const auto *main_decl =
      lions::ast::dynCast<lions::ast::FunctionDecl>(fixture.root->declarations()[2]);
  expect(main_decl != nullptr && analyzed.value().model.declaredSymbol(*main_decl) != nullptr,
         "function declarations map to semantic symbols");
  std::ostringstream dump;
  lions::sema::printSemaOutput(analyzed.value(), dump);
  expect(dump.str().find("sema-output complete=true errors=0 package=\"main\"") == 0 &&
             dump.str().find("signature=(int,int)->int") != std::string::npos,
         "semantic dump is deterministic and exposes typed signatures");
}

void testDiagnosticsAndRecoveryNodes() {
  ParsedFixture invalid;
  expect(invalid.parse("package main\n"
                       "func add(a int) int { var a bool = true; missing = a; return false }\n"
                       "func main(x int) int { true = false; return add(true, 2) }\n"),
         "semantic-negative fixture parses");
  if (invalid.root != nullptr) {
    auto analyzed = lions::sema::Sema::analyze(*invalid.root, invalid.sources, invalid.diagnostics);
    expect(analyzed.hasValue() && analyzed.value().hadErrors(),
           "semantic mistakes return a recoverable model with errors");
    expect(invalid.consumer.diagnostics().size() >= 4,
           "independent semantic errors remain diagnosable after recovery");
    bool saw_duplicate = false;
    bool saw_undefined = false;
    bool saw_main = false;
    bool saw_call = false;
    bool saw_invalid_assignment = false;
    for (const lions::Diagnostic &diagnostic : invalid.consumer.diagnostics()) {
      saw_duplicate = saw_duplicate || diagnostic.id == lions::diag::semaDuplicateName.id;
      saw_undefined = saw_undefined || diagnostic.id == lions::diag::semaUndefinedName.id;
      saw_main = saw_main || diagnostic.id == lions::diag::semaInvalidMain.id;
      saw_call = saw_call || diagnostic.id == lions::diag::semaInvalidCall.id;
      saw_invalid_assignment =
          saw_invalid_assignment || diagnostic.id == lions::diag::semaInvalidAssignment.id;
    }
    expect(saw_duplicate && saw_undefined && saw_main && saw_call && saw_invalid_assignment,
           "negative program uses stable, classified Sema diagnostics");
    expect(!analyzed.value().model.isValidForLowering(),
           "semantic diagnostics make the side table invalid for lowering");
  }

  ParsedFixture recovered;
  expect(recovered.parse("package main\nfunc broken(a) int { var x = ; return x }\n"),
         "parser recovery fixture still returns an AST");
  if (recovered.root != nullptr) {
    const std::size_t parse_diagnostics = recovered.consumer.diagnostics().size();
    auto analyzed =
        lions::sema::Sema::analyze(*recovered.root, recovered.sources, recovered.diagnostics);
    expect(analyzed.hasValue(), "Sema consumes the same AST containing recovery nodes");
    expect(recovered.consumer.diagnostics().size() == parse_diagnostics,
           "Error nodes suppress cascading semantic diagnostics");
    expect(!analyzed.value().model.isValidForLowering(),
           "a model built from a recovery AST cannot enter HIR lowering");
  }
}

} // namespace

int main() {
  testValidScopesAndTypes();
  testDiagnosticsAndRecoveryNodes();
  if (failures != 0) {
    std::cerr << failures << " Sema test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Sema name-resolution, typing, and recovery tests\n";
  return 0;
}
