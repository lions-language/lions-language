// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/AST/ASTContext.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/HIR/HIR.h"
#include "lions/Lex/Lexer.h"
#include "lions/MIR/MIR.h"
#include "lions/Parse/Parser.h"
#include "lions/Sema/Sema.h"

#include <iostream>
#include <sstream>
#include <string_view>

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void testTypedHIRAndVerifiedMIR() {
  const std::string_view source = "package main\n"
                                  "func add(a int, b int) int {\n"
                                  "  var value int = a + b\n"
                                  "  value = value * 2\n"
                                  "  return value\n"
                                  "}\n"
                                  "func main() { result := add(10, 11); add(result, 0) }\n";
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  auto file = sources.addVirtualFile("ir.go", std::string(source));
  expect(file.hasValue(), "IR fixture registers");
  if (!file) {
    return;
  }
  auto tokens = lions::lex::Lexer::lex(sources, diagnostics, file.value());
  expect(tokens.hasValue() && !tokens.value().hadErrors(), "IR fixture lexes");
  if (!tokens || tokens.value().hadErrors()) {
    return;
  }
  lions::ast::ASTContext ast;
  auto parsed = lions::parse::Parser::parse(tokens.value(), sources, diagnostics, ast);
  expect(parsed.hasValue() && !parsed.value().hadErrors(), "IR fixture parses");
  if (!parsed || parsed.value().hadErrors()) {
    return;
  }
  auto semantic = lions::sema::Sema::analyze(*parsed.value().root, sources, diagnostics);
  expect(semantic.hasValue() && !semantic.value().hadErrors(), "IR fixture type-checks");
  if (!semantic || semantic.value().hadErrors()) {
    return;
  }
  auto hir = lions::hir::Lowering::lower(*parsed.value().root, semantic.value().model, sources);
  expect(hir.hasValue(), "semantic model lowers to HIR");
  if (!hir) {
    return;
  }
  lions::SourceManager foreign_sources;
  auto foreign_hir =
      lions::hir::Lowering::lower(*parsed.value().root, semantic.value().model, foreign_sources);
  expect(!foreign_hir &&
             foreign_hir.error().code == lions::hir::LoweringFailureCode::InvalidSemanticModel,
         "HIR rejects a semantic model paired with a foreign SourceManager");

  lions::ast::ASTContext foreign_ast;
  auto foreign_parse =
      lions::parse::Parser::parse(tokens.value(), sources, diagnostics, foreign_ast);
  expect(foreign_parse.hasValue() && !foreign_parse.value().hadErrors(),
         "foreign AST identity fixture parses");
  if (foreign_parse && !foreign_parse.value().hadErrors()) {
    auto mismatched_hir =
        lions::hir::Lowering::lower(*foreign_parse.value().root, semantic.value().model, sources);
    expect(!mismatched_hir &&
               mismatched_hir.error().code == lions::hir::LoweringFailureCode::InvalidSemanticModel,
           "HIR rejects a semantic model paired with a foreign AST");
  }
  expect(hir.value().functions.size() == 2 && hir.value().functions[0].locals.size() == 3 &&
             hir.value().functions[1].locals.size() == 1,
         "HIR owns stable functions and typed locals");
  std::ostringstream hir_dump;
  lions::hir::printModule(hir.value(), hir_dump);
  expect(hir_dump.str().find("hir-module package=\"main\" functions=2") == 0 &&
             hir_dump.str().find("call : int callee=@1") != std::string::npos,
         "HIR dump exposes typed calls and stable IDs");

  auto mir = lions::mir::Lowering::lower(hir.value());
  expect(mir.hasValue(), "HIR lowers to MIR");
  if (!mir) {
    return;
  }
  auto verified = lions::mir::Verifier::verify(mir.value());
  expect(verified.hasValue(), "MIR verifier accepts the valid vertical slice");
  std::ostringstream mir_dump;
  lions::mir::printModule(mir.value(), mir_dump);
  expect(mir_dump.str().find("mir-module package=\"main\" functions=2") == 0 &&
             mir_dump.str().find(" = call : int @1") != std::string::npos &&
             mir_dump.str().find("return %") != std::string::npos,
         "MIR dump exposes SSA values, call target, and terminator");

  lions::mir::Module broken = std::move(mir).value();
  broken.functions[0].entry.terminator.value = lions::mir::ValueID{};
  auto rejected = lions::mir::Verifier::verify(broken);
  expect(!rejected && rejected.error().code == lions::mir::VerificationErrorCode::InvalidTerminator,
         "MIR verifier rejects a non-void return without a value");
}

void testVerifierRejectsMalformedMIR() {
  lions::mir::Module base;
  base.package_name = "verify";
  lions::mir::Function function;
  function.id = lions::hir::FunctionID(1);
  function.name = "f";
  function.result = lions::mir::TypeKind::Void;
  function.entry.terminator.kind = lions::mir::TerminatorKind::Return;
  base.functions.push_back(function);
  expect(lions::mir::Verifier::verify(base).hasValue(), "minimal operand-free void MIR is valid");

  auto invalid_signature = base;
  invalid_signature.functions[0].parameters.push_back(lions::mir::TypeKind::Error);
  auto signature_result = lions::mir::Verifier::verify(invalid_signature);
  expect(!signature_result &&
             signature_result.error().code == lions::mir::VerificationErrorCode::TypeMismatch,
         "MIR verifier rejects non-runtime parameter types");

  auto missing_parameter = base;
  missing_parameter.functions[0].parameters.push_back(lions::mir::TypeKind::Int);
  auto missing_result = lions::mir::Verifier::verify(missing_parameter);
  expect(!missing_result &&
             missing_result.error().code == lions::mir::VerificationErrorCode::InvalidIdentity,
         "MIR verifier requires every signature parameter exactly once");

  auto invalid_constant = base;
  lions::mir::Instruction constant;
  constant.id = lions::mir::ValueID(1);
  constant.opcode = lions::mir::Opcode::ConstantInt;
  constant.type = lions::mir::TypeKind::Void;
  invalid_constant.functions[0].values.push_back(constant);
  invalid_constant.functions[0].entry.instructions.push_back(constant.id);
  auto constant_result = lions::mir::Verifier::verify(invalid_constant);
  expect(!constant_result &&
             constant_result.error().code == lions::mir::VerificationErrorCode::TypeMismatch,
         "MIR verifier checks constant opcode/type contracts");

  auto invalid_opcode = base;
  constant.type = lions::mir::TypeKind::Int;
  constant.opcode = static_cast<lions::mir::Opcode>(255);
  invalid_opcode.functions[0].values.push_back(constant);
  invalid_opcode.functions[0].entry.instructions.push_back(constant.id);
  auto opcode_result = lions::mir::Verifier::verify(invalid_opcode);
  expect(!opcode_result &&
             opcode_result.error().code == lions::mir::VerificationErrorCode::InvalidOperand,
         "MIR verifier rejects unknown opcodes before CodeGen");

  auto duplicate_function = base;
  auto second = function;
  second.id = lions::hir::FunctionID(2);
  duplicate_function.functions.push_back(second);
  auto duplicate_result = lions::mir::Verifier::verify(duplicate_function);
  expect(!duplicate_result &&
             duplicate_result.error().code == lions::mir::VerificationErrorCode::InvalidIdentity,
         "MIR verifier rejects duplicate function symbols");
}

} // namespace

int main() {
  testTypedHIRAndVerifiedMIR();
  testVerifierRejectsMalformedMIR();
  if (failures != 0) {
    std::cerr << failures << " IR test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS typed HIR, MIR lowering, verifier, and dump tests\n";
  return 0;
}
