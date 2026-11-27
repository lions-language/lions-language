// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/CodeGen.h"
#include "lions/AST/ASTContext.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/HIR/HIR.h"
#include "lions/Lex/Lexer.h"
#include "lions/MIR/MIR.h"
#include "lions/Parse/Parser.h"
#include "lions/Sema/Sema.h"

#include <cstdio>
#include <fstream>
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

void testLLVMAndObject(std::string_view object_path) {
  const std::string source = "package main\n"
                             "func quotient(a int, b int) int { return a / b }\n"
                             "func add(a int, b int) int { return a + b }\n"
                             "func main() { add(20, 22) }\n";
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  auto file = sources.addVirtualFile("codegen.go", source);
  expect(file.hasValue(), "CodeGen fixture registers");
  if (!file) {
    return;
  }
  auto tokens = lions::lex::Lexer::lex(sources, diagnostics, file.value());
  lions::ast::ASTContext ast;
  auto parsed = tokens ? lions::parse::Parser::parse(tokens.value(), sources, diagnostics, ast)
                       : lions::parse::ParseResult::failure(
                             {lions::parse::ParseFailureCode::InvalidTokenBuffer, "lex failed"});
  expect(parsed.hasValue() && !parsed.value().hadErrors(), "CodeGen fixture parses");
  if (!parsed || parsed.value().hadErrors()) {
    return;
  }
  auto semantic = lions::sema::Sema::analyze(*parsed.value().root, sources, diagnostics);
  expect(semantic.hasValue() && !semantic.value().hadErrors(), "CodeGen fixture type-checks");
  if (!semantic || semantic.value().hadErrors()) {
    return;
  }
  auto hir = lions::hir::Lowering::lower(*parsed.value().root, semantic.value().model, sources);
  auto mir = hir ? lions::mir::Lowering::lower(hir.value())
                 : lions::mir::LoweringResult::failure(
                       {lions::mir::LoweringFailureCode::InvalidHIR, "HIR failed"});
  expect(mir.hasValue() && lions::mir::Verifier::verify(mir.value()).hasValue(),
         "CodeGen receives verified MIR");
  if (!mir) {
    return;
  }

  auto malformed = mir.value();
  malformed.functions[0].parameters[0] = lions::mir::TypeKind::Error;
  lions::codegen::CodeGenOptions malformed_options;
  malformed_options.target_triple = "x86_64-unknown-linux-gnu";
  auto malformed_artifact = lions::codegen::CodeGenerator::generate(malformed, malformed_options);
  expect(!malformed_artifact &&
             malformed_artifact.error().code == lions::codegen::CodeGenErrorCode::InvalidMIR,
         "CodeGen rejects malformed signatures at the MIR boundary");

  lions::codegen::CodeGenOptions options;
  options.target_triple = "x86_64-unknown-linux-gnu";
  options.optimization = lions::codegen::OptimizationLevel::O2;
  auto artifact = lions::codegen::CodeGenerator::generate(mir.value(), options);
  expect(artifact.hasValue(), "verified MIR lowers to an LLVM artifact");
  if (!artifact) {
    std::cerr << artifact.error().message << '\n';
    return;
  }
  expect(artifact.value().verify().hasValue(), "LLVM verifier accepts generated module");
  std::ostringstream llvm_dump;
  artifact.value().printLLVM(llvm_dump);
  expect(llvm_dump.str().find("target triple = \"x86_64-unknown-linux-gnu\"") !=
                 std::string::npos &&
             llvm_dump.str().find("define i64 @lions.main.add") != std::string::npos &&
             llvm_dump.str().find("define i32 @main()") != std::string::npos &&
             llvm_dump.str().find("llvm.trap") != std::string::npos &&
             llvm_dump.str().find("phi i64") != std::string::npos,
         "LLVM dump contains target, mangled functions, entry wrapper, and safe division CFG");
  expect(artifact.value().optimize().hasValue(), "O2 pipeline preserves verifier-clean IR");

  const std::string output(object_path);
  static_cast<void>(std::remove(output.c_str()));
  auto emitted = artifact.value().emitObject(output);
  expect(emitted.hasValue(), "TargetMachine emits and atomically publishes an object");
  if (!emitted) {
    std::cerr << emitted.error().message << '\n';
  }
  std::ifstream stream(output, std::ios::binary);
  char magic[4]{};
  stream.read(magic, sizeof(magic));
  expect(stream.gcount() == 4 && magic[0] == '\x7f' && magic[1] == 'E' && magic[2] == 'L' &&
             magic[3] == 'F',
         "emitted artifact is an ELF object");
  stream.close();
  static_cast<void>(std::remove(output.c_str()));

  options.target_triple = "not-a-real-target";
  auto invalid_target = lions::codegen::CodeGenerator::generate(mir.value(), options);
  expect(!invalid_target &&
             invalid_target.error().code == lions::codegen::CodeGenErrorCode::TargetUnavailable,
         "unknown targets fail before creating an output artifact");
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: lions-codegen-unit-tests <object-output>\n";
    return 2;
  }
  testLLVMAndObject(argv[1]);
  if (failures != 0) {
    std::cerr << failures << " CodeGen test assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS LLVM lowering, verification, optimization, and object emission tests\n";
  return 0;
}
