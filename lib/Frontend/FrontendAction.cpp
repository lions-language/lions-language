// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/FrontendAction.h"

#include "lions/CodeGen/CodeGen.h"
#include "lions/Frontend/CompilationSession.h"
#include "lions/Frontend/PackageCompilation.h"
#include "lions/HIR/HIR.h"
#include "lions/Lex/Lexer.h"
#include "lions/Lex/Token.h"
#include "lions/MIR/MIR.h"
#include "lions/Parse/Parser.h"
#include "lions/Parse/SyntaxParser.h"
#include "lions/Sema/Sema.h"

#include <algorithm>
#include <filesystem>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace lions::frontend {
namespace {

DiagnosticDefinition diagnosticFor(SourceErrorCode code) noexcept {
  switch (code) {
  case SourceErrorCode::FileOpenFailed:
    return diag::sourceFileOpenFailed;
  case SourceErrorCode::FileReadFailed:
    return diag::sourceFileReadFailed;
  case SourceErrorCode::TooManyFiles:
  case SourceErrorCode::FileTooLarge:
    return diag::sourceResourceLimit;
  case SourceErrorCode::EmptyName:
  case SourceErrorCode::InvalidFileID:
  case SourceErrorCode::OffsetOutOfRange:
  case SourceErrorCode::CrossFileSpan:
  case SourceErrorCode::ReversedSpan:
  case SourceErrorCode::InvalidSourceOrigin:
  case SourceErrorCode::InvalidLineNumber:
    return diag::sourceInvalidInput;
  }
  return diag::sourceInvalidInput;
}

codegen::OptimizationLevel codegenOptimization(OptimizationLevel level) noexcept {
  switch (level) {
  case OptimizationLevel::O0:
    return codegen::OptimizationLevel::O0;
  case OptimizationLevel::O1:
    return codegen::OptimizationLevel::O1;
  case OptimizationLevel::O2:
    return codegen::OptimizationLevel::O2;
  case OptimizationLevel::O3:
    return codegen::OptimizationLevel::O3;
  case OptimizationLevel::Os:
    return codegen::OptimizationLevel::Os;
  case OptimizationLevel::Oz:
    return codegen::OptimizationLevel::Oz;
  }
  return codegen::OptimizationLevel::O0;
}

DiagnosticDefinition diagnosticFor(codegen::CodeGenErrorCode code) noexcept {
  switch (code) {
  case codegen::CodeGenErrorCode::TargetUnavailable:
    return diag::codegenTargetFailed;
  case codegen::CodeGenErrorCode::LLVMVerificationFailed:
  case codegen::CodeGenErrorCode::OptimizationFailed:
    return diag::codegenLLVMVerificationFailed;
  case codegen::CodeGenErrorCode::InvalidMIR:
  case codegen::CodeGenErrorCode::ObjectEmissionFailed:
    return diag::codegenEmissionFailed;
  }
  return diag::codegenEmissionFailed;
}

FrontendResult fail(CompilationSession &session, FrontendErrorCode code,
                    DiagnosticDefinition definition, std::string message, SourceSpan span = {}) {
  auto diagnostic = session.diagnostics().report(definition, message);
  if (span.isValid()) {
    static_cast<void>(diagnostic.setPrimary(span));
  }
  static_cast<void>(diagnostic.emit());
  return FrontendResult::failure(FrontendError{code, std::move(message)});
}

} // namespace

FrontendResult frontendSuccess() { return FrontendResult::success(std::monostate{}); }

FrontendResult FrontendAction::begin(CompilationSession &) { return frontendSuccess(); }

FrontendResult FrontendAction::end(CompilationSession &) { return frontendSuccess(); }

std::string_view EmitObjectAction::name() const noexcept { return "emit-object"; }

EmitObjectAction::EmitObjectAction(std::ostream &dump_output) noexcept
    : dump_output_(dump_output) {}

FrontendResult EmitObjectAction::begin(CompilationSession &session) {
  loaded_inputs_.clear();
  for (const std::string &input : session.invocation().inputs()) {
    auto loaded = session.sources().loadFile(input, SourceOrigin::direct());
    if (!loaded) {
      loaded_inputs_.clear();
      auto diagnostic =
          session.diagnostics().report(diagnosticFor(loaded.error().code), loaded.error().message);
      static_cast<void>(diagnostic.emit());
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::SourceFailure, loaded.error().message});
    }
    loaded_inputs_.push_back(loaded.value());
  }
  return frontendSuccess();
}

FrontendResult EmitObjectAction::execute(CompilationSession &session) {
  if (loaded_inputs_.size() > 1) {
    struct DirectSource final {
      PackageSource source;
      FileID file;
    };
    std::vector<DirectSource> direct_sources;
    direct_sources.reserve(loaded_inputs_.size());
    for (const FileID file : loaded_inputs_) {
      auto buffer = session.sources().getBuffer(file);
      if (!buffer) {
        return fail(session, FrontendErrorCode::SourceFailure, diag::sourceInvalidInput,
                    buffer.error().message);
      }
      const std::filesystem::path physical(buffer.value().get().name());
      direct_sources.push_back(
          {{physical.filename().generic_string(), std::string(buffer.value().get().contents())},
           file});
    }
    std::sort(direct_sources.begin(), direct_sources.end(),
              [](const DirectSource &left, const DirectSource &right) {
                return left.source.relative_path < right.source.relative_path;
              });
    std::vector<PackageSource> package_sources;
    std::vector<FileID> registered_files;
    package_sources.reserve(direct_sources.size());
    registered_files.reserve(direct_sources.size());
    for (DirectSource &source : direct_sources) {
      package_sources.push_back(std::move(source.source));
      registered_files.push_back(source.file);
    }
    auto input = PackageCompilationInput::create(
        packageCompilationSchemaVersion, PackageInputMode::DirectCompatibility, "direct-package-v0",
        "direct", std::move(package_sources), session.invocation().target().triple(),
        session.invocation().optimization(), session.invocation().output());
    if (!input) {
      return fail(session, FrontendErrorCode::ActionFailure, diag::frontendInputSetUnsupported,
                  input.error().message);
    }
    auto compiled = PackageCompiler::compile(
        input.value(), ArrayRef<FileID>(registered_files.data(), registered_files.size()),
        session.sources(), session.diagnostics(), session.invocation().dumps(), dump_output_);
    if (compiled) {
      return frontendSuccess();
    }
    FrontendErrorCode code = FrontendErrorCode::ActionFailure;
    DiagnosticDefinition definition = diag::frontendInputSetUnsupported;
    switch (compiled.error().code) {
    case PackageCompilationErrorCode::InvalidInput:
      break;
    case PackageCompilationErrorCode::SourceFailure:
      code = FrontendErrorCode::SourceFailure;
      definition = diag::sourceInvalidInput;
      break;
    case PackageCompilationErrorCode::LexFailure:
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::LexFailure, compiled.error().message});
    case PackageCompilationErrorCode::ParseFailure:
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::ParseFailure, compiled.error().message});
    case PackageCompilationErrorCode::SemanticFailure:
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::SemaFailure, compiled.error().message});
    case PackageCompilationErrorCode::HIRFailure:
      code = FrontendErrorCode::HIRFailure;
      definition = diag::hirLoweringFailed;
      break;
    case PackageCompilationErrorCode::MIRFailure:
      code = FrontendErrorCode::MIRFailure;
      definition = diag::mirLoweringFailed;
      break;
    case PackageCompilationErrorCode::CodeGenFailure:
      code = FrontendErrorCode::CodeGenFailure;
      definition = diag::codegenEmissionFailed;
      break;
    }
    return fail(session, code, definition, compiled.error().message);
  }
  if (loaded_inputs_.empty()) {
    return fail(session, FrontendErrorCode::ActionFailure, diag::frontendInputSetUnsupported,
                "emit-object requires at least one source file");
  }

  const FileID file = loaded_inputs_.front();
  auto lexed = lex::Lexer::lex(session.sources(), session.diagnostics(), file);
  if (!lexed) {
    return fail(session, FrontendErrorCode::LexFailure, diag::sourceInvalidInput,
                lexed.error().message);
  }
  if (session.invocation().shouldDump(DumpKind::Tokens)) {
    lex::printTokenBuffer(lexed.value(), session.sources(), dump_output_);
  }
  if (lexed.value().hadErrors()) {
    return FrontendResult::failure(
        FrontendError{FrontendErrorCode::LexFailure, "lexical analysis failed"});
  }

  ast::ASTContext ast_context;
  auto parsed =
      parse::Parser::parse(lexed.value(), session.sources(), session.diagnostics(), ast_context);
  if (!parsed) {
    return FrontendResult::failure(
        FrontendError{FrontendErrorCode::ParseFailure, parsed.error().message});
  }
  if (session.invocation().shouldDump(DumpKind::AST)) {
    parse::printParseOutput(parsed.value(), session.sources(), dump_output_);
  }
  if (parsed.value().hadErrors()) {
    return FrontendResult::failure(
        FrontendError{FrontendErrorCode::ParseFailure, "syntax analysis failed"});
  }

  auto semantic =
      sema::Sema::analyze(*parsed.value().root, session.sources(), session.diagnostics());
  if (!semantic) {
    return FrontendResult::failure(
        FrontendError{FrontendErrorCode::SemaFailure, semantic.error().message});
  }
  if (semantic.value().hadErrors()) {
    return FrontendResult::failure(
        FrontendError{FrontendErrorCode::SemaFailure, "semantic analysis failed"});
  }

  auto hir_module =
      hir::Lowering::lower(*parsed.value().root, semantic.value().model, session.sources());
  if (!hir_module) {
    return fail(session, FrontendErrorCode::HIRFailure, diag::hirLoweringFailed,
                hir_module.error().message, parsed.value().root->span());
  }
  if (session.invocation().shouldDump(DumpKind::HIR)) {
    hir::printModule(hir_module.value(), dump_output_);
  }

  auto mir_module = mir::Lowering::lower(hir_module.value());
  if (!mir_module) {
    return fail(session, FrontendErrorCode::MIRFailure, diag::mirLoweringFailed,
                mir_module.error().message, parsed.value().root->span());
  }
  auto verified = mir::Verifier::verify(mir_module.value());
  if (!verified) {
    return fail(session, FrontendErrorCode::MIRFailure, diag::mirVerificationFailed,
                verified.error().message, parsed.value().root->span());
  }
  if (session.invocation().shouldDump(DumpKind::MIR)) {
    mir::printModule(mir_module.value(), dump_output_);
  }

  codegen::CodeGenOptions codegen_options;
  codegen_options.target_triple = session.invocation().target().triple();
  codegen_options.optimization = codegenOptimization(session.invocation().optimization());
  auto artifact = codegen::CodeGenerator::generate(mir_module.value(), std::move(codegen_options));
  if (!artifact) {
    return fail(session, FrontendErrorCode::CodeGenFailure, diagnosticFor(artifact.error().code),
                artifact.error().message, parsed.value().root->span());
  }
  if (auto optimized = artifact.value().optimize(); !optimized) {
    return fail(session, FrontendErrorCode::CodeGenFailure, diagnosticFor(optimized.error().code),
                optimized.error().message, parsed.value().root->span());
  }
  if (session.invocation().shouldDump(DumpKind::LLVM)) {
    artifact.value().printLLVM(dump_output_);
  }
  if (auto emitted = artifact.value().emitObject(session.invocation().output()); !emitted) {
    return fail(session, FrontendErrorCode::CodeGenFailure, diagnosticFor(emitted.error().code),
                emitted.error().message, parsed.value().root->span());
  }
  return frontendSuccess();
}

FrontendResult EmitObjectAction::end(CompilationSession &) {
  loaded_inputs_.clear();
  return frontendSuccess();
}

std::string_view SyntaxOnlyAction::name() const noexcept { return "syntax-only"; }

FrontendResult SyntaxOnlyAction::begin(CompilationSession &session) {
  loaded_inputs_.clear();
  for (const std::string &input : session.invocation().inputs()) {
    auto loaded = session.sources().loadFile(input, SourceOrigin::direct());
    if (!loaded) {
      loaded_inputs_.clear();
      auto diagnostic =
          session.diagnostics().report(diagnosticFor(loaded.error().code), loaded.error().message);
      static_cast<void>(diagnostic.emit());
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::SourceFailure, loaded.error().message});
    }
    loaded_inputs_.push_back(loaded.value());
  }
  return frontendSuccess();
}

FrontendResult SyntaxOnlyAction::execute(CompilationSession &session) {
  for (const FileID file : loaded_inputs_) {
    auto lexed = lex::Lexer::lex(session.sources(), session.diagnostics(), file);
    if (!lexed || lexed.value().hadErrors()) {
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::LexFailure,
                        lexed ? "lexical analysis failed" : lexed.error().message});
    }
    if (session.invocation().shouldDump(DumpKind::Tokens)) {
      lex::printTokenBuffer(lexed.value(), session.sources(), dump_output_);
    }
    auto parsed =
        parse::SyntaxParser::parse(lexed.value(), session.sources(), session.diagnostics());
    if (!parsed) {
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::ParseFailure, parsed.error().message});
    }
    if (session.invocation().shouldDump(DumpKind::Syntax)) {
      parse::printSyntaxTree(parsed.value().tree, lexed.value(), session.sources(), dump_output_);
    }
    if (parsed.value().hadErrors()) {
      return FrontendResult::failure(
          FrontendError{FrontendErrorCode::ParseFailure, "syntax analysis failed"});
    }
  }
  return frontendSuccess();
}

FrontendResult SyntaxOnlyAction::end(CompilationSession &) {
  loaded_inputs_.clear();
  return frontendSuccess();
}

} // namespace lions::frontend
