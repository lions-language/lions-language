// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/FrontendAction.h"

#include "lions/Basic/Diagnostic.h"
#include "lions/Frontend/CompilationSession.h"
#include "lions/Lex/Lexer.h"
#include "lions/Lex/Token.h"
#include "lions/Parse/SyntaxParser.h"
#include "lions/Sema/PackageModel.h"

#include <ostream>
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

DiagnosticDefinition diagnosticFor(sema::PackageModelIssueKind kind) noexcept {
  switch (kind) {
  case sema::PackageModelIssueKind::UndefinedName:
    return diag::semaUndefinedName;
  case sema::PackageModelIssueKind::DuplicateDeclaration:
    return diag::semaDuplicateName;
  case sema::PackageModelIssueKind::InvalidType:
    return diag::semaUnknownType;
  case sema::PackageModelIssueKind::InvalidAssignment:
    return diag::semaInvalidAssignment;
  case sema::PackageModelIssueKind::InvalidExpression:
  case sema::PackageModelIssueKind::InvalidStatement:
  case sema::PackageModelIssueKind::InvalidControlFlow:
    return diag::semaInvalidOperand;
  case sema::PackageModelIssueKind::InvalidDeclaration:
  case sema::PackageModelIssueKind::InvalidImport:
  case sema::PackageModelIssueKind::UnusedImport:
  case sema::PackageModelIssueKind::InvalidInput:
  case sema::PackageModelIssueKind::SyntaxError:
  case sema::PackageModelIssueKind::PackageNameMismatch:
    return diag::semaInvalidInput;
  }
  return diag::semaInvalidInput;
}

FrontendResult fail(CompilationSession &session, std::string message) {
  auto diagnostic = session.diagnostics().report(diag::semaInvalidInput, message);
  static_cast<void>(diagnostic.emit());
  return FrontendResult::failure(
      FrontendError{FrontendErrorCode::SemaFailure, std::move(message)});
}

} // namespace

std::string_view SemanticOnlyAction::name() const noexcept { return "semantic-only"; }

FrontendResult SemanticOnlyAction::begin(CompilationSession &session) {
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

FrontendResult SemanticOnlyAction::execute(CompilationSession &session) {
  std::vector<lex::TokenBuffer> token_buffers;
  std::vector<parse::SyntaxTree> syntax_trees;
  token_buffers.reserve(loaded_inputs_.size());
  syntax_trees.reserve(loaded_inputs_.size());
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
    token_buffers.push_back(std::move(lexed).value());
    syntax_trees.push_back(std::move(parsed).value().tree);
  }

  std::vector<sema::SemanticFileInput> inputs;
  inputs.reserve(loaded_inputs_.size());
  for (std::size_t index = 0; index < loaded_inputs_.size(); ++index) {
    inputs.push_back(sema::SemanticFileInput{&token_buffers[index], &syntax_trees[index]});
  }
  auto key = sema::PackageQueryKey::create("<command-line>", loaded_inputs_);
  if (!key) {
    return fail(session, key.error().message);
  }
  auto collected = sema::collectFileObjects(
      std::move(key).value(), ArrayRef<sema::SemanticFileInput>(inputs.data(), inputs.size()),
      session.sources());
  if (!collected) {
    return fail(session, collected.error().message);
  }
  sema::SemanticPackageModel model = std::move(collected).value();
  auto checked = sema::checkPackageSemantics(
      model, ArrayRef<sema::SemanticFileInput>(inputs.data(), inputs.size()), session.sources(),
      {}, sema::SemanticCheckOptions{session.invocation().useGoTypesTestEnvironment()});
  if (!checked) {
    return fail(session, checked.error().message);
  }
  if (session.invocation().shouldDump(DumpKind::Semantic)) {
    sema::printSemanticPackageModel(model, dump_output_);
  }
  for (const sema::PackageModelIssue &issue : model.issues()) {
    auto diagnostic = session.diagnostics().report(diagnosticFor(issue.kind), issue.message);
    if (issue.source.isValid()) {
      static_cast<void>(diagnostic.setPrimary(issue.source));
    }
    static_cast<void>(diagnostic.emit());
  }
  if (!checked.value()) {
    return FrontendResult::failure(
        FrontendError{FrontendErrorCode::SemaFailure, "semantic analysis failed"});
  }
  return frontendSuccess();
}

FrontendResult SemanticOnlyAction::end(CompilationSession &) {
  loaded_inputs_.clear();
  return frontendSuccess();
}

} // namespace lions::frontend
