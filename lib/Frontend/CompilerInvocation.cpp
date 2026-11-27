// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/CompilerInvocation.h"

#include <utility>

namespace lions::frontend {

std::string_view frontendActionKindName(FrontendActionKind kind) noexcept {
  switch (kind) {
  case FrontendActionKind::EmitObject:
    return "emit-object";
  case FrontendActionKind::SyntaxOnly:
    return "syntax-only";
  case FrontendActionKind::SemanticOnly:
    return "semantic-only";
  }
  return "unknown";
}

std::string_view optimizationLevelName(OptimizationLevel level) noexcept {
  switch (level) {
  case OptimizationLevel::O0:
    return "O0";
  case OptimizationLevel::O1:
    return "O1";
  case OptimizationLevel::O2:
    return "O2";
  case OptimizationLevel::O3:
    return "O3";
  case OptimizationLevel::Os:
    return "Os";
  case OptimizationLevel::Oz:
    return "Oz";
  }
  return "unknown";
}

std::string_view dumpKindName(DumpKind kind) noexcept {
  switch (kind) {
  case DumpKind::Tokens:
    return "tokens";
  case DumpKind::Syntax:
    return "syntax";
  case DumpKind::Semantic:
    return "semantic";
  case DumpKind::AST:
    return "ast";
  case DumpKind::HIR:
    return "hir";
  case DumpKind::MIR:
    return "mir";
  case DumpKind::LLVM:
    return "llvm";
  }
  return "unknown";
}

CompilerInvocation::CompilerInvocation(CompilerInvocationOptions options)
    : action_(options.action), inputs_(std::move(options.inputs)),
      output_(std::move(options.output)), target_(std::move(options.target_triple)),
      optimization_(options.optimization), dumps_(options.dumps),
      diagnostics_(options.diagnostics),
      go_types_test_environment_(options.go_types_test_environment) {}

Result<CompilerInvocation, InvocationError>
CompilerInvocationFactory::create(CompilerInvocationOptions options) {
  switch (options.action) {
  case FrontendActionKind::EmitObject:
  case FrontendActionKind::SyntaxOnly:
  case FrontendActionKind::SemanticOnly:
    break;
  default:
    return Result<CompilerInvocation, InvocationError>::failure(InvocationError{
        InvocationErrorCode::InvalidAction, "compiler invocation contains an unknown action"});
  }

  switch (options.optimization) {
  case OptimizationLevel::O0:
  case OptimizationLevel::O1:
  case OptimizationLevel::O2:
  case OptimizationLevel::O3:
  case OptimizationLevel::Os:
  case OptimizationLevel::Oz:
    break;
  default:
    return Result<CompilerInvocation, InvocationError>::failure(
        InvocationError{InvocationErrorCode::InvalidOptimizationLevel,
                        "compiler invocation contains an unknown optimization level"});
  }

  if (options.inputs.empty()) {
    return Result<CompilerInvocation, InvocationError>::failure(InvocationError{
        InvocationErrorCode::MissingInput, "a compiler invocation requires at least one input"});
  }
  for (const std::string &input : options.inputs) {
    if (input.empty()) {
      return Result<CompilerInvocation, InvocationError>::failure(InvocationError{
          InvocationErrorCode::EmptyInput, "compiler input paths must not be empty"});
    }
  }
  if (options.output.empty()) {
    return Result<CompilerInvocation, InvocationError>::failure(InvocationError{
        InvocationErrorCode::EmptyOutput, "compiler output path must not be empty"});
  }
  if (options.target_triple.empty()) {
    return Result<CompilerInvocation, InvocationError>::failure(InvocationError{
        InvocationErrorCode::EmptyTarget, "compiler target triple must not be empty"});
  }

  constexpr DumpMask all_known_dumps =
      dumpMaskFor(DumpKind::Tokens) | dumpMaskFor(DumpKind::Syntax) |
      dumpMaskFor(DumpKind::Semantic) | dumpMaskFor(DumpKind::AST) |
      dumpMaskFor(DumpKind::HIR) | dumpMaskFor(DumpKind::MIR) | dumpMaskFor(DumpKind::LLVM);
  if ((options.dumps & ~all_known_dumps) != 0) {
    return Result<CompilerInvocation, InvocationError>::failure(InvocationError{
        InvocationErrorCode::InvalidDumpMask, "compiler invocation contains an unknown dump bit"});
  }

  switch (options.diagnostics.color) {
  case DiagnosticColorMode::Auto:
  case DiagnosticColorMode::Always:
  case DiagnosticColorMode::Never:
    break;
  default:
    return Result<CompilerInvocation, InvocationError>::failure(
        InvocationError{InvocationErrorCode::InvalidDiagnosticColor,
                        "compiler invocation contains an unknown diagnostic color mode"});
  }
  if (options.diagnostics.tab_width == 0 || options.diagnostics.tab_width > 16) {
    return Result<CompilerInvocation, InvocationError>::failure(
        InvocationError{InvocationErrorCode::InvalidDiagnosticTabWidth,
                        "diagnostic tab width must be an integer between 1 and 16"});
  }

  return Result<CompilerInvocation, InvocationError>::success(
      CompilerInvocation(std::move(options)));
}

} // namespace lions::frontend
