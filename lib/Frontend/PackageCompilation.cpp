// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/PackageCompilation.h"

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/CodeGen/ProductionBackend.h"
#include "lions/Frontend/DescriptorEmission.h"
#include "lions/Frontend/SourcePackageLoader.h"
#include "lions/HIR/TypedHIR.h"
#include "lions/Lex/Lexer.h"
#include "lions/Lex/Token.h"
#include "lions/MIR/Core.h"
#include "lions/Parse/SyntaxParser.h"
#include "lions/Sema/PackageModel.h"
#include "lions/Sema/SemanticQuery.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <memory>
#include <ostream>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace lions::frontend {
namespace {

PackageCompilationResult failure(PackageCompilationErrorCode code, std::string message) {
  return PackageCompilationResult::failure(PackageCompilationError{code, std::move(message)});
}

bool validRelativePath(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.back() == '/' || path.find('\\') != path.npos ||
      path.find('\0') != path.npos) {
    return false;
  }
  std::size_t begin = 0;
  while (begin < path.size()) {
    const std::size_t end = path.find('/', begin);
    const std::string_view part =
        path.substr(begin, end == std::string_view::npos ? path.size() - begin : end - begin);
    if (part.empty() || part == "." || part == "..") {
      return false;
    }
    if (end == std::string_view::npos) {
      break;
    }
    begin = end + 1;
  }
  return true;
}

std::string folded(std::string_view value) {
  std::string result(value);
  std::transform(result.begin(), result.end(), result.begin(),
                 [](unsigned char byte) { return static_cast<char>(std::tolower(byte)); });
  return result;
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

codegen::production::BackendOptimization backendOptimization(OptimizationLevel level) noexcept {
  switch (level) {
  case OptimizationLevel::O0:
    return codegen::production::BackendOptimization::O0;
  case OptimizationLevel::O1:
    return codegen::production::BackendOptimization::O1;
  case OptimizationLevel::O2:
  case OptimizationLevel::Os:
  case OptimizationLevel::Oz:
    return codegen::production::BackendOptimization::O2;
  case OptimizationLevel::O3:
    return codegen::production::BackendOptimization::O3;
  }
  return codegen::production::BackendOptimization::O0;
}

PackageCompilationResult emitFinalizedPackage(
    const PackageCompilationInput &input,
    std::shared_ptr<const sema::SemanticPackageModel> model,
    ArrayRef<sema::SemanticFileInput> semantic_inputs,
    const PackageCompilationContext &context, SourceManager &sources,
    DiagnosticEngine &diagnostics, DumpMask dumps, std::ostream &dump_output) {
  if (model == nullptr || model->key().packagePath() != input.packagePath() ||
      semantic_inputs.size() != input.sources().size()) {
    return failure(PackageCompilationErrorCode::InvalidInput,
                   "finalized package input differs from the compilation request");
  }
  if ((dumps & dumpMaskFor(DumpKind::Semantic)) != 0) {
    sema::printSemanticPackageModel(*model, dump_output);
  }
  for (const sema::PackageModelIssue &issue : model->issues()) {
    auto diagnostic = diagnostics.report(diagnosticFor(issue.kind), issue.message);
    if (issue.source.isValid()) {
      static_cast<void>(diagnostic.setPrimary(issue.source));
    }
    static_cast<void>(diagnostic.emit());
  }
  if (model->hadErrors()) {
    return failure(PackageCompilationErrorCode::SemanticFailure,
                   "package semantic analysis failed");
  }
  auto artifact = sema::makePackageSemanticArtifact(
      model->key(), sema::SemanticPhase::Finalized, 0, {}, model);
  std::optional<DescriptorEmissionOutput> descriptor_output;
  if (input.emitDescriptorV1()) {
    auto descriptor =
        DescriptorEmitterV1::emit(*model, input.packageIdentity(), input.targetTriple());
    if (!descriptor) {
      return failure(PackageCompilationErrorCode::CodeGenFailure,
                     "descriptor ABI v1 emission failed: " + descriptor.error().message);
    }
    descriptor_output = std::move(descriptor).value();
  }
  auto typed = hir::typed::Lowering::lower(*artifact, semantic_inputs, sources);
  if (!typed) {
    return failure(PackageCompilationErrorCode::HIRFailure, typed.error().message);
  }
  if (!typed.value().executableComplete()) {
    const std::string message = typed.value().executable_issues.empty()
                                    ? "package executable HIR projection is incomplete"
                                    : typed.value().executable_issues.front();
    return failure(PackageCompilationErrorCode::HIRFailure, message);
  }
  if ((dumps & dumpMaskFor(DumpKind::HIR)) != 0) {
    hir::typed::printPackage(typed.value(), dump_output);
  }
  auto lowered_mir = mir::core::ExecutableLowering::lower(typed.value());
  if (!lowered_mir) {
    return failure(PackageCompilationErrorCode::MIRFailure, lowered_mir.error().message);
  }
  if ((dumps & dumpMaskFor(DumpKind::MIR)) != 0) {
    for (const mir::core::Body &body : lowered_mir.value()) {
      dump_output << mir::core::stableDump(body);
    }
  }
  codegen::production::BackendOptions options;
  options.target_triple = input.targetTriple();
  options.optimization = backendOptimization(input.optimization());
  options.emit_debug_info = true;
  options.emit_entry_wrapper = input.mode() == PackageInputMode::DirectCompatibility ||
                               input.mode() == PackageInputMode::BuildSystemExecutable;
  options.entry_initializers = context.entry_initializers;
  if (descriptor_output) {
    options.descriptor_bundle_v1 = descriptor_output->bytes;
    options.descriptor_fingerprint_v1 = descriptor_output->fingerprint;
  }
  auto generated = codegen::production::ProductionBackend::generate(
      ArrayRef<mir::core::Body>(lowered_mir.value().data(), lowered_mir.value().size()),
      std::move(options));
  if (!generated) {
    return failure(PackageCompilationErrorCode::CodeGenFailure, generated.error().message);
  }
  if (auto optimized = generated.value().optimize(); !optimized) {
    return failure(PackageCompilationErrorCode::CodeGenFailure, optimized.error().message);
  }
  if ((dumps & dumpMaskFor(DumpKind::LLVM)) != 0) {
    generated.value().printLLVM(dump_output);
  }
  if (auto emitted = generated.value().emitObject(input.outputPath()); !emitted) {
    return failure(PackageCompilationErrorCode::CodeGenFailure, emitted.error().message);
  }

  PackageCompilationOutput output;
  output.package_identity = input.packageIdentity();
  output.package_path = input.packagePath();
  output.package_name = typed.value().package_name;
  output.output_path = input.outputPath();
  output.typed_hir_semantic_hash = hir::typed::semanticHash(typed.value());
  output.mir_semantic_hash = generated.value().sourceSemanticHash();
  for (const PackageSource &source : input.sources()) {
    output.ordered_sources.push_back(source.relative_path);
  }
  for (const hir::typed::ExecutableBody &body : typed.value().executable_bodies) {
    output.body_symbols.push_back(body.stable_name);
  }
  if (descriptor_output) {
    output.descriptor_bundle_v1 = std::move(descriptor_output->bytes);
    output.descriptor_fingerprint_v1 = std::move(descriptor_output->fingerprint);
    output.descriptor_type_count_v1 = descriptor_output->type_count;
    output.descriptor_signature_count_v1 = descriptor_output->signature_count;
    output.descriptor_call_plan_count_v1 = descriptor_output->call_plan_count;
  }
  return PackageCompilationResult::success(std::move(output));
}

} // namespace

Result<PackageCompilationInput, PackageCompilationError>
PackageCompilationInput::create(std::uint32_t schema_version, PackageInputMode mode,
                                std::string package_identity, std::string package_path,
                                std::vector<PackageSource> sources, std::string target_triple,
                                OptimizationLevel optimization, std::string output_path,
                                bool emit_descriptor_v1) {
  if (schema_version != packageCompilationSchemaVersion || package_identity.empty() ||
      package_path.empty() || sources.empty() || target_triple.empty() || output_path.empty()) {
    return Result<PackageCompilationInput, PackageCompilationError>::failure(
        PackageCompilationError{PackageCompilationErrorCode::InvalidInput,
                                "package compilation input is incomplete or has unknown schema"});
  }
  switch (mode) {
  case PackageInputMode::DirectCompatibility:
  case PackageInputMode::BuildSystem:
  case PackageInputMode::BuildSystemExecutable:
    break;
  default:
    return Result<PackageCompilationInput, PackageCompilationError>::failure(
        PackageCompilationError{PackageCompilationErrorCode::InvalidInput,
                                "package compilation input has an invalid mode"});
  }
  std::sort(sources.begin(), sources.end(), [](const auto &left, const auto &right) {
    return left.relative_path < right.relative_path;
  });
  std::set<std::string, std::less<>> exact;
  std::set<std::string, std::less<>> insensitive;
  for (const PackageSource &source : sources) {
    if (!validRelativePath(source.relative_path) || !exact.insert(source.relative_path).second ||
        !insensitive.insert(folded(source.relative_path)).second) {
      return Result<PackageCompilationInput, PackageCompilationError>::failure(
          PackageCompilationError{PackageCompilationErrorCode::InvalidInput,
                                  "package sources require unique canonical relative paths"});
    }
  }
  return Result<PackageCompilationInput, PackageCompilationError>::success(PackageCompilationInput(
      schema_version, mode, std::move(package_identity), std::move(package_path),
      std::move(sources), std::move(target_triple), optimization, std::move(output_path),
      emit_descriptor_v1));
}

PackageCompilationResult PackageCompiler::compile(const PackageCompilationInput &input,
                                                  SourceManager &sources,
                                                  DiagnosticEngine &diagnostics, DumpMask dumps,
                                                  std::ostream &dump_output) {
  return compile(input, ArrayRef<FileID>{}, PackageCompilationContext{}, sources, diagnostics,
                 dumps, dump_output);
}

PackageCompilationResult PackageCompiler::compile(const PackageCompilationInput &input,
                                                  ArrayRef<FileID> registered_files,
                                                  SourceManager &sources,
                                                  DiagnosticEngine &diagnostics, DumpMask dumps,
                                                  std::ostream &dump_output) {
  return compile(input, registered_files, PackageCompilationContext{}, sources, diagnostics, dumps,
                 dump_output);
}

PackageCompilationResult PackageCompiler::compile(const PackageCompilationInput &input,
                                                  const PackageCompilationContext &context,
                                                  SourceManager &sources,
                                                  DiagnosticEngine &diagnostics, DumpMask dumps,
                                                  std::ostream &dump_output) {
  return compile(input, ArrayRef<FileID>{}, context, sources, diagnostics, dumps, dump_output);
}

PackageCompilationResult PackageCompiler::compile(const PackageCompilationInput &input,
                                                  ArrayRef<FileID> registered_files,
                                                  const PackageCompilationContext &context,
                                                  SourceManager &sources,
                                                  DiagnosticEngine &diagnostics, DumpMask dumps,
                                                  std::ostream &dump_output) {
  if (!registered_files.empty() && registered_files.size() != input.sources().size()) {
    return failure(PackageCompilationErrorCode::InvalidInput,
                   "registered package source count differs from the canonical input");
  }
  std::vector<FileID> file_ids;
  std::vector<lex::TokenBuffer> token_buffers;
  std::vector<parse::SyntaxTree> syntax_trees;
  file_ids.reserve(input.sources().size());
  token_buffers.reserve(input.sources().size());
  syntax_trees.reserve(input.sources().size());
  for (std::size_t source_index = 0; source_index < input.sources().size(); ++source_index) {
    const PackageSource &source = input.sources()[source_index];
    FileID file;
    if (registered_files.empty()) {
      auto added = sources.addVirtualFile(source.relative_path, source.contents);
      if (!added) {
        return failure(PackageCompilationErrorCode::SourceFailure, added.error().message);
      }
      file = added.value();
    } else {
      file = registered_files[source_index];
      auto buffer = sources.getBuffer(file);
      if (!buffer || buffer.value().get().contents() != source.contents) {
        return failure(PackageCompilationErrorCode::InvalidInput,
                       "registered package source differs from the canonical DTO bytes");
      }
    }
    file_ids.push_back(file);
    auto lexed = lex::Lexer::lex(sources, diagnostics, file);
    if (!lexed) {
      return failure(PackageCompilationErrorCode::LexFailure, lexed.error().message);
    }
    if ((dumps & dumpMaskFor(DumpKind::Tokens)) != 0) {
      lex::printTokenBuffer(lexed.value(), sources, dump_output);
    }
    if (lexed.value().hadErrors()) {
      return failure(PackageCompilationErrorCode::LexFailure, "lexical analysis failed");
    }
    auto parsed = parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
    if (!parsed) {
      return failure(PackageCompilationErrorCode::ParseFailure, parsed.error().message);
    }
    if ((dumps & dumpMaskFor(DumpKind::Syntax)) != 0) {
      parse::printSyntaxTree(parsed.value().tree, lexed.value(), sources, dump_output);
    }
    if (parsed.value().hadErrors()) {
      return failure(PackageCompilationErrorCode::ParseFailure, "syntax analysis failed");
    }
    token_buffers.push_back(std::move(lexed).value());
    syntax_trees.push_back(std::move(parsed).value().tree);
  }

  std::vector<sema::SemanticFileInput> semantic_inputs;
  semantic_inputs.reserve(file_ids.size());
  for (std::size_t index = 0; index < file_ids.size(); ++index) {
    semantic_inputs.push_back({&token_buffers[index], &syntax_trees[index]});
  }
  auto key = sema::PackageQueryKey::create(input.packagePath(), file_ids);
  if (!key) {
    return failure(PackageCompilationErrorCode::InvalidInput, key.error().message);
  }
  auto collected = sema::collectFileObjects(
      key.value(),
      ArrayRef<sema::SemanticFileInput>(semantic_inputs.data(), semantic_inputs.size()), sources);
  if (!collected) {
    return failure(PackageCompilationErrorCode::SemanticFailure, collected.error().message);
  }
  auto model = std::make_shared<sema::SemanticPackageModel>(std::move(collected).value());

  struct ValidatedDependency final {
    const PackageSemanticDependency *input = nullptr;
    std::set<std::string, std::less<>> exported_objects;
  };
  std::map<std::string, ValidatedDependency, std::less<>> imported_packages;
  for (const PackageSemanticDependency &dependency : context.dependencies) {
    if (dependency.import_path.empty() || dependency.package_identity.empty() ||
        dependency.package_name.empty() || dependency.export_abi_digest.size() != 64U ||
        dependency.semantic_model == nullptr ||
        dependency.semantic_model->key().packagePath() != dependency.import_path ||
        dependency.semantic_model->packageName() != dependency.package_name ||
        dependency.semantic_model->hadErrors()) {
      return failure(PackageCompilationErrorCode::InvalidInput,
                     "package semantic dependency is incomplete or inconsistent");
    }
    const bool valid_digest =
        std::all_of(dependency.export_abi_digest.begin(), dependency.export_abi_digest.end(),
                    [](unsigned char byte) {
                      return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
                    });
    ValidatedDependency validated;
    validated.input = &dependency;
    for (const std::string &name : dependency.exported_objects) {
      if (name.empty() || name == "_" || !validated.exported_objects.insert(name).second) {
        return failure(PackageCompilationErrorCode::InvalidInput,
                       "package semantic dependency has an invalid exported-object table");
      }
    }
    if (!valid_digest ||
        !imported_packages.emplace(dependency.import_path, std::move(validated)).second) {
      return failure(PackageCompilationErrorCode::InvalidInput,
                     "package semantic dependencies are duplicated or have an invalid ABI");
    }
  }

  std::set<std::string, std::less<>> required_imports;
  for (std::size_t import_index = 0; import_index < model->imports().size(); ++import_index) {
    const sema::ImportSpec &specification = model->imports()[import_index];
    required_imports.insert(specification.path);
    const auto dependency = imported_packages.find(specification.path);
    if (dependency == imported_packages.end()) {
      if (input.mode() != PackageInputMode::DirectCompatibility) {
        return failure(PackageCompilationErrorCode::SemanticFailure,
                       "validated package dependency is missing for import " +
                           specification.path);
      }
      continue;
    }
    if (!specification.explicit_name) {
      auto bound = model->bindDefaultImport(import_index, dependency->second.input->package_name);
      if (!bound) {
        return failure(PackageCompilationErrorCode::SemanticFailure, bound.error().message);
      }
    }
  }
  if (input.mode() != PackageInputMode::DirectCompatibility &&
      required_imports.size() != imported_packages.size()) {
    return failure(PackageCompilationErrorCode::InvalidInput,
                   "package semantic dependency set differs from source imports");
  }
  const sema::SemanticImportResolver import_resolver =
      [&imported_packages, model](FileID file, std::string_view qualifier,
                                 std::string_view name) -> sema::SemanticImportLookupResult {
    std::vector<const ValidatedDependency *> candidates;
    for (const sema::ImportSpec &specification : model->imports()) {
      if (specification.file != file || specification.blank ||
          ((!qualifier.empty() &&
            (specification.dot || specification.local_name != qualifier)) ||
           (qualifier.empty() && !specification.dot))) {
        continue;
      }
      const auto dependency = imported_packages.find(specification.path);
      if (dependency != imported_packages.end()) {
        candidates.push_back(&dependency->second);
      }
    }
    if (candidates.empty()) {
      return sema::SemanticImportLookupResult::failure(
          {sema::SemanticImportLookupErrorCode::NotFound,
           qualifier.empty() ? "no validated dot import exports " + std::string(name)
                             : "validated import qualifier " + std::string(qualifier) +
                                   " was not found"});
    }
    sema::ImportedSemanticObject match;
    for (const ValidatedDependency *candidate : candidates) {
      if (candidate->exported_objects.find(name) == candidate->exported_objects.end()) {
        continue;
      }
      const sema::SemanticPackageModel &package = *candidate->input->semantic_model;
      const sema::ObjectID object =
          package.scopeGraph().lookupLocal(package.scopeGraph().packageScope(), name);
      const sema::SemanticObject *semantic_object = package.scopeGraph().object(object);
      if (semantic_object == nullptr || !semantic_object->exported) {
        continue;
      }
      if (match.object.isValid()) {
        return sema::SemanticImportLookupResult::failure(
            {sema::SemanticImportLookupErrorCode::Ambiguous,
             "multiple validated dot imports export " + std::string(name)});
      }
      match = {&package, object};
    }
    if (!match.object.isValid()) {
      return sema::SemanticImportLookupResult::failure(
          {sema::SemanticImportLookupErrorCode::NotFound,
           "validated package export metadata has no object " + std::string(name)});
    }
    return sema::SemanticImportLookupResult::success(match);
  };
  auto checked = sema::checkPackageSemantics(
      *model, ArrayRef<sema::SemanticFileInput>(semantic_inputs.data(), semantic_inputs.size()),
      sources, import_resolver);
  if (!checked) {
    return failure(PackageCompilationErrorCode::SemanticFailure, checked.error().message);
  }
  if (!checked.value()) {
    return failure(PackageCompilationErrorCode::SemanticFailure,
                   "package semantic analysis failed");
  }
  return emitFinalizedPackage(
      input, model,
      ArrayRef<sema::SemanticFileInput>(semantic_inputs.data(), semantic_inputs.size()), context,
      sources, diagnostics, dumps, dump_output);
}

PackageCompilationResult PackageCompiler::compileFinalized(
    const PackageCompilationInput &input, const LoadedSourcePackage &package,
    const PackageCompilationContext &context, SourceManager &sources,
    DiagnosticEngine &diagnostics, DumpMask dumps, std::ostream &dump_output) {
  if (!package.isComplete() || package.canonicalIdentity() != input.packageIdentity() ||
      package.importPath() != input.packagePath() || package.model().hadErrors()) {
    return failure(PackageCompilationErrorCode::InvalidInput,
                   "finalized source package identity or state is inconsistent");
  }
  const auto semantic_inputs = package.semanticInputs();
  const auto model_files = package.model().key().files();
  if (semantic_inputs.size() != input.sources().size() ||
      model_files.size() != input.sources().size()) {
    return failure(PackageCompilationErrorCode::InvalidInput,
                   "finalized source package file set differs from compilation input");
  }
  for (std::size_t index = 0; index < semantic_inputs.size(); ++index) {
    const sema::SemanticFileInput &semantic = semantic_inputs[index];
    if (semantic.tokens == nullptr || semantic.syntax == nullptr ||
        semantic.tokens->file() != model_files[index]) {
      return failure(PackageCompilationErrorCode::InvalidInput,
                     "finalized source package has an invalid frontend projection");
    }
    auto buffer = sources.getBuffer(model_files[index]);
    const std::string expected_name =
        input.packagePath() + "/" + input.sources()[index].relative_path;
    if (!buffer || buffer.value().get().contents() != input.sources()[index].contents ||
        buffer.value().get().name() != expected_name) {
      return failure(PackageCompilationErrorCode::InvalidInput,
                     "finalized source bytes differ from compilation input");
    }
    if ((dumps & dumpMaskFor(DumpKind::Tokens)) != 0) {
      lex::printTokenBuffer(*semantic.tokens, sources, dump_output);
    }
    if ((dumps & dumpMaskFor(DumpKind::Syntax)) != 0) {
      parse::printSyntaxTree(*semantic.syntax, *semantic.tokens, sources, dump_output);
    }
  }

  std::map<std::string, const PackageSemanticDependency *, std::less<>> dependencies;
  for (const PackageSemanticDependency &dependency : context.dependencies) {
    if (dependency.import_path.empty() || dependency.package_identity.empty() ||
        dependency.package_name.empty() || dependency.export_abi_digest.size() != 64U ||
        dependency.semantic_model == nullptr || dependency.semantic_model->hadErrors() ||
        dependency.semantic_model->key().packagePath() != dependency.import_path ||
        dependency.semantic_model->packageName() != dependency.package_name ||
        !std::all_of(dependency.export_abi_digest.begin(), dependency.export_abi_digest.end(),
                     [](unsigned char byte) {
                       return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
                     }) ||
        !dependencies.emplace(dependency.import_path, &dependency).second) {
      return failure(PackageCompilationErrorCode::InvalidInput,
                     "finalized package semantic dependency is incomplete or inconsistent");
    }
    std::set<std::string, std::less<>> exported;
    for (const std::string &name : dependency.exported_objects) {
      if (name.empty() || name == "_" || !exported.insert(name).second) {
        return failure(PackageCompilationErrorCode::InvalidInput,
                       "finalized package has an invalid exported-object table");
      }
      const sema::ObjectID object = dependency.semantic_model->scopeGraph().lookupLocal(
          dependency.semantic_model->scopeGraph().packageScope(), name);
      const sema::SemanticObject *semantic_object =
          dependency.semantic_model->scopeGraph().object(object);
      if (semantic_object == nullptr || !semantic_object->exported) {
        return failure(PackageCompilationErrorCode::InvalidInput,
                       "finalized package export table differs from its semantic model");
      }
    }
  }
  std::set<std::string, std::less<>> required_imports;
  for (const sema::ImportSpec &specification : package.model().imports()) {
    required_imports.insert(specification.path);
    if (dependencies.find(specification.path) == dependencies.end() &&
        input.mode() != PackageInputMode::DirectCompatibility) {
      return failure(PackageCompilationErrorCode::SemanticFailure,
                     "validated package dependency is missing for import " +
                         specification.path);
    }
  }
  if (input.mode() != PackageInputMode::DirectCompatibility &&
      required_imports.size() != dependencies.size()) {
    return failure(PackageCompilationErrorCode::InvalidInput,
                   "finalized package dependency set differs from source imports");
  }
  return emitFinalizedPackage(
      input, package.modelPtr(),
      ArrayRef<sema::SemanticFileInput>(semantic_inputs.data(), semantic_inputs.size()), context,
      sources, diagnostics, dumps, dump_output);
}

} // namespace lions::frontend
