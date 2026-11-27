// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/SemanticQuery.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/QueryContext.h"
#include "lions/Frontend/SemanticQuerySupport.h"
#include "lions/Sema/PackageModel.h"

#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using lions::FileID;
using lions::SourceManager;
using lions::frontend::QueryContext;
using lions::frontend::QueryError;
using lions::frontend::QueryErrorCode;
using lions::frontend::QueryResult;
using lions::sema::PackageModelIssue;
using lions::sema::PackageModelIssueKind;
using lions::sema::PackageQueryKey;
using lions::sema::PackageQueryKeyErrorCode;
using lions::sema::PackageSemanticArtifactPtr;
using lions::sema::PackageSemanticsQuery;
using lions::sema::SemanticPackageModel;
using lions::sema::SemanticPhase;
using lions::sema::SemanticRecoveryReason;
using lions::sema::SemanticRecoveryValue;
using lions::sema::SemanticRecoveryValueKind;

int failures = 0;
bool show_dump = false;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

FileID addFile(SourceManager &sources, std::string name) {
  auto file = sources.addVirtualFile(std::move(name), "package p\n");
  expect(file.hasValue(), "semantic query fixture source is registered");
  return file ? file.value() : FileID{};
}

PackageQueryKey makeKey(std::string path, std::vector<FileID> files) {
  auto key = PackageQueryKey::create(std::move(path), std::move(files));
  expect(key.hasValue(), "valid semantic package key is created");
  if (!key) {
    std::abort();
  }
  return std::move(key).value();
}

void testPackageKeyContract() {
  SourceManager sources;
  const FileID first = addFile(sources, "a.go");
  const FileID second = addFile(sources, "b.go");

  auto empty_path = PackageQueryKey::create("", {first});
  auto empty_files = PackageQueryKey::create("example/p", {});
  auto invalid_file = PackageQueryKey::create("example/p", {FileID{}});
  auto duplicate = PackageQueryKey::create("example/p", {first, first});
  expect(!empty_path && empty_path.error().code == PackageQueryKeyErrorCode::EmptyPackagePath,
         "empty package path is rejected");
  expect(!empty_files && empty_files.error().code == PackageQueryKeyErrorCode::EmptyFileSet,
         "empty package file set is rejected");
  expect(!invalid_file && invalid_file.error().code == PackageQueryKeyErrorCode::InvalidFile,
         "invalid FileID is rejected");
  expect(!duplicate && duplicate.error().code == PackageQueryKeyErrorCode::DuplicateFile,
         "duplicate FileID is rejected");

  const PackageQueryKey ordered = makeKey("example/p", {first, second});
  const PackageQueryKey reordered = makeKey("example/p", {second, first});
  expect(!(ordered == reordered), "ordered source files participate in package query identity");
  expect(lions::sema::describePackageQueryKey(ordered) == "path=\"example/p\",files=[1,2]",
         "package query key description is deterministic");
  const PackageQueryKey escaped = makeKey("example/\"p\n", {first});
  expect(lions::sema::describePackageQueryKey(escaped) == "path=\"example/\\\"p\\n\",files=[1]",
         "package query descriptions escape control bytes");
}

void testCompleteNonCachingArtifact() {
  SourceManager sources;
  const PackageQueryKey key = makeKey("example/leaf", {addFile(sources, "leaf.go")});
  QueryContext queries;
  int calls = 0;
  auto registration = queries.registerProvider<PackageSemanticsQuery>(
      [&calls](QueryContext &,
               const PackageQueryKey &requested) -> QueryResult<PackageSemanticArtifactPtr> {
        ++calls;
        return QueryResult<PackageSemanticArtifactPtr>::success(
            lions::sema::makePackageSemanticArtifact(requested, SemanticPhase::Finalized));
      });
  expect(registration.hasValue(), "package semantic provider registers");
  auto first = queries.get<PackageSemanticsQuery>(key);
  auto second = queries.get<PackageSemanticsQuery>(key);
  expect(first && second && first.value()->isValidForLowering() &&
             second.value()->isValidForLowering(),
         "finalized error-free artifacts are valid for lowering");
  expect(calls == 2 && first.value().get() != second.value().get(),
         "Book 3 package semantics remains explicitly non-caching");

  std::ostringstream dump;
  lions::sema::printPackageSemanticArtifact(*first.value(), dump);
  expect(dump.str() == "semantic-package path=\"example/leaf\",files=[1] phase=finalized "
                       "complete=true errors=0 recoveries=0 model-issues=0 "
                       "lowering-valid=true\n",
         "complete package artifact has a deterministic dump");
  if (show_dump) {
    std::cout << dump.str();
  }
}

void testAttachedModelErrorsInvalidateArtifact() {
  SourceManager sources;
  const PackageQueryKey key = makeKey("example/model-error", {addFile(sources, "model.go")});
  auto model = std::make_shared<SemanticPackageModel>(key);
  model->recordIssue(
      PackageModelIssue{PackageModelIssueKind::InvalidDeclaration, {}, "invalid declaration", {}});
  auto artifact = lions::sema::makePackageSemanticArtifact(key, SemanticPhase::Finalized, 0, {},
                                                           std::move(model));
  expect(artifact->semanticErrorCount() == 0 && artifact->hadErrors() &&
             !artifact->isValidForLowering(),
         "attached package-model issues invalidate an otherwise finalized artifact");
}

void testCycleBecomesRecoveryValue() {
  SourceManager sources;
  const FileID file = addFile(sources, "cycle.go");
  const PackageQueryKey package_a = makeKey("example/a", {file});
  const PackageQueryKey package_b = makeKey("example/b", {file});
  QueryContext queries;
  auto registration = queries.registerProvider<PackageSemanticsQuery>(
      [&package_a,
       &package_b](QueryContext &context,
                   const PackageQueryKey &key) -> QueryResult<PackageSemanticArtifactPtr> {
        const PackageQueryKey &dependency =
            key.packagePath() == package_a.packagePath() ? package_b : package_a;
        auto imported = context.get<PackageSemanticsQuery>(dependency);
        if (!imported) {
          return lions::frontend::recoverPackageSemantics(key, imported.error());
        }
        if (imported.value()->hadErrors()) {
          std::vector<SemanticRecoveryValue> propagated(imported.value()->recoveries().begin(),
                                                        imported.value()->recoveries().end());
          return QueryResult<PackageSemanticArtifactPtr>::success(
              lions::sema::makePackageSemanticArtifact(key, SemanticPhase::Declarations, 1,
                                                       std::move(propagated)));
        }
        return QueryResult<PackageSemanticArtifactPtr>::success(
            lions::sema::makePackageSemanticArtifact(key, SemanticPhase::Finalized));
      });
  expect(registration.hasValue(), "recursive package semantic provider registers");

  auto analyzed = queries.get<PackageSemanticsQuery>(package_a);
  expect(analyzed.hasValue(), "dependency query cycle returns a recovery artifact");
  expect(analyzed && analyzed.value()->key() == package_a && analyzed.value()->hadErrors() &&
             !analyzed.value()->isValidForLowering(),
         "cycle recovery remains attached to the originally requested package");
  expect(analyzed && analyzed.value()->recoveries().size() == 1 &&
             analyzed.value()->recoveries().front().kind ==
                 SemanticRecoveryValueKind::IncompletePackage &&
             analyzed.value()->recoveries().front().reason == SemanticRecoveryReason::QueryCycle,
         "cycle recovery uses the explicit incomplete-package sentinel");
  expect(analyzed && analyzed.value()->recoveries().front().dependency_chain.size() == 3,
         "cycle recovery retains the closed dependency chain");
  expect(queries.activeQueryCount() == 0, "recovered dependency cycle unwinds active query frames");

  std::ostringstream dump;
  if (analyzed) {
    lions::sema::printPackageSemanticArtifact(*analyzed.value(), dump);
  }
  expect(dump.str().find("phase=declarations complete=false errors=1 recoveries=1 "
                         "model-issues=0 lowering-valid=false\n") != std::string::npos &&
             dump.str().find("recovery value=incomplete-package reason=query-cycle") !=
                 std::string::npos &&
             dump.str().find("sema.package-semantics(path=\"example/a\",files=[1]) -> "
                             "sema.package-semantics(path=\"example/b\",files=[1]) -> "
                             "sema.package-semantics(path=\"example/a\",files=[1])") !=
                 std::string::npos,
         "recovered artifact dump exposes the complete A-B-A query chain");
  if (show_dump) {
    std::cout << dump.str();
  }
}

void testRecoverableAndStructuralQueryFailures() {
  SourceManager sources;
  const PackageQueryKey key = makeKey("example/failure", {addFile(sources, "failure.go")});
  QueryError provider_failure{QueryErrorCode::ProviderFailure,
                              "sema.imported-package",
                              "example/missing",
                              "import provider failed",
                              {}};
  auto recovered = lions::frontend::recoverPackageSemantics(key, provider_failure);
  expect(recovered && recovered.value()->recoveries().size() == 1 &&
             recovered.value()->recoveries().front().reason ==
                 SemanticRecoveryReason::ProviderFailure,
         "provider failure has a defined incomplete-package recovery");

  QueryError identity_failure{QueryErrorCode::QueryIdentityConflict,
                              "sema.package-semantics",
                              "example/failure",
                              "query identity conflict",
                              {}};
  auto hard_failure = lions::frontend::recoverPackageSemantics(key, identity_failure);
  expect(!hard_failure && hard_failure.error().code == QueryErrorCode::QueryIdentityConflict,
         "query registry identity corruption remains a hard failure");
}

} // namespace

int main(int argument_count, char **arguments) {
  if (argument_count == 2 && std::string_view(arguments[1]) == "--dump") {
    show_dump = true;
  } else if (argument_count != 1) {
    std::cerr << "usage: lions-semantic-query-tests [--dump]\n";
    return 2;
  }
  testPackageKeyContract();
  testCompleteNonCachingArtifact();
  testAttachedModelErrorsInvalidateArtifact();
  testCycleBecomesRecoveryValue();
  testRecoverableAndStructuralQueryFailures();
  if (failures != 0) {
    std::cerr << failures << " semantic query assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 3 semantic package query/recovery contract tests\n";
  return 0;
}
