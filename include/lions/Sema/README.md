<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::Sema` public headers

Name resolution, type checking, constant evaluation and semantic side tables
live here. Sema consumes the Book 1 AST regression model and the Book 2
source-backed SyntaxTree without making Parse depend on semantic actions.

Book 3 begins with `SemanticQuery.h`: `PackageQueryKey` is a session-local,
ordered package input identity; `PackageSemanticsQuery` returns an immutable
`PackageSemanticArtifact` that distinguishes finalized results from explicit
invalid-object/type/operand/incomplete-package recovery. `PackageModel.h` and
`SemanticCore.h` add the Chapter 01-10 scope/object/type/constant/operand,
assignment/call/builtin/selector model behind that envelope. The Book 1
`SemanticModel` remains a minimal vertical-slice regression and must not be
described as the complete Go type system.
