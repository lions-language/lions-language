<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::Frontend` public headers

Immutable compiler invocations, per-compilation sessions, typed query providers,
one frontend action, and stage orchestration live here. Frontend does not parse
user command lines. Each session owns its `SourceManager` and `DiagnosticEngine`;
the current emit-object action loads physical inputs, reports structured source
failures, runs the recovering lexer for every loaded input, optionally writes a
safe token dump to its injected stream, and only reports an unavailable pipeline
after lexing succeeds. Lexical failures retain their original structured
diagnostic and stop before later stages.

`SemanticQuerySupport.h` is the Book 3 orchestration boundary that converts
dependency cycle/missing-provider/provider-failure results into explicit
incomplete-package semantic artifacts. Query registry identity failures remain
hard errors. The query context is still session-local and non-caching.
