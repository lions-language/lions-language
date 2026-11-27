<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::Parse` public headers

`Parser.h` preserves the bounded Book 1 object-emission vertical slice.
`SyntaxParser.h` is the complete Go 1.24 parse-only entry point; it borrows a
complete, error-free `TokenBuffer` and returns a source-backed `SyntaxTree`
with recovery nodes, bounded nesting, and deterministic diagnostics.

Parse depends only on `Basic`, `Lex`, and `AST`; it must not invoke or depend on
`Sema`. ADR-0016 keeps the Book 1 parser as a regression boundary while the one
complete Go grammar lives in `SyntaxParser`. Book 3 projects syntax into typed
semantic views without changing source acceptance.
