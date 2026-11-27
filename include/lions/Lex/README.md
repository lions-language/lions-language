<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::Lex` public headers

Token, trivia, directive and lexer APIs live here. Lexical code may consume
`Basic`, but it cannot depend on AST construction or later stages.

The implementation owns a move-only, source-backed `TokenBuffer` with ordered
lossless trivia, explicit versus inserted semicolon identity, EOF and
completeness metadata, forward-progress recovery, source-wide encoding checks,
and a byte-escaped dump. Book 2 chapter 01 adds a strict UTF-8 decoder and a
checked-in Go 1.24.6/Unicode 15.0.0 `Letter`/`Nd` classifier while preserving
byte-based source locations. Book 2 now implements the complete Go 1.24 token
vocabulary, numeric/rune/string families, normalized literal values, full
semicolon insertion, structured build/compiler/line directives, and presumed
locations. Fixed Go differential and sanitizer fuzz gates protect these
ownership and recovery contracts.
