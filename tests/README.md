<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Lions tests

Tests may consume production components and test-only fixtures. Production
targets may never include or link anything below `tests/`.

Chapter 05 adds Frontend and Driver C++ unit executables plus a subprocess-level
`lion` CLI contract test. Chapter 06 adds Basic `SourceManager` identity,
location, span, origin, lifetime, physical/virtual input, and resource-limit
coverage, then extends the Frontend/CLI tests across the real source-loading
boundary. Generated test state stays below the ignored `out/` or `artifacts/`
roots.

Chapter 07 adds structured diagnostic identity/builder/error-limit tests; UTF-8,
tab, CJK, multiline, hostile-byte, long-line, fix-it, and color rendering coverage;
and Frontend/Driver/CLI assertions for stable IDs and exactly-once output.

Chapter 08 adds Lex unit coverage for source-backed spelling, byte-identical
token/trivia reconstruction, explicit and inserted semicolons, comment/EOF
normalization, valid and invalid UTF-8 inside comments, BOM/NUL handling,
unsupported-subset diagnostics, forward progress, error-limit incomplete
buffers, and safe dumps. Frontend/CLI tests also prove lexical errors stop before
the current pipeline boundary and never leave placeholder artifacts.

Chapters 09--15 add immutable AST ownership, bounded parser recovery, two-pass
Sema, typed HIR, verified MIR, LLVM verification/optimization, atomic ELF object
publication, executable/result probes, and a byte-exact all-stage golden. The
authoritative Book 1 test set lives in `config/quality/book-01-corpus.json`; the
quality runner rejects both missing and unexpected CTest names in every build
profile.

Book 2 adds complete Unicode/token/syntax/lossless tests, source-derived grammar
coverage, fixed Go parser differential and deterministic/structured fuzz gates.
Book 3 contains 21 exact `book03.*` tests for session-local package semantic
query identity, complete/recovered artifacts, source-backed semantic checking,
Chapter 01—18 rules, focused `go/types` facts, fixed-Spec ownership and validator
mutations. The final runner adds 338 types + 488 selected compile semantic units
per profile and exact Book 1/2 regression sets; its authority is
`config/quality/book-03-corpus.json`.

Book 4 contains 22 exact `book04.*` tests: Chapters 00—18, a pinned Go 1.24.6
MIR O0/optimized differential, the manifest validator, and its mutation
self-test. Chapter 11 emits the schema-checked package-local generic baseline;
Chapters 16 and 17 emit per-pass verifier and interpreter reports. The final
runner executes all 22 tests plus the 46 exact Book 1—3 regressions in Debug,
Release, and ASan+UBSan. Its authority is
`config/quality/book-04-corpus.json`.

Books 3 and 4 do not own separate `CMakeLists.txt` files under `tests/` or
`docs/`. Their CTest entries are registered centrally in the repository-root
`CMakeLists.txt` `BUILD_TESTING` block. The corresponding debug/release/sanitize
test presets in `CMakePresets.json` select the exact `^book03\.` or `^book04\.`
namespace, so a preset runs that book's full set in its matching `out/` build
tree, not every test in the repository.
