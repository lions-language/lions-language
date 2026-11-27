<!--
SPDX-FileCopyrightText: 2026 Lions contributors
SPDX-License-Identifier: LicenseRef-Lions-Project
-->

# Lions third-party notices

This file distinguishes source-code references from material linked into or
distributed with Lions. The machine-readable authority is
`config/provenance/reference-sources.json`; the digests below are checked by
`utils/baseline/check.py`.

## LLVM and Clang

- Role: build dependency and code-generation library; local source reference.
- Fixed revision: `dad32c83e5248803030a8600d6f3e822f58fbdd3`.
- Version: `23.0.0git`.
- SPDX: `Apache-2.0 WITH LLVM-exception`.
- Authoritative license files: `llvm/LICENSE.TXT` and `clang/LICENSE.TXT` in
  the fixed `llvm-project` tree.
- Distribution rule: a Lions binary or SDK containing or linking LLVM/Clang
  material must reproduce the applicable license and notice material. Release
  packaging must not rely on this repository-relative path alone.

## Go

- Role: source-compatibility and runtime/compiler research reference.
- Fixed revision: `7f36edc26d4e3becb6d9c9008ff00f260bb19055`.
- Version: `go1.24.6`.
- SPDX: `BSD-3-Clause`.
- Authoritative license file: `LICENSE` in the fixed Go tree.
- Distribution rule: the baseline does not authorize copying Go source into
  Lions. Any copied or adapted material must be recorded separately and carry
  its applicable notice.
- Generated Unicode artifact: `lib/Lex/UnicodeTables.inc` is mechanically
  derived by querying the fixed Go 1.24.6 `unicode.IsLetter` and
  `unicode.IsDigit` behavior over the Unicode scalar range. It records both
  Go's BSD-3-Clause notice and Lions' generator contribution; release packages
  containing the table must include `LICENSES/BSD-3-Clause.txt`.

## Rust compiler

- Role: compiler architecture and engineering research reference.
- Fixed revision: `3179a47d67719a92b4d3c3689aca391c40ff1a04`.
- Version/channel: `1.98.0`, `nightly`.
- SPDX: `Apache-2.0 OR MIT` for the repository's primary license, with the
  repository's per-file and third-party exceptions still controlling.
- Authoritative files: `LICENSE-APACHE`, `LICENSE-MIT`, `COPYRIGHT`, and
  `REUSE.toml` in the fixed Rust tree.
- Distribution rule: reference-only at this stage; copied or adapted material
  requires a separate provenance record.
