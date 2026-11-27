<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::AST` public headers

Recoverable syntax-tree data structures live here. AST is an immutable,
source-backed data-model layer owned by one `ASTContext`; it does not run the
parser, name resolution or type checking. `NodeID` is session-local and child
edges form a single-parent tree. Use `ASTWalker` for generic traversal and
`printAST` for deterministic debug output.
