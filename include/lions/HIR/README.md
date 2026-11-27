<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::HIR` public headers

Typed high-level representation and its lowering boundary live here. HIR may
consume AST and Sema results; its consumers do not reach back into Parse.
