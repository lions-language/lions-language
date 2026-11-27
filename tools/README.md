<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Lions tools

This is an executable composition root. A tool may consume component targets,
but reusable compiler behavior must move into the owning `Lions::<Component>`.

`lion` is the compiler entry point. `lions-toolchain-probe` remains a narrow
LLVM SDK identity probe and must not grow a second compiler pipeline.
