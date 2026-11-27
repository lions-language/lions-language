<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Lions public C++ API boundaries

Each child directory belongs to the same-named `Lions::<Component>` CMake
target. A public header may include another component only when
`config/architecture/component-graph.json` permits that direct dependency.
Private implementation headers belong below the corresponding `lib/` tree.

`Runtime` is deliberately isolated from compiler components. Executables and
tests are composition roots; they do not create a reusable public namespace.
