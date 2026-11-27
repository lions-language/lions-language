<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Lions component implementations

Every child directory is registered through `lions_add_component`; direct
component `add_library` calls are forbidden. Components marked
`reserved-interface` are honest future boundaries, not implemented libraries.
