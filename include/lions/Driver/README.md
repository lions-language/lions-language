<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::Driver` public headers

User-command parsing, compilation/job planning, execution dispatch, and
exit-status APIs live here. The immutable invocation type belongs to Frontend so
that a lower component never depends back on Driver. Reusable compiler work
stays in Frontend and lower components. Driver freezes diagnostic color/error-limit/
tab-width policy, supplies stderr terminal capability, owns the text consumer, and
does not print a second copy of an error already emitted by Frontend.
