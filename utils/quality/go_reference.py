# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Select the reference Go executable for standalone quality runners."""

import os
from pathlib import Path


DEFAULT_GO_SOURCE = Path(__file__).resolve().parents[3] / "go-compiler-research/workspace/go"


def go_executable():
    return Path(os.environ.get("LIONS_GO_SOURCE") or DEFAULT_GO_SOURCE).resolve() / "bin/go"
