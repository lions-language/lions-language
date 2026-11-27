# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Recognize book chapter citations in standalone source distributions."""

from pathlib import PurePosixPath


def has_book_documents(root):
    return (root / "docs/books").exists()


def is_external_book_citation(root, relative):
    if not isinstance(relative, str) or "\0" in relative:
        return False
    path = PurePosixPath(relative)
    return (path.parts[:2] == ("docs", "books") and path.suffix == ".md" and
            ".." not in path.parts and not has_book_documents(root))
