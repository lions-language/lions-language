// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_AST_ASTDUMPER_H
#define LIONS_AST_ASTDUMPER_H

#include "lions/AST/ASTNode.h"

#include <iosfwd>

namespace lions {
class SourceManager;
}

namespace lions::ast {

// A deterministic, byte-escaped diagnostic format. NodeID values are useful
// only inside this dump and are not a serialized AST schema.
void printAST(const ASTNode &root, const SourceManager &sources, std::ostream &output);

} // namespace lions::ast

#endif
