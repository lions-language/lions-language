// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_AST_ASTWALKER_H
#define LIONS_AST_ASTWALKER_H

#include "lions/AST/ASTNode.h"

#include <cstdint>

namespace lions::ast {

enum class WalkAction : std::uint8_t {
  Continue,
  SkipChildren,
  Stop,
};

enum class WalkResult : std::uint8_t {
  Completed,
  Stopped,
};

class ASTWalker {
public:
  virtual ~ASTWalker() = default;

  [[nodiscard]] virtual WalkAction enter(const ASTNode &) { return WalkAction::Continue; }
  virtual void exit(const ASTNode &) {}
};

// Traverses children in source-structural order. Every entered node receives
// exit unless enter returned Stop. SkipChildren still receives exit.
[[nodiscard]] WalkResult walkAST(const ASTNode &root, ASTWalker &walker);

} // namespace lions::ast

#endif
