// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Version.h"

#include "llvm/Config/llvm-config.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Host.h"

int main() {
  llvm::outs() << "Lions: " << lions::getLionsVersion() << '\n';
  llvm::outs() << "LLVM: " << LLVM_VERSION_STRING << '\n';
  llvm::outs() << "Default target: " << llvm::sys::getDefaultTargetTriple() << '\n';
  return 0;
}
