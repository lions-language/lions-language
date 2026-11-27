// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_CODEGEN_CODEGEN_H
#define LIONS_CODEGEN_CODEGEN_H

#include "lions/Basic/Result.h"
#include "lions/MIR/MIR.h"

#include <cstdint>
#include <iosfwd>
#include <memory>
#include <string>
#include <variant>

namespace lions::codegen {

enum class OptimizationLevel : std::uint8_t {
  O0,
  O1,
  O2,
  O3,
  Os,
  Oz,
};

struct CodeGenOptions final {
  std::string target_triple;
  OptimizationLevel optimization = OptimizationLevel::O2;
};

enum class CodeGenErrorCode : std::uint8_t {
  InvalidMIR,
  TargetUnavailable,
  LLVMVerificationFailed,
  OptimizationFailed,
  ObjectEmissionFailed,
};

struct CodeGenError final {
  CodeGenErrorCode code;
  std::string message;
};

template <typename Value> using CodeGenResult = Result<Value, CodeGenError>;
using CodeGenStatus = CodeGenResult<std::monostate>;

class Artifact final {
public:
  class Impl;

  Artifact(Artifact &&) noexcept;
  Artifact &operator=(Artifact &&) noexcept;
  ~Artifact();

  Artifact(const Artifact &) = delete;
  Artifact &operator=(const Artifact &) = delete;

  [[nodiscard]] CodeGenStatus verify() const;
  [[nodiscard]] CodeGenStatus optimize();
  [[nodiscard]] CodeGenStatus emitObject(const std::string &path);
  void printLLVM(std::ostream &stream) const;
  [[nodiscard]] const std::string &targetTriple() const noexcept;

private:
  friend class CodeGenerator;
  explicit Artifact(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

class CodeGenerator final {
public:
  [[nodiscard]] static CodeGenResult<Artifact> generate(const mir::Module &module,
                                                        CodeGenOptions options);
};

} // namespace lions::codegen

#endif
