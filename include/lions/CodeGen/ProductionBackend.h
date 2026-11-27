// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_CODEGEN_PRODUCTION_BACKEND_H
#define LIONS_CODEGEN_PRODUCTION_BACKEND_H

#include "lions/Basic/Result.h"
#include "lions/MIR/Core.h"

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <memory>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace lions::mir::core {
struct LivenessResult;
}

namespace lions::codegen::production {

enum class Endianness : std::uint8_t {
  Little,
  Big,
};

enum class ObjectFormat : std::uint8_t {
  ELF,
  MachO,
  COFF,
  Unknown,
};

struct TargetInfo final {
  std::string triple;
  std::string data_layout;
  Endianness endianness = Endianness::Little;
  ObjectFormat object_format = ObjectFormat::Unknown;
  std::uint32_t pointer_bits = 0;
  std::uint32_t pointer_alignment = 0;
  std::uint32_t stack_alignment = 0;
  std::uint32_t native_integer_bits = 0;
};

enum class LayoutKind : std::uint8_t {
  Scalar,
  Pointer,
  Array,
  Struct,
  Tuple,
  SliceShell,
  StringShell,
  ClosureShell,
};

struct LayoutRequest final {
  LayoutKind kind = LayoutKind::Scalar;
  mir::core::TypeShape scalar = mir::core::TypeShape::Invalid;
  std::uint64_t element_count = 0;
  std::vector<mir::core::TypeShape> fields;
};

struct FieldLayout final {
  std::uint64_t offset = 0;
  std::uint64_t size = 0;
  std::uint32_t alignment = 0;
  bool contains_pointer = false;
};

struct TypeLayout final {
  std::uint64_t size = 0;
  std::uint32_t alignment = 0;
  std::vector<FieldLayout> fields;
  std::vector<std::uint8_t> pointer_bitmap;
};

enum class ABIValueClass : std::uint8_t {
  Integer,
  Pointer,
  Aggregate,
};

enum class ABILocationKind : std::uint8_t {
  Register,
  Stack,
  Indirect,
};

struct ABIValue final {
  mir::core::TypeRef type;
  std::uint64_t size = 0;
  std::uint32_t alignment = 0;
  ABIValueClass value_class = ABIValueClass::Integer;
};

struct ABILocation final {
  ABILocationKind kind = ABILocationKind::Stack;
  std::uint32_t index = 0;
  std::uint64_t offset = 0;
  std::uint64_t size = 0;
};

struct CallSignature final {
  std::string symbol;
  std::vector<ABIValue> parameters;
  std::vector<ABIValue> results;
  std::vector<ABILocation> parameter_locations;
  std::vector<ABILocation> result_locations;
  std::uint64_t stack_bytes = 0;
  bool uses_sret = false;
  bool variadic = false;
};

enum class RuntimeUnwind : std::uint8_t {
  NoUnwind,
  StatusEdge,
};

struct RuntimeDeclaration final {
  mir::core::RuntimeOp operation = mir::core::RuntimeOp::SafepointPoll;
  std::uint32_t version = 0;
  std::string symbol;
  std::uint32_t parameter_count = 1;
  bool uses_frame_pointer = true;
  mir::core::EffectSet effects;
  RuntimeUnwind unwind = RuntimeUnwind::NoUnwind;
  bool convergent = false;
  bool returns_status = false;
};

struct LoweringAudit final {
  std::uint32_t nsw_flags = 0;
  std::uint32_t nuw_flags = 0;
  std::uint32_t inbounds_geps = 0;
  std::uint32_t fast_math_flags = 0;
  std::uint32_t unproven_call_attributes = 0;
  std::uint32_t verifier_failures = 0;
  std::uint32_t runtime_declarations = 0;
  std::uint32_t safepoint_markers = 0;
  std::uint32_t stack_map_intrinsics = 0;
};

enum class BackendOptimization : std::uint8_t {
  O0,
  O1,
  O2,
  O3,
};

struct BackendOptions final {
  std::string target_triple;
  BackendOptimization optimization = BackendOptimization::O1;
  bool emit_debug_info = true;
  bool position_independent = true;
  bool emit_entry_wrapper = true;
  std::vector<std::string> entry_initializers;
  std::vector<std::uint8_t> descriptor_bundle_v1;
  std::string descriptor_fingerprint_v1;
};

enum class BackendErrorCode : std::uint8_t {
  InvalidMIR,
  InvalidGCMetadata,
  UnsupportedMIR,
  TargetUnavailable,
  InvalidLayout,
  InvalidABI,
  LLVMVerificationFailed,
  OptimizationFailed,
  ObjectEmissionFailed,
  AssemblyEmissionFailed,
};

struct BackendError final {
  BackendErrorCode code = BackendErrorCode::UnsupportedMIR;
  std::string message;
};

template <typename Value> using BackendResult = Result<Value, BackendError>;
using BackendStatus = BackendResult<std::monostate>;

class TargetInspector final {
public:
  [[nodiscard]] static BackendResult<TargetInfo> inspect(std::string_view triple);
};

class LayoutEngine final {
public:
  [[nodiscard]] static BackendResult<TypeLayout> layout(const TargetInfo &target,
                                                        const LayoutRequest &request);
};

class CallABI final {
public:
  [[nodiscard]] static BackendResult<CallSignature>
  classify(const TargetInfo &target, std::string symbol, std::vector<ABIValue> parameters,
           std::vector<ABIValue> results, bool variadic = false);
};

class RuntimeRegistry final {
public:
  [[nodiscard]] static const RuntimeDeclaration &declaration(mir::core::RuntimeOp operation);
  [[nodiscard]] static std::vector<RuntimeDeclaration> declarations();
};

class ProductionArtifact final {
public:
  class Impl;

  ProductionArtifact(ProductionArtifact &&) noexcept;
  ProductionArtifact &operator=(ProductionArtifact &&) noexcept;
  ~ProductionArtifact();

  ProductionArtifact(const ProductionArtifact &) = delete;
  ProductionArtifact &operator=(const ProductionArtifact &) = delete;

  [[nodiscard]] BackendStatus verify() const;
  [[nodiscard]] BackendStatus optimize();
  [[nodiscard]] BackendStatus emitObject(const std::string &path);
  [[nodiscard]] BackendStatus emitAssembly(const std::string &path);
  void printLLVM(std::ostream &stream) const;
  [[nodiscard]] const TargetInfo &targetInfo() const noexcept;
  [[nodiscard]] const CallSignature &callSignature() const noexcept;
  [[nodiscard]] const LoweringAudit &audit() const noexcept;
  [[nodiscard]] std::uint64_t sourceSemanticHash() const noexcept;

private:
  friend class ProductionBackend;
  explicit ProductionArtifact(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

class ProductionBackend final {
public:
  [[nodiscard]] static std::string nativeSymbol(std::string_view stable_name);
  [[nodiscard]] static BackendResult<ProductionArtifact> generate(const mir::core::Body &body,
                                                                  BackendOptions options);
  [[nodiscard]] static BackendResult<ProductionArtifact>
  generate(const mir::core::Body &body, const mir::core::LivenessResult &liveness,
           BackendOptions options);
  [[nodiscard]] static BackendResult<ProductionArtifact> generate(ArrayRef<mir::core::Body> bodies,
                                                                  BackendOptions options);

private:
  [[nodiscard]] static BackendResult<ProductionArtifact>
  generateImpl(const mir::core::Body &body, const mir::core::LivenessResult *liveness,
               BackendOptions options);
};

} // namespace lions::codegen::production

#endif
